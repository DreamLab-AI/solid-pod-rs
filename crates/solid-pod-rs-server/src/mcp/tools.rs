//! MCP tool definitions, dispatch, and the streaming `subscribe` upgrade.
//!
//! Each tool maps `(args, state, ctx) -> MCPToolResult`. A path argument is
//! first reduced to its canonical spelling ([`clean_path`]); that one value is
//! then authorised and used for storage. Resource reads and mutations go
//! through the REST enforcement functions ([`authorise`]: WAC 2.0 conditions,
//! payment debit, quota); metadata tools use the non-charging [`wac_check`].
//! MCP tools therefore have the same access semantics as the REST endpoints.
//!
//! Mirrors JSS `src/mcp/tools.js`.

use std::time::Duration;

use actix_web::HttpResponse;
use bytes::Bytes;
use futures_util::stream::{self, StreamExt};
use serde_json::{json, Value};
use solid_pod_rs::include_dir::Dir;

use super::skills;
use super::{tool_error, tool_json, tool_text, McpCtx};
use crate::AppState;
use solid_pod_rs::ldp;
use solid_pod_rs::storage::StorageEvent;
use solid_pod_rs::wac::{self, document::IdOrIds, parse_jsonld_acl, AccessMode};

const ACL_NS: &str = "http://www.w3.org/ns/auth/acl#";
const FOAF_AGENT: &str = "http://xmlns.com/foaf/0.1/Agent";
const ACL_AUTH_AGENT: &str = "http://www.w3.org/ns/auth/acl#AuthenticatedAgent";
const MAX_READ_BYTES: usize = 200_000;
const MAX_FEDERATION_DEPTH: u32 = 3;
/// Largest response body `call_remote_pod` will buffer from a remote pod.
const MAX_REMOTE_BYTES: usize = 1 << 20;

/// Safe allowlist of header names the `call_remote_pod` `header` auth mode may
/// forward to a remote pod. Deliberately narrow: only credential-carrying
/// headers, never hop/routing/identity headers (`Host`, `Cookie`,
/// `X-Forwarded-*`, `MCP-Federation-Depth`, …). Matched case-insensitively.
const FORWARDABLE_AUTH_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "x-pod-admin-key",
    "x-auth-token",
];

/// Case-insensitive membership test for [`FORWARDABLE_AUTH_HEADERS`].
fn is_forwardable_auth_header(name: &str) -> bool {
    FORWARDABLE_AUTH_HEADERS
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
}

/// Built-in docs tree, embedded at compile time so `list_docs` / `read_docs`
/// work from a self-contained binary (JSS ships a `docs/` directory). The
/// embedding lives in the owning crate (`solid_pod_rs::DOCS_DIR`, feature
/// `embedded-docs`) so registry builds of this crate stay self-contained.
use solid_pod_rs::DOCS_DIR;

// ---------------------------------------------------------------------------
// WAC + path helpers
// ---------------------------------------------------------------------------

fn build_url(ctx: &McpCtx, path: &str) -> String {
    if path.starts_with('/') {
        format!("{}{}", ctx.origin, path)
    } else {
        format!("{}/{}", ctx.origin, path)
    }
}

/// The canonical spelling of a caller-supplied pod path
/// ([`crate::canonical_pod_path`]). Every tool authorises and touches storage
/// with this value only, never with the raw argument.
///
/// The spelling is also held to the REST dotfile allowlist
/// ([`solid_pod_rs::security::DotfileAllowlist`]): `.git/…`, `*.meta.json`
/// storage sidecars and other non-allowlisted dotfiles are refused for every
/// tool, as the REST `DotfileGuard` does. `/.well-known/` keeps the exemption
/// it has over REST. The fs backend's `.solid-pod-tmp-` scratch names are
/// refused wherever they appear in a segment.
fn clean_path(state: &AppState, raw: &str) -> Result<String, Value> {
    let path =
        crate::canonical_pod_path(raw).ok_or_else(|| tool_error(format!("invalid path: {raw}")))?;
    check_dotfile(state, &path)?;
    Ok(path)
}

/// The dotfile / sidecar gate shared by [`clean_path`] and slug-minted names.
fn check_dotfile(state: &AppState, path: &str) -> Result<(), Value> {
    let exempt = path.starts_with("/.well-known/");
    // Storage sidecars and scratch names are refused even under the exemption.
    let internal =
        path.contains(".solid-pod-tmp-") || path.split('/').any(|seg| seg.ends_with(".meta.json"));
    if internal || (!exempt && !state.dotfiles.is_allowed(std::path::Path::new(path))) {
        return Err(tool_error(format!(
            "access denied: dotfile path denied by allowlist: {path}"
        )));
    }
    Ok(())
}

/// Non-charging WAC gate for the metadata-style tools (list, head, ACL and
/// skill reads). Resource reads and mutations go through [`authorise`], which
/// is the REST enforcement path with its payment and quota accounting.
async fn wac_check(state: &AppState, ctx: &McpCtx, path: &str, mode: AccessMode) -> bool {
    // Sidecars are always evaluated as Control on the resource they govern.
    // This is the same canonical elevation used by the REST and Git paths.
    let Some(path) = crate::canonical_pod_path(path) else {
        return false;
    };
    let (check_path, effective_mode) = crate::guarded_acl_target(&path, mode);
    let acl_doc = match crate::find_effective_acl_dyn(
        &*state.storage,
        &check_path,
        state.acl_base().as_ref(),
        state.acl_layout,
    )
    .await
    {
        Ok(doc) => doc,
        Err(_) => return false,
    };
    let payment_balance_sats =
        crate::resolve_balance_sats(&*state.storage, ctx.web_id.as_deref()).await;
    let registry = wac::conditions::ConditionRegistry::default_with_client_and_issuer();
    let groups = wac::StaticGroupMembership::default();
    let request_origin = ctx.request_origin.as_deref().and_then(wac::Origin::parse);
    let linked = crate::cross_identity::linked_identities(
        state.cross_identity.as_ref(),
        ctx.web_id.as_deref(),
    )
    .await;
    crate::grant_for_identities(
        acl_doc.as_ref(),
        ctx.web_id.as_deref(),
        &linked,
        payment_balance_sats,
        &check_path,
        effective_mode,
        request_origin.as_ref(),
        &groups,
        &registry,
    )
    .is_some()
}

/// Authorise `path` through the same enforcement the REST handlers use
/// (`enforce_read_ctx` / `enforce_write_ctx`): sidecar and trail-secret
/// elevation, `acl:origin`, and the `acl:PaymentCondition` debit for the
/// granting rule. `verb` names the operation in the refusal.
async fn authorise(
    state: &AppState,
    ctx: &McpCtx,
    path: &str,
    mode: AccessMode,
    verb: &str,
) -> Result<(), Value> {
    let agent = ctx.web_id.as_deref();
    let origin = ctx.request_origin.as_deref();
    let granted = match mode {
        AccessMode::Read => crate::enforce_read_ctx(state, path, agent, origin)
            .await
            .map(|_| ()),
        _ => crate::enforce_write_ctx(state, path, mode, agent, origin).await,
    };
    granted.map_err(|_| tool_error(format!("access denied: {verb} {path}")))
}

async fn can_read_child(state: &AppState, ctx: &McpCtx, path: &str) -> bool {
    wac_check(state, ctx, path, AccessMode::Read).await
}

fn ids_of(val: &Option<IdOrIds>) -> Vec<String> {
    match val {
        None => Vec::new(),
        Some(IdOrIds::Single(r)) => vec![r.id.clone()],
        Some(IdOrIds::Multiple(v)) => v.iter().map(|r| r.id.clone()).collect(),
    }
}

// ---------------------------------------------------------------------------
// CRUD tools
// ---------------------------------------------------------------------------

/// Jev runtime handle threaded into `list_resources`; `()` when the `jev`
/// feature is compiled out.
#[cfg(feature = "jev")]
type JevRt = crate::jev::JevRuntime;
#[cfg(not(feature = "jev"))]
type JevRt = ();

async fn list_resources(args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    #[cfg(feature = "jev")]
    let rt = crate::jev::JevRuntime::from_process_env();
    #[cfg(not(feature = "jev"))]
    let rt = ();
    list_resources_with(args, state, ctx, &rt).await
}

async fn list_resources_with(args: &Value, state: &AppState, ctx: &McpCtx, rt: &JevRt) -> Value {
    #[cfg(not(feature = "jev"))]
    let _ = rt;
    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
    if path.is_empty() || !path.ends_with('/') {
        return tool_error("path must be a container (ending in /)");
    }
    let path = &match clean_path(state, path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !wac_check(state, ctx, path, AccessMode::Read).await {
        return tool_error(format!("access denied: read {path}"));
    }
    if !state.storage.exists(path).await.unwrap_or(false) {
        return tool_error(format!("not found: {path}"));
    }
    let entries = match crate::list_visible(state, path).await {
        Ok(e) => e,
        Err(e) => return tool_error(format!("list failed: {e}")),
    };
    let mut items: Vec<Value> = Vec::new();
    // Parallel to `items`: whether WAC lets the caller read that child. Used
    // only by the Jev rerank, which must never see an unreadable child.
    #[cfg(feature = "jev")]
    let mut readable: Vec<bool> = Vec::new();
    for entry in entries {
        let is_container = entry.ends_with('/');
        let name = entry.trim_end_matches('/').to_string();
        let child = format!("{path}{entry}");
        let can_read = can_read_child(state, ctx, &child).await;
        #[cfg(feature = "jev")]
        readable.push(can_read);
        let meta = if can_read {
            state.storage.head(&child).await.ok()
        } else {
            None
        };
        items.push(json!({
            "name": name,
            "path": child,
            "isContainer": is_container,
            "size": meta.as_ref().map(|m| m.size).map(Value::from).unwrap_or(Value::Null),
            "modified": meta.as_ref().map(|m| solid_pod_rs::timestamp::to_rfc3339(m.modified)).map(Value::from).unwrap_or(Value::Null),
        }));
    }
    #[cfg(feature = "jev")]
    {
        // SP-08-S1-01: optional semantic rerank of the already-authorised
        // children for a free-text `query`. Any fallback leaves `items`
        // untouched and adds no key, so the output is the pre-change output.
        if let Some(q) = args
            .get("query")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|q| !q.is_empty())
        {
            if let Some(note) = jev_rerank(rt, q, &mut items, &readable).await {
                return tool_json(json!({ "container": path, "items": items, "jev": note }));
            }
        }
    }
    tool_json(json!({ "container": path, "items": items }))
}

/// Rerank the readable `items` for `query`. Only children for which
/// `readable[i]` is true are ever described to Jev (access filtering happens
/// first). Returns the `jev` annotation on acceptance, `None` on any fallback.
#[cfg(feature = "jev")]
async fn jev_rerank(
    rt: &crate::jev::JevRuntime,
    query: &str,
    items: &mut [Value],
    readable: &[bool],
) -> Option<Value> {
    let cands: Vec<crate::jev::RankCandidate> = items
        .iter()
        .zip(readable)
        .filter(|(_, r)| **r)
        .map(|(it, _)| crate::jev::RankCandidate {
            name: it["name"].as_str().unwrap_or_default().to_string(),
            path: it["path"].as_str().unwrap_or_default().to_string(),
            is_container: it["isContainer"].as_bool().unwrap_or(false),
            detail: None,
        })
        .collect();
    if cands.is_empty() {
        return None; // nothing to rank: not a Jev failure, so no log line
    }
    let outcome = crate::jev::rank(rt, query, &cands).await.ok()?;
    Some(crate::jev::apply_rank(items, readable, &outcome))
}

/// SP-03-S1-01: propose (never execute) an LDP operation for a free-text
/// request, grounded in what WAC lets the caller do in `container`.
#[cfg(feature = "jev")]
async fn propose_operation(args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    propose_operation_with(
        args,
        state,
        ctx,
        &crate::jev::JevRuntime::from_process_env(),
    )
    .await
}

#[cfg(feature = "jev")]
async fn propose_operation_with(
    args: &Value,
    state: &AppState,
    ctx: &McpCtx,
    rt: &crate::jev::JevRuntime,
) -> Value {
    let request = args
        .get("request")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if request.is_empty() {
        return tool_error("request required");
    }
    let raw = args.get("container").and_then(Value::as_str).unwrap_or("");
    if raw.is_empty() || !raw.ends_with('/') {
        return tool_error("container must be a container path (ending in /)");
    }
    let container = &match clean_path(state, raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !wac_check(state, ctx, container, AccessMode::Read).await {
        return tool_error(format!("access denied: read {container}"));
    }
    let entries = match crate::list_visible(state, container).await {
        Ok(e) => e,
        Err(_) => return tool_error(format!("not found: {container}")),
    };
    let mut cands = Vec::new();
    for entry in entries {
        let child = format!("{container}{entry}");
        // Unreadable children are dropped here, before any Jev call.
        if !can_read_child(state, ctx, &child).await {
            continue;
        }
        let can_write = wac_check(state, ctx, &child, AccessMode::Write).await;
        let can_append = can_write || wac_check(state, ctx, &child, AccessMode::Append).await;
        cands.push(crate::jev::OpCandidate {
            name: entry.trim_end_matches('/').to_string(),
            path: child,
            is_container: entry.ends_with('/'),
            can_read: true,
            can_write,
            can_append,
        });
        if cands.len() > crate::jev::MAX_CANDIDATES {
            break;
        }
    }
    let c_write = wac_check(state, ctx, container, AccessMode::Write).await;
    let perms = crate::jev::ContainerPerms {
        can_write: c_write,
        can_append: c_write || wac_check(state, ctx, container, AccessMode::Append).await,
    };
    let proposal = crate::jev::propose(rt, request, container, &cands, perms)
        .await
        .unwrap_or_else(|_| crate::jev::Proposal::baseline());
    // Nothing is written here or anywhere below this point: the proposal is
    // advice, and the caller must still make the real (WAC-checked) call.
    tool_json(json!({
        "proposal": proposal.to_json(),
        "executed": false,
        "requiresConfirmation": true,
    }))
}

async fn read_resource(args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
    if path.is_empty() {
        return tool_error("path required");
    }
    let path = &match clean_path(state, path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if path.ends_with('/') {
        return tool_error("use list_resources for containers");
    }
    if let Err(e) = authorise(state, ctx, path, AccessMode::Read, "read").await {
        return e;
    }
    let (body, _meta) = match state.storage.get(path).await {
        Ok(v) => v,
        Err(_) => return tool_error(format!("not found: {path}")),
    };
    let full = String::from_utf8_lossy(&body);
    let truncated = full.len() > MAX_READ_BYTES;
    let body_str: String = if truncated {
        full.chars().take(MAX_READ_BYTES).collect()
    } else {
        full.into_owned()
    };
    let mut result = json!({ "path": path, "body": body_str });
    if truncated {
        result["truncated"] = json!(true);
    }
    tool_json(result)
}

async fn write_resource(args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
    if path.is_empty() {
        return tool_error("path required");
    }
    let path = &match clean_path(state, path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if path.ends_with('/') {
        return tool_error("cannot PUT a container; use create_resource");
    }
    let content = match args.get("content").and_then(Value::as_str) {
        Some(c) => c,
        None => return tool_error("content required"),
    };
    let content_type = args
        .get("contentType")
        .and_then(Value::as_str)
        .unwrap_or("text/plain");
    if let Err(e) = authorise(state, ctx, path, AccessMode::Write, "write").await {
        return e;
    }
    let bytes = Bytes::from(content.as_bytes().to_vec());
    let len = bytes.len();
    // Same per-resource serialisation as LDP PUT and PATCH.
    let _write_guard = match crate::lock_resource_pod(&*state.storage, path).await {
        Ok(g) => g,
        Err(e) => return tool_error(format!("write refused: {e}")),
    };
    let quota = match crate::reserve_quota_for_size(state, path, len as u64).await {
        Ok(q) => q,
        Err(e) => return tool_error(format!("write refused: {e}")),
    };
    let write = state.storage.put(path, bytes, content_type).await;
    crate::finish_quota_reservation(state, quota, write.is_ok()).await;
    match write {
        Ok(_) => tool_text(format!("wrote {path} ({len} bytes)")),
        Err(e) => tool_error(format!("write failed: {e}")),
    }
}

async fn create_resource(args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    let container = args.get("container").and_then(Value::as_str).unwrap_or("");
    if container.is_empty() || !container.ends_with('/') {
        return tool_error("container path required (must end in /)");
    }
    let container = &match clean_path(state, container) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = authorise(state, ctx, container, AccessMode::Append, "append").await {
        return e;
    }
    if !state.storage.exists(container).await.unwrap_or(false) {
        return tool_error(format!("container not found: {container}"));
    }
    let slug = args.get("slug").and_then(Value::as_str);
    let is_container = args
        .get("isContainer")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut base = match ldp::resolve_slug(container, slug) {
        Ok(p) => p,
        Err(e) => return tool_error(format!("invalid slug: {e}")),
    };
    // Same rule as REST POST: an `.acl` or `.meta` slug is elevated to Control
    // on its governed resource and cannot be minted from Append alone. Any
    // other slug is a new child of the container, never an overwrite.
    if let Err(e) = check_dotfile(state, &base) {
        return e;
    }
    // Hold the new child's write lock to the end, as REST POST does.
    let _write_guard = if wac::protected_resource_for_acl(&base).is_some() {
        if let Err(e) = authorise(state, ctx, &base, AccessMode::Write, "create").await {
            return e;
        }
        match crate::lock_resource_pod(&*state.storage, &base).await {
            Ok(g) => g,
            Err(e) => return tool_error(format!("create refused: {e}")),
        }
    } else if is_container {
        // A container is stored under its trailing-slash key; mint, probe
        // and lock that key, as LDP container creation does.
        match crate::mint_and_lock_target(&*state.storage, &format!("{base}/")).await {
            Ok((minted, guard)) => {
                base = minted.trim_end_matches('/').to_string();
                guard
            }
            Err(e) => return tool_error(format!("create refused: {e}")),
        }
    } else {
        match crate::mint_and_lock_target(&*state.storage, &base).await {
            Ok((minted, guard)) => {
                base = minted;
                guard
            }
            Err(e) => return tool_error(format!("create refused: {e}")),
        }
    };
    if is_container {
        let child = format!("{base}/");
        match state.storage.create_container(&child).await {
            Ok(_) => tool_text(format!("created container {child}")),
            Err(e) => tool_error(format!("create failed: {e}")),
        }
    } else {
        let content = args.get("content").and_then(Value::as_str).unwrap_or("");
        let content_type = args
            .get("contentType")
            .and_then(Value::as_str)
            .unwrap_or("text/plain");
        let bytes = Bytes::from(content.as_bytes().to_vec());
        let quota = match crate::reserve_quota_for_size(state, &base, bytes.len() as u64).await {
            Ok(q) => q,
            Err(e) => return tool_error(format!("create refused: {e}")),
        };
        let write = state.storage.put(&base, bytes, content_type).await;
        crate::finish_quota_reservation(state, quota, write.is_ok()).await;
        match write {
            Ok(_) => tool_text(format!("created {base}")),
            Err(e) => tool_error(format!("create failed: {e}")),
        }
    }
}

async fn delete_resource(args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
    if path.is_empty() {
        return tool_error("path required");
    }
    let path = &match clean_path(state, path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = authorise(state, ctx, path, AccessMode::Write, "delete").await {
        return e;
    }
    let _write_guard = match crate::lock_resource_pod(&*state.storage, path).await {
        Ok(g) => g,
        Err(e) => return tool_error(format!("write refused: {e}")),
    };
    if !state.storage.exists(path).await.unwrap_or(false) {
        return tool_error(format!("not found: {path}"));
    }
    let quota = match crate::reserve_quota_for_size(state, path, 0).await {
        Ok(q) => q,
        Err(e) => return tool_error(format!("delete refused: {e}")),
    };
    let deleted = state.storage.delete(path).await;
    crate::finish_quota_reservation(state, quota, deleted.is_ok()).await;
    match deleted {
        Ok(()) => tool_text(format!("deleted {path}")),
        Err(e) => tool_error(format!("delete failed: {e}")),
    }
}

async fn head_resource(args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
    if path.is_empty() {
        return tool_error("path required");
    }
    let path = &match clean_path(state, path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !wac_check(state, ctx, path, AccessMode::Read).await {
        return tool_error(format!("access denied: read {path}"));
    }
    let meta = match state.storage.head(path).await {
        Ok(m) => m,
        Err(_) => return tool_error(format!("not found: {path}")),
    };
    tool_json(json!({
        "path": path,
        "isContainer": path.ends_with('/'),
        "size": meta.size,
        "modified": solid_pod_rs::timestamp::to_rfc3339(meta.modified),
    }))
}

// ---------------------------------------------------------------------------
// Skill tools
// ---------------------------------------------------------------------------

async fn list_skills(_args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    let mut index = skills::discover_skills(&*state.storage).await;
    let discovered = index
        .get("skill:items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut visible = Vec::new();
    for skill in discovered {
        let Some(path) = skill.get("@id").and_then(Value::as_str) else {
            continue;
        };
        if wac_check(state, ctx, path, AccessMode::Read).await {
            visible.push(skill);
        }
    }
    index["skill:items"] = Value::Array(visible);
    tool_json(index)
}

async fn get_skill(args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
    if path.is_empty() {
        return tool_error("path required");
    }
    let path = &match clean_path(state, path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    if !skills::is_conventional_skill_path(&path) {
        return tool_error(format!("not a conventional skill path: {path}"));
    }
    // The body is returned, so this is a read like `read_resource`: the
    // charging path, which debits an `acl:PaymentCondition` (estate ER-32).
    if let Err(e) = authorise(state, ctx, &path, AccessMode::Read, "read").await {
        return e;
    }
    match skills::read_skill(&*state.storage, &path).await {
        Ok(v) => tool_json(v),
        Err(e) => tool_error(e),
    }
}

async fn get_pod_skill(_args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    for path in ["/SKILL.md", "/SKILL.jsonld"] {
        if !state.storage.exists(path).await.unwrap_or(false) {
            continue;
        }
        // Returns the body: charge like `read_resource` (estate ER-32).
        if let Err(e) = authorise(state, ctx, path, AccessMode::Read, "read").await {
            return e;
        }
        return match skills::read_skill(&*state.storage, path).await {
            Ok(value) => tool_json(value),
            Err(error) => tool_error(error),
        };
    }
    tool_text("no pod-wide SKILL.md or SKILL.jsonld")
}

// ---------------------------------------------------------------------------
// Docs tools (built-in, compile-time embedded)
// ---------------------------------------------------------------------------

fn collect_docs(dir: &Dir<'_>, out: &mut Vec<Value>) {
    for file in dir.files() {
        let path = file.path();
        if path.extension().and_then(|e| e.to_str()) == Some("md") {
            out.push(json!({
                "name": path.to_string_lossy(),
                "size": file.contents().len(),
            }));
        }
    }
    for sub in dir.dirs() {
        collect_docs(sub, out);
    }
}

async fn list_docs(_args: &Value, _state: &AppState, _ctx: &McpCtx) -> Value {
    let mut docs: Vec<Value> = Vec::new();
    collect_docs(&DOCS_DIR, &mut docs);
    tool_json(json!({ "source": "jss-builtin", "docs": docs }))
}

async fn read_docs(args: &Value, _state: &AppState, _ctx: &McpCtx) -> Value {
    let mut name = match args.get("name").and_then(Value::as_str) {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => return tool_error("name required (e.g. \"reference/cli.md\")"),
    };
    // The embedded tree is nested, so '/' is permitted in names; '..' and a
    // leading '/' are not (no traversal outside the bundle).
    if name.contains("..") || name.starts_with('/') {
        return tool_error("name must be a relative path with no '..' segments");
    }
    if !name.ends_with(".md") {
        name.push_str(".md");
    }
    match DOCS_DIR.get_file(&name) {
        Some(file) => {
            let body = String::from_utf8_lossy(file.contents()).into_owned();
            tool_json(json!({ "name": name, "body": body }))
        }
        None => tool_error(format!("doc not found: {name}")),
    }
}

// ---------------------------------------------------------------------------
// Pod info
// ---------------------------------------------------------------------------

async fn pod_info(_args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    let mut skill = None;
    for path in ["/SKILL.md", "/SKILL.jsonld"] {
        if state.storage.exists(path).await.unwrap_or(false)
            && wac_check(state, ctx, path, AccessMode::Read).await
        {
            skill = skills::read_skill(&*state.storage, path).await.ok();
            break;
        }
    }
    tool_json(json!({
        "pod": ctx.origin,
        "server": "solid-pod-rs",
        "protocolVersion": super::PROTOCOL_VERSION,
        "identity": ctx.web_id.clone().map(Value::from).unwrap_or(Value::Null),
        "capabilities": { "crud": true, "acl": true, "skills": true, "docs": true },
        "skill": skill.map(|s| json!({
            "path": s.get("path").cloned().unwrap_or(Value::Null),
            "format": s.get("format").cloned().unwrap_or(Value::Null),
        })).unwrap_or(Value::Null),
    }))
}

// ---------------------------------------------------------------------------
// ACL tools (#496)
// ---------------------------------------------------------------------------

/// The key `write_acl` writes: the one the active layout reads. Under `both`
/// that is the sidecar when it exists (it is read first) and otherwise the
/// inner form, which is read when the sidecar is absent and is governed by
/// Control on the container itself, not on a sibling resource of that name.
async fn acl_write_key(state: &AppState, path: &str) -> String {
    let advertised = wac::acl_advertised_key(path, state.acl_layout);
    let container = path == "/" || path.ends_with('/');
    if state.acl_layout == wac::AclLayout::Both
        && container
        && path != "/"
        && !state.storage.exists(&advertised).await.unwrap_or(false)
    {
        return format!("{}/.acl", path.trim_end_matches('/'));
    }
    advertised
}

/// The path an ACL tool governs. A path without a trailing slash that names an
/// existing container is that container (`/docs` is `/docs/`), so both
/// spellings reach the same ACL key and the same gate.
async fn acl_subject(state: &AppState, path: &str) -> String {
    if path == "/" || path.ends_with('/') {
        return path.to_string();
    }
    let container = format!("{path}/");
    if state.storage.exists(&container).await.unwrap_or(false) {
        container
    } else {
        path.to_string()
    }
}

fn short_mode(mode: &str) -> String {
    mode.rsplit(['#', ':']).next().unwrap_or(mode).to_string()
}

fn short_agent_class(uri: &str) -> String {
    match uri {
        FOAF_AGENT | "foaf:Agent" => "foaf:Agent".to_string(),
        ACL_AUTH_AGENT | "acl:AuthenticatedAgent" => "acl:AuthenticatedAgent".to_string(),
        other => other.to_string(),
    }
}

fn full_agent_class(value: &str) -> String {
    match value {
        "foaf:Agent" => FOAF_AGENT.to_string(),
        "acl:AuthenticatedAgent" => ACL_AUTH_AGENT.to_string(),
        other => other.to_string(),
    }
}

async fn read_acl(args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
    if path.is_empty() {
        return tool_error("path required");
    }
    let path = &match clean_path(state, path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    // Reading an ACL discloses the whole authorisation graph, so each key that
    // is read goes through the REST read gate (Control on the governed
    // resource), on the keys the active layout reads, in its reading order.
    let path = &acl_subject(state, path).await;
    let container = path == "/" || path.ends_with('/');
    let mut found = None;
    for key in wac::acl_probe_keys(path, container, state.acl_layout) {
        if state.storage.exists(&key).await.unwrap_or(false) {
            if let Err(e) = authorise(state, ctx, &key, AccessMode::Read, "read acl").await {
                return e;
            }
            if let Ok((body, _)) = state.storage.get(&key).await {
                found = Some((key, body));
                break;
            }
        }
    }
    let (acl_path, body) = match found {
        Some(f) => f,
        None => {
            let key = wac::acl_advertised_key(path, state.acl_layout);
            if let Err(e) = authorise(state, ctx, &key, AccessMode::Read, "read acl").await {
                return e;
            }
            return tool_json(json!({
                "path": path, "aclPath": key, "exists": false, "authorizations": []
            }));
        }
    };
    let doc = match parse_jsonld_acl(&body) {
        Ok(d) => d,
        Err(_) => match solid_pod_rs::wac::parse_turtle_acl(&String::from_utf8_lossy(&body)) {
            Ok(d) => d,
            Err(e) => return tool_error(format!("acl parse failed: {e}")),
        },
    };
    let auths: Vec<Value> = doc
        .graph
        .unwrap_or_default()
        .iter()
        .map(|a| {
            json!({
                "agents": ids_of(&a.agent),
                "agentClasses": ids_of(&a.agent_class).iter().map(|c| short_agent_class(c)).collect::<Vec<_>>(),
                "modes": ids_of(&a.mode).iter().map(|m| short_mode(m)).collect::<Vec<_>>(),
                "isDefault": a.default.is_some(),
            })
        })
        .collect();
    tool_json(json!({
        "path": path, "aclPath": acl_path, "exists": true, "authorizations": auths
    }))
}

/// Build a JSON-LD ACL document from a structured authorizations array.
/// `accessTo` (and `default`, when requested) are set to the absolute pod
/// `path` so the WAC evaluator matches them, mirroring JSS `buildAclDoc`.
fn build_acl_jsonld(path: &str, authorizations: &[Value]) -> Value {
    let graph: Vec<Value> = authorizations
        .iter()
        .enumerate()
        .map(|(i, auth)| {
            let modes: Vec<Value> = auth
                .get("modes")
                .and_then(Value::as_array)
                .map(|ms| {
                    ms.iter()
                        .filter_map(Value::as_str)
                        .map(|m| json!({ "@id": format!("acl:{m}") }))
                        .collect()
                })
                .unwrap_or_default();
            let mut node = json!({
                "@id": format!("#auth{i}"),
                "@type": "acl:Authorization",
                "acl:accessTo": { "@id": path },
                "acl:mode": modes,
            });
            if let Some(agents) = auth.get("agents").and_then(Value::as_array) {
                if !agents.is_empty() {
                    node["acl:agent"] = Value::Array(
                        agents
                            .iter()
                            .filter_map(Value::as_str)
                            .map(|a| json!({ "@id": a }))
                            .collect(),
                    );
                }
            }
            if let Some(classes) = auth.get("agentClasses").and_then(Value::as_array) {
                if !classes.is_empty() {
                    node["acl:agentClass"] = Value::Array(
                        classes
                            .iter()
                            .filter_map(Value::as_str)
                            .map(|c| json!({ "@id": full_agent_class(c) }))
                            .collect(),
                    );
                }
            }
            if auth
                .get("isDefault")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                node["acl:default"] = json!({ "@id": path });
            }
            node
        })
        .collect();
    json!({
        "@context": { "acl": ACL_NS, "foaf": "http://xmlns.com/foaf/0.1/" },
        "@graph": graph,
    })
}

async fn write_acl(args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
    if path.is_empty() {
        return tool_error("path required");
    }
    let path = &match clean_path(state, path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let authorizations = match args.get("authorizations").and_then(Value::as_array) {
        Some(a) => a,
        None => return tool_error("authorizations must be an array"),
    };
    // The same gate as an HTTP PUT of the ACL: on the key the active layout
    // writes, with the layout's extra Control check on the container's other
    // form (`enforce_write_inner`).
    let path = &acl_subject(state, path).await;
    let acl_path = acl_write_key(state, path).await;
    if let Err(e) = authorise(state, ctx, &acl_path, AccessMode::Write, "write acl").await {
        return e;
    }
    let doc = build_acl_jsonld(path, authorizations);
    let serialized = serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string());

    // Lockout guard: refuse an ACL that would not grant Control to the
    // caller — the most common write_acl footgun. Parse the proposed
    // document back and confirm at least one authorization grants Control
    // to this principal (by WebID or agent class).
    let proposed = match parse_jsonld_acl(serialized.as_bytes()) {
        Ok(d) => d,
        Err(e) => return tool_error(format!("internal: proposed ACL did not parse: {e}")),
    };
    let caller_has_control = proposed
        .graph
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|a| {
            let grants_control = ids_of(&a.mode)
                .iter()
                .any(|m| short_mode(m).eq_ignore_ascii_case("Control"));
            if !grants_control {
                return false;
            }
            let agents = ids_of(&a.agent);
            if let Some(web_id) = ctx.web_id.as_deref() {
                if agents.iter().any(|x| x == web_id) {
                    return true;
                }
            }
            let classes = ids_of(&a.agent_class);
            if classes.iter().any(|c| c == FOAF_AGENT || c == "foaf:Agent") {
                return true;
            }
            if ctx.web_id.is_some()
                && classes
                    .iter()
                    .any(|c| c == ACL_AUTH_AGENT || c == "acl:AuthenticatedAgent")
            {
                return true;
            }
            false
        });
    if !caller_has_control {
        return tool_error(format!(
            "write_acl refused: the proposed ACL would not grant Control to the caller ({}). \
             Use an absolute WebID in `agents`. To transfer ownership, grant Control to the new \
             owner first, then have them rewrite the ACL without you.",
            ctx.web_id.as_deref().unwrap_or("anonymous")
        ));
    }

    let bytes = Bytes::from(serialized.into_bytes());
    // Same per-resource serialisation as an LDP PATCH of this ACL, so a
    // concurrent PATCH cannot write back the graph this call replaces.
    let _write_guard = match crate::lock_resource_pod(&*state.storage, &acl_path).await {
        Ok(g) => g,
        Err(e) => return tool_error(format!("write refused: {e}")),
    };
    let quota = match crate::reserve_quota_for_size(state, &acl_path, bytes.len() as u64).await {
        Ok(q) => q,
        Err(e) => return tool_error(format!("write refused: {e}")),
    };
    let write = state
        .storage
        .put(&acl_path, bytes, "application/ld+json")
        .await;
    crate::finish_quota_reservation(state, quota, write.is_ok()).await;
    match write {
        Ok(_) => tool_text(format!(
            "wrote {acl_path} ({} authorization{})",
            authorizations.len(),
            if authorizations.len() == 1 { "" } else { "s" }
        )),
        Err(e) => tool_error(format!("write failed: {e}")),
    }
}

// ---------------------------------------------------------------------------
// Federation (#495)
// ---------------------------------------------------------------------------

/// Federation gate path for a local WebID. Single-user `did:nostr` pods
/// gate outbound federation on `/private/federation/`; foreign or anonymous
/// identities cannot initiate it (no local path to authorise against).
fn federation_gate_path(web_id: Option<&str>) -> Option<String> {
    let did = web_id?;
    if !did.starts_with("did:nostr:") {
        return None;
    }
    Some("/private/federation/".to_string())
}

/// Read a response body, refusing one longer than `cap` bytes: a remote pod
/// chooses how much it sends.
async fn read_capped(mut response: reqwest::Response, cap: usize) -> Result<Vec<u8>, String> {
    let mut raw: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("unreadable: {e}"))?
    {
        if raw.len() + chunk.len() > cap {
            return Err(format!("exceeds {cap} bytes"));
        }
        raw.extend_from_slice(&chunk);
    }
    Ok(raw)
}

/// A client that connects `host` to `addr`, the address the SSRF check
/// approved (port 0 keeps the URL's port), with redirects off. Never via an
/// environment proxy: a proxy connects for the client, so the pin would not be
/// the address used.
fn pinned_federation_client(
    host: &str,
    addr: std::net::SocketAddr,
) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve(host, addr)
        .build()
}

async fn call_remote_pod(args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    let pod_url = match args.get("pod_url").and_then(Value::as_str) {
        Some(u) if !u.is_empty() => u,
        _ => return tool_error("pod_url required"),
    };
    let tool = match args.get("tool").and_then(Value::as_str) {
        Some(t) if !t.is_empty() => t,
        _ => return tool_error("tool required"),
    };
    // Parse + SSRF-validate the target. A bare `Url::parse` (the previous
    // check) accepts `http://127.0.0.1`, `http://169.254.169.254` (cloud
    // metadata), and hostnames that resolve into private space — a federation
    // SSRF. Enforce an http(s) scheme, the literal-host blocklist, and a
    // DNS-resolving check whose resolved IP is pinned on the outbound client
    // (below) so the socket cannot be rebound to an internal address.
    let parsed_pod_url = match url::Url::parse(pod_url) {
        Ok(u) => u,
        Err(_) => return tool_error(format!("pod_url is not a valid URL: {pod_url}")),
    };
    match parsed_pod_url.scheme() {
        "http" | "https" => {}
        scheme => {
            return tool_error(format!(
                "pod_url scheme not allowed: {scheme} (use http/https)"
            ))
        }
    }
    if solid_pod_rs::security::is_safe_url(pod_url).is_err() {
        return tool_error("pod_url blocked by SSRF policy");
    }
    let pod_host = match parsed_pod_url.host_str() {
        Some(h) => h.to_string(),
        None => return tool_error("pod_url has no host"),
    };
    let pinned_ip = match solid_pod_rs::security::resolve_and_check(&pod_host).await {
        Ok(ip) => ip,
        Err(_) => return tool_error("pod_url blocked by SSRF policy"),
    };

    let gate = match federation_gate_path(ctx.web_id.as_deref()) {
        Some(g) => g,
        None => {
            return tool_error(
                "access denied: federation requires a local did:nostr WebID identity \
                 (anonymous and foreign identities cannot initiate outbound federation)",
            )
        }
    };
    if !wac_check(state, ctx, &gate, AccessMode::Write).await {
        return tool_error(format!(
            "access denied: write {gate} (federation gate). Owner must grant acl:Write at this \
             path to delegate outbound federation."
        ));
    }

    let depth = ctx.federation_depth + 1;
    if depth > MAX_FEDERATION_DEPTH {
        return tool_error(format!(
            "federation depth exceeded (max {MAX_FEDERATION_DEPTH})"
        ));
    }

    let remote_endpoint = format!("{}/mcp", pod_url.trim_end_matches('/'));
    let remote_args = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let rpc_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": tool, "arguments": remote_args }
    });

    // Pin DNS to the vetted IP and disable redirect-following so the request
    // can't be bounced to an internal target after the SSRF check (port 0 ⇒
    // reqwest keeps the URL's port).
    let client = match pinned_federation_client(
        &pod_host,
        std::net::SocketAddr::new(
            pinned_ip,
            parsed_pod_url.port_or_known_default().unwrap_or(0),
        ),
    ) {
        Ok(c) => c,
        Err(e) => return tool_error(format!("federation client build failed: {e}")),
    };
    let mut request = client
        .post(&remote_endpoint)
        .timeout(Duration::from_secs(30))
        .header("Content-Type", "application/json")
        .header("MCP-Federation-Depth", depth.to_string());
    if let Some(auth) = args.get("auth").and_then(Value::as_object) {
        match auth.get("type").and_then(Value::as_str) {
            Some("bearer") => {
                if let Some(token) = auth.get("token").and_then(Value::as_str) {
                    request = request.header("Authorization", format!("Bearer {token}"));
                }
            }
            Some("header") => {
                if let (Some(name), Some(value)) = (
                    auth.get("name").and_then(Value::as_str),
                    auth.get("value").and_then(Value::as_str),
                ) {
                    // Only forward a conservative allowlist of auth header
                    // names — never arbitrary attacker-chosen headers (which
                    // could smuggle Host/Cookie/X-Forwarded-* or other
                    // sensitive fields to the remote pod).
                    if is_forwardable_auth_header(name) {
                        request = request.header(name, value);
                    } else {
                        return tool_error(format!(
                            "auth header '{name}' is not forwardable (allowed: {})",
                            FORWARDABLE_AUTH_HEADERS.join(", ")
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    let response = match request.json(&rpc_body).send().await {
        Ok(r) => r,
        Err(e) => return tool_error(format!("remote pod unreachable: {e}")),
    };
    let status = response.status();
    let raw = match read_capped(response, MAX_REMOTE_BYTES).await {
        Ok(raw) => raw,
        Err(e) => return tool_error(format!("remote response {e} ({status})")),
    };
    let payload: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => return tool_error(format!("remote response not JSON ({status}): {e}")),
    };
    if let Some(err) = payload.get("error") {
        let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
        let msg = err.get("message").and_then(Value::as_str).unwrap_or("");
        return tool_error(format!("remote MCP error {code}: {msg}"));
    }
    tool_json(json!({
        "pod_url": pod_url,
        "tool": tool,
        "depth": depth,
        "remote_result": payload.get("result").cloned().unwrap_or(Value::Null),
    }))
}

// ---------------------------------------------------------------------------
// Dispatch + registry
// ---------------------------------------------------------------------------

/// Invoke a tool by name. Unknown tools and the streaming `subscribe`
/// (handled out-of-band by [`handle_subscribe`]) return an error envelope.
pub async fn call_tool(name: &str, args: &Value, state: &AppState, ctx: &McpCtx) -> Value {
    match name {
        "list_resources" => list_resources(args, state, ctx).await,
        "read_resource" => read_resource(args, state, ctx).await,
        "write_resource" => write_resource(args, state, ctx).await,
        "create_resource" => create_resource(args, state, ctx).await,
        "delete_resource" => delete_resource(args, state, ctx).await,
        "head_resource" => head_resource(args, state, ctx).await,
        "list_skills" => list_skills(args, state, ctx).await,
        "get_skill" => get_skill(args, state, ctx).await,
        "get_pod_skill" => get_pod_skill(args, state, ctx).await,
        "list_docs" => list_docs(args, state, ctx).await,
        "read_docs" => read_docs(args, state, ctx).await,
        "pod_info" => pod_info(args, state, ctx).await,
        "read_acl" => read_acl(args, state, ctx).await,
        "write_acl" => write_acl(args, state, ctx).await,
        "call_remote_pod" => call_remote_pod(args, state, ctx).await,
        #[cfg(feature = "jev")]
        "propose_operation" if crate::jev::enabled_in_process_env() => {
            propose_operation(args, state, ctx).await
        }
        "subscribe" => {
            tool_error("subscribe is a streaming tool; the server handles it over SSE directly")
        }
        other => tool_error(format!("unknown tool: {other}")),
    }
}

/// Tool metadata in MCP `tools/list` shape. With the `jev` feature and
/// `SOLID_POD_JEV=1`, `propose_operation` is listed too; otherwise the list is
/// exactly the pre-change list.
pub fn list_tools_for_rpc() -> Value {
    #[allow(unused_mut)]
    let mut tools = base_tools();
    #[cfg(feature = "jev")]
    if crate::jev::enabled_in_process_env() {
        if let Some(arr) = tools.as_array_mut() {
            // SP-08: advertise the optional rerank query on list_resources.
            if let Some(lr) = arr.iter_mut().find(|t| t["name"] == "list_resources") {
                lr["inputSchema"]["properties"]["query"] = json!({ "type": "string", "description": "Optional free-text query; when given, readable entries are semantically reranked (experimental, off unless enabled)." });
            }
            arr.push(json!({ "name": "propose_operation",
              "description": "Propose (never execute) the LDP operation a free-text request most likely means, within a container. Returns {proposal:{operation,target}, executed:false}; you must still make the real call. Experimental, off by default.",
              "inputSchema": { "type": "object", "properties": { "request": { "type": "string" }, "container": { "type": "string", "description": "Container path, must end in /" } }, "required": ["request", "container"] } }));
        }
    }
    tools
}

fn base_tools() -> Value {
    json!([
        { "name": "list_resources",
          "description": "List contents of an LDP container. Returns child resources and sub-containers.",
          "inputSchema": { "type": "object", "properties": { "path": { "type": "string", "description": "Container path, must end in /" } }, "required": ["path"] } },
        { "name": "read_resource",
          "description": "Read the body of a non-container resource (any content type). Returns UTF-8.",
          "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"] } },
        { "name": "write_resource",
          "description": "Write (PUT) a resource at the given path. Overwrites if exists.",
          "inputSchema": { "type": "object", "properties": { "path": { "type": "string" }, "content": { "type": "string" }, "contentType": { "type": "string", "description": "MIME type (default text/plain)" } }, "required": ["path", "content"] } },
        { "name": "create_resource",
          "description": "Create a child resource in a container (LDP POST). Server mints the name unless slug is provided.",
          "inputSchema": { "type": "object", "properties": { "container": { "type": "string", "description": "Parent container path, must end in /" }, "slug": { "type": "string", "description": "Optional filename hint" }, "content": { "type": "string" }, "contentType": { "type": "string" }, "isContainer": { "type": "boolean", "description": "Create a child container instead of a resource" } }, "required": ["container"] } },
        { "name": "delete_resource",
          "description": "Delete a resource or empty container.",
          "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"] } },
        { "name": "head_resource",
          "description": "Return metadata (size, modified) for a resource without reading the body.",
          "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"] } },
        { "name": "list_skills",
          "description": "List SKILL.md / SKILL.jsonld files at conventional paths (pod-wide, per-app, per-bot).",
          "inputSchema": { "type": "object", "properties": {} } },
        { "name": "get_skill",
          "description": "Read a specific skill file by pod path.",
          "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"] } },
        { "name": "get_pod_skill",
          "description": "Read the pod-wide SKILL.md (the owner's instructions to bots).",
          "inputSchema": { "type": "object", "properties": {} } },
        { "name": "list_docs",
          "description": "List the server's built-in docs (markdown shipped with the binary).",
          "inputSchema": { "type": "object", "properties": {} } },
        { "name": "read_docs",
          "description": "Read a built-in doc by relative path (e.g. \"reference/cli.md\").",
          "inputSchema": { "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"] } },
        { "name": "pod_info",
          "description": "Basic pod identity and MCP capabilities.",
          "inputSchema": { "type": "object", "properties": {} } },
        { "name": "read_acl",
          "description": "Read the WAC ACL for a resource as a structured list of authorizations. Requires acl:Control.",
          "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"] } },
        { "name": "write_acl",
          "description": "Write a structured ACL for a resource. authorizations: [{ agents?, agentClasses?, modes, isDefault? }]. Requires acl:Control.",
          "inputSchema": { "type": "object", "properties": { "path": { "type": "string" }, "authorizations": { "type": "array", "items": { "type": "object", "properties": { "agents": { "type": "array", "items": { "type": "string" } }, "agentClasses": { "type": "array", "items": { "type": "string", "enum": ["foaf:Agent", "acl:AuthenticatedAgent"] } }, "modes": { "type": "array", "items": { "type": "string", "enum": ["Read", "Write", "Append", "Control"] } }, "isDefault": { "type": "boolean" } }, "required": ["modes"] } } }, "required": ["path", "authorizations"] } },
        { "name": "subscribe",
          "description": "Subscribe to change events on a resource or container subtree. Returns an SSE stream of MCP notifications as resources change. WAC-filtered per event.",
          "inputSchema": { "type": "object", "properties": { "path": { "type": "string", "description": "Container path (with trailing /) to watch a subtree, or exact resource path. Default: / (whole pod, filtered by Read access)." } } } },
        { "name": "call_remote_pod",
          "description": "Invoke an MCP tool on another pod. Caller must have acl:Write on /private/federation/ on this pod. Depth-capped at 3.",
          "inputSchema": { "type": "object", "properties": { "pod_url": { "type": "string", "description": "Origin of the remote pod (e.g. https://alice.example.com)" }, "tool": { "type": "string", "description": "Tool name to invoke on the remote" }, "arguments": { "type": "object", "description": "Arguments to pass to the remote tool" }, "auth": { "type": "object", "description": "Auth for the remote call. { type: \"bearer\", token } or { type: \"header\", name, value }. Omit for anonymous.", "properties": { "type": { "type": "string", "enum": ["bearer", "header"] }, "token": { "type": "string" }, "name": { "type": "string" }, "value": { "type": "string" } } } }, "required": ["pod_url", "tool"] } }
    ])
}

// ---------------------------------------------------------------------------
// Streaming: subscribe (#494)
// ---------------------------------------------------------------------------

/// True when `msg` is a `tools/call` for the streaming `subscribe` tool.
pub fn is_streaming_call(msg: &Value) -> bool {
    msg.get("method").and_then(Value::as_str) == Some("tools/call")
        && msg
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            == Some("subscribe")
}

fn path_matches_scope(event_path: &str, scope: &str) -> bool {
    if scope == "/" {
        return true;
    }
    if scope.ends_with('/') {
        event_path.starts_with(scope)
    } else {
        event_path == scope
    }
}

fn sse_event(payload: &Value) -> Bytes {
    let note = json!({
        "jsonrpc": "2.0",
        "method": "notifications/tool_event",
        "params": { "tool": "subscribe", "event": payload }
    });
    Bytes::from(format!("event: notification\ndata: {note}\n\n"))
}

/// Upgrade a `subscribe` call to an SSE stream driven by `storage.watch`.
/// Each change event is WAC-filtered against the subscriber's Read access
/// before emission, so the stream never leaks resources the caller can't
/// see. The stream stays open until the client disconnects.
pub async fn handle_subscribe(msg: &Value, state: AppState, ctx: McpCtx) -> HttpResponse {
    let scope = msg
        .get("params")
        .and_then(|p| p.get("arguments"))
        .and_then(|a| a.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("/");
    let scope = match clean_path(&state, scope) {
        Ok(s) => s,
        Err(e) => return HttpResponse::Ok().json(e),
    };

    let receiver = match state.storage.watch(&scope).await {
        Ok(rx) => rx,
        Err(_) => {
            // Fall back to a single-shot JSON error if the backend can't watch.
            return HttpResponse::Ok().json(tool_error(format!(
                "subscribe failed: storage does not support watching {scope}"
            )));
        }
    };

    let initial = sse_event(&json!({
        "type": "subscribed",
        "scope": scope,
        "origin": ctx.origin,
        "identity": ctx.web_id.clone().map(Value::from).unwrap_or(Value::Null),
    }));

    let body_stream =
        stream::once(async move { Ok::<Bytes, std::io::Error>(initial) }).chain(stream::unfold(
            (receiver, state, ctx, scope),
            |(mut rx, state, ctx, scope)| async move {
                loop {
                    let event = rx.recv().await?;
                    let event_path = match &event {
                        StorageEvent::Created(p)
                        | StorageEvent::Updated(p)
                        | StorageEvent::Deleted(p) => p.clone(),
                    };
                    if !path_matches_scope(&event_path, &scope) {
                        continue;
                    }
                    if !wac_check(&state, &ctx, &event_path, AccessMode::Read).await {
                        continue;
                    }
                    let kind = match event {
                        StorageEvent::Created(_) => "created",
                        StorageEvent::Updated(_) => "updated",
                        StorageEvent::Deleted(_) => "deleted",
                    };
                    let chunk = sse_event(&json!({
                        "type": "resource_changed",
                        "change": kind,
                        "path": event_path,
                        "url": build_url(&ctx, &event_path),
                    }));
                    return Some((Ok(chunk), (rx, state, ctx, scope)));
                }
            },
        ));

    HttpResponse::Ok()
        .insert_header(("Content-Type", "text/event-stream"))
        .insert_header(("Cache-Control", "no-cache, no-transform"))
        .insert_header(("X-Accel-Buffering", "no"))
        .streaming(body_stream)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_pinned_federation_client_uses_no_proxy() {
        let c = super::pinned_federation_client("pod.example", "203.0.113.5:443".parse().unwrap())
            .unwrap();
        assert!(!format!("{c:?}").contains("proxies"), "{c:?}");
    }

    use super::*;

    #[actix_web::test]
    async fn remote_bodies_are_capped() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 5_000]))
            .mount(&server)
            .await;
        let get = || reqwest::get(server.uri());
        assert_eq!(
            read_capped(get().await.unwrap(), 5_000)
                .await
                .unwrap()
                .len(),
            5_000
        );
        let err = read_capped(get().await.unwrap(), 4_999).await.unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
    }

    #[test]
    fn forwardable_auth_header_allowlist_is_case_insensitive() {
        assert!(is_forwardable_auth_header("Authorization"));
        assert!(is_forwardable_auth_header("authorization"));
        assert!(is_forwardable_auth_header("X-API-Key"));
        assert!(is_forwardable_auth_header("x-pod-admin-key"));
        assert!(is_forwardable_auth_header("X-Auth-Token"));
    }

    #[test]
    fn forwardable_auth_header_rejects_dangerous_names() {
        // Routing / identity / hop headers must never be forwardable.
        for bad in [
            "Host",
            "Cookie",
            "X-Forwarded-For",
            "X-Forwarded-Host",
            "MCP-Federation-Depth",
            "Content-Length",
            "",
        ] {
            assert!(
                !is_forwardable_auth_header(bad),
                "{bad} must not be forwardable"
            );
        }
    }
}

#[cfg(all(test, feature = "jev"))]
mod jev_tests {
    use super::*;
    use crate::jev::{Fallback, JevConfig, JevRuntime, JevTransport};
    use async_trait::async_trait;
    use bytes::Bytes;
    use solid_pod_rs::storage::{memory::MemoryBackend, Storage};
    use std::sync::{Arc, Mutex};

    const PUBLIC_ACL: &str = "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
        @prefix foaf: <http://xmlns.com/foaf/0.1/> .\n\
        <#r> a acl:Authorization ; acl:agentClass foaf:Agent ;\n\
        acl:accessTo </pub/> ; acl:default </pub/> ; acl:mode acl:Read .\n";
    const SECRET_ACL: &str = "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
        <#o> a acl:Authorization ; acl:agent <https://owner.example/#me> ;\n\
        acl:accessTo </pub/secret-plans.ttl> ; acl:mode acl:Read, acl:Write, acl:Control .\n";

    async fn fixture() -> (AppState, McpCtx) {
        // These tests assert the flag-off baseline, which `list_resources` and
        // `list_tools_for_rpc` read from the process environment. A host that
        // exports `SOLID_POD_JEV=1` (the agentbox does) would otherwise flip them
        // on; no test in this module switches the flag on in-process (the
        // accept paths inject a `JevRuntime`), so clearing it is race-free.
        std::env::remove_var("SOLID_POD_JEV");
        let s = Arc::new(MemoryBackend::new());
        s.create_container("/pub/").await.unwrap();
        s.put("/pub/.acl", Bytes::from(PUBLIC_ACL), "text/turtle")
            .await
            .unwrap();
        s.put("/pub.acl", Bytes::from(PUBLIC_ACL), "text/turtle")
            .await
            .unwrap();
        s.put(
            "/pub/secret-plans.ttl.acl",
            Bytes::from(SECRET_ACL),
            "text/turtle",
        )
        .await
        .unwrap();
        for n in ["alpha.ttl", "secret-plans.ttl", "zeta.ttl"] {
            s.put(
                &format!("/pub/{n}"),
                Bytes::from("BODY-MUST-NOT-LEAK"),
                "text/turtle",
            )
            .await
            .unwrap();
        }
        let mut st = AppState::new(s);
        st.mcp_enabled = true;
        let ctx = McpCtx {
            web_id: None,
            origin: "http://localhost:8080".into(),
            federation_depth: 0,
            request_origin: None,
        };
        (st, ctx)
    }

    struct Spy {
        reply: Result<(u16, Vec<u8>), Fallback>,
        seen: Mutex<Vec<String>>,
    }
    #[async_trait]
    impl JevTransport for Spy {
        async fn post(&self, _c: &JevConfig, body: Vec<u8>) -> Result<(u16, Vec<u8>), Fallback> {
            self.seen
                .lock()
                .unwrap()
                .push(String::from_utf8(body).unwrap());
            self.reply.clone()
        }
    }
    fn cfg(op_min: Option<f64>) -> JevConfig {
        JevConfig {
            endpoint: "http://mock".into(),
            model: "jev-latest".into(),
            bearer: None,
            timeout: crate::jev::DEADLINE,
            rank_min_confidence: 0.25,
            op_min_confidence: op_min,
        }
    }
    fn rt(reply: Result<(u16, Vec<u8>), Fallback>, op_min: Option<f64>) -> (JevRuntime, Arc<Spy>) {
        let spy = Arc::new(Spy {
            reply,
            seen: Mutex::new(vec![]),
        });
        (
            JevRuntime {
                config: Ok(cfg(op_min)),
                transport: spy.clone(),
            },
            spy,
        )
    }
    fn json_reply(v: Value) -> Result<(u16, Vec<u8>), Fallback> {
        Ok((200, serde_json::to_vec(&v).unwrap()))
    }
    fn body_of(v: &Value) -> Value {
        serde_json::from_str(v["content"][0]["text"].as_str().unwrap())
            .unwrap_or_else(|_| panic!("not json: {v}"))
    }
    fn names(v: &Value) -> Vec<String> {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["name"].as_str().unwrap().to_string())
            .collect()
    }

    /// Two readable candidates (alpha, zeta); zeta is the better match.
    fn rank_reply() -> Value {
        json!({"answers":{
            "rel_c0":{"type":"score","score":0.4,"confidence":0.9},
            "rel_c1":{"type":"score","score":1.9,"confidence":0.9},
            "no_suitable":{"type":"noul","noul":0.05}}})
    }

    #[actix_web::test]
    async fn rerank_fallback_equals_pre_change_output_for_every_trigger() {
        let (st, ctx) = fixture().await;
        let args = json!({"path":"/pub/"});
        let baseline = list_resources(&args, &st, &ctx).await; // env: flag unset
        let with_q = json!({"path":"/pub/","query":"zeta"});
        // The option itself is off in this process: query is ignored.
        assert_eq!(list_resources(&with_q, &st, &ctx).await, baseline);
        let triggers: Vec<(JevRuntime, &str)> = vec![
            (
                JevRuntime {
                    config: Err(Fallback::FlagOff),
                    transport: rt(Err(Fallback::Timeout), None).0.transport,
                },
                "off",
            ),
            (
                JevRuntime {
                    config: Err(Fallback::NoEndpoint),
                    transport: rt(Err(Fallback::Timeout), None).0.transport,
                },
                "no-endpoint",
            ),
            (rt(Err(Fallback::Timeout), None).0, "timeout"),
            (rt(Ok((500, b"{}".to_vec())), None).0, "http"),
            (rt(Ok((200, b"nope".to_vec())), None).0, "malformed"),
            (
                rt(
                    json_reply(json!({"answers":{
                "rel_c0":{"type":"score","score":0.4,"confidence":0.01},
                "rel_c1":{"type":"score","score":1.9,"confidence":0.01},
                "no_suitable":{"type":"noul","noul":0.05}}})),
                    None,
                )
                .0,
                "low-confidence",
            ),
        ];
        for (r, label) in triggers {
            assert_eq!(
                list_resources_with(&with_q, &st, &ctx, &r).await,
                baseline,
                "{label}"
            );
        }
    }

    #[actix_web::test]
    async fn rerank_accept_path_reorders_and_never_leaks_unreadable_children() {
        let (st, ctx) = fixture().await;
        let (r, spy) = rt(json_reply(rank_reply()), None);
        let out =
            list_resources_with(&json!({"path":"/pub/","query":"zeta notes"}), &st, &ctx, &r).await;
        let v = body_of(&out);
        // The two readable slots swap; every unreadable entry stays put.
        // (the listing also holds ACL sidecars, unreadable to anonymous).
        assert_eq!(
            names(&v),
            vec![
                ".acl",
                "zeta.ttl",
                "secret-plans.ttl",
                "secret-plans.ttl.acl",
                "alpha.ttl"
            ]
        );
        assert_eq!(v["jev"]["questionSet"], crate::jev::QUESTION_SET_RANK);
        let seen = spy.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(
            !seen[0].contains("secret-plans"),
            "WAC-denied child leaked to Jev: {}",
            seen[0]
        );
        assert!(
            !seen[0].contains("BODY-MUST-NOT-LEAK"),
            "resource body sent to Jev"
        );
        // Access metadata for the hidden child stays withheld, as before.
        let secret = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == "secret-plans.ttl")
            .unwrap();
        assert!(secret["size"].is_null());
    }

    #[actix_web::test]
    async fn propose_flag_off_tool_is_absent_and_unknown() {
        let (st, ctx) = fixture().await;
        assert!(!crate::jev::enabled_in_process_env());
        let listed = list_tools_for_rpc();
        assert!(listed
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["name"] != "propose_operation"));
        assert_eq!(listed, base_tools());
        assert!(base_tools()[0]["inputSchema"]["properties"]
            .get("query")
            .is_none());
        let out = call_tool(
            "propose_operation",
            &json!({"request":"x","container":"/pub/"}),
            &st,
            &ctx,
        )
        .await;
        assert_eq!(out, tool_error("unknown tool: propose_operation"));
    }

    fn op_reply(op: &str, tgt: &str, conf: f64) -> Value {
        json!({"answers":{
            "operation":{"type":"choice","choice":op,"confidence":conf},
            "target":{"type":"choice","choice":tgt,"confidence":conf},
            "unambiguous":{"type":"noul","noul":0.95}}})
    }

    #[actix_web::test]
    async fn propose_fallback_equals_baseline_and_never_writes() {
        let (st, ctx) = fixture().await;
        let args = json!({"request":"open zeta","container":"/pub/"});
        let baseline = tool_json(json!({
            "proposal": crate::jev::Proposal::baseline().to_json(),
            "executed": false, "requiresConfirmation": true }));
        let before = st.storage.list("/pub/").await.unwrap();
        // Default threshold accepts nothing, even a confident answer.
        let (confident_default, _) = rt(json_reply(op_reply("read", "c1", 0.99)), None);
        let runtimes = vec![
            confident_default,
            JevRuntime {
                config: Err(Fallback::FlagOff),
                transport: rt(Err(Fallback::Timeout), None).0.transport,
            },
            rt(Err(Fallback::Timeout), Some(0.5)).0,
            rt(Ok((429, b"{}".to_vec())), Some(0.5)).0,
            rt(Ok((200, b"junk".to_vec())), Some(0.5)).0,
            rt(json_reply(op_reply("read", "c1", 0.1)), Some(0.5)).0,
            rt(json_reply(op_reply("write_acl", "c1", 0.99)), Some(0.5)).0,
        ];
        for r in runtimes {
            assert_eq!(propose_operation_with(&args, &st, &ctx, &r).await, baseline);
        }
        assert_eq!(st.storage.list("/pub/").await.unwrap(), before);
    }

    #[actix_web::test]
    async fn propose_accept_path_is_advice_only_and_excludes_denied_children() {
        let (st, ctx) = fixture().await;
        let (r, spy) = rt(json_reply(op_reply("read", "c1", 0.9)), Some(0.5));
        let before = st.storage.list("/pub/").await.unwrap();
        let out = propose_operation_with(
            &json!({"request":"open zeta","container":"/pub/"}),
            &st,
            &ctx,
            &r,
        )
        .await;
        let v = body_of(&out);
        assert_eq!(v["proposal"]["operation"], "read");
        assert_eq!(v["proposal"]["target"], "/pub/zeta.ttl");
        assert_eq!(v["proposal"]["source"], "jev");
        assert_eq!(v["executed"], false);
        assert_eq!(v["requiresConfirmation"], true);
        let sent = spy.seen.lock().unwrap()[0].clone();
        assert!(!sent.contains("secret-plans") && !sent.contains("BODY-MUST-NOT-LEAK"));
        let req: Value = serde_json::from_str(&sent).unwrap();
        // Anonymous has Read only: create/append/patch/copy are not offered.
        let ops = req["questions"]["operation"]["criteria"]
            .as_object()
            .unwrap();
        assert_eq!(
            ops.keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            ["clarify", "read"].iter().map(|s| s.to_string()).collect()
        );
        assert_eq!(st.storage.list("/pub/").await.unwrap(), before);
    }

    #[actix_web::test]
    async fn propose_requires_a_read_grant_on_the_container() {
        let (st, ctx) = fixture().await;
        let (r, spy) = rt(json_reply(op_reply("read", "none", 0.9)), Some(0.5));
        let out = propose_operation_with(
            &json!({"request":"x","container":"/nowhere/"}),
            &st,
            &ctx,
            &r,
        )
        .await;
        assert_eq!(out["isError"], true);
        assert!(spy.seen.lock().unwrap().is_empty());
    }
}

/// The ACL tools authorise on the ACL key the active layout uses, through the
/// same gate as the HTTP handlers (SP-PAR-290 review). The property: an agent
/// whose Control reaches `/docs/` only from the root's `acl:default` cannot use
/// `write_acl` or `read_acl` to take over or read a container whose own ACL
/// excludes it, in any layout, and a write lands where the layout reads.
#[cfg(test)]
mod acl_tool_layout_tests {
    use super::*;
    use solid_pod_rs::storage::{memory::MemoryBackend, Storage};
    use solid_pod_rs::wac::AclLayout;
    use std::sync::Arc;

    const A: &str = "https://a.example/#me";
    const B: &str = "https://b.example/#me";

    fn turtle(agent: &str, modes: &str, target: &str, default: bool) -> String {
        let d = if default {
            format!("acl:default <{target}> ; ")
        } else {
            String::new()
        };
        format!(
            "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n<#r> a acl:Authorization ; acl:agent <{agent}> ; acl:accessTo <{target}> ; {d}acl:mode {modes} .\n"
        )
    }

    /// Root: A has Read/Write/Control with default. `/docs/` exists and its
    /// own ACL (in the layout's form) gives only B Control.
    async fn setup(layout: AclLayout) -> (AppState, McpCtx, Arc<MemoryBackend>) {
        let s = Arc::new(MemoryBackend::new());
        s.put(
            "/.acl",
            Bytes::from(turtle(A, "acl:Read, acl:Write, acl:Control", "/", true)),
            "text/turtle",
        )
        .await
        .unwrap();
        s.create_container("/docs/").await.unwrap();
        let b_only = turtle(B, "acl:Read, acl:Write, acl:Control", "/docs/", true);
        let key = match layout {
            AclLayout::Sidecar => "/docs.acl",
            AclLayout::Inner | AclLayout::Both => "/docs/.acl",
        };
        s.put(key, Bytes::from(b_only), "text/turtle")
            .await
            .unwrap();
        let mut st = AppState::new(s.clone());
        st.mcp_enabled = true;
        st.acl_layout = layout;
        let ctx = McpCtx {
            web_id: Some(A.into()),
            origin: "http://localhost:8080".into(),
            federation_depth: 0,
            request_origin: None,
        };
        (st, ctx, s)
    }

    async fn text(s: &MemoryBackend, key: &str) -> Option<String> {
        s.get(key)
            .await
            .ok()
            .map(|(b, _)| String::from_utf8_lossy(&b).into_owned())
    }

    fn grant_a() -> Value {
        json!([{"agents":[A],"modes":["Read","Write","Control"],"isDefault":true}])
    }

    fn denied(v: &Value) -> bool {
        v["isError"].as_bool().unwrap_or(false)
    }

    const ALL: [AclLayout; 3] = [AclLayout::Sidecar, AclLayout::Inner, AclLayout::Both];

    #[actix_web::test]
    async fn write_acl_cannot_take_over_a_container_that_excludes_the_caller() {
        for layout in ALL {
            for path in ["/docs", "/docs/"] {
                let (st, ctx, s) = setup(layout).await;
                let before = (text(&s, "/docs.acl").await, text(&s, "/docs/.acl").await);
                let out = call_tool(
                    "write_acl",
                    &json!({"path": path, "authorizations": grant_a()}),
                    &st,
                    &ctx,
                )
                .await;
                assert!(denied(&out), "{layout:?} {path}: {out}");
                // Nothing was written at either form.
                let after = (text(&s, "/docs.acl").await, text(&s, "/docs/.acl").await);
                assert_eq!(after, before, "{layout:?} {path}");
            }
        }
    }

    #[actix_web::test]
    async fn read_acl_cannot_read_a_container_acl_that_excludes_the_caller() {
        for layout in ALL {
            for path in ["/docs", "/docs/"] {
                let (st, ctx, _s) = setup(layout).await;
                let out = call_tool("read_acl", &json!({"path": path}), &st, &ctx).await;
                assert!(denied(&out), "{layout:?} {path}: {out}");
            }
        }
    }

    #[actix_web::test]
    async fn the_owner_of_the_container_can_write_and_read_where_the_layout_reads() {
        for layout in ALL {
            let (st, mut ctx, s) = setup(layout).await;
            ctx.web_id = Some(B.into());
            let auths = json!([{"agents":[B],"modes":["Read","Write","Control"],"isDefault":true}]);
            let out = call_tool(
                "write_acl",
                &json!({"path": "/docs/", "authorizations": auths}),
                &st,
                &ctx,
            )
            .await;
            assert!(!denied(&out), "{layout:?}: {out}");
            let (sidecar, inner) = (text(&s, "/docs.acl").await, text(&s, "/docs/.acl").await);
            let rewritten = |x: &Option<String>| x.as_ref().is_some_and(|b| b.contains("@graph"));
            match layout {
                // The default layout reads the sidecar: that is where it went.
                AclLayout::Sidecar => {
                    assert!(rewritten(&sidecar), "{layout:?}");
                    assert!(inner.is_none());
                }
                // Inner reads only the inner form; both reads the sidecar
                // first, and with none present the write goes to the inner form.
                AclLayout::Inner | AclLayout::Both => {
                    assert!(rewritten(&inner), "{layout:?}");
                    assert!(sidecar.is_none());
                }
            }
            let out = call_tool("read_acl", &json!({"path": "/docs/"}), &st, &ctx).await;
            assert!(!denied(&out), "{layout:?}: {out}");
        }
    }

    #[actix_web::test]
    async fn a_default_layout_revocation_through_mcp_takes_effect() {
        // Root gives A Control; /docs/ has no ACL of its own. A narrows /docs/
        // to Read for B only (no Write for B). In the default layout the tool
        // must write the sidecar the resolver reads, so B's write is refused.
        let s = Arc::new(MemoryBackend::new());
        s.put(
            "/.acl",
            Bytes::from(
                "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n<#a> a acl:Authorization ; acl:agent <https://a.example/#me> ; acl:accessTo </> ; acl:default </> ; acl:mode acl:Read, acl:Write, acl:Control .\n<#b> a acl:Authorization ; acl:agent <https://b.example/#me> ; acl:accessTo </> ; acl:default </> ; acl:mode acl:Read, acl:Write .\n",
            ),
            "text/turtle",
        )
        .await
        .unwrap();
        s.create_container("/docs/").await.unwrap();
        let mut st = AppState::new(s.clone());
        st.mcp_enabled = true;
        let ctx = McpCtx {
            web_id: Some(A.into()),
            origin: "http://localhost:8080".into(),
            federation_depth: 0,
            request_origin: None,
        };
        assert!(
            crate::enforce_write_ctx(&st, "/docs/x", AccessMode::Write, Some(B), None)
                .await
                .is_ok(),
            "B writes before the revocation"
        );
        let auths = json!([
            {"agents":[A],"modes":["Read","Write","Control"],"isDefault":true},
            {"agents":[B],"modes":["Read"],"isDefault":true}
        ]);
        let out = call_tool(
            "write_acl",
            &json!({"path": "/docs/", "authorizations": auths}),
            &st,
            &ctx,
        )
        .await;
        assert!(!denied(&out), "{out}");
        assert!(s.exists("/docs.acl").await.unwrap());
        assert!(!s.exists("/docs/.acl").await.unwrap());
        assert!(
            crate::enforce_write_ctx(&st, "/docs/x", AccessMode::Write, Some(B), None)
                .await
                .is_err(),
            "the revocation must take effect"
        );
    }

    #[actix_web::test]
    async fn create_and_write_with_an_acl_name_take_the_same_gate() {
        for layout in [AclLayout::Inner, AclLayout::Both] {
            let (st, ctx, s) = setup(layout).await;
            for (tool, args) in [
                (
                    "create_resource",
                    json!({"container": "/", "slug": "docs.acl", "content": "x"}),
                ),
                (
                    "write_resource",
                    json!({"path": "/docs.acl", "content": "x"}),
                ),
                (
                    "create_resource",
                    json!({"container": "/docs/", "slug": ".acl", "content": "x"}),
                ),
                (
                    "write_resource",
                    json!({"path": "/docs/.acl", "content": "x"}),
                ),
            ] {
                let out = call_tool(tool, &args, &st, &ctx).await;
                assert!(denied(&out), "{layout:?} {tool} {args}: {out}");
            }
            assert!(!s.exists("/docs.acl").await.unwrap(), "{layout:?}");
            let inner = text(&s, "/docs/.acl").await.unwrap();
            assert!(inner.contains("b.example"), "{layout:?}: inner ACL intact");
        }
    }
}

/// `list_resources` of the root hides what a container listing hides
/// (dotfiles the guard refuses, server state), as the HTTP listing does.
#[cfg(test)]
mod listing_tests {
    use super::*;
    use solid_pod_rs::storage::fs::FsBackend;
    use solid_pod_rs::storage::Storage;
    use std::sync::Arc;

    #[actix_web::test]
    async fn the_root_listing_names_no_guarded_entry() {
        let dir = tempfile::tempdir().unwrap();
        let fs = FsBackend::new(dir.path()).await.unwrap();
        let acl = "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n@prefix foaf: <http://xmlns.com/foaf/0.1/> .\n<#r> a acl:Authorization ; acl:agentClass foaf:Agent ; acl:accessTo </> ; acl:default </> ; acl:mode acl:Read .\n";
        for (p, b) in [
            ("/.acl", acl),
            ("/public.txt", "p"),
            ("/.well-known/webledgers/state.json", "{}"),
        ] {
            fs.put(p, Bytes::from(b), "text/plain").await.unwrap();
        }
        for p in [".git/config", ".forge/r/x", ".env"] {
            let f = dir.path().join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, "x").unwrap();
        }
        let mut st = AppState::new(Arc::new(fs));
        st.mcp_enabled = true;
        let ctx = McpCtx {
            web_id: None,
            origin: "http://localhost:8080".into(),
            federation_depth: 0,
            request_origin: None,
        };
        let out = call_tool("list_resources", &json!({"path": "/"}), &st, &ctx).await;
        assert!(!out["isError"].as_bool().unwrap_or(false), "{out}");
        let text = out.to_string();
        assert!(text.contains("public.txt"), "{text}");
        for g in [".git", ".forge", ".env", "webledgers"] {
            assert!(!text.contains(g), "root listing names {g}: {text}");
        }
    }
}
