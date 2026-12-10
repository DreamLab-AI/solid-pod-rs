//! MCP resource tools share the REST enforcement path: payment conditions are
//! debited on read, the pod quota is reserved on write, and a missing target
//! does not borrow its parent container's grant.
#![cfg(feature = "dev-bearer")]

use std::sync::Arc;

use actix_web::test;
use base64::Engine as _;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use solid_pod_rs::payments::WebLedger;
use solid_pod_rs::storage::{memory::MemoryBackend, Storage};
use solid_pod_rs_server::{build_app, AppState};

const SECRET: &str = "01234567890123456789012345678901";
const NOSTR_SECRET: &str = "5555555555555555555555555555555555555555555555555555555555555555";
const WRITER: &str = "https://writer.example/profile/card#me";

fn bearer(web_id: &str) -> String {
    std::env::set_var("TOKEN_SECRET", SECRET);
    let data = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(json!({"webId": web_id, "iat": dev_now() - 10, "exp": dev_now() + 3600, "aud": solid_pod_rs_server::DEV_BEARER_AUDIENCE}).to_string());
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(data.as_bytes());
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("Bearer {data}.{sig}")
}

fn rpc(name: &str, args: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": args}
    }))
    .unwrap()
}

fn nip98(body: &[u8]) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(10);
    let token = solid_pod_rs::auth::nip98::mint_with_payload(
        "http://localhost:8080/mcp",
        "POST",
        Some(body),
        NOSTR_SECRET,
        now,
    )
    .unwrap();
    format!("Nostr {token}")
}

/// The `did:nostr:` principal that `NOSTR_SECRET` authenticates as.
fn payer() -> String {
    let header = nip98(b"{}");
    let token = header.trim_start_matches("Nostr ");
    let raw = base64::engine::general_purpose::STANDARD
        .decode(token)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(token))
        .unwrap();
    let event: Value = serde_json::from_slice(&raw).unwrap();
    format!("did:nostr:{}", event["pubkey"].as_str().unwrap())
}

/// Call an MCP tool as `who`: `None` is the `NOSTR_SECRET` principal, `Some`
/// a development-bearer WebID.
async fn mcp(state: AppState, who: Option<&str>, name: &str, args: Value) -> (bool, String) {
    let app = test::init_service(build_app(state)).await;
    let body = rpc(name, args);
    let auth = match who {
        Some(w) => bearer(w),
        None => nip98(&body),
    };
    let req = test::TestRequest::post()
        .uri("/mcp")
        .insert_header(("Authorization", auth))
        .insert_header(("Content-Type", "application/json"))
        .set_payload(body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    let v: Value = test::read_body_json(resp).await;
    (
        v["result"]["isError"].as_bool().unwrap_or(false),
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string(),
    )
}

async fn balance(s: &dyn Storage, payer: &str) -> u64 {
    let (b, _) = s
        .get("/.well-known/webledgers/webledgers.json")
        .await
        .unwrap();
    serde_json::from_slice::<WebLedger>(&b)
        .unwrap()
        .get_balance(payer)
}

/// ER-32: the skill readers return a body, so a pay-per-read skill must debit
/// exactly as `read_resource` does. Before the fix both used the non-charging
/// check and returned the paid body with the balance untouched.
#[actix_web::test]
async fn mcp_skill_readers_debit_pay_per_read() {
    let payer = payer();
    for tool in ["get_skill", "get_pod_skill"] {
        let s = Arc::new(MemoryBackend::new());
        let acl = format!(
            "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
             <#paid> a acl:Authorization ; acl:agent <{payer}> ;\n\
               acl:accessTo </SKILL.md> ; acl:mode acl:Read ;\n\
               acl:condition [ a acl:PaymentCondition ; acl:costSats 100 ] .\n"
        );
        s.put("/SKILL.md.acl", Bytes::from(acl), "text/turtle")
            .await
            .unwrap();
        s.put("/SKILL.md", Bytes::from("# Paid skill\n"), "text/markdown")
            .await
            .unwrap();
        let mut ledger = WebLedger::new("t");
        ledger
            .credit_by_outpoint(&payer, "satoshi", &"ab".repeat(32), 0, 500)
            .unwrap();
        s.put(
            "/.well-known/webledgers/webledgers.json",
            Bytes::from(serde_json::to_vec(&ledger).unwrap()),
            "application/json",
        )
        .await
        .unwrap();
        let mut state = AppState::new(s.clone());
        state.mcp_enabled = true;
        let (err, out) = mcp(state, None, tool, json!({"path": "/SKILL.md"})).await;
        assert!(!err, "{tool} refused a funded payer: {out}");
        assert_eq!(
            balance(s.as_ref(), &payer).await,
            400,
            "{tool} must debit 100 sats for the paid skill"
        );
    }
}

#[actix_web::test]
async fn mcp_read_of_pay_per_read_resource_debits_the_account() {
    let payer = payer();
    let s = Arc::new(MemoryBackend::new());
    let acl = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
         <#paid> a acl:Authorization ; acl:agent <{payer}> ;\n\
           acl:accessTo </premium/doc> ; acl:mode acl:Read ;\n\
           acl:condition [ a acl:PaymentCondition ; acl:costSats 100 ] .\n"
    );
    s.put("/premium/doc.acl", Bytes::from(acl), "text/turtle")
        .await
        .unwrap();
    s.put("/premium/doc", Bytes::from("PAID"), "text/plain")
        .await
        .unwrap();
    let mut ledger = WebLedger::new("t");
    ledger
        .credit_by_outpoint(&payer, "satoshi", &"ab".repeat(32), 0, 500)
        .unwrap();
    s.put(
        "/.well-known/webledgers/webledgers.json",
        Bytes::from(serde_json::to_vec(&ledger).unwrap()),
        "application/json",
    )
    .await
    .unwrap();
    let mut state = AppState::new(s.clone());
    state.mcp_enabled = true;
    let (err, out) = mcp(
        state,
        None,
        "read_resource",
        json!({"path": "/premium/doc"}),
    )
    .await;
    assert!(!err && out.contains("PAID"), "{out}");
    assert_eq!(
        balance(s.as_ref(), &payer).await,
        400,
        "read was not charged"
    );
}

#[cfg(feature = "quota")]
#[actix_web::test]
async fn mcp_write_past_quota_is_refused() {
    use solid_pod_rs::quota::{FsQuotaStore, QuotaPolicy};
    let s = Arc::new(MemoryBackend::new());
    let acl = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
         <#w> a acl:Authorization ; acl:agent <{WRITER}> ;\n\
           acl:default </alice/> ; acl:mode acl:Read, acl:Write .\n"
    );
    s.put("/alice.acl", Bytes::from(acl), "text/turtle")
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let quota = Arc::new(FsQuotaStore::new(dir.path().to_path_buf(), 10));
    let mut state = AppState::new(s.clone());
    state.mcp_enabled = true;
    state.quota = Some(quota.clone());
    let (ok_err, ok) = mcp(
        state.clone(),
        Some(WRITER),
        "write_resource",
        json!({"path": "/alice/first", "content": "12345678"}),
    )
    .await;
    assert!(!ok_err && ok.contains("wrote"), "{ok}");
    let (over_err, over) = mcp(
        state,
        Some(WRITER),
        "write_resource",
        json!({"path": "/alice/second", "content": "12345"}),
    )
    .await;
    assert!(over_err, "{over}");
    assert!(
        s.get("/alice/second").await.is_err(),
        "over-quota write landed"
    );
    assert_eq!(quota.usage("alice").await.unwrap().used_bytes, 8);
}

/// A pod owned by [`WRITER`] under `/alice/` with a 10-byte quota. Returns the
/// state, the backing store and the quota store (and keeps the temp dir alive).
#[cfg(feature = "quota")]
async fn quota_pod() -> (
    AppState,
    Arc<MemoryBackend>,
    Arc<solid_pod_rs::quota::FsQuotaStore>,
    tempfile::TempDir,
) {
    use solid_pod_rs::quota::FsQuotaStore;
    let s = Arc::new(MemoryBackend::new());
    let acl = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
         <#w> a acl:Authorization ; acl:agent <{WRITER}> ;\n\
           acl:accessTo </alice/> ; acl:default </alice/> ;\n\
           acl:mode acl:Read, acl:Write, acl:Append, acl:Control .\n"
    );
    s.put("/alice.acl", Bytes::from(acl), "text/turtle")
        .await
        .unwrap();
    s.put("/alice/", Bytes::new(), "text/plain").await.ok();
    let dir = tempfile::tempdir().unwrap();
    let quota = Arc::new(FsQuotaStore::new(dir.path().to_path_buf(), 10));
    let mut state = AppState::new(s.clone());
    state.mcp_enabled = true;
    state.quota = Some(quota.clone());
    (state, s, quota, dir)
}

#[cfg(feature = "quota")]
#[actix_web::test]
async fn mcp_create_resource_past_quota_is_refused() {
    use solid_pod_rs::quota::QuotaPolicy as _;
    let (state, s, quota, _dir) = quota_pod().await;
    let (err, out) = mcp(
        state.clone(),
        Some(WRITER),
        "create_resource",
        json!({"container": "/alice/", "slug": "first", "content": "12345678"}),
    )
    .await;
    assert!(!err && out.contains("created"), "{out}");
    let (err, out) = mcp(
        state,
        Some(WRITER),
        "create_resource",
        json!({"container": "/alice/", "slug": "second", "content": "12345"}),
    )
    .await;
    assert!(err && out.contains("create refused"), "{out}");
    assert!(
        s.get("/alice/second").await.is_err(),
        "over-quota create landed"
    );
    assert_eq!(quota.usage("alice").await.unwrap().used_bytes, 8);
}

#[cfg(feature = "quota")]
#[actix_web::test]
async fn mcp_write_acl_past_quota_is_refused() {
    use solid_pod_rs::quota::QuotaPolicy as _;
    let (state, s, quota, _dir) = quota_pod().await;
    let (err, out) = mcp(
        state,
        Some(WRITER),
        "write_acl",
        json!({"path": "/alice/doc", "authorizations": [
            {"agents": [WRITER], "modes": ["Read", "Write", "Control"]}]}),
    )
    .await;
    assert!(err && out.contains("write refused"), "{out}");
    assert!(
        s.get("/alice/doc.acl").await.is_err(),
        "over-quota ACL landed"
    );
    assert_eq!(
        quota
            .usage("alice")
            .await
            .map(|u| u.used_bytes)
            .unwrap_or(0),
        0
    );
}

#[actix_web::test]
async fn mcp_write_to_missing_target_does_not_borrow_the_parent_grant() {
    // Write is granted on the container itself (`accessTo`, no `default`), so a
    // new child is not covered; REST refuses the PUT, and MCP must too.
    let s = Arc::new(MemoryBackend::new());
    let acl = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
         <#w> a acl:Authorization ; acl:agent <{WRITER}> ;\n\
           acl:accessTo </box/> ; acl:mode acl:Read, acl:Write .\n"
    );
    s.put("/box.acl", Bytes::from(acl), "text/turtle")
        .await
        .unwrap();
    s.put("/box/", Bytes::new(), "text/plain").await.ok();
    let mut state = AppState::new(s.clone());
    state.mcp_enabled = true;
    let (err, out) = mcp(
        state.clone(),
        Some(WRITER),
        "write_resource",
        json!({"path": "/box/new", "content": "x"}),
    )
    .await;
    assert!(err && out.contains("access denied"), "{out}");
    assert!(s.get("/box/new").await.is_err());

    // Positive control: with `acl:default` the same write is granted.
    let acl = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
         <#w> a acl:Authorization ; acl:agent <{WRITER}> ;\n\
           acl:accessTo </box/> ; acl:default </box/> ; acl:mode acl:Read, acl:Write .\n"
    );
    s.put("/box.acl", Bytes::from(acl), "text/turtle")
        .await
        .unwrap();
    let (err, out) = mcp(
        state,
        Some(WRITER),
        "write_resource",
        json!({"path": "/box/new", "content": "x"}),
    )
    .await;
    assert!(!err && out.contains("wrote"), "{out}");
}

fn dev_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// MCP `create_resource` with `isContainer` mints a fresh name against the
/// container's own (trailing-slash) key, so an existing child container is
/// never silently reused as the "new" one.
#[actix_web::test]
async fn mcp_create_container_never_reuses_an_existing_child() {
    let s: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
    let acl = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
         <#w> a acl:Authorization ; acl:agent <{WRITER}> ;\n\
           acl:accessTo </> ; acl:default </> ;\n\
           acl:mode acl:Read, acl:Write, acl:Append .\n"
    );
    s.put("/.acl", Bytes::from(acl), "text/turtle")
        .await
        .unwrap();
    s.create_container("/c/").await.unwrap();
    s.create_container("/c/box/").await.unwrap();
    let mut state = AppState::new(s.clone());
    state.mcp_enabled = true;
    let (err, out) = mcp(
        state,
        Some(WRITER),
        "create_resource",
        json!({"container": "/c/", "slug": "box", "isContainer": true}),
    )
    .await;
    assert!(!err, "{out}");
    assert_eq!(out, "created container /c/box-1/");
}

/// `head_resource` and `list_resources` report `modified` as RFC 3339 with a
/// `+00:00` offset and 0, 3, 6 or 9 fraction digits.
#[actix_web::test]
async fn mcp_modified_is_rfc3339_with_plus_00_00() {
    fn assert_shape(text: &str) {
        let body = text
            .strip_suffix("+00:00")
            .unwrap_or_else(|| panic!("{text}"));
        let (secs, frac) = match body.split_once('.') {
            Some((s, f)) => (s, Some(f)),
            None => (body, None),
        };
        assert_eq!(secs.len(), 19, "{text}");
        assert_eq!(&secs[10..11], "T", "{text}");
        if let Some(f) = frac {
            assert!(matches!(f.len(), 3 | 6 | 9), "{text}");
        }
    }
    let s = Arc::new(MemoryBackend::new());
    let acl = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
         <#w> a acl:Authorization ; acl:agent <{WRITER}> ;\n\
           acl:accessTo </alice/> ; acl:default </alice/> ; acl:mode acl:Read, acl:Write .\n"
    );
    s.put("/alice.acl", Bytes::from(acl), "text/turtle")
        .await
        .unwrap();
    s.put("/alice/", Bytes::new(), "text/turtle").await.unwrap();
    s.put("/alice/note", Bytes::from("hi"), "text/plain")
        .await
        .unwrap();
    let mut state = AppState::new(s.clone());
    state.mcp_enabled = true;
    let (err, out) = mcp(
        state.clone(),
        Some(WRITER),
        "head_resource",
        json!({"path": "/alice/note"}),
    )
    .await;
    assert!(!err, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_shape(v["modified"].as_str().unwrap());
    let (err, out) = mcp(
        state,
        Some(WRITER),
        "list_resources",
        json!({"path": "/alice/"}),
    )
    .await;
    assert!(!err, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    let item = v["items"]
        .as_array()
        .or_else(|| v.as_array())
        .and_then(|a| a.first())
        .unwrap_or_else(|| panic!("{out}"));
    assert_shape(item["modified"].as_str().unwrap());
}
