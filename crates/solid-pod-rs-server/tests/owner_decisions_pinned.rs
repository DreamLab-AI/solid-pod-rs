//! Characterisation of three behaviours the estate audit register holds as
//! OWNER DECISIONS (SP-PATCH-WRITE-REBASE, SP-APPEND-UNBOUNDED,
//! SP-ACL-LAYOUT-RESIDUALS; options recorded in ADR-2002, note
//! "2026-12-20 options note (estate audit wave 2, w6-solid-pod)").
//!
//! Every test here asserts what the server does TODAY. None of them says the
//! behaviour is right. Whichever way the owner rules, the matching test is the
//! visible diff: its name ends `_pinned_pending_owner_decision` and its doc
//! comment names the assertion that flips.

use std::sync::Arc;

use actix_web::test;
use bytes::Bytes;

use solid_pod_rs::storage::memory::MemoryBackend;
use solid_pod_rs::storage::Storage;
use solid_pod_rs::wac::AclLayout;
use solid_pod_rs_server::{build_app, AppState};

mod common;
use common::acl_harness as h;

// ---------------------------------------------------------------- helpers

const RESOURCE: &str = "/inbox/log";

fn acl_for(modes: &str) -> String {
    format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
         @prefix foaf: <http://xmlns.com/foaf/0.1/> .\n\
         <#g> a acl:Authorization ; acl:agentClass foaf:Agent ;\n\
         acl:accessTo </> ; acl:default </> ; acl:mode {modes} .\n"
    )
}

async fn pod(acl: &str, body: &[u8]) -> Arc<MemoryBackend> {
    let storage = Arc::new(MemoryBackend::new());
    storage
        .put("/.acl", Bytes::from(acl.to_string()), "text/turtle")
        .await
        .unwrap();
    storage
        .put(RESOURCE, Bytes::copy_from_slice(body), "text/turtle")
        .await
        .unwrap();
    storage
}

async fn sparql(storage: &Arc<MemoryBackend>, host: &str, update: &str) -> u16 {
    let app = test::init_service(build_app(AppState::new(storage.clone()))).await;
    let req = test::TestRequest::patch()
        .uri(RESOURCE)
        .insert_header(("host", host))
        .insert_header(("content-type", "application/sparql-update"))
        .set_payload(update.to_string())
        .to_request();
    test::call_service(&app, req).await.status().as_u16()
}

async fn stored(storage: &Arc<MemoryBackend>) -> String {
    let (body, _) = storage.get(RESOURCE).await.unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

// ------------------------------------------------- SP-PATCH-WRITE-REBASE

/// SP-PATCH-WRITE-REBASE. With `public_base_url` unset, an agent holding
/// `acl:Write` and no `acl:Read` sends an insert-only SPARQL Update (which
/// needs no Read) with a hostile `Host`; every stored relative IRI is
/// re-serialised onto the attacker's origin.
///
/// If the owner chooses option 1 (require a configured base: refuse a
/// Host-derived base on the Write path of PATCH, or refuse to start without
/// `public_base_url`) the status assertion flips from 204 to a refusal and the
/// stored body must stay byte-identical. If the owner chooses option 2
/// (accept as integrity damage within the writer's grant) this test stays and
/// gains a comment. The Append-only variant is already pinned the other way in
/// `patch_append_bytes.rs::hostile_host_leaves_every_stored_byte_and_the_type_unchanged`.
#[actix_web::test]
async fn today_write_only_insert_patch_rebases_relative_iris_onto_host_pinned_pending_owner_decision(
) {
    const OWNER_TURTLE: &str = "@prefix foaf: <http://xmlns.com/foaf/0.1/> .\n\
        <#me> foaf:knows <../x> .\n";
    let storage = pod(&acl_for("acl:Write"), OWNER_TURTLE.as_bytes()).await;
    let status = sparql(
        &storage,
        "evil.example",
        "INSERT DATA { <http://example.org/a> <http://example.org/p> \"v\" }",
    )
    .await;
    assert_eq!(status, 204, "a Write holder without Read may insert");
    let now = stored(&storage).await;
    assert!(
        now.contains("<http://evil.example/inbox/log#me>"),
        "stored subject rebased onto the Host origin: {now}"
    );
    assert!(
        now.contains("<http://evil.example/x>"),
        "stored `../x` rebased onto the Host origin: {now}"
    );
    assert!(!now.contains("owner notes") && !now.starts_with("@prefix"));
}

// ---------------------------------------------------- SP-APPEND-UNBOUNDED

/// A valid N-Triples line ~`len` bytes long (one long literal).
fn triple_line(subject: usize, len: usize) -> String {
    format!(
        "<http://example.org/s{subject}> <http://example.org/p> \"{}\" .\n",
        "x".repeat(len)
    )
}

/// SP-APPEND-UNBOUNDED, part 1: with no quota configured an Append-only agent
/// grows a resource by a large multiple, every append answered 204.
///
/// If the owner chooses option 1 (a deployment quota) this test is unchanged
/// (no quota is configured here) and `quota_enforcement.rs` gains the Append
/// case. If the owner chooses option 2 (a size cap for append-only writers)
/// the final append here flips from 204 to a refusal at the chosen cap.
#[actix_web::test]
async fn today_append_only_agent_grows_a_resource_without_a_cap_pinned_pending_owner_decision() {
    let seed = triple_line(0, 1000);
    let start = seed.len();
    let storage = pod(&acl_for("acl:Append"), seed.as_bytes()).await;
    for i in 1..=6 {
        let status = sparql(
            &storage,
            "pod.example",
            &format!(
                "INSERT DATA {{ <http://example.org/n{i}> <http://example.org/p> \"{}\" }}",
                "y".repeat(400_000)
            ),
        )
        .await;
        assert_eq!(status, 204, "append {i}");
    }
    let grown = stored(&storage).await.len();
    assert!(
        grown > 2_000_000 && grown > 1000 * start / 2,
        "grew {start} -> {grown} bytes with no cap"
    );
}

/// SP-APPEND-UNBOUNDED, part 2: the only bound is indirect. A stored body
/// larger than `rdf_input::MAX_RDF_INPUT_BYTES` (4 MiB) can no longer be
/// appended to: the append is refused with 409 and nothing is written.
///
/// If the owner chooses option 2 (a size cap for append-only writers) a
/// second, lower refusal threshold appears and this test is kept for the
/// parse cap. Option 1 (quota) leaves it unchanged.
#[actix_web::test]
async fn today_append_past_the_parse_cap_is_refused_pinned_pending_owner_decision() {
    let mut body = triple_line(0, 10);
    let pad = solid_pod_rs::rdf_input::MAX_RDF_INPUT_BYTES + 1 - body.len();
    body.push('#');
    body.push_str(&" ".repeat(pad - 2));
    body.push('\n');
    assert!(body.len() > solid_pod_rs::rdf_input::MAX_RDF_INPUT_BYTES);
    let storage = pod(&acl_for("acl:Append"), body.as_bytes()).await;
    let status = sparql(
        &storage,
        "pod.example",
        "INSERT DATA { <http://example.org/a> <http://example.org/p> \"v\" }",
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(stored(&storage).await.len(), body.len(), "nothing written");
}

// ------------------------------------------------ SP-ACL-LAYOUT-RESIDUALS

fn layout_state(s: &Arc<MemoryBackend>, layout: AclLayout) -> AppState {
    let mut a = AppState::new(s.clone());
    a.acl_layout = layout;
    a
}

/// SP-ACL-LAYOUT-RESIDUALS (1). Under `--acl-layout both`, an agent holding
/// Control only by inheritance from the root writes `/fresh.acl` before
/// `/fresh/` exists, and that sidecar then governs the container: a third
/// agent with no grant anywhere else can write beneath `/fresh/` once it is
/// planted, and could not before. (The sidecar must keep its author in, or
/// the lock-out guard answers 409.)
///
/// If the owner chooses to change the layouts (for instance, refuse a sidecar
/// whose container does not exist) the PUT assertion flips from 2xx to a
/// refusal and the later write by the third agent stays refused. If they
/// accept and document it this test stays.
#[actix_web::test]
async fn today_sidecar_acl_can_be_written_before_its_container_exists_pinned_pending_owner_decision(
) {
    let (o, b, w) = (h::agent(1), h::agent(2), h::agent(3));
    let s = h::storage(h::Disk::None, &o, &b).await;
    assert!(!s.exists("/fresh/").await.unwrap());
    let (before, _) = h::call(
        layout_state(&s, AclLayout::Both),
        Some(&w),
        "PUT",
        "/fresh/x.txt",
        "<#a> <#b> <#c> .",
    )
    .await;
    assert_eq!(before, 403, "W has no grant before the sidecar exists");
    let planted = h::turtle(&format!(
        "<#o> a acl:Authorization ; acl:agent <{}>, <{}> ; acl:accessTo </fresh/> ; acl:default </fresh/> ; acl:mode acl:Read, acl:Write, acl:Control .\n\
         <#w> a acl:Authorization ; acl:agent <{}> ; acl:accessTo </fresh/> ; acl:default </fresh/> ; acl:mode acl:Write .\n",
        o.id, b.id, w.id
    ));
    let (put, _) = h::call(
        layout_state(&s, AclLayout::Both),
        Some(&b),
        "PUT",
        "/fresh.acl",
        &planted,
    )
    .await;
    assert!(
        put == 201 || put == 204,
        "sidecar planted with the container absent: {put}"
    );
    assert!(
        !s.exists("/fresh/").await.unwrap(),
        "container still absent"
    );
    let (after, _) = h::call(
        layout_state(&s, AclLayout::Both),
        Some(&w),
        "PUT",
        "/fresh/x.txt",
        "<#a> <#b> <#c> .",
    )
    .await;
    assert!(
        after == 201 || after == 204,
        "the planted sidecar now governs /fresh/: {after}"
    );
}

/// SP-ACL-LAYOUT-RESIDUALS (2). An agent granted Control ONLY by a plain
/// file's own ACL (`/docs/a.txt.acl`) can edit that ACL in the default
/// `sidecar` layout; under `inner` it can not (403). Under `both` today it
/// still can (the register says "inner/both"; at this branch only `inner`
/// refuses, and that difference is pinned here too).
///
/// If the owner chooses to change the layouts so a file's own Control grant
/// suffices, the `inner` assertion flips from 403 to 2xx; if `both` is brought
/// into line with `inner`, its assertion flips the other way. If they
/// accept and document it, this test stays.
#[actix_web::test]
async fn today_control_from_a_files_own_acl_does_not_suffice_under_inner_layouts_pinned_pending_owner_decision(
) {
    let (o, b) = (h::agent(1), h::agent(2));
    for layout in [AclLayout::Sidecar, AclLayout::Inner, AclLayout::Both] {
        let s = Arc::new(MemoryBackend::new());
        let root = h::turtle(&format!(
            "<#o> a acl:Authorization ; acl:agent <{}> ; acl:accessTo </> ; acl:default </> ; acl:mode acl:Read, acl:Write, acl:Control .\n",
            o.id
        ));
        s.put("/.acl", Bytes::from(root), "text/turtle")
            .await
            .unwrap();
        s.put("/docs/a.txt", Bytes::from_static(b"x"), "text/plain")
            .await
            .unwrap();
        let own = h::turtle(&format!(
            "<#b> a acl:Authorization ; acl:agent <{}> ; acl:accessTo </docs/a.txt> ; acl:mode acl:Read, acl:Write, acl:Control .\n",
            b.id
        ));
        s.put("/docs/a.txt.acl", Bytes::from(own.clone()), "text/turtle")
            .await
            .unwrap();
        let (put, _) = h::call(
            layout_state(&s, layout),
            Some(&b),
            "PUT",
            "/docs/a.txt.acl",
            &own,
        )
        .await;
        match layout {
            AclLayout::Inner => assert_eq!(put, 403, "{layout:?}"),
            _ => assert!(put == 201 || put == 204, "{layout:?}: {put}"),
        }
    }
}
