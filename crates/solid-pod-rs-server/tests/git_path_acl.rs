//! Per-path WAC checks on git push and clone (estate register ER-28).
//!
//! The pod-root gate in `handle_git` is only coarse: a holder of Write on the
//! pod root could push under a sub-container whose own ACL is stricter, and a
//! holder of Read on the root could clone the whole history, including
//! resources whose own ACL denies them. These tests drive the real server
//! handler with the real `git` binary and NIP-98 credentials:
//!
//! * a push is authorised path by path (adds, modifications and deletions);
//! * a clone/fetch needs Read on every resource under the pod.
//!
//! Run with: `cargo test -p solid-pod-rs-server --features git`.
#![cfg(feature = "git")]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Once};

use actix_web::http::header;
use actix_web::test;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use solid_pod_rs::auth::nip98;
use solid_pod_rs::storage::fs::FsBackend;
use solid_pod_rs_server::{build_app, AppState};

const OWNER_SK: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const WRITER_SK: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const ZERO: &str = "0000000000000000000000000000000000000000";

fn did_of(sk_hex: &str) -> String {
    let sk = hex::decode(sk_hex).unwrap();
    let key = k256::schnorr::SigningKey::from_bytes(&sk).unwrap();
    format!("did:nostr:{}", hex::encode(key.verifying_key().to_bytes()))
}

/// `Authorization: Basic nostr:<NIP-98>` for `pod`, signed with method `*` and
/// the pod base URL, which is what a stock git client's credential helper sends.
fn auth_for(sk_hex: &str, pod: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(10)
        + SEQ.fetch_add(1, Ordering::Relaxed) % 5;
    let token = nip98::mint_with_payload(
        &format!("http://localhost:8080/{pod}"),
        "*",
        None,
        sk_hex,
        now,
    )
    .expect("mint NIP-98");
    format!("Basic {}", B64.encode(format!("nostr:{token}")))
}

/// One JSON-LD authorisation: `agents` hold `modes` on `container` and below.
fn rule(id: &str, agents: &[String], modes: &[&str], container: &str) -> String {
    let agents: Vec<String> = agents
        .iter()
        .map(|a| format!(r#"{{"@id":"{a}"}}"#))
        .collect();
    let modes: Vec<String> = modes
        .iter()
        .map(|m| format!(r#"{{"@id":"acl:{m}"}}"#))
        .collect();
    format!(
        r##"{{"@id":"#{id}","acl:agent":[{}],"acl:accessTo":{{"@id":"{container}"}},
        "acl:default":{{"@id":"{container}"}},"acl:mode":[{}]}}"##,
        agents.join(","),
        modes.join(",")
    )
}

fn acl(rules: &[String]) -> String {
    format!(
        r#"{{"@context":{{"acl":"http://www.w3.org/ns/auth/acl#"}},"@graph":[{}]}}"#,
        rules.join(",")
    )
}

fn git_in(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Point the server's git service at this machine's `git-http-backend`.
fn use_local_backend() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let exec = git_in(Path::new("."), &["--exec-path"]);
        let backend = PathBuf::from(exec).join("git-http-backend");
        assert!(backend.exists(), "git-http-backend not found");
        std::env::set_var("GIT_HTTP_BACKEND_PATH", backend);
    });
}

struct Env {
    tmp: tempfile::TempDir,
    state: AppState,
    owner: String,
    writer: String,
}

impl Env {
    fn pod(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }
}

/// Pods:
/// * `alice` — owner: R/W; writer: R/W on the root. `alice/readonly/` has its own
///   ACL granting the writer Read only. Contains `readonly/seed.txt`.
/// * `carol` — owner: R/W; writer: Read on the root. `carol/private/` has its
///   own ACL naming the owner only. Contains `private/secret.txt`.
async fn env() -> Env {
    use_local_backend();
    let owner = did_of(OWNER_SK);
    let writer = did_of(WRITER_SK);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let o = std::slice::from_ref(&owner);
    let w = std::slice::from_ref(&writer);
    let rw = ["Read", "Write"];
    let rwc = ["Read", "Write", "Control"];

    for pod in ["alice", "carol"] {
        std::fs::create_dir_all(root.join(pod)).unwrap();
        git_in(&root.join(pod), &["init", "-q", "-b", "main"]);
    }
    std::fs::write(
        root.join("alice.acl"),
        acl(&[rule("o", o, &rwc, "/alice/"), rule("w", w, &rw, "/alice/")]),
    )
    .unwrap();
    std::fs::create_dir_all(root.join("alice/readonly")).unwrap();
    std::fs::write(root.join("alice/readonly/seed.txt"), "seed").unwrap();
    std::fs::write(
        root.join("alice/readonly.acl"),
        acl(&[
            rule("o", o, &rwc, "/alice/readonly/"),
            rule("w", w, &["Read"], "/alice/readonly/"),
        ]),
    )
    .unwrap();

    std::fs::write(
        root.join("carol.acl"),
        acl(&[
            rule("o", o, &rwc, "/carol/"),
            rule("w", w, &["Read"], "/carol/"),
        ]),
    )
    .unwrap();
    std::fs::create_dir_all(root.join("carol/private")).unwrap();
    std::fs::write(root.join("carol/private/secret.txt"), "secret").unwrap();
    std::fs::write(
        root.join("carol/private.acl"),
        acl(&[rule("o", o, &rwc, "/carol/private/")]),
    )
    .unwrap();

    // A storage-root ACL, as a deployment has: the owner may write anywhere, so
    // only the pod-name check stands between a push and `/.well-known/`.
    std::fs::write(root.join(".acl"), acl(&[rule("o", o, &rwc, "/")])).unwrap();

    let fs = FsBackend::new(root.clone()).await.unwrap();
    let mut state = AppState::new(Arc::new(fs));
    state.data_root = Some(root);
    Env {
        tmp,
        state,
        owner,
        writer,
    }
}

/// A local clone-side repository that builds `git-receive-pack` bodies.
struct Client {
    td: tempfile::TempDir,
}

impl Client {
    fn new() -> Self {
        let td = tempfile::tempdir().unwrap();
        git_in(td.path(), &["init", "-q", "-b", "main"]);
        git_in(td.path(), &["config", "user.email", "t@example.com"]);
        git_in(td.path(), &["config", "user.name", "T"]);
        Self { td }
    }

    fn g(&self, args: &[&str]) -> String {
        git_in(self.td.path(), args)
    }

    fn commit(&self, files: &[(&str, &str)]) -> String {
        for (p, c) in files {
            let full = self.td.path().join(p);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, c).unwrap();
        }
        self.g(&["add", "-A"]);
        self.g(&["commit", "-qm", "c"]);
        self.g(&["rev-parse", "HEAD"])
    }

    fn delete(&self, path: &str) -> String {
        self.g(&["rm", "-q", path]);
        self.g(&["commit", "-qm", "rm"]);
        self.g(&["rev-parse", "HEAD"])
    }

    fn body(&self, old: &str, new: &str) -> Vec<u8> {
        let line = format!("{old} {new} refs/heads/main\0 report-status\n");
        let mut out = format!("{:04x}{line}0000", line.len() + 4).into_bytes();
        let mut revs = format!("{new}\n");
        if old != ZERO {
            revs.push_str(&format!("^{old}\n"));
        }
        let mut p = Command::new("git")
            .args(["pack-objects", "--stdout", "-q", "--revs", "--thin"])
            .current_dir(self.td.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut p.stdin.take().unwrap(), revs.as_bytes()).unwrap();
        out.extend(p.wait_with_output().unwrap().stdout);
        out
    }
}

/// Push `body` to `pod` as the holder of `sk`; returns `(status, body text)`.
async fn push(env: &Env, pod: &str, sk: &str, body: Vec<u8>) -> (u16, String) {
    let app = test::init_service(build_app(env.state.clone())).await;
    let req = test::TestRequest::post()
        .uri(&format!("/{pod}/git-receive-pack"))
        .insert_header((header::AUTHORIZATION, auth_for(sk, pod)))
        .insert_header((
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-request",
        ))
        .set_payload(body)
        .to_request();
    let rsp = test::call_service(&app, req).await;
    let status = rsp.status().as_u16();
    let bytes = test::read_body(rsp).await;
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// Clone's capability advertisement as the holder of `sk`.
async fn clone_refs(env: &Env, pod: &str, sk: &str) -> (u16, bool) {
    let app = test::init_service(build_app(env.state.clone())).await;
    let req = test::TestRequest::get()
        .uri(&format!("/{pod}/info/refs?service=git-upload-pack"))
        .insert_header((header::AUTHORIZATION, auth_for(sk, pod)))
        .to_request();
    let rsp = test::call_service(&app, req).await;
    let status = rsp.status().as_u16();
    let cors = solid_pod_rs_git::service::GIT_CORS_HEADERS
        .iter()
        .all(|(k, _)| rsp.headers().contains_key(*k));
    (status, cors)
}

fn assert_accepted(r: &(u16, String)) {
    assert_eq!(r.0, 200, "{}", r.1);
    assert!(r.1.contains("ok refs/heads/main"), "not accepted: {}", r.1);
}

fn assert_refused(r: &(u16, String)) {
    assert_eq!(r.0, 200, "{}", r.1);
    assert!(r.1.contains("push refused"), "not refused: {}", r.1);
    assert!(r.1.contains("ng refs/heads/main"), "{}", r.1);
}

fn head_of(dir: &Path) -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "-q", "--verify", "refs/heads/main"])
        .current_dir(dir)
        .output()
        .unwrap();
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[actix_web::test]
async fn push_to_paths_the_caller_may_write_is_accepted() {
    let env = env().await;
    let c = Client::new();
    let new = c.commit(&[("docs/a.txt", "hello\n"), ("top.txt", "t\n")]);
    let r = push(&env, "alice", WRITER_SK, c.body(ZERO, &new)).await;
    assert_accepted(&r);
    assert_eq!(
        std::fs::read_to_string(env.pod("alice").join("docs/a.txt")).unwrap(),
        "hello\n"
    );
    assert_eq!(head_of(&env.pod("alice")).as_deref(), Some(new.as_str()));
}

#[actix_web::test]
async fn push_under_a_read_only_sub_container_is_refused_and_writes_nothing() {
    let env = env().await;
    let c = Client::new();
    // The writer holds Write on the pod root, so the coarse gate passes; one
    // path sits under `readonly/`, whose own ACL grants only Read.
    let new = c.commit(&[("docs/ok.txt", "ok"), ("readonly/new.txt", "no")]);
    let r = push(&env, "alice", WRITER_SK, c.body(ZERO, &new)).await;
    assert_refused(&r);
    assert!(
        r.1.contains("write access denied: /readonly/new.txt"),
        "{}",
        r.1
    );
    assert_eq!(head_of(&env.pod("alice")), None, "ref must not move");
    assert!(!env.pod("alice").join("docs/ok.txt").exists());
    assert!(!env.pod("alice").join("readonly/new.txt").exists());
}

#[actix_web::test]
async fn push_deleting_a_file_under_a_read_only_sub_container_is_refused() {
    let env = env().await;
    let c = Client::new();
    // The owner may write there, so the file lands first.
    let base = c.commit(&[("readonly/f.txt", "keep"), ("docs/a.txt", "a")]);
    assert_accepted(&push(&env, "alice", OWNER_SK, c.body(ZERO, &base)).await);
    assert!(env.pod("alice").join("readonly/f.txt").exists());
    // The writer's deletion is refused: a deleted path needs Write too.
    let del = c.delete("readonly/f.txt");
    let r = push(&env, "alice", WRITER_SK, c.body(&base, &del)).await;
    assert_refused(&r);
    assert!(r.1.contains("/readonly/f.txt"), "{}", r.1);
    assert_eq!(head_of(&env.pod("alice")).as_deref(), Some(base.as_str()));
    assert!(env.pod("alice").join("readonly/f.txt").exists());
}

#[actix_web::test]
async fn owner_may_push_under_the_sub_container() {
    let env = env().await;
    let c = Client::new();
    let new = c.commit(&[("readonly/owner.txt", "o")]);
    assert_accepted(&push(&env, "alice", OWNER_SK, c.body(ZERO, &new)).await);
    assert!(env.pod("alice").join("readonly/owner.txt").exists());
}

#[actix_web::test]
async fn clone_is_refused_when_a_sub_resource_denies_the_caller() {
    let env = env().await;
    // The writer can read `carol/` but not `carol/private/` (its own ACL).
    let (status, cors) = clone_refs(&env, "carol", WRITER_SK).await;
    assert_eq!(status, 403, "clone must be refused");
    assert!(cors, "the refusal must carry the git CORS headers");

    // The data transfer itself is gated identically.
    let app = test::init_service(build_app(env.state.clone())).await;
    let req = test::TestRequest::post()
        .uri("/carol/git-upload-pack")
        .insert_header((header::AUTHORIZATION, auth_for(WRITER_SK, "carol")))
        .insert_header((
            header::CONTENT_TYPE,
            "application/x-git-upload-pack-request",
        ))
        .set_payload(&b"0000"[..])
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 403);
}

#[actix_web::test]
async fn clone_is_allowed_when_every_resource_is_readable() {
    let env = env().await;
    // The writer reads the root and `readonly/` (own ACL, Read granted).
    let (status, _) = clone_refs(&env, "alice", WRITER_SK).await;
    assert_eq!(status, 200);
}

#[actix_web::test]
async fn owner_clone_succeeds() {
    let env = env().await;
    for pod in ["alice", "carol"] {
        let (status, _) = clone_refs(&env, pod, OWNER_SK).await;
        assert_eq!(status, 200, "owner clone of {pod}");
    }
    assert_ne!(env.owner, env.writer);
}

#[actix_web::test]
async fn server_state_directories_are_not_pods() {
    let env = env().await;
    // Directories that exist directly under the storage root but are not pods.
    for dir in [".well-known", ".forge"] {
        std::fs::create_dir_all(env.pod(dir)).unwrap();
    }
    let app = test::init_service(build_app(env.state.clone())).await;
    for (method, uri, name) in [
        ("POST", "/.well-known/git-receive-pack", ".well-known"),
        ("GET", "/.forge/info/refs?service=git-upload-pack", ".forge"),
        (
            "GET",
            "/.well-known/info/refs?service=git-receive-pack",
            ".well-known",
        ),
    ] {
        let builder = if method == "POST" {
            test::TestRequest::post()
        } else {
            test::TestRequest::get()
        };
        let req = builder
            .uri(uri)
            .insert_header((header::AUTHORIZATION, auth_for(OWNER_SK, name)))
            .insert_header((
                header::CONTENT_TYPE,
                "application/x-git-receive-pack-request",
            ))
            .set_payload(&b"0000"[..])
            .to_request();
        let status = test::call_service(&app, req).await.status().as_u16();
        // 404 from the pod-name check; a dot-directory may also be refused
        // earlier by the dotfile guard (403). Never served, never initialised.
        assert!(status == 404 || status == 403, "{method} {uri}: {status}");
        assert!(
            !env.pod(name).join(".git").exists(),
            "{name} must not be auto-initialised as a repository"
        );
    }
}

#[actix_web::test]
async fn nested_repository_paths_are_not_served() {
    let env = env().await;
    git_in(&env.pod("alice/readonly"), &["init", "-q", "-b", "main"]);
    let (status, _) = clone_refs(&env, "alice/readonly", OWNER_SK).await;
    assert_eq!(status, 404);
}
