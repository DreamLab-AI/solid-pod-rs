//! SP-GIT-03: a failing `git-http-backend` must not leak its stderr or the
//! server's absolute data-root path to the remote client.
#![cfg(all(feature = "git", unix))]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use solid_pod_rs::storage::fs::FsBackend;
use solid_pod_rs_server::{build_app, AppState};

const STDERR_MARKER: &str = "secret-backend-stderr-marker";

#[actix_web::test]
async fn backend_failure_answers_generically_without_stderr_or_paths() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_path_buf();
    // The pod is named for its owner's key: reading the whole history needs
    // the owner's NIP-98 credential.
    let secret = "0000000000000000000000000000000000000000000000000000000000000019";
    let key = k256::schnorr::SigningKey::from_slice(&hex::decode(secret).unwrap()).unwrap();
    let name = hex::encode(key.verifying_key().to_bytes());
    let pod = root.join(&name);
    std::fs::create_dir_all(&pod).unwrap();
    // Public read so the request passes the WAC gate and reaches the CGI.
    std::fs::write(
        root.join(format!("{name}.acl")),
        format!(
            r##"{{"@context":{{"acl":"http://www.w3.org/ns/auth/acl#","foaf":"http://xmlns.com/foaf/0.1/"}},
            "@graph":[{{"@id":"#p","acl:agentClass":{{"@id":"foaf:Agent"}},
            "acl:accessTo":{{"@id":"/{name}/"}},"acl:default":{{"@id":"/{name}/"}},
            "acl:mode":{{"@id":"acl:Read"}}}}]}}"##
        ),
    )
    .unwrap();
    let init = std::process::Command::new("git")
        .args(["init", "--quiet", "--bare", "."])
        .current_dir(&pod)
        .output()
        .unwrap();
    assert!(init.status.success());

    // A backend that dies with stderr naming the data root and a marker.
    // Written under the target dir (exec-able), not the temp dir.
    let script_dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(script_dir).unwrap();
    let script = script_dir.join("failing-git-http-backend.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\necho \"fatal: {STDERR_MARKER} {}/{name}/.git\" >&2\nexit 128\n",
            root.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::env::set_var("GIT_HTTP_BACKEND_PATH", &script);

    let fs = FsBackend::new(root.clone()).await.expect("fs backend");
    let mut state = AppState::new(Arc::new(fs));
    state.data_root = Some(root.clone());
    let app = actix_web::test::init_service(build_app(state)).await;

    let path = format!("/{name}/info/refs?service=git-upload-pack");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = solid_pod_rs::auth::nip98::mint_with_payload(
        &format!("http://localhost:8080{path}"),
        "GET",
        None,
        secret,
        now,
    )
    .unwrap();
    let req = actix_web::test::TestRequest::get()
        .uri(&path)
        .insert_header(("authorization", format!("Nostr {token}")))
        .to_request();
    let rsp = actix_web::test::call_service(&app, req).await;
    assert_eq!(rsp.status().as_u16(), 500);
    let body = actix_web::test::read_body(rsp).await;
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains(STDERR_MARKER), "stderr leaked: {text}");
    assert!(
        !text.contains(root.to_str().unwrap()),
        "data-root path leaked: {text}"
    );
    assert!(
        text.contains("git backend error"),
        "unexpected body: {text}"
    );
}

/// The owner-only control-panel endpoints (`/pods/<pk>/_git/*`) answer a
/// failed git operation with the error class's message, not git's stderr,
/// which names absolute server paths.
#[actix_web::test]
async fn control_panel_failure_answers_generically_without_paths() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_path_buf();
    let secret = "0000000000000000000000000000000000000000000000000000000000000019";
    let key = k256::schnorr::SigningKey::from_slice(&hex::decode(secret).unwrap()).unwrap();
    let pk = hex::encode(key.verifying_key().to_bytes());
    let repo = root.join(&pk);
    std::fs::create_dir_all(&repo).unwrap();
    // A `.git` file pointing nowhere: git fails and names the path in stderr.
    std::fs::write(
        repo.join(".git"),
        format!("gitdir: {}/{STDERR_MARKER}\n", root.display()),
    )
    .unwrap();

    let fs = FsBackend::new(root.clone()).await.expect("fs backend");
    let mut state = AppState::new(Arc::new(fs));
    state.data_root = Some(root.clone());
    let app = actix_web::test::init_service(build_app(state)).await;

    let path = format!("/pods/{pk}/_git/status");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = solid_pod_rs::auth::nip98::mint_with_payload(
        &format!("http://localhost:8080{path}"),
        "GET",
        None,
        secret,
        now,
    )
    .unwrap();
    let req = actix_web::test::TestRequest::get()
        .uri(&path)
        .insert_header(("authorization", format!("Nostr {token}")))
        .to_request();
    let rsp = actix_web::test::call_service(&app, req).await;
    let status = rsp.status().as_u16();
    let body = actix_web::test::read_body(rsp).await;
    let text = String::from_utf8_lossy(&body);
    assert!(status >= 400, "{status} {text}");
    assert!(!text.contains(STDERR_MARKER), "stderr leaked: {text}");
    assert!(
        !text.contains(root.to_str().unwrap()),
        "data-root path leaked: {text}"
    );
    let v: serde_json::Value = serde_json::from_slice(&body).expect("a JSON body");
    assert!(v["error"].is_string(), "{text}");
}
