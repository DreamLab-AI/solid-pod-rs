//! `account delete` finds every pod an account owns, however it was created
//! (SP-ACCOUNT-DELETE-MISSES-ADMIN-PODS).
//!
//! Two routes create pods: `POST /.pods` (and `POST /api/accounts/new`) put a
//! named pod at `<root>/<name>/`, and `POST /_admin/provision/<pk>` puts a
//! key's pod at `<root>/pods/<pk>/`. Both record the pod under
//! `<root>/.server/pod-owners/<account>/`, and `account delete` reads that one
//! record (with a fallback that recognises pods made before the record
//! existed). The deleted-name tombstone then holds against both routes.

use std::path::Path;
use std::sync::Arc;

use actix_web::test;
use solid_pod_rs::storage::fs::FsBackend;
use solid_pod_rs_server::cli::{
    pod_name_is_tombstoned, recorded_pods, run_account_delete, AccountDeleteArgs,
    AccountDeleteOutcome, PodKind, Prompt,
};
use solid_pod_rs_server::{build_app, AppState};

const ADMIN_KEY: &str = "test-provision-psk";
const OWNER_SK: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_SK: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn xonly(sk_hex: &str) -> String {
    let sk = k256::schnorr::SigningKey::from_slice(&hex::decode(sk_hex).unwrap()).unwrap();
    hex::encode(sk.verifying_key().to_bytes())
}

struct Yes;
impl Prompt for Yes {
    fn ask(&mut self, _prompt: &str) -> std::io::Result<Option<String>> {
        Ok(None)
    }
}

fn args(root: &Path, name: &str) -> AccountDeleteArgs {
    AccountDeleteArgs {
        user_id: name.into(),
        root: root.to_path_buf(),
        yes: true,
    }
}

async fn fs_state(root: &Path) -> AppState {
    let fs = FsBackend::new(root.to_path_buf())
        .await
        .expect("fs backend");
    let mut state = AppState::new(Arc::new(fs));
    state.data_root = Some(root.to_path_buf());
    state.admin_key = Some(ADMIN_KEY.to_string());
    state.nodeinfo.open_registrations = true;
    state
}

/// Provision `pk`'s pod through the real admin route; returns the status.
async fn admin_provision(root: &Path, pk: &str) -> u16 {
    let app = test::init_service(build_app(fs_state(root).await)).await;
    let req = test::TestRequest::post()
        .uri(&format!("/_admin/provision/{pk}"))
        .insert_header(("x-pod-admin-key", ADMIN_KEY))
        .to_request();
    test::call_service(&app, req).await.status().as_u16()
}

#[actix_web::test]
async fn an_admin_provisioned_pod_is_found_and_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let pk = xonly(OWNER_SK);
    let other = xonly(OTHER_SK);
    assert_eq!(admin_provision(root, &pk).await, 200);
    assert_eq!(admin_provision(root, &other).await, 200);
    std::fs::write(root.join("pods").join(&pk).join("note.txt"), "x").unwrap();

    run_account_delete(&args(root, &pk), &mut Yes)
        .await
        .expect("account delete finds the admin-provisioned pod");

    assert!(!root.join("pods").join(&pk).exists(), "pod tree removed");
    assert!(
        !root.join("pods").join(format!("{pk}.acl")).exists(),
        "sibling ACL removed"
    );
    assert!(
        root.join("pods").join(&other).is_dir(),
        "another key's pod survives"
    );
    assert!(root.join("pods").join(format!("{other}.acl")).is_file());
    assert!(pod_name_is_tombstoned(root, &pk));
}

/// NIP-98 header for `POST /.pods` signed by `sk_hex` over `body`.
fn nip98_auth(sk_hex: &str, path: &str, body: &[u8]) -> String {
    static LAST: std::sync::Mutex<u64> = std::sync::Mutex::new(0);
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = {
        let mut last = LAST.lock().unwrap();
        *last = wall.max(*last + 1);
        *last
    };
    let url = format!("http://localhost:8080{path}");
    let token = solid_pod_rs::auth::nip98::mint_with_payload(&url, "POST", Some(body), sk_hex, now)
        .expect("nip98-schnorr is enabled in the workspace test build");
    format!("Nostr {token}")
}

/// Create a named pod through `POST /.pods`, signed by `sk` when given.
async fn create_named(root: &Path, name: &str, sk: Option<&str>) -> u16 {
    let app = test::init_service(build_app(fs_state(root).await)).await;
    let body = serde_json::to_vec(&serde_json::json!({ "name": name })).unwrap();
    let mut req = test::TestRequest::post()
        .uri("/.pods")
        .insert_header(("content-type", "application/json"))
        .set_payload(body.clone());
    if let Some(sk) = sk {
        req = req.insert_header(("authorization", nip98_auth(sk, "/.pods", &body)));
    }
    test::call_service(&app, req.to_request())
        .await
        .status()
        .as_u16()
}

#[actix_web::test]
async fn both_creation_routes_record_ownership_the_same_way() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let pk = xonly(OWNER_SK);
    assert_eq!(create_named(root, "alice", None).await, 201);
    assert_eq!(admin_provision(root, &pk).await, 200);
    // A repeat of the admin route is idempotent, record included.
    assert_eq!(admin_provision(root, &pk).await, 200);

    assert_eq!(recorded_pods(root, "alice").unwrap(), vec![PodKind::Named]);
    assert_eq!(
        recorded_pods(root, &pk).unwrap(),
        vec![PodKind::AdminProvisioned]
    );
    for (account, kind) in [("alice", "named"), (pk.as_str(), "admin")] {
        assert!(root
            .join(".server/pod-owners")
            .join(account)
            .join(kind)
            .is_file());
    }
}

#[actix_web::test]
async fn a_key_account_loses_both_its_named_and_its_admin_pod() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let pk = xonly(OWNER_SK);
    // A 64-hex named pod needs that key's signature; the admin pod is the
    // forum's route. Both belong to the key.
    assert_eq!(create_named(root, &pk, Some(OWNER_SK)).await, 201);
    assert_eq!(admin_provision(root, &pk).await, 200);
    assert_eq!(
        recorded_pods(root, &pk).unwrap(),
        vec![PodKind::Named, PodKind::AdminProvisioned]
    );

    let outcome = run_account_delete(&args(root, &pk), &mut Yes)
        .await
        .unwrap();
    assert_eq!(
        outcome.removed,
        vec![root.join(&pk), root.join("pods").join(&pk)]
    );
    assert!(outcome.already_gone.is_empty());
    assert!(!root.join(&pk).exists());
    assert!(!root.join("pods").join(&pk).exists());
    assert!(!root.join(format!("{pk}.acl")).exists());
    assert!(
        root.join("pods").is_dir(),
        "the pods/ container itself stays"
    );
    assert!(
        recorded_pods(root, &pk).unwrap().is_empty(),
        "record removed last"
    );

    // The tombstone now holds against both creation routes.
    assert_eq!(admin_provision(root, &pk).await, 409);
    assert_eq!(create_named(root, &pk, Some(OWNER_SK)).await, 409);
    assert!(!root.join("pods").join(&pk).exists(), "nothing re-created");
}

#[actix_web::test]
async fn a_recorded_pod_whose_directory_is_missing_is_still_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let pk = xonly(OWNER_SK);
    assert_eq!(admin_provision(root, &pk).await, 200);
    // The directory is gone (removed by hand); its sidecar ACL and the
    // record remain.
    std::fs::remove_dir_all(root.join("pods").join(&pk)).unwrap();

    let outcome = run_account_delete(&args(root, &pk), &mut Yes)
        .await
        .unwrap();
    assert!(outcome.removed.is_empty());
    assert_eq!(outcome.already_gone, vec![root.join("pods").join(&pk)]);
    assert!(!root.join("pods").join(format!("{pk}.acl")).exists());
    assert!(recorded_pods(root, &pk).unwrap().is_empty());
    assert!(pod_name_is_tombstoned(root, &pk));
}

#[actix_web::test]
async fn a_partial_earlier_delete_is_finished_by_a_repeat() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let pk = xonly(OWNER_SK);
    assert_eq!(create_named(root, &pk, Some(OWNER_SK)).await, 201);
    assert_eq!(admin_provision(root, &pk).await, 200);

    // An earlier delete wrote the tombstone and removed the named pod, then
    // stopped: the admin pod, both sidecar sets' remains and the record are
    // still there.
    std::fs::create_dir_all(root.join(".server/deleted-pods")).unwrap();
    std::fs::write(root.join(".server/deleted-pods").join(&pk), "deleted\n").unwrap();
    std::fs::remove_dir_all(root.join(&pk)).unwrap();

    let outcome = run_account_delete(&args(root, &pk), &mut Yes)
        .await
        .unwrap();
    assert_eq!(outcome.removed, vec![root.join("pods").join(&pk)]);
    assert_eq!(outcome.already_gone, vec![root.join(&pk)]);
    assert!(!root.join(format!("{pk}.acl")).exists());
    assert!(!root.join("pods").join(format!("{pk}.acl")).exists());
    assert!(recorded_pods(root, &pk).unwrap().is_empty());

    // A pod deleted by the code before the record existed: tombstone written,
    // directory removed, then it stopped before the sidecars. A repeat clears
    // them instead of answering "no such pod".
    std::fs::create_dir_all(root.join("old")).unwrap();
    std::fs::write(root.join("old.acl"), "acl").unwrap();
    std::fs::write(root.join("old.meta"), "{}").unwrap();
    std::fs::write(root.join(".server/deleted-pods/old"), "deleted\n").unwrap();
    std::fs::remove_dir_all(root.join("old")).unwrap();
    let outcome = run_account_delete(&args(root, "old"), &mut Yes)
        .await
        .unwrap();
    assert_eq!(outcome, AccountDeleteOutcome::default());
    assert!(!root.join("old.acl").exists());
    assert!(!root.join("old.meta").exists());

    // Repeating a finished delete is a quiet success, not an error.
    run_account_delete(&args(root, &pk), &mut Yes)
        .await
        .unwrap();
}

#[actix_web::test]
async fn an_admin_pod_made_before_the_record_is_recognised_by_its_owner_acl() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let pk = xonly(OWNER_SK);
    // What `/_admin/provision` wrote before this change: directory and owner
    // ACLs, no record.
    let dir = root.join("pods").join(&pk);
    std::fs::create_dir_all(&dir).unwrap();
    let acl = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n<#owner> a acl:Authorization ;\n    \
         acl:agent <did:nostr:{pk}> ;\n    acl:accessTo </pods/{pk}/> ;\n    \
         acl:mode acl:Read, acl:Write, acl:Control .\n"
    );
    std::fs::write(root.join("pods").join(format!("{pk}.acl")), &acl).unwrap();
    std::fs::write(dir.join(".acl"), &acl).unwrap();
    assert!(recorded_pods(root, &pk).unwrap().is_empty());

    let outcome = run_account_delete(&args(root, &pk), &mut Yes)
        .await
        .unwrap();
    assert_eq!(outcome.removed, vec![dir.clone()]);
    assert!(!root.join("pods").join(format!("{pk}.acl")).exists());

    // A `pods/<key>/` directory with no owner ACL for that key is not a pod
    // this server made, and is left alone.
    let other = xonly(OTHER_SK);
    std::fs::create_dir_all(root.join("pods").join(&other)).unwrap();
    std::fs::write(
        root.join("pods").join(format!("{other}.acl")),
        format!("acl:agent <did:nostr:{pk}> ."),
    )
    .unwrap();
    let err = run_account_delete(&args(root, &other), &mut Yes)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("not a pod created by this server"), "{err}");
    assert!(root.join("pods").join(&other).is_dir());
}

#[actix_web::test]
async fn a_damaged_or_symlinked_record_target_deletes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    assert_eq!(create_named(root, "alice", None).await, 201);
    std::fs::write(root.join(".server/pod-owners/alice/named"), "../bob\n").unwrap();
    let err = run_account_delete(&args(root, "alice"), &mut Yes)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("damaged pod-owner record"), "{err}");
    assert!(root.join("alice/profile/card.jsonld").is_file());
    assert!(!pod_name_is_tombstoned(root, "alice"), "nothing written");

    #[cfg(unix)]
    {
        std::fs::write(root.join(".server/pod-owners/alice/named"), "alice\n").unwrap();
        std::fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::fs::rename(root.join("alice"), root.join("moved")).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("alice")).unwrap();
        let err = run_account_delete(&args(root, "alice"), &mut Yes)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a pod directory"), "{err}");
        assert!(
            root.join("elsewhere").is_dir(),
            "a symlink is never followed"
        );
    }
}

/// A symlink between the storage root and a pod (here `<root>/pods` itself)
/// is refused: `account delete` deletes nothing, outside the root or in it.
#[cfg(unix)]
#[actix_web::test]
async fn a_symlinked_pods_directory_is_refused_and_nothing_outside_the_root_is_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    let pk = xonly(OWNER_SK);
    assert_eq!(admin_provision(&root, &pk).await, 200);
    // Move the provisioned tree out of the root and leave a link in its place.
    std::fs::rename(root.join("pods"), &outside).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("pods")).unwrap();
    assert!(outside.join(&pk).is_dir());
    let sibling_acl = outside.join(format!("{pk}.acl"));
    let had_acl = sibling_acl.is_file();

    let err = run_account_delete(&args(&root, &pk), &mut Yes)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("symbolic link"), "{err}");
    assert!(
        outside.join(&pk).is_dir(),
        "the pod outside the root was deleted through the link"
    );
    assert_eq!(
        sibling_acl.is_file(),
        had_acl,
        "a sidecar outside the root was removed"
    );
    assert!(!pod_name_is_tombstoned(&root, &pk), "nothing written");
}

/// A symlinked `.server` (where the owner record and tombstones live) is
/// refused before anything is read through it or written into it.
#[cfg(unix)]
#[actix_web::test]
async fn a_symlinked_server_directory_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let outside = tmp.path().join("outside-server");
    std::fs::create_dir_all(&root).unwrap();
    assert_eq!(create_named(&root, "alice", None).await, 201);
    std::fs::rename(root.join(".server"), &outside).unwrap();
    std::os::unix::fs::symlink(&outside, root.join(".server")).unwrap();

    let err = run_account_delete(&args(&root, "alice"), &mut Yes)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("symbolic link"), "{err}");
    assert!(root.join("alice/profile/card.jsonld").is_file());
    assert!(outside.join("pod-owners/alice").is_dir(), "record kept");
    assert!(
        !outside.join("deleted-pods").exists(),
        "no tombstone written through the link"
    );
}
