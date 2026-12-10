//! A named pod's card claims a `did:nostr` only for a key the creator proved.
//!
//! `POST /.pods` and `POST /api/accounts/new` take a pod *name*. The name is
//! never a key: the DID link (`owl:sameAs`), `nostr:pubkey`-style material and
//! the verification method appear only when the request carries a NIP-98
//! signature by the key being written. A 64-hex name is a key's spelling, so
//! only that key's holder may take it, in lower case. An interrupted creation
//! is completed by a repeat of the request, and `account delete` can remove it.

use std::sync::Arc;

use actix_web::test;
use bytes::Bytes;
use solid_pod_rs::auth::nip98;
use solid_pod_rs::storage::{fs::FsBackend, memory::MemoryBackend, Storage};
use solid_pod_rs::webid::{LAYOUT_RECORD_JSONLD, LAYOUT_RECORD_JSONLD_PROVISIONING};
use solid_pod_rs_server::cli::{run_account_delete, AccountDeleteArgs, Prompt};
use solid_pod_rs_server::{build_app, AppState};

const SK_A: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const SK_B: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn xonly(sk_hex: &str) -> String {
    let sk = hex::decode(sk_hex).unwrap();
    let signing = k256::schnorr::SigningKey::from_slice(&sk).unwrap();
    hex::encode(signing.verifying_key().to_bytes())
}

/// NIP-98 header for `POST path` signed by `sk_hex`; each call is a distinct
/// event so the process-wide replay guard never trips.
fn nip98_post(sk_hex: &str, path: &str) -> String {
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
    let token = nip98::mint_with_payload(&url, "POST", None, sk_hex, now).expect("mint");
    format!("Nostr {token}")
}

fn open_state(storage: Arc<dyn Storage>) -> AppState {
    let mut state = AppState::new(storage);
    state.nodeinfo.open_registrations = true;
    state
}

/// POST the creation request; returns the status and, on success, the card.
async fn create(
    storage: &Arc<dyn Storage>,
    uri: &str,
    name: &str,
    signer: Option<&str>,
) -> (u16, Option<serde_json::Value>) {
    let app = test::init_service(build_app(open_state(storage.clone()))).await;
    let field = if uri == "/.pods" { "name" } else { "username" };
    let mut req = test::TestRequest::post()
        .uri(uri)
        .insert_header(("content-type", "application/json"))
        .set_payload(serde_json::json!({ field: name }).to_string());
    if let Some(sk) = signer {
        req = req.insert_header(("authorization", nip98_post(sk, uri)));
    }
    let status = test::call_service(&app, req.to_request())
        .await
        .status()
        .as_u16();
    if status != 201 {
        return (status, None);
    }
    let (body, _) = storage
        .get(&format!("/{name}/profile/card.jsonld"))
        .await
        .expect("card written");
    (status, Some(serde_json::from_slice(&body).unwrap()))
}

const BOTH: [&str; 2] = ["/.pods", "/api/accounts/new"];

#[actix_web::test]
async fn an_anonymous_or_differently_keyed_hex_named_pod_is_refused() {
    let key = xonly(SK_A);
    for uri in BOTH {
        let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
        // No proof at all.
        assert_eq!(create(&storage, uri, &key, None).await.0, 403, "{uri}");
        // Somebody else's proof.
        assert_eq!(
            create(&storage, uri, &key, Some(SK_B)).await.0,
            403,
            "{uri}"
        );
        // Upper-case spelling of a key, even signed by that key.
        let upper = key.to_uppercase();
        assert_eq!(
            create(&storage, uri, &upper, Some(SK_A)).await.0,
            403,
            "{uri}"
        );
        assert_eq!(create(&storage, uri, &upper, None).await.0, 403, "{uri}");
        assert!(!storage.exists(&format!("/{key}/")).await.unwrap(), "{uri}");
        assert!(
            !storage.exists(&format!("/{upper}/")).await.unwrap(),
            "{uri}"
        );
    }
}

#[actix_web::test]
async fn the_holder_of_a_key_can_take_the_pod_named_for_it() {
    let key = xonly(SK_A);
    for uri in BOTH {
        let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
        let (status, card) = create(&storage, uri, &key, Some(SK_A)).await;
        assert_eq!(status, 201, "{uri}");
        let card = card.unwrap();
        assert_eq!(card["owl:sameAs"]["@id"], format!("did:nostr:{key}"));
        assert_eq!(
            card["verificationMethod"][0]["publicKeyMultibase"],
            format!("feb{key}")
        );
    }
}

#[actix_web::test]
async fn a_name_that_is_not_a_key_gets_a_card_with_no_identity_claim() {
    for uri in BOTH {
        let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
        let (status, card) = create(&storage, uri, "alice", None).await;
        assert_eq!(status, 201, "{uri}");
        let card = card.unwrap();
        for member in [
            "owl:sameAs",
            "verificationMethod",
            "authentication",
            "assertionMethod",
        ] {
            assert!(card.get(member).is_none(), "{uri}: {member} present");
        }
        let text = card.to_string();
        assert!(!text.contains("did:nostr"), "{uri}: {text}");
        assert!(!text.contains("feb"), "{uri}: {text}");
    }
}

#[actix_web::test]
async fn a_signed_creation_of_an_ordinary_name_binds_the_signing_key_only() {
    let key = xonly(SK_B);
    let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
    let (status, card) = create(&storage, "/.pods", "bob", Some(SK_B)).await;
    assert_eq!(status, 201);
    let card = card.unwrap();
    assert_eq!(card["owl:sameAs"]["@id"], format!("did:nostr:{key}"));
    assert!(!card.to_string().contains("did:nostr:bob"));
}

// ── crash recovery ─────────────────────────────────────────────────────────

/// A creation that crashed right after writing its record: only
/// `/<name>/.webid-layout` (interrupted state) exists.
async fn crashed_fs(name: &str) -> (Arc<dyn Storage>, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let fs = FsBackend::new(tmp.path()).await.unwrap();
    fs.put(
        &format!("/{name}/.webid-layout"),
        Bytes::from_static(LAYOUT_RECORD_JSONLD_PROVISIONING.as_bytes()),
        "text/plain",
    )
    .await
    .unwrap();
    (Arc::new(fs), tmp)
}

#[actix_web::test]
async fn a_retry_completes_a_creation_that_crashed_after_the_record() {
    for uri in BOTH {
        let (storage, _tmp) = crashed_fs("carol").await;
        // The retry is signed, but it is not necessarily the caller that began
        // the creation, so the resumed card binds no key.
        let (status, card) = create(&storage, uri, "carol", Some(SK_A)).await;
        assert_eq!(status, 201, "{uri}: the retry must complete the pod");
        let card = card.unwrap();
        assert!(card.get("owl:sameAs").is_none(), "{uri}");
        assert!(card.get("verificationMethod").is_none(), "{uri}");
        let (record, _) = storage.get("/carol/.webid-layout").await.unwrap();
        assert_eq!(
            &record[..],
            LAYOUT_RECORD_JSONLD.as_bytes(),
            "marked complete"
        );
        for path in [
            "/carol/settings/prefs.jsonld",
            "/carol/settings/publicTypeIndex.jsonld",
            "/carol/profile.acl",
            "/carol.acl",
        ] {
            assert!(storage.exists(path).await.unwrap(), "{uri}: {path}");
        }
        // Now it is a finished pod: a third attempt conflicts.
        assert_eq!(create(&storage, uri, "carol", None).await.0, 409, "{uri}");
    }
}

#[actix_web::test]
async fn a_finished_or_pre_record_named_pod_is_never_resumed() {
    let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
    // A pod made before the layout record: content, no record.
    storage
        .put(
            "/olga/profile/card",
            Bytes::from_static(b"<html/>"),
            "text/html",
        )
        .await
        .unwrap();
    for uri in BOTH {
        assert_eq!(create(&storage, uri, "olga", None).await.0, 409, "{uri}");
    }
    assert!(!storage.exists("/olga/.webid-layout").await.unwrap());
}

#[actix_web::test]
async fn a_damaged_record_answers_503_and_is_left_alone() {
    for junk in [&b""[..], b"json-ld\n", b"\xEF\xBB\xBFjsonld\n", b"jsonld\0"] {
        let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
        storage
            .put(
                "/dora/.webid-layout",
                Bytes::copy_from_slice(junk),
                "text/plain",
            )
            .await
            .unwrap();
        for uri in BOTH {
            assert_eq!(
                create(&storage, uri, "dora", None).await.0,
                503,
                "{uri} {junk:?}"
            );
        }
        let (kept, _) = storage.get("/dora/.webid-layout").await.unwrap();
        assert_eq!(&kept[..], junk);
        assert!(!storage.exists("/dora/profile/card").await.unwrap());
    }
}

struct Confirm;
impl Prompt for Confirm {
    fn ask(&mut self, _prompt: &str) -> std::io::Result<Option<String>> {
        Ok(None)
    }
}

#[tokio::test]
async fn account_delete_removes_a_creation_that_crashed_after_the_record() {
    let (_storage, tmp) = crashed_fs("carol").await;
    assert!(tmp.path().join("carol/.webid-layout").is_file());
    let args = AccountDeleteArgs {
        user_id: "carol".into(),
        root: tmp.path().to_path_buf(),
        yes: true,
    };
    run_account_delete(&args, &mut Confirm)
        .await
        .expect("account delete recognises the record");
    assert!(!tmp.path().join("carol").exists());
    // A directory with neither a card nor the record is still refused.
    std::fs::create_dir_all(tmp.path().join("plain")).unwrap();
    let args = AccountDeleteArgs {
        user_id: "plain".into(),
        root: tmp.path().to_path_buf(),
        yes: true,
    };
    assert!(run_account_delete(&args, &mut Confirm).await.is_err());
}
