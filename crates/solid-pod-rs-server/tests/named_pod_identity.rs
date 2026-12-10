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

/// NIP-98 header for `POST path` with `body`, signed by `sk_hex`; each call is
/// a distinct event so the process-wide replay guard never trips.
fn nip98_post(sk_hex: &str, path: &str, body: &[u8]) -> String {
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
    let token = nip98::mint_with_payload(&url, "POST", Some(body), sk_hex, now).expect("mint");
    format!("Nostr {token}")
}

fn open_state(storage: Arc<dyn Storage>) -> AppState {
    let mut state = AppState::new(storage);
    state.nodeinfo.open_registrations = true;
    state
}

fn body_for(uri: &str, name: &str) -> String {
    let field = if uri == "/.pods" { "name" } else { "username" };
    serde_json::json!({ field: name }).to_string()
}

/// POST the creation request; returns the status and, on success, the card.
async fn create(
    storage: &Arc<dyn Storage>,
    uri: &str,
    name: &str,
    signer: Option<&str>,
) -> (u16, Option<serde_json::Value>) {
    let app = test::init_service(build_app(open_state(storage.clone()))).await;
    let payload = body_for(uri, name);
    let mut req = test::TestRequest::post()
        .uri(uri)
        .insert_header(("content-type", "application/json"))
        .set_payload(payload.clone());
    if let Some(sk) = signer {
        req = req.insert_header(("authorization", nip98_post(sk, uri, payload.as_bytes())));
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
async fn an_anonymously_begun_creation_is_resumed_anonymously() {
    for uri in BOTH {
        let (storage, _tmp) = crashed_fs("carol").await;
        // A signed retry is not the party that began it: 409, nothing written.
        assert_eq!(
            create(&storage, uri, "carol", Some(SK_A)).await.0,
            409,
            "{uri}"
        );
        assert!(!storage.exists("/carol/profile/card.jsonld").await.unwrap());
        let (status, card) = create(&storage, uri, "carol", None).await;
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
        // Now it is a finished pod: a further attempt conflicts.
        assert_eq!(create(&storage, uri, "carol", None).await.0, 409, "{uri}");
    }
}

/// A creation `SK_A` began and did not finish: its record names that key.
async fn keyed_crash(name: &str) -> (Arc<dyn Storage>, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let fs = FsBackend::new(tmp.path()).await.unwrap();
    let record = format!("{LAYOUT_RECORD_JSONLD_PROVISIONING}{}\n", xonly(SK_A));
    fs.put(
        &format!("/{name}/.webid-layout"),
        Bytes::from(record.into_bytes()),
        "text/plain",
    )
    .await
    .unwrap();
    (Arc::new(fs), tmp)
}

#[actix_web::test]
async fn only_the_party_that_began_a_keyed_creation_can_resume_it() {
    let key = xonly(SK_A);
    for uri in BOTH {
        let (storage, _tmp) = keyed_crash("dana").await;
        // A stranger, and an anonymous caller, are refused and write nothing.
        assert_eq!(
            create(&storage, uri, "dana", Some(SK_B)).await.0,
            409,
            "{uri}"
        );
        assert_eq!(create(&storage, uri, "dana", None).await.0, 409, "{uri}");
        for path in [
            "/dana/profile/card.jsonld",
            "/dana.acl",
            "/dana/settings/prefs.jsonld",
        ] {
            assert!(
                !storage.exists(path).await.unwrap(),
                "{uri}: {path} written"
            );
        }
        // The creator's retry completes it, with the key in the card.
        let (status, card) = create(&storage, uri, "dana", Some(SK_A)).await;
        assert_eq!(status, 201, "{uri}");
        let card = card.unwrap();
        assert_eq!(
            card["owl:sameAs"]["@id"],
            format!("did:nostr:{key}"),
            "{uri}"
        );
        let (record, _) = storage.get("/dana/.webid-layout").await.unwrap();
        assert_eq!(&record[..], LAYOUT_RECORD_JSONLD.as_bytes());
    }
}

#[actix_web::test]
async fn a_stranger_cannot_restore_an_acl_the_owner_deleted_on_an_unfinished_pod() {
    let (storage, _tmp) = keyed_crash("erin").await;
    // The creator's first attempt got as far as the ACL tree and the card but
    // failed before the record was marked complete: put those files by hand.
    for (path, body) in [
        ("/erin.acl", "acl"),
        ("/erin/profile.acl", "acl"),
        ("/erin/profile/card.jsonld", "{}"),
    ] {
        storage
            .put(path, Bytes::from(body.as_bytes().to_vec()), "text/plain")
            .await
            .unwrap();
    }
    storage.delete("/erin/profile.acl").await.unwrap();
    for uri in BOTH {
        assert_eq!(
            create(&storage, uri, "erin", Some(SK_B)).await.0,
            409,
            "{uri}"
        );
        assert_eq!(create(&storage, uri, "erin", None).await.0, 409, "{uri}");
        assert!(
            !storage.exists("/erin/profile.acl").await.unwrap(),
            "{uri}: a stranger restored the deleted ACL"
        );
    }
}

// ── the proof must verify, and it covers the body ──────────────────────────

/// POST `body` with an explicit `Authorization` value.
async fn post_raw(
    storage: &Arc<dyn Storage>,
    uri: &str,
    body: &str,
    authorization: Option<String>,
) -> u16 {
    let app = test::init_service(build_app(open_state(storage.clone()))).await;
    let mut req = test::TestRequest::post()
        .uri(uri)
        .insert_header(("content-type", "application/json"))
        .set_payload(body.to_string());
    if let Some(value) = authorization {
        req = req.insert_header(("authorization", value));
    }
    test::call_service(&app, req.to_request())
        .await
        .status()
        .as_u16()
}

#[actix_web::test]
async fn a_signature_for_one_pod_name_cannot_create_another() {
    for uri in BOTH {
        let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
        let signed_for = body_for(uri, "first");
        let token = nip98_post(SK_A, uri, signed_for.as_bytes());
        let other = body_for(uri, "second");
        assert_eq!(
            post_raw(&storage, uri, &other, Some(token)).await,
            401,
            "{uri}"
        );
        assert!(
            !storage.exists("/second/.webid-layout").await.unwrap(),
            "{uri}"
        );
        assert!(
            !storage.exists("/first/.webid-layout").await.unwrap(),
            "{uri}"
        );
    }
}

#[actix_web::test]
async fn an_authorization_header_that_does_not_verify_is_401_and_creates_nothing() {
    for uri in BOTH {
        let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
        let body = body_for(uri, "frank");

        // Garbage.
        let garbage = "Nostr not-a-token".to_string();
        assert_eq!(
            post_raw(&storage, uri, &body, Some(garbage)).await,
            401,
            "{uri}"
        );
        // A well-formed token for another URL.
        let other_uri = if uri == "/.pods" {
            "/api/accounts/new"
        } else {
            "/.pods"
        };
        let wrong_url = nip98_post(SK_A, other_uri, body.as_bytes());
        assert_eq!(
            post_raw(&storage, uri, &body, Some(wrong_url)).await,
            401,
            "{uri}"
        );
        // No scheme the server accepts.
        assert_eq!(
            post_raw(&storage, uri, &body, Some("Basic Zm9vOmJhcg==".into())).await,
            401,
            "{uri}"
        );
        assert!(
            !storage.exists("/frank/.webid-layout").await.unwrap(),
            "{uri}: created anyway"
        );

        // A good token works once; presenting it again is a replay: 401.
        let token = nip98_post(SK_A, uri, body.as_bytes());
        assert_eq!(
            post_raw(&storage, uri, &body, Some(token.clone())).await,
            201,
            "{uri}"
        );
        assert_eq!(
            post_raw(&storage, uri, &body, Some(token)).await,
            401,
            "{uri}: replay"
        );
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
