//! The WebID layout of a pod created through `POST /.pods`, over HTTP.
//!
//! A new pod gets a plain JSON-LD card at `profile/card.jsonld`, its layout is
//! recorded in `/<name>/.webid-layout`, and **no HTTP request can write that
//! record**, not even the pod owner with full control: it is the one thing
//! that stops a later PUT of `card.jsonld` on a legacy pod (or a DELETE on a
//! new one) from moving a WebID.

#![cfg(feature = "dev-bearer")]

use std::sync::Arc;

use actix_web::test;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use solid_pod_rs::storage::{memory::MemoryBackend, Storage};
use solid_pod_rs::webid::{profile_layout, Layout};
use solid_pod_rs_server::{build_app, AppState};

const SECRET: &str = "01234567890123456789012345678901";

fn bearer(web_id: &str) -> String {
    std::env::set_var("TOKEN_SECRET", SECRET);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let data = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "webId": web_id,
            "iat": now - 10,
            "exp": now + 3600,
            "aud": solid_pod_rs_server::DEV_BEARER_AUDIENCE,
        })
        .to_string(),
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(data.as_bytes());
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("Bearer {data}.{sig}")
}

macro_rules! create_alice {
    ($storage:expr) => {{
        let mut state = AppState::new($storage.clone());
        state.nodeinfo.open_registrations = true;
        let app = test::init_service(build_app(state)).await;
        let req = test::TestRequest::post()
            .uri("/.pods")
            .insert_header(("content-type", "application/json"))
            .set_payload(r#"{"name":"alice"}"#)
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 201, "pod creation");
        let body: serde_json::Value = test::read_body_json(resp).await;
        (app, body["webId"].as_str().expect("webId").to_string())
    }};
}

#[actix_web::test]
async fn a_new_named_pod_is_a_jsonld_pod_with_a_public_card() {
    let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
    let (app, webid) = create_alice!(storage);
    assert!(
        webid.ends_with("/alice/profile/card.jsonld#me"),
        "WebID {webid}"
    );
    assert_eq!(
        profile_layout(&*storage, "/alice").await.unwrap(),
        Layout::JsonLd
    );

    // The card is publicly readable, served as the stored JSON-LD.
    let req = test::TestRequest::get()
        .uri("/alice/profile/card.jsonld")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(ct.starts_with("application/ld+json"), "content type {ct}");
    let card: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(card["@id"], webid);
    // An anonymous creation proves no key, so the card names none.
    assert!(card.get("owl:sameAs").is_none());
    assert!(card.get("verificationMethod").is_none());

    // Every document the card links to exists in the pod.
    for key in ["preferencesFile", "publicTypeIndex", "privateTypeIndex"] {
        let url = card[key].as_str().unwrap();
        let path = &url[url.find("/alice/").unwrap()..];
        assert!(storage.exists(path).await.unwrap(), "{key}: {path} missing");
    }
    // The public type index is readable without credentials; prefs are not.
    let req = test::TestRequest::get()
        .uri("/alice/settings/publicTypeIndex.jsonld")
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 200);
    let req = test::TestRequest::get()
        .uri("/alice/settings/prefs.jsonld")
        .to_request();
    let code = test::call_service(&app, req).await.status().as_u16();
    assert!(
        code == 401 || code == 403,
        "anonymous prefs read gave {code}"
    );
}

#[actix_web::test]
async fn no_http_request_can_write_the_layout_record_not_even_the_owner() {
    let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
    let (app, owner) = create_alice!(storage);
    let before = storage.get("/alice/.webid-layout").await.unwrap().0;
    let auth = bearer(&owner);

    for record in [
        "/alice/.webid-layout",
        "/.webid-layout",
        "/alice/.WebID-Layout",
    ] {
        let attempts: Vec<(&str, test::TestRequest)> = vec![
            (
                "PUT",
                test::TestRequest::put()
                    .insert_header(("content-type", "text/plain"))
                    .set_payload("legacy\n"),
            ),
            ("DELETE", test::TestRequest::delete()),
            (
                "PATCH",
                test::TestRequest::patch()
                    .insert_header(("content-type", "text/n3"))
                    .set_payload("x"),
            ),
            ("GET", test::TestRequest::get()),
        ];
        for (method, req) in attempts {
            let req = req
                .uri(record)
                .insert_header(("Authorization", auth.clone()))
                .to_request();
            let code = test::call_service(&app, req).await.status().as_u16();
            assert_eq!(code, 403, "{method} {record} gave {code}");
        }
    }

    // POST with a Slug that names the record.
    let req = test::TestRequest::post()
        .uri("/alice/")
        .insert_header(("Authorization", auth.clone()))
        .insert_header(("Slug", ".webid-layout"))
        .insert_header(("content-type", "text/plain"))
        .set_payload("legacy\n")
        .to_request();
    let code = test::call_service(&app, req).await.status().as_u16();
    assert!(code == 400 || code == 403, "POST Slug gave {code}");

    // COPY: the record as destination, and as source.
    let req = test::TestRequest::default()
        .method(actix_web::http::Method::from_bytes(b"COPY").unwrap())
        .uri("/alice/.webid-layout")
        .insert_header(("Authorization", auth.clone()))
        .insert_header(("Source", "/alice/profile/card.jsonld"))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 403);
    let req = test::TestRequest::default()
        .method(actix_web::http::Method::from_bytes(b"COPY").unwrap())
        .uri("/alice/public/leak")
        .insert_header(("Authorization", auth.clone()))
        .insert_header(("Source", "/alice/.webid-layout"))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 403);

    // The record is untouched and the layout unchanged.
    assert_eq!(storage.get("/alice/.webid-layout").await.unwrap().0, before);
    assert_eq!(
        profile_layout(&*storage, "/alice").await.unwrap(),
        Layout::JsonLd
    );
}

#[actix_web::test]
async fn the_record_is_not_listed_in_the_pod_container() {
    let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
    let (app, owner) = create_alice!(storage);
    let req = test::TestRequest::get()
        .uri("/alice/")
        .insert_header(("Authorization", bearer(&owner)))
        .insert_header(("Accept", "application/ld+json"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    assert!(
        !body.contains("webid-layout"),
        "listing leaks the record: {body}"
    );
    assert!(body.contains("profile"), "listing is real: {body}");
}

#[actix_web::test]
async fn writing_or_deleting_card_files_never_moves_the_webid() {
    let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
    let (app, owner) = create_alice!(storage);
    let auth = bearer(&owner);

    // The owner replaces, then deletes, the card; and writes a legacy-path card.
    let put = |uri: &'static str| {
        test::TestRequest::put()
            .uri(uri)
            .insert_header(("Authorization", auth.clone()))
            .insert_header(("content-type", "text/html"))
            .set_payload("<html></html>")
            .to_request()
    };
    assert!(test::call_service(&app, put("/alice/profile/card"))
        .await
        .status()
        .is_success());
    let del = test::TestRequest::delete()
        .uri("/alice/profile/card.jsonld")
        .insert_header(("Authorization", auth.clone()))
        .to_request();
    assert!(test::call_service(&app, del).await.status().is_success());
    assert_eq!(
        profile_layout(&*storage, "/alice").await.unwrap(),
        Layout::JsonLd
    );
}

#[actix_web::test]
async fn a_pod_without_a_record_stays_legacy_whatever_files_it_holds() {
    let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
    storage
        .put(
            "/bob/profile/card",
            bytes::Bytes::from_static(b"<html/>"),
            "text/html",
        )
        .await
        .unwrap();
    storage
        .put(
            "/bob/profile/card.jsonld",
            bytes::Bytes::from_static(b"{}"),
            "application/ld+json",
        )
        .await
        .unwrap();
    assert_eq!(
        profile_layout(&*storage, "/bob").await.unwrap(),
        Layout::Legacy
    );
}
