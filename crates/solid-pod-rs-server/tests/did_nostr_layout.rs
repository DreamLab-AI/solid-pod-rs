//! `/.well-known/did/nostr/<pk>.json` follows the pod's recorded WebID layout:
//! the card is read where the layout says, and `alsoKnownAs` names the matching
//! WebID. A `card.jsonld` that merely exists on an unrecorded pod changes nothing.

#![cfg(feature = "did-nostr")]

use std::sync::Arc;

use actix_web::test;
use bytes::Bytes;
use solid_pod_rs::storage::memory::MemoryBackend;
use solid_pod_rs::storage::Storage;
use solid_pod_rs::webid::{record_layout, Layout};
use solid_pod_rs_server::{build_app, AppState};

const PK: &str = "deadbeefcafebabe000000000000000000000000000000000000000000000001";

fn card() -> Bytes {
    Bytes::from(format!(r##"{{"@id":"#me","nostr:pubkey":"{PK}"}}"##))
}

async fn get(storage: Arc<MemoryBackend>) -> (u16, serde_json::Value) {
    let mut state = AppState::new(storage);
    state.nodeinfo.base_url = "https://pod.example".into();
    let app = test::init_service(build_app(state)).await;
    let req = test::TestRequest::get()
        .uri(&format!("/.well-known/did/nostr/{PK}.json"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body = test::read_body(resp).await;
    (status, serde_json::from_slice(&body).unwrap_or_default())
}

#[actix_web::test]
async fn a_recorded_jsonld_pod_resolves_through_card_jsonld() {
    let st = Arc::new(MemoryBackend::new());
    record_layout(st.as_ref(), "", Layout::JsonLd)
        .await
        .unwrap();
    st.put("/profile/card.jsonld", card(), "application/ld+json")
        .await
        .unwrap();
    let (status, doc) = get(st).await;
    assert_eq!(status, 200);
    assert_eq!(
        doc["alsoKnownAs"][0],
        "https://pod.example/profile/card.jsonld#me"
    );
}

#[actix_web::test]
async fn a_legacy_pod_resolves_through_card_and_keeps_its_webid() {
    let st = Arc::new(MemoryBackend::new());
    let html = format!(
        r##"<html><script type="application/ld+json">{{"@id":"#me","nostr:pubkey":"{PK}"}}</script></html>"##
    );
    st.put("/profile/card", Bytes::from(html), "text/html")
        .await
        .unwrap();
    // A later PUT of card.jsonld (a Solid app, an agent) must not move the WebID.
    st.put("/profile/card.jsonld", card(), "application/ld+json")
        .await
        .unwrap();
    let (status, doc) = get(st).await;
    assert_eq!(status, 200);
    assert_eq!(doc["alsoKnownAs"][0], "https://pod.example/profile/card#me");
}

#[actix_web::test]
async fn an_unrecorded_pod_with_only_a_card_jsonld_claims_no_key() {
    let st = Arc::new(MemoryBackend::new());
    st.put("/profile/card.jsonld", card(), "application/ld+json")
        .await
        .unwrap();
    let (status, _) = get(st).await;
    assert_eq!(status, 404);
}
