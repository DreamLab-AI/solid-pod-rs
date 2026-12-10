//! NIP-98 verifier: `pubkey`, `id` and `sig` must be lower-case hex.
//!
//! NIP-01 fixes the spelling of all three fields as lower-case hex. A
//! verifier that merely hex-decodes lets one key holder present several
//! spellings of the same key, each of which hashes to a different event id
//! and carries a valid signature, so each becomes a distinct agent string
//! (`did:nostr:<spelling>`) downstream.
//!
//! Run with:
//! ```bash
//! cargo test -p solid-pod-rs --features nip98-schnorr --test nip98_key_case
//! ```

#![cfg(feature = "nip98-schnorr")]

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use solid_pod_rs::auth::nip98::{authorization_header, compute_event_id, verify_at, Nip98Event};
use solid_pod_rs::PodError;

const URL: &str = "https://pod.example/r";
const NOW: u64 = 1_700_000_000;

fn signing_key() -> k256::schnorr::SigningKey {
    k256::schnorr::SigningKey::from_slice(&[0x42u8; 32])
        .expect("deterministic seed produces a valid Schnorr signing key")
}

/// Build a signed event whose `pubkey` field is written as `pubkey_spelling`.
/// The id is computed over that spelling and the signature covers that id,
/// so the event is internally consistent whatever the spelling.
fn signed_event(pubkey_spelling: &str) -> Nip98Event {
    let sk = signing_key();
    let mut event = Nip98Event {
        id: String::new(),
        pubkey: pubkey_spelling.to_string(),
        created_at: NOW,
        kind: 27235,
        tags: vec![
            vec!["u".to_string(), URL.to_string()],
            vec!["method".to_string(), "GET".to_string()],
        ],
        content: String::new(),
        sig: String::new(),
    };
    event.id = compute_event_id(&event);
    let id_bytes = hex::decode(&event.id).expect("id is valid hex");
    let signature: k256::schnorr::Signature = sk.sign_raw(&id_bytes, &[0u8; 32]).expect("sign_raw");
    event.sig = hex::encode(signature.to_bytes());
    event
}

fn lower_pubkey() -> String {
    hex::encode(signing_key().verifying_key().to_bytes())
}

fn header(event: &Nip98Event) -> String {
    let json = serde_json::to_string(event).expect("event serialises");
    authorization_header(&BASE64.encode(json.as_bytes()))
}

#[test]
fn lower_case_event_still_verifies() {
    let event = signed_event(&lower_pubkey());
    let verified = verify_at(&header(&event), URL, "GET", None, NOW).expect("valid event");
    assert_eq!(verified.pubkey, lower_pubkey());
}

#[test]
fn upper_case_pubkey_is_refused() {
    let upper = lower_pubkey().to_uppercase();
    assert_ne!(upper, lower_pubkey(), "fixture key must contain a-f digits");
    // Id and signature are computed over the upper-case spelling, so only
    // the spelling check can reject this event.
    let event = signed_event(&upper);
    let err = verify_at(&header(&event), URL, "GET", None, NOW).unwrap_err();
    assert!(matches!(err, PodError::Nip98(_)), "got {err:?}");
    assert!(format!("{err}").contains("pubkey"), "got {err}");
}

#[test]
fn mixed_case_pubkey_is_refused() {
    let lower = lower_pubkey();
    let (head, tail) = lower.split_at(32);
    let event = signed_event(&format!("{}{}", head.to_uppercase(), tail));
    let err = verify_at(&header(&event), URL, "GET", None, NOW).unwrap_err();
    assert!(matches!(err, PodError::Nip98(_)), "got {err:?}");
}

#[test]
fn upper_case_id_is_refused() {
    let mut event = signed_event(&lower_pubkey());
    event.id = event.id.to_uppercase();
    let err = verify_at(&header(&event), URL, "GET", None, NOW).unwrap_err();
    assert!(matches!(err, PodError::Nip98(_)), "got {err:?}");
    assert!(format!("{err}").contains("id"), "got {err}");
}

#[test]
fn upper_case_sig_is_refused() {
    let mut event = signed_event(&lower_pubkey());
    event.sig = event.sig.to_uppercase();
    let err = verify_at(&header(&event), URL, "GET", None, NOW).unwrap_err();
    assert!(matches!(err, PodError::Nip98(_)), "got {err:?}");
    assert!(format!("{err}").contains("sig"), "got {err}");
}

#[test]
fn wrong_length_fields_are_refused() {
    let mut event = signed_event(&lower_pubkey());
    event.sig.push('0');
    assert!(verify_at(&header(&event), URL, "GET", None, NOW).is_err());
}
