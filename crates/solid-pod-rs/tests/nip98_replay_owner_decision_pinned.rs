//! Characterisation of an OWNER DECISION in the estate audit register:
//! SP-NIP98-REPLAY-FILL (options in ADR-2002, note "2026-12-21 options note
//! (estate audit wave 2, w11-solid-pod)").
//!
//! The server and the forge both run `nip98::verify_at` and then record the
//! event id in a `Nip98ReplayCache`; this drives exactly that sequence. The
//! test asserts what happens TODAY; it does not say that is right. Its name
//! ends `_pinned_pending_owner_decision` and its doc comment names the
//! assertion that flips under each option.

#![cfg(all(feature = "nip98-replay", feature = "nip98-schnorr"))]

use std::time::Duration;

use solid_pod_rs::auth::nip98;
use solid_pod_rs::auth::replay::{
    sizing_floor, Nip98ReplayCache, ReplayError, ReplayStore, DEFAULT_MAX_SIZE, DEFAULT_TTL_SECS,
};

const URL: &str = "https://pod.example/private/doc";

/// A distinct signing key per index (any key may sign a NIP-98 event).
fn key(i: u32) -> String {
    let mut k = [0x11u8; 32];
    k[28..].copy_from_slice(&i.to_be_bytes());
    hex::encode(k)
}

/// Verify `header` as the server does and, only if it verified, record it.
async fn login(store: &Nip98ReplayCache, header: &str, now: u64) -> Result<String, ReplayError> {
    let v = nip98::verify_at(header, URL, "GET", None, now).expect("a valid, signed event");
    store.check_and_record(&v.event_id).await.map(|()| v.pubkey)
}

/// SP-NIP98-REPLAY-FILL. Events that pass every check (signed, kind 27235,
/// this server's URL and method, inside the window), each from a fresh key,
/// fill the replay store; then a legitimate user's equally valid login is
/// refused until entries expire. The default store (10,000 ids for 122 s)
/// fills at about 82 such events a second; this test uses a store of 16 so it
/// runs quickly.
///
/// Option 1 (a per-address insertion limit using the trusted-proxy rule):
/// events from one address stop entering the store past the limit, so the
/// legitimate login (another address) succeeds; the last assertion flips.
/// Option 2 (a bounded store with a stated eviction): the legitimate login
/// succeeds by evicting an entry, and the test must then show which id became
/// replayable (ADR-2006 forbids evicting unexpired ids today). Option 3 (a
/// shorter window): the fill rate needed rises in proportion; the refusal
/// below still happens at that higher rate, so this test stays and the
/// arithmetic assertion changes.
#[tokio::test]
async fn today_valid_signed_events_from_fresh_keys_fill_the_replay_store_and_lock_out_logins_pinned_pending_owner_decision(
) {
    let now = 1_800_000_000u64;
    let store = Nip98ReplayCache::with_config(Duration::from_secs(DEFAULT_TTL_SECS), 16);
    for i in 0..16 {
        let token = nip98::mint(URL, "GET", &key(i), now).unwrap();
        let header = nip98::authorization_header(&token);
        login(&store, &header, now)
            .await
            .expect("each filler is accepted");
    }
    assert_eq!(store.len().await, 16);

    // The legitimate user: a valid, signed, fresh event of their own.
    let legit = nip98::authorization_header(&nip98::mint(URL, "GET", &key(9_999), now).unwrap());
    let refused = login(&store, &legit, now).await.unwrap_err();
    assert!(matches!(
        refused,
        ReplayError::CapacityExhausted { capacity: 16, .. }
    ));
    assert_eq!(store.capacity_refusals().await, 1);

    // The default sizing: 10,000 ids for 122 s, so about 82 events a second
    // keep it full.
    assert_eq!(DEFAULT_TTL_SECS, 122);
    assert_eq!(DEFAULT_MAX_SIZE, 10_000);
    let ttl = Duration::from_secs(DEFAULT_TTL_SECS);
    assert!(sizing_floor(81, ttl) < DEFAULT_MAX_SIZE);
    assert!(sizing_floor(82, ttl) > DEFAULT_MAX_SIZE);
}
