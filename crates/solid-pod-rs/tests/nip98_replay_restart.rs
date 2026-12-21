//! Second independent review (2026-12-21), finding 7: state is per process, so after a
//! restart a captured event could be presented once more until
//! `created_at + 60` (up to 120 s for an event dated 60 s ahead), and each
//! restart inside the window gave one more use. Now, for one window after a
//! guard starts, an event dated more than a second before its start is
//! refused with a retryable `RateLimited { scope: Restart, retry_after }`
//! (the server answers `429` with `Retry-After` and scope `restart`): a
//! client signs a new event and is admitted. Replicas still each allow one
//! use.

#![cfg(feature = "nip98-replay")]

use std::time::{SystemTime, UNIX_EPOCH};

use solid_pod_rs::auth::nip98::Nip98Verified;
use solid_pod_rs::auth::replay_guard::{ClientOrigin, Nip98ReplayGuard, ReplayError};

fn event(id: &str, created_at: u64) -> Nip98Verified {
    Nip98Verified {
        pubkey: format!("{id:0>64}"),
        url: "https://pod.example/private".into(),
        method: "GET".into(),
        payload_hash: None,
        created_at,
        event_id: format!("{id:0>64}"),
    }
}

#[test]
fn a_restart_grants_no_extra_use_of_a_captured_event() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let client = ClientOrigin::Address("192.0.2.10".parse().unwrap());
    // Captured 30 s before this "process" (the guard) started; it still
    // verifies for another 30 s.
    let captured = event("captured", now - 30);
    let restarted = Nip98ReplayGuard::default();
    match restarted.admit_origin(&captured, client, now) {
        Err(ReplayError::RateLimited { scope, retry_after }) => {
            assert_eq!(scope.as_str(), "restart");
            assert!(retry_after.as_secs() >= 1);
        }
        other => panic!("expected a retryable restart refusal, got {other:?}"),
    }
    // A newly signed event is admitted at once.
    restarted
        .admit_origin(&event("fresh", now), client, now)
        .unwrap();
}
