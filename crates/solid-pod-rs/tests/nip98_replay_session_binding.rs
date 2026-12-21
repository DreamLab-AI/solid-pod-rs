//! Second independent review (2026-12-21), finding 1(c): a git `*` session token first used
//! by a loopback or private peer with no forwarded address
//! (`ClientOrigin::UnforwardedPeer`) was bound to "no address", so any other
//! internal host could reuse a captured token up to 31 times inside its
//! window (the reviewer admitted reuse from `UnforwardedPeer(10.9.9.9)` and
//! from `::1` after a first use from `10.0.0.1`). Now such a token is bound to
//! the exact socket peer address; and a first use with no address at all
//! never matches a later use from an address, nor the reverse.

#![cfg(feature = "nip98-replay")]

use solid_pod_rs::auth::nip98::Nip98Verified;
use solid_pod_rs::auth::replay_guard::{ClientOrigin, Nip98ReplayGuard, ReplayError};

const T0: u64 = 1_800_000_000;

fn session(id: &str) -> Nip98Verified {
    Nip98Verified {
        pubkey: "ab".repeat(32),
        url: "https://pod.example/alice/repo".into(),
        method: "*".into(),
        payload_hash: None,
        created_at: T0,
        event_id: id.into(),
    }
}

fn peer(s: &str) -> ClientOrigin {
    ClientOrigin::UnforwardedPeer(s.parse().unwrap())
}

#[test]
fn an_internal_hosts_git_token_cannot_be_reused_by_another_internal_host() {
    let guard = Nip98ReplayGuard::default();
    let token = session("internal");
    guard
        .admit_session_origin(&token, peer("10.0.0.1"), T0)
        .unwrap();
    for other in ["10.9.9.9", "::1", "10.0.0.2"] {
        assert!(
            matches!(
                guard.admit_session_origin(&token, peer(other), T0 + 1),
                Err(ReplayError::Replayed { .. })
            ),
            "reuse from {other} must be a replay"
        );
    }
    // The same peer may continue the git operation.
    guard
        .admit_session_origin(&token, peer("10.0.0.1"), T0 + 1)
        .unwrap();

    // No address at all never matches an address, and the reverse.
    let unaddressed = session("unaddressed");
    guard
        .admit_session_origin(&unaddressed, ClientOrigin::Unknown, T0)
        .unwrap();
    for later in [
        peer("10.0.0.1"),
        ClientOrigin::Address("10.0.0.1".parse().unwrap()),
    ] {
        assert!(
            guard
                .admit_session_origin(&unaddressed, later, T0 + 1)
                .is_err(),
            "{later:?} after a first use with no address"
        );
    }
    let addressed = session("addressed");
    guard
        .admit_session_origin(&addressed, peer("10.0.0.1"), T0)
        .unwrap();
    assert!(guard
        .admit_session_origin(&addressed, ClientOrigin::Unknown, T0 + 1)
        .is_err());
}
