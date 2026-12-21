//! Review r15 (2026-12-21), finding 6: the guard purged by the caller's
//! wall-clock `now`. A clock that stepped forward (one request at T0 + 3,600
//! purged everything) and then back (to T0 + 10) let a live id be admitted
//! again while its event still verified; so did `purge_expired` with a later
//! time, and a purge followed by a backward step. Now the guard keeps the
//! latest time it has seen, purges only ids whose window ended before it,
//! and refuses any event whose window ended before it, so an id is never
//! forgotten while its event can still be admitted.

#![cfg(feature = "nip98-replay")]

use solid_pod_rs::auth::nip98::{Nip98Verified, Nip98Window};
use solid_pod_rs::auth::replay_guard::{ClientOrigin, Nip98ReplayGuard};

const T0: u64 = 1_800_000_000;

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

fn client() -> ClientOrigin {
    ClientOrigin::Address("192.0.2.10".parse().unwrap())
}

#[test]
fn r15_f6_a_clock_step_forward_and_back_does_not_make_a_live_id_replayable() {
    let guard = Nip98ReplayGuard::default();
    let victim = event("a", T0);
    guard.admit_origin(&victim, client(), T0).unwrap();
    // One request (any key) while the clock reads an hour ahead.
    let _ = guard.admit_origin(&event("b", T0 + 3_600), client(), T0 + 3_600);
    // The clock steps back; the victim's event verifies again...
    assert!(Nip98Window::DEFAULT.accepts(T0, T0 + 10));
    // ...but it is not admitted again.
    assert!(guard.admit_origin(&victim, client(), T0 + 10).is_err());
}

#[test]
fn r15_f6_purge_expired_with_a_later_time_does_not_reopen_an_id() {
    let guard = Nip98ReplayGuard::default();
    let victim = event("c", T0);
    guard.admit_origin(&victim, client(), T0).unwrap();
    guard.purge_expired(T0 + 61);
    assert!(Nip98Window::DEFAULT.accepts(T0, T0 + 1));
    assert!(guard.admit_origin(&victim, client(), T0 + 1).is_err());
}

#[test]
fn r15_f6_a_backward_step_after_expiry_does_not_reopen_an_id() {
    let guard = Nip98ReplayGuard::default();
    let victim = event("d", T0);
    guard.admit_origin(&victim, client(), T0).unwrap();
    // The clock runs on normally; the id expires and is purged.
    let _ = guard.admit_origin(&event("e", T0 + 61), client(), T0 + 61);
    assert_eq!(guard.len(), 1, "the victim's id was purged");
    // Then the clock steps back 51 s.
    assert!(Nip98Window::DEFAULT.accepts(T0, T0 + 10));
    assert!(guard.admit_origin(&victim, client(), T0 + 10).is_err());
    // An honest event signed now (at the stepped-back clock) still works
    // while its window reaches past the latest time seen.
    guard
        .admit_origin(&event("f", T0 + 10), client(), T0 + 10)
        .unwrap();
}
