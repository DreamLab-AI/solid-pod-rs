//! Second independent review (2026-12-21), finding 3: the library entry points that know no
//! client address (`ForgeService::resolve_agent`, `GitAuth::authorise`)
//! shared one 2,048-id partition at `8302324`: 17 future-dated events a
//! second locked every such caller out, against 82 for the original store
//! (10,000 ids for 122 s; the forge used its own, git had no check). The
//! unaddressed partition now holds 10,000 live ids by default
//! (`Nip98GuardConfig::max_unaddressed`), non-evicting, so an embedder that
//! does not migrate to the `*_from` forms is no worse off for availability
//! than at alpha.28.

#![cfg(feature = "nip98-replay")]

use solid_pod_rs::auth::nip98::Nip98Verified;
use solid_pod_rs::auth::replay_guard::{Nip98ReplayGuard, ReplayError, ReplayScope};

const T0: u64 = 1_800_000_000;

fn record(id: u64, created_at: u64) -> Nip98Verified {
    Nip98Verified {
        pubkey: format!("{id:064x}"),
        url: "https://pod.example/r".into(),
        method: "GET".into(),
        payload_hash: None,
        created_at,
        event_id: format!("{id:064x}"),
    }
}

/// Refusals over 300 s of `rate` unaddressed events a second, fresh keys,
/// each dated 60 s ahead.
fn refusals(rate: u64) -> u64 {
    let guard = Nip98ReplayGuard::default();
    let (mut id, mut refused) = (0, 0);
    for t in 0..300 {
        for _ in 0..rate {
            id += 1;
            if guard.admit(&record(id, T0 + t + 60), None, T0 + t).is_err() {
                refused += 1;
            }
        }
    }
    refused
}

#[test]
fn the_unaddressed_partition_is_as_large_as_the_original_store() {
    let guard = Nip98ReplayGuard::default();
    for id in 0..10_000 {
        guard.admit(&record(id, T0), None, T0).unwrap();
    }
    assert!(matches!(
        guard.admit(&record(10_000, T0), None, T0),
        Err(ReplayError::RateLimited {
            scope: ReplayScope::Address,
            ..
        })
    ));
    // Lockout cost, events dated +60 s: the original store's 82 a second.
    assert_eq!(refusals(82), 0, "82/s is held");
    assert!(
        refusals(83) > 0,
        "83/s is refused, as with the original store"
    );
}
