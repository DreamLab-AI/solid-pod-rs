//! The independent review of the partitioned NIP-98 replay guard (r11,
//! 2026-12-21, `/workspace/estate-audit-2026-12-20/r11-review-2026-12-21.md`)
//! reproduced attacks in which a party that does NOT share the victim's exact
//! client address made a victim's live event id replayable. These are those
//! attacks, kept as permanent tests. Each failed on `06666fd` (the guard then
//! evicted a live id at its global bound) and passes since the guard refuses
//! at the global bound instead of evicting (ADR-2006's rule, restored as the
//! default; ADR-2002 note of 2026-12-21, w28-solid-pod).
//!
//! The principle they hold the guard to: replay protection must never be worse
//! than the non-evicting store the guard replaced, for any party that does not
//! share the victim's exact client address.
//!
//! The tests drive the guard with verified-event records at the shipped sizes
//! (the guard sees only the verified record, so the outcome is the one a
//! signed event would get); attacker events are dated 60 s ahead, the
//! attacker's best case (each id then lives 121 s).

#![cfg(feature = "nip98-replay")]

use std::net::IpAddr;

use solid_pod_rs::auth::nip98::Nip98Verified;
use solid_pod_rs::auth::replay_guard::{
    Nip98GuardConfig, Nip98ReplayGuard, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_PER_NETWORK,
};
use solid_pod_rs::auth::replay_store::ReplayError;

const URL: &str = "https://pod.example/private/doc";
const NOW: u64 = 1_800_000_000;

fn ip(s: &str) -> Option<IpAddr> {
    Some(s.parse().unwrap())
}

/// A verified-event record with a unique id and its own key.
fn record(id: u64, created_at: u64) -> Nip98Verified {
    Nip98Verified {
        pubkey: format!("{:064x}", id ^ 0xabcd_0000_0000_0000),
        url: URL.into(),
        method: "GET".into(),
        payload_hash: None,
        created_at,
        event_id: format!("{id:064x}"),
    }
}

/// An attacker's event: a fresh key, dated 60 s ahead.
fn attack(id: &mut u64) -> Nip98Verified {
    *id += 1;
    record(*id, NOW + 60)
}

/// Admit `n` attacker events from `client`, ignoring refusals; returns how
/// many were admitted.
fn flood(guard: &Nip98ReplayGuard, id: &mut u64, client: Option<IpAddr>, n: usize) -> usize {
    (0..n)
        .filter(|_| guard.admit(&attack(id), client, NOW).is_ok())
        .count()
}

/// A1: the attacker has 5 addresses inside the victim's /24 and 32 elsewhere
/// (37 addresses in 10 /24s). It fills the victim's /24 to its 8,192 cap,
/// then brings the guard to its 65,536 bound from 8 other /24s kept at 7,168
/// each (so the victim's /24 stays the fullest), then sends three more. On
/// `06666fd` those three evicted the victim's three on-time ids (nearest
/// expiry in the fullest network) and the victim's first event was admitted
/// again from another address. Now the bound refuses them and nothing is
/// evicted.
#[test]
fn r11_a1_attacker_inside_the_victims_24_cannot_evict_and_replay_its_id() {
    let guard = Nip98ReplayGuard::default();
    let victim = ip("198.51.100.7");
    let victim_ids: Vec<Nip98Verified> = (0..3).map(|i| record(u64::MAX - i, NOW)).collect();
    for v in &victim_ids {
        guard.admit(v, victim, NOW).unwrap();
    }
    let mut id = 0u64;
    let mut addresses = 0;
    // Five attacker addresses in 198.51.100.0/24 bring it to its cap.
    let mut inside = 0;
    for host in 10..15 {
        addresses += 1;
        inside += flood(
            &guard,
            &mut id,
            ip(&format!("198.51.100.{host}")),
            DEFAULT_MAX_PER_NETWORK - 3 - inside,
        );
    }
    assert_eq!(inside, DEFAULT_MAX_PER_NETWORK - 3);
    // Eight other /24s at 7,168 each, from four addresses each.
    for net in 1..=8u32 {
        let mut held = 0;
        for host in 1..=4u32 {
            addresses += 1;
            held += flood(
                &guard,
                &mut id,
                ip(&format!("203.0.{net}.{host}")),
                (7_168 - held).min(2_048),
            );
        }
        assert_eq!(held, 7_168);
    }
    assert_eq!(
        guard.len(),
        DEFAULT_MAX_ENTRIES,
        "the global bound is reached"
    );
    // Three more, from an attacker address with room in its own partitions.
    flood(&guard, &mut id, ip("203.0.8.4"), 3);
    assert_eq!(addresses, 37, "37 addresses, as in the review");
    // The victim's first event, re-presented from elsewhere, is still a replay.
    for v in &victim_ids {
        assert!(
            matches!(
                guard.admit(v, ip("192.0.2.200"), NOW),
                Err(ReplayError::Replayed { .. })
            ),
            "a victim id was evicted and replayed"
        );
    }
    assert_eq!(guard.stats().evictions, 0);
}

/// A2: the victim sits behind a large NAT: one CGNAT address holds h = 500
/// honest on-time ids. The attacker has no presence there: it uses 132 IPv6
/// /48s holding 499 ids each, so the honest network is the fullest. On
/// `06666fd` the first eviction took an honest id and it replayed. No
/// eviction order can prevent this shape: every id at the honest address is
/// honest, and that address is the fullest by every measure. The guard now
/// refuses at the bound.
#[test]
fn r11_a2_many_ipv6_48s_cannot_evict_an_id_behind_a_large_nat() {
    let guard = Nip98ReplayGuard::default();
    let nat = ip("100.64.7.1");
    let honest: Vec<Nip98Verified> = (0..500).map(|i| record(u64::MAX - i, NOW)).collect();
    for v in &honest {
        guard.admit(v, nat, NOW).unwrap();
    }
    let mut id = 0u64;
    for net in 0..132u32 {
        let client = ip(&format!("2001:db8:{net:x}:1::1"));
        flood(&guard, &mut id, client, 499);
    }
    assert!(guard.len() <= DEFAULT_MAX_ENTRIES);
    let replayed = honest
        .iter()
        .filter(|v| guard.admit(v, ip("192.0.2.200"), NOW).is_ok())
        .count();
    assert_eq!(replayed, 0, "honest ids were evicted and replayed");
    assert_eq!(guard.stats().evictions, 0);
}

/// A3: callers with no client address (the forge's `resolve_agent`, git's
/// `GitAuth::authorise`). On `06666fd` they shared one uncapped network, so
/// 65,536 events from one host with fresh keys met no 429 and an honest
/// unaddressed id was then replayed. A missing address is now one address and
/// one network with the normal caps: the flood is refused 429 and nothing is
/// evicted.
#[test]
fn r11_a3_one_host_with_no_address_cannot_evict_an_unaddressed_id() {
    let guard = Nip98ReplayGuard::default();
    let honest = record(u64::MAX, NOW);
    guard.admit(&honest, None, NOW).unwrap();
    let mut id = 0u64;
    let mut refused = 0;
    for _ in 0..DEFAULT_MAX_ENTRIES {
        match guard.admit(&attack(&mut id), None, NOW) {
            Ok(()) => {}
            Err(ReplayError::RateLimited { .. }) => refused += 1,
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert!(refused > 0, "an unaddressed flood met no 429");
    assert!(matches!(
        guard.admit(&honest, None, NOW),
        Err(ReplayError::Replayed { .. })
    ));
    assert_eq!(guard.stats().evictions, 0);
}

/// A8: a deployment that set the global bound to 1,000 (as it might have for
/// the old store's `SOLID_POD_NIP98_REPLAY_MAX_SIZE`). One attacker address
/// in the victim's /24 reached the bound alone and, on `06666fd`, evicted the
/// victim's id, which then replayed. The guard now refuses at the bound, as
/// the old store did.
#[test]
fn r11_a8_a_small_global_bound_cannot_be_used_to_evict_and_replay() {
    let mut cfg = Nip98GuardConfig::default();
    cfg.max_entries = 1_000;
    let guard = Nip98ReplayGuard::new(cfg);
    let victim = record(u64::MAX, NOW);
    guard.admit(&victim, ip("198.51.100.7"), NOW).unwrap();
    let mut id = 0u64;
    flood(&guard, &mut id, ip("198.51.100.66"), 1_000);
    assert!(matches!(
        guard.admit(&victim, ip("192.0.2.200"), NOW),
        Err(ReplayError::Replayed { .. })
    ));
    assert_eq!(guard.stats().evictions, 0);
}
