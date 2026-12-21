//! SP-NIP98-REPLAY-FILL, decided: the partitioned replay guard.
//!
//! These tests replace `nip98_replay_owner_decision_pinned.rs`, which pinned
//! the lockout pending a decision. The design was chosen on 2026-12-21 by the
//! coordinating agent of the estate audit, applying the owner's general
//! instruction of that day ("keep pushing on, follow your own
//! recommendations"); see ADR-2002, note of 2026-12-21 (w24-solid-pod).
//!
//! Each test drives the sequence the server, the forge and the git bridge
//! run: `nip98::verify_at_with_window` with the guard's window, then
//! `Nip98ReplayGuard::admit` with the client address the server trusts. The
//! tests that sign events use scaled-down partitions, because BIP-340 signing
//! in an unoptimised test build costs milliseconds; the tests at the shipped
//! sizes drive the guard directly with verified-event records (the guard sees
//! only the verified record, so the outcome is the same).

#![cfg(all(feature = "nip98-replay", feature = "nip98-schnorr"))]

use std::net::IpAddr;
use std::time::Duration;

use solid_pod_rs::auth::nip98::{self, MatchPolicy, Nip98Verified};
use solid_pod_rs::auth::replay::{sizing_floor, Nip98ReplayCache, ReplayStore};
use solid_pod_rs::auth::replay_guard::{
    Nip98GuardConfig, Nip98ReplayGuard, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_PER_ADDRESS,
    DEFAULT_MAX_PER_NETWORK,
};
use solid_pod_rs::auth::replay_store::{ReplayError, ReplayScope};

const URL: &str = "https://pod.example/private/doc";
const NOW: u64 = 1_800_000_000;

/// A distinct signing key per index (any key may sign a NIP-98 event).
fn key(i: u32) -> String {
    let mut k = [0x11u8; 32];
    k[28..].copy_from_slice(&i.to_be_bytes());
    hex::encode(k)
}

fn ip(s: &str) -> Option<IpAddr> {
    Some(s.parse().unwrap())
}

/// Sign a fresh, valid event for `URL` with key `i`, dated `created_at`.
fn signed(i: u32, created_at: u64) -> String {
    nip98::authorization_header(&nip98::mint(URL, "GET", &key(i), created_at).unwrap())
}

/// Verify as the server does and, only if it verified, admit it.
fn login(
    guard: &Nip98ReplayGuard,
    header: &str,
    client: Option<IpAddr>,
) -> Result<String, ReplayError> {
    let v = nip98::verify_at_with_window(
        header,
        URL,
        "GET",
        None,
        NOW,
        MatchPolicy::Strict,
        guard.window(),
    )
    .expect("a valid, signed event");
    guard.admit(&v, client, NOW).map(|()| v.pubkey)
}

/// A verified-event record, as the verifier would return it, for the tests at
/// the shipped sizes.
fn record(id: u64, key: &str, created_at: u64) -> Nip98Verified {
    Nip98Verified {
        pubkey: key.to_string(),
        url: URL.into(),
        method: "GET".into(),
        payload_hash: None,
        created_at,
        event_id: format!("{id:064x}"),
    }
}

/// BEFORE: the single shared store the server and forge used until this
/// change. Valid events from fresh keys fill it, and then an honest key's
/// equally valid login is refused. At its defaults (10,000 ids for 122 s)
/// about 82 such events a second, from anywhere, keep it full.
#[tokio::test]
async fn before_one_shared_store_is_filled_by_fresh_keys_and_refuses_everyone() {
    let store = Nip98ReplayCache::with_config(Duration::from_secs(122), 16);
    for i in 0..16 {
        let v = nip98::verify_at(&signed(i, NOW), URL, "GET", None, NOW).unwrap();
        store.check_and_record(&v.event_id).await.unwrap();
    }
    let honest = nip98::verify_at(&signed(9_999, NOW), URL, "GET", None, NOW).unwrap();
    assert!(matches!(
        store.check_and_record(&honest.event_id).await,
        Err(ReplayError::CapacityExhausted { .. })
    ));
    // The default sizing: ceil(10,000 / 122) = 82 events a second.
    assert!(sizing_floor(81, Duration::from_secs(122)) < 10_000);
    assert!(sizing_floor(82, Duration::from_secs(122)) > 10_000);
}

/// AFTER, one address: fresh keys from one address fill that address's
/// partition and are then refused 429; an honest key at another address
/// logs in. Signed events, scaled-down partitions.
#[test]
fn after_a_fresh_key_flood_from_one_address_refuses_only_that_address() {
    let mut cfg = Nip98GuardConfig::default();
    cfg.max_per_address = 16;
    let guard = Nip98ReplayGuard::new(cfg);
    let flooder = ip("203.0.113.66");
    let mut refused = 0;
    for i in 0..48 {
        match login(&guard, &signed(i, NOW), flooder) {
            Ok(_) => {}
            Err(ReplayError::RateLimited {
                scope: ReplayScope::Address,
                retry_after,
            }) => {
                assert!(retry_after <= Duration::from_secs(61));
                refused += 1;
            }
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert_eq!(refused, 32, "everything past the address's share is 429");
    assert_eq!(guard.len(), 16, "the flood holds 16 slots, no more");

    login(&guard, &signed(9_999, NOW), ip("198.51.100.7")).expect("the honest key logs in");
    // Its replay is still refused (the guard's purpose is intact).
    assert!(matches!(
        login(&guard, &signed(9_999, NOW), ip("198.51.100.7")),
        Err(ReplayError::Replayed { .. })
    ));
}

/// AFTER, many addresses, signed events: fresh keys from many addresses push
/// the guard past its global bound; ids are evicted from the fullest
/// network, and the honest key, holding live ids, still logs in and its ids
/// stay single-use.
#[test]
fn after_a_many_address_flood_the_honest_key_still_logs_in_and_stays_single_use() {
    let mut cfg = Nip98GuardConfig::default();
    cfg.max_entries = 32;
    cfg.max_per_address = 8;
    cfg.max_per_network = 16;
    let guard = Nip98ReplayGuard::new(cfg);
    let honest = ip("198.51.100.7");
    let first = signed(9_999, NOW);
    login(&guard, &first, honest).unwrap();

    // Six networks of two addresses, eight fresh keys each: 96 events.
    let mut n = 0;
    let mut throttled = 0;
    for net in 1..=6 {
        for host in 1..=2 {
            let client = ip(&format!("192.0.{net}.{host}"));
            for _ in 0..8 {
                n += 1;
                match login(&guard, &signed(n, NOW), client) {
                    Ok(_) => {}
                    Err(ReplayError::RateLimited { .. }) => throttled += 1,
                    Err(e) => panic!("unexpected {e:?}"),
                }
            }
        }
    }
    assert_eq!(throttled, 0, "no attacker partition was over its share");
    let stats = guard.stats();
    assert_eq!(stats.live_entries, 32, "memory stays at the global bound");
    assert!(stats.evictions >= 64, "{stats:?}");

    // The honest key logs in again, and its first event is still a replay:
    // every eviction came from a fuller (flooding) network.
    login(&guard, &signed(9_999, NOW - 1), honest).expect("honest login");
    assert!(matches!(
        login(&guard, &first, honest),
        Err(ReplayError::Replayed { .. })
    ));
}

/// Nobody can fill another key's partition: a replay of the victim's event is
/// refused before it takes a slot, and only the key holder can sign more.
#[test]
fn a_key_partition_fills_only_with_its_own_holders_events() {
    let mut cfg = Nip98GuardConfig::default();
    cfg.max_per_key = 2;
    let guard = Nip98ReplayGuard::new(cfg);
    let victim = signed(7, NOW);
    login(&guard, &victim, ip("198.51.100.7")).unwrap();
    for host in 1..=50 {
        assert!(matches!(
            login(&guard, &victim, ip(&format!("203.0.113.{host}"))),
            Err(ReplayError::Replayed { .. })
        ));
    }
    assert_eq!(guard.len(), 1);
    // The victim's own next request still fits.
    login(&guard, &signed(7, NOW - 1), ip("198.51.100.7")).unwrap();
}

/// The shipped sizes, at full scale (verified-event records): an address
/// flooding at any rate holds 2,048 slots and is refused the rest; a /24
/// holds 8,192; neither touches another network's logins.
#[test]
fn at_the_shipped_sizes_one_address_or_one_network_cannot_reach_other_users() {
    let guard = Nip98ReplayGuard::default();
    assert_eq!(guard.config().max_per_address, DEFAULT_MAX_PER_ADDRESS);
    let mut id = 0u64;
    let mut admitted = 0;
    // 10,000 events from one address, each from a fresh key.
    for _ in 0..10_000 {
        id += 1;
        if guard
            .admit(
                &record(id, &format!("{id:064x}"), NOW),
                ip("203.0.113.66"),
                NOW,
            )
            .is_ok()
        {
            admitted += 1;
        }
    }
    assert_eq!(admitted, DEFAULT_MAX_PER_ADDRESS);
    // 40,000 from every address of one /24.
    for host in 0..=255u32 {
        for _ in 0..160 {
            id += 1;
            let _ = guard.admit(
                &record(id, &format!("{id:064x}"), NOW),
                ip(&format!("192.0.2.{host}")),
                NOW,
            );
        }
    }
    let stats = guard.stats();
    assert_eq!(
        stats.live_entries,
        DEFAULT_MAX_PER_ADDRESS + DEFAULT_MAX_PER_NETWORK
    );
    assert_eq!(stats.evictions, 0, "far below the global bound");
    // An honest key elsewhere is unaffected.
    guard
        .admit(&record(u64::MAX, &key(1), NOW), ip("198.51.100.7"), NOW)
        .unwrap();
}

/// The shipped sizes, many networks (verified-event records): 40 /24s at
/// their share exceed the 65,536 global bound. Evictions take flooding ids
/// only; the honest client's live ids are never evicted and it is never
/// refused.
#[test]
fn at_the_shipped_sizes_a_many_network_flood_evicts_only_flooding_ids() {
    let guard = Nip98ReplayGuard::default();
    assert_eq!(guard.config().max_entries, DEFAULT_MAX_ENTRIES);
    let honest = ip("198.51.100.7");
    for i in 0..5 {
        guard
            .admit(&record(u64::MAX - i, &key(1), NOW - 10), honest, NOW)
            .unwrap();
    }
    let mut id = 0u64;
    for net in 0..40u32 {
        for host in 1..=4u32 {
            let client = ip(&format!("10.{}.{net}.{host}", net / 256));
            for _ in 0..DEFAULT_MAX_PER_ADDRESS {
                id += 1;
                let _ = guard.admit(&record(id, &format!("{id:064x}"), NOW), client, NOW);
            }
        }
    }
    let stats = guard.stats();
    assert_eq!(stats.live_entries, DEFAULT_MAX_ENTRIES);
    assert!(stats.evictions > 0);
    for i in 0..5 {
        assert!(
            matches!(
                guard.admit(&record(u64::MAX - i, &key(1), NOW - 10), honest, NOW),
                Err(ReplayError::Replayed { .. })
            ),
            "honest id {i} was evicted"
        );
    }
    guard
        .admit(&record(u64::MAX - 100, &key(1), NOW), honest, NOW)
        .expect("the honest key is never refused for the global bound");
}

/// The remaining exposure, stated as a test: a flood spread over more
/// networks than `max_entries / h`, each holding fewer ids than the honest
/// client's network (h), makes the honest network the fullest, so an honest
/// id nearest expiry is evicted and could be replayed for the rest of its
/// window. The honest client is still not refused.
#[test]
fn the_remaining_exposure_a_thinly_spread_flood_can_evict_an_honest_id() {
    let mut cfg = Nip98GuardConfig::default();
    cfg.max_entries = 16;
    let guard = Nip98ReplayGuard::new(cfg);
    let honest = ip("198.51.100.7");
    for i in 0..4u64 {
        guard
            .admit(&record(1_000 + i, &key(1), NOW - 20 + i), honest, NOW)
            .unwrap();
    }
    // 12 networks, one id each, fill the bound; the 13th forces an eviction.
    for net in 1..=13u64 {
        guard
            .admit(
                &record(net, &format!("{net:064x}"), NOW),
                ip(&format!("192.0.{net}.1")),
                NOW,
            )
            .unwrap();
    }
    assert_eq!(guard.stats().evictions, 1);
    // The honest id nearest expiry (created NOW-20, valid 40 s more) was taken
    // and is now re-presentable: the stated exposure.
    assert!(guard
        .admit(&record(1_000, &key(1), NOW - 20), honest, NOW)
        .is_ok());
}

/// The arithmetic for the report: events a second needed to affect another
/// user, before and after, at the shipped sizes. An id lives 61 s for an
/// on-time event and at most 121 s for one dated 60 s ahead (the attacker's
/// best case).
#[test]
fn rates_needed_to_affect_another_user_before_and_after() {
    let longest = 121u64;
    // Before: any party, from anywhere, refused everyone at 82 a second.
    assert_eq!(10_000u64.div_ceil(122), 82);
    // After: one address only ever fills its own share; at 17 a second
    // (future-dated) it keeps its own address refused. Other users at the
    // same address are the only ones affected.
    assert_eq!((DEFAULT_MAX_PER_ADDRESS as u64).div_ceil(longest), 17);
    // One /24 (needs four addresses at their share) affects only that /24.
    assert_eq!((DEFAULT_MAX_PER_NETWORK as u64).div_ceil(longest), 68);
    // The global bound needs 542 a second across at least 32 addresses in at
    // least 8 networks, and then evicts from the fullest network; no
    // request is refused for it.
    assert_eq!((DEFAULT_MAX_ENTRIES as u64).div_ceil(longest), 542);
    assert_eq!(DEFAULT_MAX_ENTRIES / DEFAULT_MAX_PER_ADDRESS, 32);
    assert_eq!(DEFAULT_MAX_ENTRIES / DEFAULT_MAX_PER_NETWORK, 8);
    // To evict an honest id from a network holding 10 live ids, the flood
    // must span at least 6,554 networks.
    assert_eq!((DEFAULT_MAX_ENTRIES as u64).div_ceil(10), 6_554);
}
