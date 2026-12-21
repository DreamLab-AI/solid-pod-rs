//! First independent review (2026-12-21), finding 2 and its test A4: behind a reverse proxy
//! that the server is not told to trust (`--trust-proxy` off), every client
//! arrives from the proxy's loopback or private address. On `06666fd` the
//! guard put all of them in that one address's 2,048-id partition: honest
//! capacity fell from about 82 NIP-98 requests a second (the old store) to
//! about 34, and the cost of locking everyone out from 82 to 17 future-dated
//! events a second. Measured there, one address, a fresh key per event, over
//! 600 s:
//!
//! | Load | First 429 | Refused |
//! |---|---|---|
//! | 34/s on time | t = 60 s | 234 / 20,400 |
//! | 35/s on time | t = 58 s | 783 / 21,000 |
//! | 40/s on time | t = 51 s | 3,528 / 24,000 |
//! | 17/s dated +60 s | t = 120 s | 36 / 10,200 |
//! | 18/s dated +60 s | t = 113 s | 560 / 10,800 |
//!
//! Now such a peer is a `ClientOrigin::UnforwardedPeer`: the address and
//! network partitions do not apply to it (the key partitions and the global
//! bound do), so an unconfigured proxy is never below the old store's
//! capacity. A trusted single address (a real client, or a proxy whose
//! forwarded entry the server trusts) keeps its 2,048-id share: that is the
//! residual risk for neighbours sharing one public address (finding 5).

#![cfg(feature = "nip98-replay")]

use std::net::IpAddr;

use solid_pod_rs::auth::nip98::Nip98Verified;
use solid_pod_rs::auth::replay_guard::{ClientOrigin, Nip98ReplayGuard};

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

/// `rate` events a second from `origin`, each from a fresh key and dated
/// `ahead` seconds in the future, for 600 s: (first second with a refusal,
/// refusals, events).
fn simulate(origin: ClientOrigin, rate: u64, ahead: u64) -> (Option<u64>, u64, u64) {
    let guard = Nip98ReplayGuard::default();
    let (mut first, mut refused, mut id) = (None, 0, 0);
    for t in 0..600 {
        for _ in 0..rate {
            id += 1;
            if guard
                .admit_origin(&record(id, T0 + t + ahead), origin, T0 + t)
                .is_err()
            {
                refused += 1;
                first.get_or_insert(t);
            }
        }
    }
    (first, refused, rate * 600)
}

/// A4, after: the reviewer's rows from an unforwarded loopback peer meet no
/// refusal, and neither does the old store's whole capacity (82 a second,
/// on time or dated ahead).
#[test]
fn a4_an_unconfigured_proxy_is_not_below_the_old_stores_capacity() {
    let proxy: IpAddr = "127.0.0.1".parse().unwrap();
    let origin = ClientOrigin::UnforwardedPeer(proxy);
    for (rate, ahead) in [
        (34, 0),
        (35, 0),
        (40, 0),
        (17, 60),
        (18, 60),
        (82, 0),
        (82, 60),
    ] {
        let (first, refused, sent) = simulate(origin, rate, ahead);
        assert_eq!(
            (first, refused),
            (None, 0),
            "{rate}/s dated +{ahead}s from an unforwarded proxy: {refused}/{sent} refused"
        );
    }
    // Where it does stop: the global bound (65,536 ids), about 1,074 on-time
    // or 541 future-dated events a second, against 82 before.
    assert_eq!(simulate(origin, 1_070, 0).1, 0);
    assert_eq!(simulate(origin, 541, 60).1, 0);
    assert!(simulate(origin, 545, 60).1 > 0);
}

/// A4 for a trusted single address: unchanged from `06666fd` (the reviewer's
/// table), because the guard cannot tell one busy NAT address from a flooder.
/// This is the stated residual risk, not a regression against the old store
/// for any party outside that address.
#[test]
fn a4_a_trusted_single_address_keeps_its_share_as_measured() {
    let origin = ClientOrigin::Address("203.0.113.7".parse().unwrap());
    assert_eq!(simulate(origin, 34, 0), (Some(60), 234, 20_400));
    assert_eq!(simulate(origin, 40, 0), (Some(51), 3_528, 24_000));
    assert_eq!(simulate(origin, 17, 60), (Some(120), 36, 10_200));
    assert_eq!(simulate(origin, 18, 60), (Some(113), 560, 10_800));
}
