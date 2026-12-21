//! Review r15 (2026-12-21), findings 1 and 3: the local-peer exemption is a
//! heuristic (loopback and private socket peers). It misses proxies on
//! shared address space (`100.64.0.0/10`: Kubernetes pod networks,
//! Tailscale) and on public addresses (cloud load balancers): there every
//! client was one 2,048-id address partition, locked out at 17 future-dated
//! events a second, worse than the original store's 82. And deployments
//! whose clients really are on a private network had no way to turn the
//! exemption off. `PeerPolicy` adds both: a list naming the proxies, and a
//! switch that applies the normal partitions to local peers.

#![cfg(feature = "nip98-replay")]

use std::net::IpAddr;

use solid_pod_rs::auth::nip98::Nip98Verified;
use solid_pod_rs::auth::replay_guard::{ClientOrigin, Nip98ReplayGuard, PeerPolicy};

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

/// Refusals over 300 s of `rate` events a second from fresh keys, each
/// dated 60 s ahead, all from `origin`.
fn refusals(origin: ClientOrigin, rate: u64) -> u64 {
    let guard = Nip98ReplayGuard::default();
    let (mut id, mut refused) = (0, 0);
    for t in 0..300 {
        for _ in 0..rate {
            id += 1;
            if guard
                .admit_origin(&record(id, T0 + t + 60), origin, T0 + t)
                .is_err()
            {
                refused += 1;
            }
        }
    }
    refused
}

#[test]
fn r15_f1b_a_proxy_on_100_64_named_in_the_list_is_exempt_and_unnamed_is_one_partition() {
    let proxy: IpAddr = "100.64.1.1".parse().unwrap();

    let named = PeerPolicy::default().with_proxy("100.64.0.0/16").unwrap();
    assert!(named.names_proxy(proxy));
    assert_eq!(
        named.origin(Some(proxy), None),
        ClientOrigin::UnforwardedPeer(proxy)
    );
    // A forwarded address the server trusts still wins.
    let client: IpAddr = "203.0.113.7".parse().unwrap();
    assert_eq!(
        named.origin(Some(proxy), Some(client)),
        ClientOrigin::Address(client)
    );
    // Named: well above the original store's 82/s before anything is refused.
    assert_eq!(refusals(named.origin(Some(proxy), None), 100), 0);

    // Not named: one shared address partition, refused at 17/s dated +60 s.
    let unnamed = PeerPolicy::default();
    assert_eq!(
        unnamed.origin(Some(proxy), None),
        ClientOrigin::Address(proxy)
    );
    assert!(refusals(unnamed.origin(Some(proxy), None), 18) > 0);
}

#[test]
fn r15_f1a_local_clients_can_be_given_the_normal_partitions() {
    let lan: IpAddr = "10.0.0.5".parse().unwrap();
    let default = PeerPolicy::default();
    assert_eq!(
        default.origin(Some(lan), None),
        ClientOrigin::UnforwardedPeer(lan)
    );
    let partitioned = PeerPolicy::default().partition_local_peers(true);
    assert_eq!(
        partitioned.origin(Some(lan), None),
        ClientOrigin::Address(lan)
    );
    // A named proxy stays exempt even then.
    let both = partitioned.with_proxy("10.0.0.1").unwrap();
    let proxy: IpAddr = "10.0.0.1".parse().unwrap();
    assert_eq!(
        both.origin(Some(proxy), None),
        ClientOrigin::UnforwardedPeer(proxy)
    );
    assert_eq!(both.origin(Some(lan), None), ClientOrigin::Address(lan));
    // IPv4-mapped peers are matched as IPv4.
    let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
    assert!(both.names_proxy(mapped));
    assert!(PeerPolicy::default().with_proxy("not-an-address").is_err());
}
