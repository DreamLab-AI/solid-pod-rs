//! Independent review of 21 December 2026, finding 2: `PeerPolicy::with_proxy`
//! accepted any prefix length, so `0.0.0.0/0`, `::/0` and `::ffff:0:0/96`
//! named every client a proxy and stripped every client's per-address and
//! per-network partitions. A trusted proxy is a host or a small subnet: an
//! IPv4 prefix shorter than /16, an IPv6 prefix shorter than /32, or an
//! IPv4-mapped prefix that maps to a refused IPv4 one is refused.

#![cfg(feature = "nip98-replay")]

use solid_pod_rs::auth::replay_guard::{
    InvalidProxyPeer, PeerPolicy, MIN_PROXY_PREFIX_V4, MIN_PROXY_PREFIX_V6,
};

#[test]
fn a_proxy_prefix_wider_than_a_small_subnet_is_refused() {
    assert_eq!((MIN_PROXY_PREFIX_V4, MIN_PROXY_PREFIX_V6), (16, 32));
    for entry in [
        "0.0.0.0/0",
        "::/0",
        "::ffff:0:0/96",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "10.0.0.0/15",
        "2001:db8::/31",
        "::ffff:10.0.0.0/111",
    ] {
        match PeerPolicy::default().with_proxy(entry) {
            Err(e @ InvalidProxyPeer::TooBroad { .. }) => {
                assert!(e.to_string().contains(entry), "names the entry: {e}");
            }
            other => panic!("{entry} must be refused as too broad, got {other:?}"),
        }
    }
    for entry in [
        "10.0.0.1",
        "10.0.0.0/16",
        "100.64.0.0/16",
        "172.18.0.0/16",
        "2001:db8::/32",
        "2001:db8::1",
        "::ffff:10.0.0.0/112",
        "::1",
    ] {
        assert!(
            PeerPolicy::default().with_proxy(entry).is_ok(),
            "{entry} is a host or small subnet"
        );
    }
    assert!(matches!(
        PeerPolicy::default().with_proxy("proxy.example"),
        Err(InvalidProxyPeer::NotAnAddress(_))
    ));
}
