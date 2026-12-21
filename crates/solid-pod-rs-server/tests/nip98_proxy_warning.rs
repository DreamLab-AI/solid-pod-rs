//! Second independent review (2026-12-21), finding 3: the start-up warning that a proxy
//! seems to be in front of the server fired only for an https public URL on
//! a plain listener, or a loopback or RFC 1918 bind address;
//! `proxy_suspected(None, false, "100.64.1.1")` was `None`, so a listener on
//! shared address space (Kubernetes pod networks, Tailscale), where every
//! client behind an unnamed proxy is one 2,048-id partition, gave no warning.

use solid_pod_rs_server::scheme::proxy_suspected;

#[test]
fn a_listener_on_shared_address_space_suggests_a_proxy() {
    assert!(proxy_suspected(None, false, "100.64.1.1").is_some());
    assert!(proxy_suspected(None, false, "100.127.255.254").is_some());
    assert!(proxy_suspected(None, false, "100.128.0.1").is_none());
    assert!(proxy_suspected(None, false, "203.0.113.7").is_none());
}
