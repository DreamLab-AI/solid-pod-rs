//! Second independent review (2026-12-21), finding 5: with `--trust-proxy` on, a forwarding
//! header whose nearest entry is not an address must fall back to the socket
//! peer, as `client_ip_with` documents ("never to 'no address' … so a
//! malformed or client-supplied value cannot dodge a per-address limit"). At
//! `8302324` `nip98_origin_with` turned each of these into the local-peer
//! exemption (`UnforwardedPeer`), which applies no per-address limit; a proxy
//! that writes RFC 7239 obfuscated or `unknown` nodes silently put every
//! client there. The exemption is for requests with no forwarding header at
//! all.

use actix_web::test::TestRequest;
use solid_pod_rs::auth::replay_guard::ClientOrigin;
use solid_pod_rs_server::scheme::{client_ip_with, nip98_origin_with};

const PEER: &str = "127.0.0.1";

fn request(headers: &[(&'static str, &'static str)]) -> actix_web::HttpRequest {
    let mut r = TestRequest::get()
        .uri("/x")
        .peer_addr(format!("{PEER}:4000").parse().unwrap());
    for h in headers {
        r = r.append_header(*h);
    }
    r.to_http_request()
}

#[test]
fn an_unusable_forwarded_entry_is_the_peer_not_the_exemption() {
    let peer = PEER.parse().unwrap();
    for headers in [
        [("x-forwarded-for", "garbage")],
        [("x-forwarded-for", "198.51.100.1, unknown")],
        [("x-forwarded-for", "")],
        [("forwarded", "for=unknown")],
        [("forwarded", "for=_hidden")],
    ] {
        let req = request(&headers);
        assert_eq!(
            nip98_origin_with(&req, true),
            ClientOrigin::Address(peer),
            "{headers:?}: the documented fallback is the peer"
        );
        assert_eq!(client_ip_with(&req, true), Some(peer), "{headers:?}");
    }

    // No forwarding header at all: the exemption, as before.
    assert_eq!(
        nip98_origin_with(&request(&[]), true),
        ClientOrigin::UnforwardedPeer(peer)
    );
    // A usable entry is the client.
    assert_eq!(
        nip98_origin_with(&request(&[("x-forwarded-for", "203.0.113.7")]), true),
        ClientOrigin::Address("203.0.113.7".parse().unwrap())
    );
    // Trust off: headers are not read, so the exemption.
    assert_eq!(
        nip98_origin_with(&request(&[("x-forwarded-for", "garbage")]), false),
        ClientOrigin::UnforwardedPeer(peer)
    );
}
