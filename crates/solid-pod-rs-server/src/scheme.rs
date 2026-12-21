//! Externally visible request scheme, with proxy headers honoured only from
//! a trusted proxy.
//!
//! JSS derives the public scheme from `X-Forwarded-Proto` and, failing that,
//! the Cloudflare `cf-visitor: {"scheme":"https"}` header
//! (`src/ap/index.js` `getProtocol` 49-56 and `src/ap/routes/actor.js` 17-18).
//! Those headers are attacker-controlled unless a proxy that the operator
//! trusts overwrites them, and the scheme feeds the NIP-98 signed-URL check
//! and every absolute base URI the server mints. So here they are honoured
//! only when the operator sets the trusted-proxy flag
//! (`--trust-proxy` / `JSS_TRUST_PROXY`, default off). Without it the scheme
//! is the transport's own: `https` when the listener terminates TLS, else
//! `http`.

use actix_web::{web, HttpRequest};

use crate::AppState;

/// Parse a scheme value, accepting only `http` and `https`
/// (case-insensitive).
fn clean_scheme(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "https" => Some("https"),
        "http" => Some("http"),
        _ => None,
    }
}

/// Scheme named by the proxy headers, if any: `X-Forwarded-Proto` first
/// (first element of a comma list), else the `scheme` member of the
/// `cf-visitor` JSON object. An unusable `X-Forwarded-Proto` value falls
/// through to `cf-visitor`.
pub fn proxy_header_scheme(req: &HttpRequest) -> Option<&'static str> {
    if let Some(v) = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
    {
        if let Some(s) = v.split(',').next().and_then(clean_scheme) {
            return Some(s);
        }
    }
    let cf = req.headers().get("cf-visitor")?.to_str().ok()?;
    if cf.len() > 256 {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(cf).ok()?;
    clean_scheme(parsed.get("scheme")?.as_str()?)
}

/// Scheme of the connection itself, ignoring every forwarding header.
fn transport_scheme(req: &HttpRequest) -> &'static str {
    if req.app_config().secure() {
        "https"
    } else {
        "http"
    }
}

/// The request scheme as the client sees it.
///
/// With `trust_proxy` set this is [`proxy_header_scheme`], falling back to
/// the transport scheme; otherwise forwarding headers are ignored.
///
/// ```
/// use actix_web::test::TestRequest;
/// use solid_pod_rs_server::scheme::effective_scheme_with;
///
/// let req = TestRequest::get()
///     .insert_header(("cf-visitor", r#"{"scheme":"https"}"#))
///     .to_http_request();
/// assert_eq!(effective_scheme_with(&req, true), "https");
/// assert_eq!(effective_scheme_with(&req, false), "http");
/// ```
pub fn effective_scheme_with(req: &HttpRequest, trust_proxy: bool) -> &'static str {
    if trust_proxy {
        if let Some(s) = proxy_header_scheme(req) {
            return s;
        }
    }
    transport_scheme(req)
}

/// [`effective_scheme_with`] using the server's configured trusted-proxy
/// flag (`false` when the request carries no [`AppState`]).
pub fn effective_scheme(req: &HttpRequest) -> &'static str {
    let trust = req
        .app_data::<web::Data<AppState>>()
        .map(|s| s.trust_proxy)
        .unwrap_or(false);
    effective_scheme_with(req, trust)
}

/// Parse the address a forwarding header names: a bare IPv4 or IPv6 address,
/// or one with a port (`1.2.3.4:5`, `[::1]:5`). Anything else (an obfuscated
/// identifier, a hostname, junk) is `None`.
fn parse_forwarded_ip(raw: &str) -> Option<std::net::IpAddr> {
    let raw = raw.trim();
    raw.parse::<std::net::IpAddr>()
        .ok()
        .or_else(|| raw.parse::<std::net::SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| {
            // `Forwarded` writes a bare IPv6 address in brackets (RFC 7239).
            raw.strip_prefix('[')
                .and_then(|r| r.strip_suffix(']'))
                .and_then(|r| r.parse::<std::net::Ipv6Addr>().ok())
                .map(std::net::IpAddr::V6)
        })
}

/// The address of the client that made the request.
///
/// With `trust_proxy` off this is the socket peer, and every forwarding header
/// is ignored. With it on, it is the address the trusted proxy itself recorded:
/// the **last** `X-Forwarded-For` entry (over every line of that header), or,
/// when there is no `X-Forwarded-For` at all, the last `for=` of `Forwarded`.
/// The last entry is the one the proxy nearest this server wrote, so a client
/// that sends its own `X-Forwarded-For` through a proxy that appends to it
/// cannot choose the address it is counted under (SP-WEBRTC-FORWARDED-TRUST);
/// a proxy that overwrites the header leaves one entry, which is the same. A
/// forwarded value that is not an IP address falls back to the socket peer,
/// never to "no address" and never to the other header, so a malformed or
/// client-supplied value cannot dodge a per-address limit. The proxy must set
/// `X-Forwarded-For` (append or overwrite), or, if it sets only `Forwarded`,
/// must drop any `X-Forwarded-For` the client sent.
///
/// ```
/// use actix_web::test::TestRequest;
/// use solid_pod_rs_server::scheme::client_ip_with;
///
/// let req = TestRequest::get()
///     .peer_addr("10.0.0.1:4000".parse().unwrap())
///     .insert_header(("x-forwarded-for", "198.51.100.9, 203.0.113.7"))
///     .to_http_request();
/// assert_eq!(client_ip_with(&req, true), Some("203.0.113.7".parse().unwrap()));
/// assert_eq!(client_ip_with(&req, false), Some("10.0.0.1".parse().unwrap()));
/// ```
pub fn client_ip_with(req: &HttpRequest, trust_proxy: bool) -> Option<std::net::IpAddr> {
    let peer = req.peer_addr().map(|a| a.ip());
    if !trust_proxy {
        return peer;
    }
    nearest_forwarded_ip(req).or(peer)
}

/// [`client_ip_with`] using the server's configured trusted-proxy flag
/// (`false`, so the socket peer, when the request carries no [`AppState`]).
pub fn client_ip(req: &HttpRequest) -> Option<std::net::IpAddr> {
    let trust = req
        .app_data::<web::Data<AppState>>()
        .map(|s| s.trust_proxy)
        .unwrap_or(false);
    client_ip_with(req, trust)
}

/// Where a NIP-98 request came from, for the replay guard's address and
/// network partitions (`solid_pod_rs::auth::replay_guard::ClientOrigin`).
///
/// With `trust_proxy` on and a forwarded address present, that address (as
/// [`client_ip_with`]). With `trust_proxy` on and a forwarding header present
/// whose nearest entry is not an address (`unknown`, an obfuscated RFC 7239
/// node, junk, an empty value), the socket peer as an ordinary address, the
/// fallback [`client_ip_with`] documents, so such a value cannot dodge the
/// per-address limit. Otherwise (no forwarding header, or `trust_proxy` off)
/// the socket peer; when the peer is a loopback or private address
/// (`replay_guard::is_local_peer`) it is an `UnforwardedPeer`: almost always
/// a reverse proxy the server was not told to trust, or one that sends no
/// `X-Forwarded-For`. Every client behind it would otherwise share one
/// 2,048-id address partition (about 34 on-time requests a second in all,
/// and 17 future-dated events a second would lock everyone out), so the
/// guard applies only its key partitions and global bound to it.
///
/// ```
/// use actix_web::test::TestRequest;
/// use solid_pod_rs::auth::replay_guard::ClientOrigin;
/// use solid_pod_rs_server::scheme::nip98_origin_with;
///
/// let req = TestRequest::get()
///     .peer_addr("127.0.0.1:4000".parse().unwrap())
///     .insert_header(("x-forwarded-for", "203.0.113.7"))
///     .to_http_request();
/// assert_eq!(nip98_origin_with(&req, true), ClientOrigin::Address("203.0.113.7".parse().unwrap()));
/// assert_eq!(nip98_origin_with(&req, false), ClientOrigin::UnforwardedPeer("127.0.0.1".parse().unwrap()));
///
/// let junk = TestRequest::get()
///     .peer_addr("127.0.0.1:4000".parse().unwrap())
///     .insert_header(("x-forwarded-for", "unknown"))
///     .to_http_request();
/// assert_eq!(nip98_origin_with(&junk, true), ClientOrigin::Address("127.0.0.1".parse().unwrap()));
/// ```
pub fn nip98_origin_with(
    req: &HttpRequest,
    trust_proxy: bool,
) -> solid_pod_rs::auth::replay_guard::ClientOrigin {
    nip98_origin_for(
        req,
        trust_proxy,
        &solid_pod_rs::auth::replay_guard::PeerPolicy::default(),
    )
}

/// [`nip98_origin_with`] under an explicit [`PeerPolicy`]: the operator's
/// named proxies (`--nip98-proxy-peers`) and whether loopback and private
/// peers get the normal partitions (`--nip98-local-clients`). A named proxy
/// with no forwarding header is an `UnforwardedPeer` whatever its address; a
/// forwarding header that is present but unusable is still the peer as an
/// ordinary address (trust on), named or not.
///
/// [`PeerPolicy`]: solid_pod_rs::auth::replay_guard::PeerPolicy
///
/// ```
/// use actix_web::test::TestRequest;
/// use solid_pod_rs::auth::replay_guard::{ClientOrigin, PeerPolicy};
/// use solid_pod_rs_server::scheme::nip98_origin_for;
///
/// let policy = PeerPolicy::default().with_proxy("100.64.0.0/16").unwrap();
/// let req = TestRequest::get()
///     .peer_addr("100.64.1.1:4000".parse().unwrap())
///     .to_http_request();
/// assert_eq!(
///     nip98_origin_for(&req, false, &policy),
///     ClientOrigin::UnforwardedPeer("100.64.1.1".parse().unwrap())
/// );
/// assert_eq!(
///     nip98_origin_for(&req, false, &PeerPolicy::default()),
///     ClientOrigin::Address("100.64.1.1".parse().unwrap())
/// );
/// ```
pub fn nip98_origin_for(
    req: &HttpRequest,
    trust_proxy: bool,
    policy: &solid_pod_rs::auth::replay_guard::PeerPolicy,
) -> solid_pod_rs::auth::replay_guard::ClientOrigin {
    use solid_pod_rs::auth::replay_guard::ClientOrigin;
    let peer = req.peer_addr().map(|a| a.ip());
    if !trust_proxy {
        return policy.origin(peer, None);
    }
    match nearest_forwarded(req) {
        Forwarded::Address(client) => ClientOrigin::Address(client),
        Forwarded::Unusable => ClientOrigin::from(peer),
        Forwarded::Absent => policy.origin(peer, None),
    }
}

/// [`nip98_origin_for`] using the server's configured trusted-proxy flag and
/// peer policy (the defaults when the request carries no [`AppState`]).
pub fn nip98_origin(req: &HttpRequest) -> solid_pod_rs::auth::replay_guard::ClientOrigin {
    match req.app_data::<web::Data<AppState>>() {
        Some(s) => nip98_origin_for(req, s.trust_proxy, &s.nip98_peers),
        None => nip98_origin_with(req, false),
    }
}

/// Why the start-up configuration suggests a reverse proxy in front of this
/// server, or `None`. Used to warn when `--trust-proxy` is off, because then
/// every client behind the proxy shares the proxy's address.
///
/// The heuristic, in order: the public base URL is `https` but this listener
/// serves plain HTTP (TLS is terminated in front of it); or the listener is
/// bound to a loopback or private address (`localhost`, `127.0.0.1`, `::1`,
/// RFC 1918, IPv6 unique-local), so only a local process (in practice a
/// proxy) can reach it; or it is bound to shared address space
/// (`100.64.0.0/10`), as in Kubernetes pod networks and Tailscale, where the
/// clients arrive through an ingress or proxy. A listener on `0.0.0.0` or `::`
/// is not a sign either way, and a cloud load balancer on a public address is
/// caught only by the first rule.
///
/// ```
/// use solid_pod_rs_server::scheme::proxy_suspected;
///
/// assert!(proxy_suspected(Some("https://pod.example"), false, "0.0.0.0").is_some());
/// assert!(proxy_suspected(None, false, "127.0.0.1").is_some());
/// assert!(proxy_suspected(Some("https://pod.example"), true, "0.0.0.0").is_none());
/// assert!(proxy_suspected(None, false, "0.0.0.0").is_none());
/// assert!(proxy_suspected(None, false, "100.64.1.1").is_some());
/// ```
#[must_use]
pub fn proxy_suspected(
    public_base_url: Option<&str>,
    listener_tls: bool,
    bind_host: &str,
) -> Option<&'static str> {
    if !listener_tls
        && public_base_url.is_some_and(|u| {
            u.get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        })
    {
        return Some("the public base URL is https but this listener serves plain HTTP");
    }
    let host = bind_host.trim_start_matches('[').trim_end_matches(']');
    let local = host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
            !ip.is_unspecified()
                && match ip.to_canonical() {
                    std::net::IpAddr::V4(a) => a.is_loopback() || a.is_private(),
                    std::net::IpAddr::V6(a) => {
                        a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00
                    }
                }
        });
    if local {
        return Some("the listener is bound to a loopback or private address");
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(solid_pod_rs::auth::replay_guard::is_shared_address)
        .then_some(
            "the listener is bound to shared address space (100.64.0.0/10, as Kubernetes and \
             Tailscale use)",
        )
}

/// What the forwarding headers say about the client's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Forwarded {
    /// Neither `X-Forwarded-For` nor `Forwarded` is present.
    Absent,
    /// A forwarding header is present but its nearest entry is not an
    /// address (`unknown`, an RFC 7239 obfuscated node, junk, empty).
    Unusable,
    /// The address the nearest proxy recorded.
    Address(std::net::IpAddr),
}

/// The address the nearest proxy recorded (see [`client_ip_with`]), or `None`
/// when no forwarding header is present or its last entry is not an address.
fn nearest_forwarded_ip(req: &HttpRequest) -> Option<std::net::IpAddr> {
    match nearest_forwarded(req) {
        Forwarded::Address(ip) => Some(ip),
        Forwarded::Absent | Forwarded::Unusable => None,
    }
}

/// The forwarding headers' nearest entry: the last `X-Forwarded-For` entry
/// over every line of that header, or, when there is no `X-Forwarded-For`
/// at all, the last `for=` of `Forwarded`.
fn nearest_forwarded(req: &HttpRequest) -> Forwarded {
    let last_entry = |name: &str| {
        req.headers()
            .get_all(name)
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .last()
            .map(str::to_owned)
    };
    let parsed = |raw: Option<String>| raw.as_deref().and_then(parse_forwarded_ip);
    if req.headers().contains_key("x-forwarded-for") {
        return parsed(last_entry("x-forwarded-for"))
            .map_or(Forwarded::Unusable, Forwarded::Address);
    }
    if !req.headers().contains_key("forwarded") {
        return Forwarded::Absent;
    }
    let node = last_entry("forwarded").and_then(|element| {
        element.split(';').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            key.trim()
                .eq_ignore_ascii_case("for")
                .then(|| value.trim().trim_matches('"').to_string())
        })
    });
    parsed(node).map_or(Forwarded::Unusable, Forwarded::Address)
}

/// Reduce a configured public base URL to its origin (`scheme://authority`,
/// no path, no trailing slash). `None` when it is not an `http(s)` URL with a
/// usable authority.
///
/// ```
/// use solid_pod_rs_server::scheme::normalise_origin;
/// assert_eq!(normalise_origin("https://pod.example/base/"), Some("https://pod.example".into()));
/// assert_eq!(normalise_origin("ftp://pod.example"), None);
/// ```
pub fn normalise_origin(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = clean_scheme(scheme)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    valid_authority(authority).then(|| format!("{scheme}://{}", authority.to_ascii_lowercase()))
}

/// `true` for a plausible `host[:port]` (letters, digits, `.`, `-`, `:`,
/// bracketed IPv6), so a forged header cannot smuggle a path, userinfo or
/// whitespace into a generated URL.
fn valid_authority(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 255
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

/// Host named by the first hop of an `X-Forwarded-Host` list, else by the
/// `host=` parameter of the first `Forwarded` element.
fn proxy_header_host(req: &HttpRequest) -> Option<String> {
    let xfh = req
        .headers()
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim);
    if let Some(h) = xfh.filter(|h| valid_authority(h)) {
        return Some(h.to_string());
    }
    let fwd = req.headers().get("forwarded")?.to_str().ok()?;
    let first = fwd.split(',').next()?;
    first.split(';').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        let v = v.trim().trim_matches('"');
        (k.trim().eq_ignore_ascii_case("host") && valid_authority(v)).then(|| v.to_string())
    })
}

/// The `Host` header (or the HTTP/2 `:authority`) exactly as received.
fn raw_host(req: &HttpRequest) -> Option<String> {
    req.headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| valid_authority(h))
        .map(str::to_string)
        .or_else(|| {
            req.uri()
                .authority()
                .map(|a| a.as_str().to_string())
                .filter(|a| valid_authority(a))
        })
}

/// The authority a request should be treated as addressed to, with the
/// configuration passed explicitly.
///
/// Order: the configured public origin; with `trust_proxy`, `X-Forwarded-Host`
/// then `Forwarded`; the plain `Host` header; the request URI authority; the
/// server's own bound address.
/// Without `trust_proxy` the forwarding headers are never read, so a client
/// cannot retarget NIP-98 URL matching or generated links by sending them.
///
/// ```
/// use actix_web::test::TestRequest;
/// use solid_pod_rs_server::scheme::host_with;
///
/// let req = TestRequest::get()
///     .insert_header(("host", "pod.example"))
///     .insert_header(("x-forwarded-host", "evil.example"))
///     .to_http_request();
/// assert_eq!(host_with(&req, None, false), "pod.example");
/// assert_eq!(host_with(&req, None, true), "evil.example");
/// assert_eq!(host_with(&req, Some("https://pod.example"), true), "pod.example");
/// ```
pub fn host_with(req: &HttpRequest, public_origin: Option<&str>, trust_proxy: bool) -> String {
    if let Some(o) = public_origin {
        if let Some((_, a)) = o.split_once("://") {
            return a.to_string();
        }
    }
    if trust_proxy {
        if let Some(h) = proxy_header_host(req) {
            return h;
        }
    }
    // Last resort: the server's own bound address (never client-controlled).
    raw_host(req).unwrap_or_else(|| req.app_config().host().to_string())
}

/// [`host_with`] using the server's configured public origin and
/// trusted-proxy flag.
///
/// ```
/// use actix_web::test::TestRequest;
/// use solid_pod_rs_server::scheme::request_host;
///
/// // No `AppState` is attached, so forwarding headers are ignored.
/// let req = TestRequest::get()
///     .insert_header(("host", "pod.example"))
///     .insert_header(("x-forwarded-host", "evil.example"))
///     .to_http_request();
/// assert_eq!(request_host(&req), "pod.example");
/// ```
pub fn request_host(req: &HttpRequest) -> String {
    match req.app_data::<web::Data<AppState>>() {
        Some(s) => host_with(req, s.public_origin().as_deref(), s.trust_proxy),
        None => host_with(req, None, false),
    }
}

/// `scheme://host` of the request. A configured public origin wins outright;
/// otherwise [`effective_scheme`] plus [`request_host`].
pub fn request_origin(req: &HttpRequest) -> String {
    if let Some(o) = req
        .app_data::<web::Data<AppState>>()
        .and_then(|s| s.public_origin())
    {
        return o;
    }
    format!("{}://{}", effective_scheme(req), request_host(req))
}

/// The absolute URL the client addressed (origin plus request target), the
/// value a NIP-98 `u` tag is signed over.
///
/// ```
/// use actix_web::test::TestRequest;
/// use solid_pod_rs_server::scheme::request_url;
///
/// let req = TestRequest::get()
///     .uri("/pod/file.ttl?x=1")
///     .insert_header(("host", "pod.example"))
///     .to_http_request();
/// assert_eq!(request_url(&req), "http://pod.example/pod/file.ttl?x=1");
/// ```
pub fn request_url(req: &HttpRequest) -> String {
    format!("{}{}", request_origin(req), req.uri())
}

/// `true` when `host` (a `host[:port]`) is permitted by `allowed`, an empty
/// list permitting everything. Entries match case-insensitively either the
/// whole authority or just the host part.
///
/// ```
/// use solid_pod_rs_server::scheme::host_allowed;
/// let allow = vec!["pod.example".to_string()];
/// assert!(host_allowed("POD.example:8443", &allow));
/// assert!(!host_allowed("evil.example", &allow));
/// assert!(host_allowed("anything", &[]));
/// ```
pub fn host_allowed(host: &str, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let host = host.to_ascii_lowercase();
    let bare = match host.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host.as_str(),
    };
    allowed.iter().any(|a| {
        let a = a.trim().to_ascii_lowercase();
        a == host || a == bare
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;

    fn req(headers: &[(&'static str, &'static str)]) -> HttpRequest {
        let mut r = TestRequest::get().uri("/x");
        for h in headers {
            r = r.insert_header(*h);
        }
        r.to_http_request()
    }

    #[test]
    fn untrusted_headers_are_ignored() {
        let r = req(&[
            ("x-forwarded-proto", "https"),
            ("cf-visitor", r#"{"scheme":"https"}"#),
        ]);
        assert_eq!(effective_scheme_with(&r, false), "http");
    }

    #[test]
    fn trusted_forwarded_proto_wins_over_cf_visitor() {
        let r = req(&[
            ("x-forwarded-proto", "http"),
            ("cf-visitor", r#"{"scheme":"https"}"#),
        ]);
        assert_eq!(effective_scheme_with(&r, true), "http");
    }

    #[test]
    fn trusted_cf_visitor_used_when_no_forwarded_proto() {
        let r = req(&[("cf-visitor", r#"{"scheme":"https"}"#)]);
        assert_eq!(effective_scheme_with(&r, true), "https");
    }

    #[test]
    fn forwarded_proto_comma_list_takes_first_hop() {
        let r = req(&[("x-forwarded-proto", "https, http")]);
        assert_eq!(effective_scheme_with(&r, true), "https");
    }

    #[test]
    fn garbage_values_fall_back_to_transport() {
        for h in [
            ("x-forwarded-proto", "gopher"),
            ("cf-visitor", "not json"),
            ("cf-visitor", r#"{"scheme":"ftp"}"#),
            ("cf-visitor", r#"{"scheme":7}"#),
        ] {
            assert_eq!(effective_scheme_with(&req(&[h]), true), "http", "{h:?}");
        }
    }

    #[test]
    fn unusable_forwarded_proto_falls_through_to_cf_visitor() {
        let r = req(&[
            ("x-forwarded-proto", "bogus"),
            ("cf-visitor", r#"{"scheme":"https"}"#),
        ]);
        assert_eq!(effective_scheme_with(&r, true), "https");
    }

    #[test]
    fn forwarded_host_is_ignored_without_trust_proxy() {
        let r = req(&[
            ("host", "pod.example"),
            ("x-forwarded-host", "evil.example"),
        ]);
        assert_eq!(host_with(&r, None, false), "pod.example");
        let r = req(&[("host", "pod.example"), ("forwarded", "host=evil.example")]);
        assert_eq!(host_with(&r, None, false), "pod.example");
    }

    #[test]
    fn forwarded_host_is_honoured_behind_trust_proxy() {
        let r = req(&[
            ("host", "10.0.0.5"),
            ("x-forwarded-host", "pod.example, other"),
        ]);
        assert_eq!(host_with(&r, None, true), "pod.example");
        let r = req(&[
            ("host", "10.0.0.5"),
            ("forwarded", "for=1.2.3.4;host=\"pod.example\""),
        ]);
        assert_eq!(host_with(&r, None, true), "pod.example");
    }

    #[test]
    fn configured_origin_beats_every_header() {
        let r = req(&[
            ("host", "evil.example"),
            ("x-forwarded-host", "evil.example"),
        ]);
        assert_eq!(
            host_with(&r, Some("https://pod.example"), true),
            "pod.example"
        );
    }

    #[test]
    fn hostile_host_values_are_not_reflected() {
        for bad in ["a/b", "user@evil.example", "a b", "evil.example/path?x"] {
            let r = req(&[("x-forwarded-host", bad)]);
            assert_eq!(host_with(&r, None, true), r.app_config().host(), "{bad}");
        }
    }

    #[test]
    fn allow_list_matches_host_and_authority() {
        let a = vec!["pod.example".to_string(), "127.0.0.1:3000".to_string()];
        assert!(host_allowed("pod.example", &a));
        assert!(host_allowed("pod.example:8443", &a));
        assert!(host_allowed("127.0.0.1:3000", &a));
        assert!(!host_allowed("127.0.0.1:4000", &a));
        assert!(!host_allowed("evil.example", &a));
    }

    #[test]
    fn oversized_cf_visitor_is_ignored() {
        let big = format!(r#"{{"scheme":"https","pad":"{}"}}"#, "a".repeat(400));
        let r = TestRequest::get()
            .insert_header(("cf-visitor", big))
            .to_http_request();
        assert_eq!(effective_scheme_with(&r, true), "http");
    }

    fn from_peer(headers: &[(&'static str, &'static str)]) -> HttpRequest {
        let mut r = TestRequest::get()
            .uri("/x")
            .peer_addr("10.0.0.1:4000".parse().unwrap());
        for h in headers {
            r = r.append_header(*h);
        }
        r.to_http_request()
    }

    fn ip(s: &str) -> Option<std::net::IpAddr> {
        Some(s.parse().unwrap())
    }

    /// SP-WEBRTC-FORWARDED-TRUST: behind a proxy that appends, the client's
    /// own entry comes first and the proxy's last; only the last counts.
    #[test]
    fn the_last_forwarded_entry_is_the_one_counted() {
        let r = from_peer(&[("x-forwarded-for", "192.0.2.66, 203.0.113.7")]);
        assert_eq!(client_ip_with(&r, true), ip("203.0.113.7"));
        // Over several header lines, the last line's last entry.
        let r = from_peer(&[
            ("x-forwarded-for", "192.0.2.66"),
            ("x-forwarded-for", "198.51.100.1, 203.0.113.8"),
        ]);
        assert_eq!(client_ip_with(&r, true), ip("203.0.113.8"));
        let r = from_peer(&[(
            "forwarded",
            "for=192.0.2.66, for=\"[2001:db8::7]:4711\";proto=https",
        )]);
        assert_eq!(client_ip_with(&r, true), ip("2001:db8::7"));
        let r = from_peer(&[("forwarded", "for=192.0.2.66;by=x, for=203.0.113.9")]);
        assert_eq!(client_ip_with(&r, true), ip("203.0.113.9"));
    }

    /// A client-sent `Forwarded` cannot override the proxy's
    /// `X-Forwarded-For`, and an unusable last entry is the peer, not an
    /// earlier (client-chosen) entry.
    #[test]
    fn a_client_supplied_header_cannot_pick_the_counted_address() {
        let r = from_peer(&[
            ("forwarded", "for=192.0.2.66"),
            ("x-forwarded-for", "203.0.113.7"),
        ]);
        assert_eq!(client_ip_with(&r, true), ip("203.0.113.7"));
        let r = from_peer(&[
            ("forwarded", "for=192.0.2.66"),
            ("x-forwarded-for", "192.0.2.67, unknown"),
        ]);
        assert_eq!(client_ip_with(&r, true), ip("10.0.0.1"));
        let r = from_peer(&[("x-forwarded-for", "192.0.2.66, 203.0.113.7")]);
        assert_eq!(client_ip_with(&r, false), ip("10.0.0.1"));
    }
}
