//! SSRF guard (F1).
//!
//! Validates the resolved IP of a target URL against an
//! operator-configured policy before the server issues an outbound
//! request. Defaults are fail-safe: RFC 1918, RFC 4193, loopback,
//! link-local, multicast, and cloud-metadata ranges are denied.
//!
//! Upstream parity: `JavaScriptSolidServer/src/utils/ssrf.js:15-157`.
//! Design context: `docs/design/jss-parity/01-security-primitives-context.md`.
//!
//! # The one outbound check
//!
//! Every fetch the server makes for a caller goes through
//! [`SsrfPolicy::approve`] (or [`approve_url`] for the strict default). It
//! refuses any scheme but `http`/`https`, resolves the host, refuses the URL
//! if **any** resolved address is in a blocked class, and returns an
//! [`ApprovedTarget`] naming the addresses that were judged. The connection
//! must then go to exactly those addresses: with the `ssrf-client` feature,
//! [`pinned_client_builder`] builds a `reqwest` client that resolves the host
//! only to them (so a second DNS answer cannot swap in an internal address),
//! never uses an environment proxy, and never follows a redirect. A caller
//! that follows redirects does so by hand and approves every hop again.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::{Ipv4Net, Ipv6Net};
use thiserror::Error;
use url::Url;

use crate::metrics::SecurityMetrics;

/// Environment variable: comma-separated hostnames (or `host:port`) whose
/// resolved IP is permitted regardless of classification. Operator
/// escape hatch for known-good internal hosts.
pub const ENV_SSRF_ALLOWLIST: &str = "SSRF_ALLOWLIST";

/// Environment variable: comma-separated hostnames whose resolved IP is
/// always denied, even when otherwise permitted by policy.
pub const ENV_SSRF_DENYLIST: &str = "SSRF_DENYLIST";

/// Environment variable: when set to `1`/`true`, permits RFC 1918 and
/// RFC 4193 private address space.
pub const ENV_SSRF_ALLOW_PRIVATE: &str = "SSRF_ALLOW_PRIVATE";

/// Environment variable: when set to `1`/`true`, permits loopback
/// (`127.0.0.0/8`, `::1`).
pub const ENV_SSRF_ALLOW_LOOPBACK: &str = "SSRF_ALLOW_LOOPBACK";

/// Environment variable: when set to `1`/`true`, permits link-local
/// (`169.254.0.0/16`, `fe80::/10`). Note: cloud-metadata endpoints on
/// link-local (169.254.169.254) are classified `Reserved` and cannot be
/// unlocked by this toggle.
pub const ENV_SSRF_ALLOW_LINK_LOCAL: &str = "SSRF_ALLOW_LINK_LOCAL";

/// Classification of an IP address against the SSRF-relevant address
/// space.
///
/// Total coverage: `IpClass::from(IpAddr)` (via [`SsrfPolicy::classify`])
/// is total — every `IpAddr` maps to exactly one variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpClass {
    /// Publicly routable unicast (the only default-permitted class).
    Public,
    /// RFC 1918 (10/8, 172.16/12, 192.168/16) + RFC 4193 (fc00::/7).
    Private,
    /// 127.0.0.0/8 + ::1.
    Loopback,
    /// 169.254.0.0/16 + fe80::/10 (excluding well-known metadata IPs,
    /// which are classified `Reserved`).
    LinkLocal,
    /// IPv4 224.0.0.0/4 + IPv6 ff00::/8.
    Multicast,
    /// Reserved / unspecified / cloud-metadata (169.254.169.254,
    /// fd00:ec2::254) / documentation ranges / benchmarking / IETF
    /// protocol assignments.
    Reserved,
}

/// Errors emitted while evaluating an SSRF policy.
#[derive(Debug, Error)]
pub enum SsrfError {
    /// The target URL had no host component (e.g. `file:///…`).
    #[error("URL has no host component: {0}")]
    MissingHost(String),

    /// DNS resolution of the URL's host failed (propagates the OS
    /// error verbatim for operator triage).
    #[error("DNS resolution failed for host '{host}': {source}")]
    DnsFailure {
        host: String,
        #[source]
        source: std::io::Error,
    },

    /// DNS resolution returned zero addresses.
    #[error("DNS resolution returned no addresses for host '{host}'")]
    NoAddresses { host: String },

    /// The resolved IP is explicitly denylisted.
    #[error("host '{host}' (resolved to {ip}) is denylisted")]
    Denylisted { host: String, ip: IpAddr },

    /// The resolved IP falls into a blocked address class per policy.
    #[error("host '{host}' (resolved to {ip}) blocked: {class:?}")]
    BlockedClass {
        host: String,
        ip: IpAddr,
        class: IpClass,
    },

    /// The URL's scheme is not `http` or `https`.
    #[error("URL scheme '{0}' is not allowed (http and https only)")]
    UnsupportedScheme(String),
}

/// A URL that [`SsrfPolicy::approve`] admitted, with every address its host
/// resolved to. All of them were judged; connect only to these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedTarget {
    url: Url,
    addrs: Vec<SocketAddr>,
}

impl ApprovedTarget {
    /// The approved URL.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The URL's host as `reqwest`'s resolver override keys it (the host
    /// text, IPv6 literals in brackets).
    pub fn host(&self) -> &str {
        self.url.host_str().unwrap_or_default()
    }

    /// The first approved address (with the URL's effective port).
    pub fn addr(&self) -> SocketAddr {
        self.addrs[0]
    }

    /// Every approved address (with the URL's effective port). Never empty.
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }
}

/// SSRF policy (aggregate root).
///
/// Immutable after construction. To change the effective policy, build
/// a new one and swap it atomically in the enclosing service state.
#[derive(Debug, Clone)]
pub struct SsrfPolicy {
    allow_private: bool,
    allow_loopback: bool,
    allow_link_local: bool,
    allowlist: Vec<String>,
    denylist: Vec<String>,
    metrics: Option<SecurityMetrics>,
}

impl SsrfPolicy {
    /// Construct a maximally restrictive default policy: all
    /// non-public classes blocked, no allowlist, no denylist, no
    /// metrics sink. Prefer [`SsrfPolicy::from_env`] for production;
    /// use [`SsrfPolicy::new`] only for tests and examples where the
    /// caller fully controls the policy shape.
    pub fn new() -> Self {
        Self {
            allow_private: false,
            allow_loopback: false,
            allow_link_local: false,
            allowlist: Vec::new(),
            denylist: Vec::new(),
            metrics: None,
        }
    }

    /// Load policy from the process environment. All toggles default
    /// to `false`; lists default to empty.
    ///
    /// - `SSRF_ALLOW_PRIVATE=1`       — permit RFC 1918 / RFC 4193
    /// - `SSRF_ALLOW_LOOPBACK=1`      — permit 127/8, ::1
    /// - `SSRF_ALLOW_LINK_LOCAL=1`    — permit 169.254/16, fe80::/10
    /// - `SSRF_ALLOWLIST=host1,host2` — hostname-keyed allowlist
    /// - `SSRF_DENYLIST=host3,host4`  — hostname-keyed denylist
    pub fn from_env() -> Self {
        Self {
            allow_private: env_bool(ENV_SSRF_ALLOW_PRIVATE),
            allow_loopback: env_bool(ENV_SSRF_ALLOW_LOOPBACK),
            allow_link_local: env_bool(ENV_SSRF_ALLOW_LINK_LOCAL),
            allowlist: env_csv(ENV_SSRF_ALLOWLIST),
            denylist: env_csv(ENV_SSRF_DENYLIST),
            metrics: None,
        }
    }

    /// Attach a metrics sink; counters are incremented on every
    /// block/deny event, labelled by [`IpClass`].
    pub fn with_metrics(mut self, metrics: SecurityMetrics) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Replace the allowlist. Hostnames are stored verbatim and
    /// compared case-insensitively at check time.
    pub fn with_allowlist(mut self, hosts: Vec<String>) -> Self {
        self.allowlist = hosts;
        self
    }

    /// Replace the denylist.
    pub fn with_denylist(mut self, hosts: Vec<String>) -> Self {
        self.denylist = hosts;
        self
    }

    /// Override the private-space toggle.
    pub fn with_allow_private(mut self, allow: bool) -> Self {
        self.allow_private = allow;
        self
    }

    /// Override the loopback toggle.
    pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    /// Override the link-local toggle.
    pub fn with_allow_link_local(mut self, allow: bool) -> Self {
        self.allow_link_local = allow;
        self
    }

    /// Classify an IP. Pure, total function over `IpAddr`.
    pub fn classify(ip: IpAddr) -> IpClass {
        match ip {
            IpAddr::V4(v4) => classify_v4(v4),
            IpAddr::V6(v6) => classify_v6(v6),
        }
    }

    /// Resolve `url`'s host to an IP and enforce the policy.
    ///
    /// Shorthand for [`SsrfPolicy::approve`] that returns the first approved
    /// address. Every resolved address is checked, the scheme must be
    /// `http`/`https`, and callers must pin the connection to the returned
    /// address (or use [`SsrfPolicy::approve`] and pin to all of them).
    pub async fn resolve_and_check(&self, url: &Url) -> Result<IpAddr, SsrfError> {
        self.approve(url).await.map(|t| t.addr().ip())
    }

    /// The outbound check: refuse a non-`http(s)` scheme, resolve the host,
    /// and refuse if **any** resolved address is blocked.
    ///
    /// - An IP-literal host is judged as written (the URL parser has already
    ///   turned decimal, octal and hex IPv4 spellings into the address they
    ///   denote); it is not resolved.
    /// - Known cloud-metadata host names are refused without a lookup.
    /// - The denylist (by host name) overrides everything, including the
    ///   allowlist. A host on the allowlist skips classification: that is
    ///   the operator's explicit, per-host escape hatch.
    ///
    /// Every blocked decision increments the metrics counter for its class.
    pub async fn approve(&self, url: &Url) -> Result<ApprovedTarget, SsrfError> {
        let host = url
            .host()
            .ok_or_else(|| SsrfError::MissingHost(url.to_string()))?;
        Self::require_http(url)?;
        let port = url.port_or_known_default().unwrap_or(80);
        let ips: Vec<IpAddr> = match host {
            url::Host::Ipv4(v4) => vec![IpAddr::V4(v4)],
            url::Host::Ipv6(v6) => vec![IpAddr::V6(v6)],
            url::Host::Domain(name) => {
                if is_known_metadata_hostname(name) {
                    self.record_block(IpClass::Reserved);
                    return Err(SsrfError::BlockedClass {
                        host: name.to_string(),
                        ip: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                        class: IpClass::Reserved,
                    });
                }
                tokio::net::lookup_host((name, port))
                    .await
                    .map_err(|e| SsrfError::DnsFailure {
                        host: name.to_string(),
                        source: e,
                    })?
                    .map(|sa| sa.ip())
                    .collect()
            }
        };
        self.check_resolved(url, &ips)
    }

    /// The decision half of [`SsrfPolicy::approve`], for a caller that
    /// resolved `url`'s host itself (for example with its own resolver):
    /// refuse a non-`http(s)` scheme, an empty answer, or an answer in which
    /// any address is blocked. Does no I/O.
    pub fn check_resolved(&self, url: &Url, ips: &[IpAddr]) -> Result<ApprovedTarget, SsrfError> {
        let host = url
            .host_str()
            .ok_or_else(|| SsrfError::MissingHost(url.to_string()))?;
        Self::require_http(url)?;
        let host_lower = host.to_ascii_lowercase();
        let Some(&first) = ips.first() else {
            return Err(SsrfError::NoAddresses {
                host: host.to_string(),
            });
        };

        // Denylist first: absolute override.
        if list_contains_host(&self.denylist, &host_lower) {
            self.record_block(IpClass::Reserved);
            return Err(SsrfError::Denylisted {
                host: host.to_string(),
                ip: first,
            });
        }

        // Allowlist short-circuit (by hostname).
        let allowlisted = list_contains_host(&self.allowlist, &host_lower);
        if !allowlisted {
            for &ip in ips {
                let class = Self::classify(ip);
                let permitted = match class {
                    IpClass::Public => true,
                    IpClass::Private => self.allow_private,
                    IpClass::Loopback => self.allow_loopback,
                    IpClass::LinkLocal => self.allow_link_local,
                    // Multicast and Reserved (incl. cloud metadata) are
                    // absolute — no toggle unlocks them; operators must
                    // allowlist explicitly by hostname.
                    IpClass::Multicast | IpClass::Reserved => false,
                };
                if !permitted {
                    self.record_block(class);
                    return Err(SsrfError::BlockedClass {
                        host: host.to_string(),
                        ip,
                        class,
                    });
                }
            }
        }

        let port = url.port_or_known_default().unwrap_or(80);
        let mut addrs: Vec<SocketAddr> = Vec::with_capacity(ips.len());
        for &ip in ips {
            let sa = SocketAddr::new(ip, port);
            if !addrs.contains(&sa) {
                addrs.push(sa);
            }
        }
        Ok(ApprovedTarget {
            url: url.clone(),
            addrs,
        })
    }

    fn require_http(url: &Url) -> Result<(), SsrfError> {
        match url.scheme() {
            "http" | "https" => Ok(()),
            other => Err(SsrfError::UnsupportedScheme(other.to_string())),
        }
    }

    fn record_block(&self, class: IpClass) {
        if let Some(m) = &self.metrics {
            m.record_ssrf_block(class);
        }
    }
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self::new()
    }
}

// --- classification ------------------------------------------------------

const fn v4net(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Net {
    Ipv4Net::new_assert(Ipv4Addr::new(a, b, c, d), len)
}

const fn v6net(s: [u16; 8], len: u8) -> Ipv6Net {
    Ipv6Net::new_assert(
        Ipv6Addr::new(s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]),
        len,
    )
}

/// IPv4 special-purpose blocks (RFC 6890 registry) that no toggle unlocks and
/// that the standard library's stable predicates do not name.
const V4_RESERVED: [Ipv4Net; 9] = [
    v4net(0, 0, 0, 0, 8),       // "this network" (RFC 1122), incl. 0.0.0.0
    v4net(100, 64, 0, 0, 10),   // shared address space / CGNAT (RFC 6598)
    v4net(192, 0, 0, 0, 24),    // IETF protocol assignments (RFC 6890)
    v4net(192, 0, 2, 0, 24),    // TEST-NET-1
    v4net(192, 88, 99, 0, 24),  // deprecated 6to4 relay anycast (RFC 7526)
    v4net(198, 18, 0, 0, 15),   // benchmarking (RFC 2544)
    v4net(198, 51, 100, 0, 24), // TEST-NET-2
    v4net(203, 0, 113, 0, 24),  // TEST-NET-3
    v4net(240, 0, 0, 0, 4),     // reserved for future use, incl. broadcast
];

/// IPv4-compatible addresses (deprecated `::a.b.c.d`, RFC 4291 2.5.5.1).
const V6_V4_COMPATIBLE: Ipv6Net = v6net([0, 0, 0, 0, 0, 0, 0, 0], 96);
/// IPv4-translated addresses (`::ffff:0:a.b.c.d`, RFC 2765).
const V6_V4_TRANSLATED: Ipv6Net = v6net([0, 0, 0, 0, 0xffff, 0, 0, 0], 96);
/// NAT64 well-known prefix (`64:ff9b::/96`, RFC 6052): a translator forwards
/// to the embedded IPv4 address.
const V6_NAT64_WELL_KNOWN: Ipv6Net = v6net([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96);
/// NAT64 local-use prefix (`64:ff9b:1::/48`, RFC 8215): a translator inside
/// the operator's own network.
const V6_NAT64_LOCAL_USE: Ipv6Net = v6net([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48);
/// 6to4 (`2002::/16`, RFC 3056): bits 16..48 embed the IPv4 gateway.
const V6_6TO4: Ipv6Net = v6net([0x2002, 0, 0, 0, 0, 0, 0, 0], 16);
/// Deprecated site-local (`fec0::/10`); treated as private.
const V6_SITE_LOCAL: Ipv6Net = v6net([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10);

/// IPv6 special-purpose blocks (RFC 6890 registry) that are not globally
/// reachable, or that tunnel to an address this check cannot see.
const V6_RESERVED: [Ipv6Net; 8] = [
    v6net([0x0100, 0, 0, 0, 0, 0, 0, 0], 64), // discard-only (RFC 6666)
    v6net([0x2001, 0, 0, 0, 0, 0, 0, 0], 32), // Teredo (RFC 4380): tunnels to an embedded IPv4
    v6net([0x2001, 0x2, 0, 0, 0, 0, 0, 0], 48), // benchmarking (RFC 5180)
    v6net([0x2001, 0x10, 0, 0, 0, 0, 0, 0], 28), // ORCHID (RFC 4843, deprecated)
    v6net([0x2001, 0x20, 0, 0, 0, 0, 0, 0], 28), // ORCHIDv2 (RFC 7343)
    v6net([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32), // documentation (RFC 3849)
    v6net([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20), // documentation (RFC 9637)
    v6net([0x5f00, 0, 0, 0, 0, 0, 0, 0], 16), // SRv6 SIDs (RFC 9602)
];

/// AWS EC2 instance-metadata endpoint over IPv6.
const V6_EC2_METADATA: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

fn classify_v4(v4: Ipv4Addr) -> IpClass {
    // Cloud metadata — AWS / GCP / Azure all use 169.254.169.254.
    // Classified `Reserved` so no toggle unlocks it; operators who
    // legitimately need it must allowlist by hostname.
    if v4 == Ipv4Addr::new(169, 254, 169, 254) {
        return IpClass::Reserved;
    }
    if v4.is_unspecified() || v4.is_broadcast() || v4.is_documentation() {
        return IpClass::Reserved;
    }
    if v4.is_loopback() {
        return IpClass::Loopback;
    }
    if v4.is_link_local() {
        return IpClass::LinkLocal;
    }
    if v4.is_multicast() {
        return IpClass::Multicast;
    }
    if v4.is_private() {
        return IpClass::Private;
    }
    if V4_RESERVED.iter().any(|net| net.contains(&v4)) {
        return IpClass::Reserved;
    }
    IpClass::Public
}

/// The IPv4 address in the low 32 bits of `v6`.
fn low_ipv4(v6: Ipv6Addr) -> Ipv4Addr {
    Ipv4Addr::from_bits(v6.to_bits() as u32)
}

fn classify_v6(v6: Ipv6Addr) -> IpClass {
    if v6 == V6_EC2_METADATA {
        return IpClass::Reserved;
    }
    if v6.is_unspecified() {
        return IpClass::Reserved;
    }
    if v6.is_loopback() {
        return IpClass::Loopback;
    }
    if v6.is_multicast() {
        return IpClass::Multicast;
    }

    // Forms that carry an IPv4 address the packet ends up at: judge that
    // address. `::ffff:a.b.c.d` (mapped) first, then the /96 embeddings.
    if let Some(v4) = v6.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    if V6_V4_COMPATIBLE.contains(&v6)
        || V6_V4_TRANSLATED.contains(&v6)
        || V6_NAT64_WELL_KNOWN.contains(&v6)
    {
        return classify_v4(low_ipv4(v6));
    }
    if V6_NAT64_LOCAL_USE.contains(&v6) {
        // The translator sits inside the operator's network, so even a
        // public embedded address is reached through private space.
        return match classify_v4(low_ipv4(v6)) {
            IpClass::Public => IpClass::Private,
            class => class,
        };
    }
    if V6_6TO4.contains(&v6) {
        return classify_v4(Ipv4Addr::from_bits((v6.to_bits() >> 80) as u32));
    }

    if v6.is_unicast_link_local() {
        return IpClass::LinkLocal;
    }
    if v6.is_unique_local() || V6_SITE_LOCAL.contains(&v6) {
        return IpClass::Private;
    }
    if V6_RESERVED.iter().any(|net| net.contains(&v6)) {
        return IpClass::Reserved;
    }
    IpClass::Public
}

// --- helpers -------------------------------------------------------------

fn list_contains_host(list: &[String], host_lower: &str) -> bool {
    list.iter().any(|entry| {
        let e = entry.trim().to_ascii_lowercase();
        // Allow entries of the form `host:port` — match on the host part.
        let e_host = e.split(':').next().unwrap_or(&e);
        !e_host.is_empty() && e_host == host_lower
    })
}

fn env_bool(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            matches!(v.as_str(), "1" | "true" | "yes" | "on")
        })
        .unwrap_or(false)
}

fn env_csv(key: &str) -> Vec<String> {
    std::env::var(key)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

// --- Sprint 9: row 114 free-function primitives --------------------------
//
// The JSS upstream (`src/utils/ssrf.js:15-157`) exposes two plain functions:
//   - `isSafeUrl(url)`   — sync URL-shape + IP-literal host check
//   - `resolveAndCheck(host)` — async DNS lookup + per-IP policy check
//
// These mirror that shape on top of the Rust aggregate. They use a
// maximally restrictive default policy (no toggles, no lists) so every
// blocked class is actually blocked, matching JSS defaults.

/// Sync primitive: accept a URL string, parse its shape, and refuse any
/// URL whose host is either absent or an IP literal in a blocked class.
///
/// Does **not** perform DNS resolution — use [`resolve_and_check`] for
/// that. Use this as a cheap pre-flight when you have a URL but not a
/// DNS resolver in scope (e.g. config validation, audit log emission).
///
/// Blocked IP-literal hosts cover: RFC 1918 private (10/8, 172.16/12,
/// 192.168/16), RFC 4193 unique-local (fc00::/7), loopback (127/8, ::1),
/// link-local (169.254/16, fe80::/10), multicast (224/4, ff00::/8),
/// cloud-metadata (169.254.169.254, fd00:ec2::254), and IETF-reserved
/// ranges. Known cloud-metadata hostnames
/// (`metadata.google.internal`, bare `metadata`) are also blocked
/// without DNS resolution.
///
/// Upstream parity: `JavaScriptSolidServer/src/utils/ssrf.js:15-157`.
pub fn is_safe_url(url: &str) -> Result<(), SsrfError> {
    let parsed = Url::parse(url).map_err(|_| SsrfError::MissingHost(url.to_string()))?;
    let host = parsed
        .host()
        .ok_or_else(|| SsrfError::MissingHost(url.to_string()))?;

    match host {
        url::Host::Ipv4(v4) => check_ip_safe(&v4.to_string(), IpAddr::V4(v4)),
        url::Host::Ipv6(v6) => check_ip_safe(&v6.to_string(), IpAddr::V6(v6)),
        url::Host::Domain(d) => {
            if is_known_metadata_hostname(d) {
                return Err(SsrfError::BlockedClass {
                    host: d.to_string(),
                    ip: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                    class: IpClass::Reserved,
                });
            }
            Ok(())
        }
    }
}

/// Async primitive: resolve `host` via DNS and check every returned
/// address against the restrictive default policy. Returns the first
/// resolved address on success; if any resolved address is blocked the
/// whole lookup is denied (we bind to the first address, so we must
/// refuse as soon as any rebinding target is known-bad).
///
/// Accepts either `host` or `host:port`. When no port is supplied, a
/// synthetic `:80` is used for the socket lookup — only the IP is
/// consulted.
///
/// Upstream parity: `JavaScriptSolidServer/src/utils/ssrf.js:15-157`.
pub async fn resolve_and_check(host: &str) -> Result<IpAddr, SsrfError> {
    // Cloud-metadata hostname short-circuit: refuse without a lookup
    // so operators cannot unintentionally leak metadata via a
    // malicious DNS record.
    if is_known_metadata_hostname(host) {
        return Err(SsrfError::BlockedClass {
            host: host.to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            class: IpClass::Reserved,
        });
    }

    let lookup_target = if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:80")
    };
    let addrs =
        tokio::net::lookup_host(&lookup_target)
            .await
            .map_err(|e| SsrfError::DnsFailure {
                host: host.to_string(),
                source: e,
            })?;

    let mut first: Option<IpAddr> = None;
    for sock in addrs {
        let ip = sock.ip();
        check_ip_safe(host, ip)?;
        if first.is_none() {
            first = Some(ip);
        }
    }
    first.ok_or_else(|| SsrfError::NoAddresses {
        host: host.to_string(),
    })
}

/// [`SsrfPolicy::approve`] under the strict default policy (no toggles, no
/// lists): the check for a URL a caller supplied.
///
/// An unparseable URL is refused as [`SsrfError::MissingHost`].
pub async fn approve_url(url: &str) -> Result<ApprovedTarget, SsrfError> {
    let parsed = Url::parse(url).map_err(|_| SsrfError::MissingHost(url.to_string()))?;
    SsrfPolicy::new().approve(&parsed).await
}

/// A `reqwest` client builder that can reach only `target`'s approved
/// addresses: the host resolves to them and nothing else (DNS rebinding
/// cannot swap the address after the check), no environment proxy is used
/// (a proxy would resolve and connect for us), and redirects are never
/// followed (a caller that follows them approves each hop with
/// [`SsrfPolicy::approve`] and builds a new client).
///
/// Add timeouts and other settings to the returned builder; do not add a
/// proxy or a redirect policy.
#[cfg(feature = "ssrf-client")]
pub fn pinned_client_builder(target: &ApprovedTarget) -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    match target.url().host() {
        // A name: resolve it only to the approved addresses.
        Some(url::Host::Domain(name)) => builder.resolve_to_addrs(name, target.addrs()),
        // An IP literal is connected to as written; it is the approved address.
        _ => builder,
    }
}

fn check_ip_safe(host: &str, ip: IpAddr) -> Result<(), SsrfError> {
    let class = SsrfPolicy::classify(ip);
    match class {
        IpClass::Public => Ok(()),
        IpClass::Private
        | IpClass::Loopback
        | IpClass::LinkLocal
        | IpClass::Multicast
        | IpClass::Reserved => Err(SsrfError::BlockedClass {
            host: host.to_string(),
            ip,
            class,
        }),
    }
}

fn is_known_metadata_hostname(host: &str) -> bool {
    // Strip optional port suffix for the hostname match.
    let host_only = host.split(':').next().unwrap_or(host);
    let lc = host_only.to_ascii_lowercase();
    // GCP publishes `metadata.google.internal` and `metadata` →
    // 169.254.169.254. AWS and Azure both use the bare IP literal,
    // which `check_ip_safe` already covers.
    matches!(
        lc.as_str(),
        "metadata.google.internal" | "metadata" | "metadata.goog"
    )
}

// --- unit tests ----------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn classify_rfc1918_private() {
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            IpClass::Private
        );
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))),
            IpClass::Private
        );
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            IpClass::Private
        );
    }

    #[test]
    fn classify_loopback() {
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            IpClass::Loopback
        );
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            IpClass::Loopback
        );
    }

    #[test]
    fn classify_public() {
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            IpClass::Public
        );
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            IpClass::Public
        );
    }

    #[test]
    fn classify_cloud_metadata() {
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))),
            IpClass::Reserved
        );
    }

    #[test]
    fn classify_ipv6_link_local() {
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6("fe80::1".parse().unwrap())),
            IpClass::LinkLocal
        );
    }

    #[test]
    fn classify_ipv6_ula() {
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6("fc00::1".parse().unwrap())),
            IpClass::Private
        );
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6("fd12:3456:789a::1".parse().unwrap())),
            IpClass::Private
        );
    }

    #[test]
    fn classify_ipv6_public() {
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6("2001:4860:4860::8888".parse().unwrap())),
            IpClass::Public
        );
    }

    // ----- R2-P0-04: IPv4-compatible IPv6 bypass ----------------------------

    #[test]
    fn classify_ipv4_compatible_loopback() {
        // ::127.0.0.1 — deprecated IPv4-compatible form of loopback
        let addr: Ipv6Addr = "::127.0.0.1".parse().unwrap();
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6(addr)),
            IpClass::Loopback,
            "::127.0.0.1 must be classified as Loopback"
        );
    }

    #[test]
    fn classify_ipv4_compatible_private_10() {
        // ::10.0.0.1 — deprecated IPv4-compatible form of RFC 1918
        let addr: Ipv6Addr = "::10.0.0.1".parse().unwrap();
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6(addr)),
            IpClass::Private,
            "::10.0.0.1 must be classified as Private"
        );
    }

    #[test]
    fn classify_ipv4_compatible_link_local_metadata() {
        // ::169.254.169.254 — deprecated IPv4-compatible cloud metadata
        let addr: Ipv6Addr = "::169.254.169.254".parse().unwrap();
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6(addr)),
            IpClass::Reserved,
            "::169.254.169.254 must be classified as Reserved (cloud metadata)"
        );
    }

    #[test]
    fn classify_ipv4_compatible_public() {
        // ::8.8.8.8 — public address in IPv4-compatible form
        let addr: Ipv6Addr = "::8.8.8.8".parse().unwrap();
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6(addr)),
            IpClass::Public,
            "::8.8.8.8 should be classified as Public"
        );
    }

    #[test]
    fn classify_6to4_private() {
        // 2002:c0a8:0101:: embeds 192.168.1.1
        let addr: Ipv6Addr = "2002:c0a8:0101::".parse().unwrap();
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6(addr)),
            IpClass::Private,
            "2002:c0a8:0101:: (6to4 embedding 192.168.1.1) must be Private"
        );
    }

    #[test]
    fn classify_6to4_loopback() {
        // 2002:7f00:0001:: embeds 127.0.0.1
        let addr: Ipv6Addr = "2002:7f00:0001::".parse().unwrap();
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6(addr)),
            IpClass::Loopback,
            "2002:7f00:0001:: (6to4 embedding 127.0.0.1) must be Loopback"
        );
    }

    #[test]
    fn classify_6to4_metadata() {
        // 2002:a9fe:a9fe:: embeds 169.254.169.254
        let addr: Ipv6Addr = "2002:a9fe:a9fe::".parse().unwrap();
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6(addr)),
            IpClass::Reserved,
            "2002:a9fe:a9fe:: (6to4 embedding 169.254.169.254) must be Reserved"
        );
    }

    #[test]
    fn classify_6to4_public() {
        // 2002:0808:0808:: embeds 8.8.8.8
        let addr: Ipv6Addr = "2002:0808:0808::".parse().unwrap();
        assert_eq!(
            SsrfPolicy::classify(IpAddr::V6(addr)),
            IpClass::Public,
            "2002:0808:0808:: (6to4 embedding 8.8.8.8) should be Public"
        );
    }

    #[test]
    fn blocks_ipv4_compatible_in_url() {
        // Verify the URL-level check catches the IPv4-compatible bypass
        assert_blocked("http://[::127.0.0.1]/", IpClass::Loopback);
        assert_blocked("http://[::10.0.0.1]/", IpClass::Private);
        assert_blocked("http://[::169.254.169.254]/", IpClass::Reserved);
    }

    #[test]
    fn blocks_6to4_in_url() {
        assert_blocked("http://[2002:c0a8:0101::]/", IpClass::Private);
        assert_blocked("http://[2002:7f00:0001::]/", IpClass::Loopback);
        assert_blocked("http://[2002:a9fe:a9fe::]/", IpClass::Reserved);
    }

    // ----- estate audit 2026-12-20: SP-SSRF-NAT64-TEREDO --------------------

    fn class_of(addr: &str) -> IpClass {
        SsrfPolicy::classify(addr.parse::<IpAddr>().expect("test address parses"))
    }

    #[test]
    fn classify_nat64_well_known_prefix_by_embedded_ipv4() {
        // 64:ff9b::/96 (RFC 6052): a NAT64 gateway forwards to the embedded
        // IPv4 address, so the class is that address's class.
        assert_eq!(class_of("64:ff9b::a00:1"), IpClass::Private);
        assert_eq!(class_of("64:ff9b::7f00:1"), IpClass::Loopback);
        assert_eq!(class_of("64:ff9b::a9fe:a9fe"), IpClass::Reserved);
        assert_eq!(class_of("64:ff9b::a9fe:101"), IpClass::LinkLocal);
        assert_eq!(class_of("64:ff9b::6440:1"), IpClass::Reserved); // CGNAT
        assert_eq!(class_of("64:ff9b::808:808"), IpClass::Public);
    }

    #[test]
    fn classify_nat64_local_use_prefix_is_never_public() {
        // 64:ff9b:1::/48 (RFC 8215) is for a translator inside the operator's
        // own network; even a public embedded address is reached through it.
        assert_eq!(class_of("64:ff9b:1::a00:1"), IpClass::Private);
        assert_eq!(class_of("64:ff9b:1::7f00:1"), IpClass::Loopback);
        assert_eq!(class_of("64:ff9b:1::808:808"), IpClass::Private);
    }

    #[test]
    fn classify_teredo_is_reserved() {
        assert_eq!(class_of("2001:0::1"), IpClass::Reserved);
        assert_eq!(
            class_of("2001:0:4136:e378:8000:63bf:3fff:fdd2"),
            IpClass::Reserved
        );
    }

    #[test]
    fn classify_siit_translated_by_embedded_ipv4() {
        // ::ffff:0:0:0/96 (RFC 2765 IPv4-translated).
        assert_eq!(class_of("::ffff:0:a00:1"), IpClass::Private);
        assert_eq!(class_of("::ffff:0:7f00:1"), IpClass::Loopback);
    }

    #[test]
    fn classify_other_special_purpose_ipv6_is_reserved() {
        for addr in [
            "100::1",          // discard-only
            "2001:2::1",       // benchmarking
            "2001:10::1",      // ORCHID
            "2001:20::1",      // ORCHIDv2
            "2001:db8::1",     // documentation
            "3fff::1",         // documentation (RFC 9637)
            "5f00::1",         // SRv6 SIDs
        ] {
            assert_eq!(class_of(addr), IpClass::Reserved, "{addr}");
        }
        // Next to Teredo, ordinary global unicast stays public.
        assert_eq!(class_of("2001:4860:4860::8888"), IpClass::Public);
        assert_eq!(class_of("2a00:1450:4001::1"), IpClass::Public);
    }

    #[test]
    fn classify_every_class_for_both_families() {
        let cases = [
            ("127.0.0.1", IpClass::Loopback),
            ("::1", IpClass::Loopback),
            ("169.254.1.1", IpClass::LinkLocal),
            ("fe80::1", IpClass::LinkLocal),
            ("10.1.2.3", IpClass::Private),
            ("172.16.0.1", IpClass::Private),
            ("192.168.0.1", IpClass::Private),
            ("fc00::1", IpClass::Private),
            ("fd12::1", IpClass::Private),
            ("fec0::1", IpClass::Private),
            ("100.64.0.1", IpClass::Reserved),
            ("100.127.255.254", IpClass::Reserved),
            ("224.0.0.1", IpClass::Multicast),
            ("ff02::1", IpClass::Multicast),
            ("0.0.0.0", IpClass::Reserved),
            ("::", IpClass::Reserved),
            ("255.255.255.255", IpClass::Reserved),
            ("169.254.169.254", IpClass::Reserved),
            ("fd00:ec2::254", IpClass::Reserved),
            ("::ffff:127.0.0.1", IpClass::Loopback),
            ("::ffff:10.0.0.1", IpClass::Private),
            ("::ffff:169.254.169.254", IpClass::Reserved),
            ("::ffff:100.64.0.1", IpClass::Reserved),
            ("::ffff:8.8.8.8", IpClass::Public),
            ("8.8.8.8", IpClass::Public),
            ("100.63.255.255", IpClass::Public),
            ("100.128.0.0", IpClass::Public),
        ];
        for (addr, want) in cases {
            assert_eq!(class_of(addr), want, "{addr}");
        }
    }

    #[test]
    fn blocks_nat64_and_teredo_in_url() {
        assert_blocked("http://[64:ff9b::a00:1]/", IpClass::Private);
        assert_blocked("http://[64:ff9b::7f00:1]/", IpClass::Loopback);
        assert_blocked("http://[2001:0::1]/", IpClass::Reserved);
    }

    #[test]
    fn blocks_alternative_ipv4_spellings_in_url() {
        // WHATWG URL parsing turns these into the IPv4 they denote; the
        // check must see the parsed address, not the text.
        assert_blocked("http://2130706433/", IpClass::Loopback); // decimal 127.0.0.1
        assert_blocked("http://0x7f000001/", IpClass::Loopback); // hex
        assert_blocked("http://0177.0.0.1/", IpClass::Loopback); // octal
        assert_blocked("http://0x7f.1/", IpClass::Loopback); // mixed, short form
        assert_blocked("http://012.1/", IpClass::Private); // octal 10.0.0.1
        assert_blocked("http://167772161/", IpClass::Private); // decimal 10.0.0.1
        assert_blocked("http://0xa9fea9fe/", IpClass::Reserved); // 169.254.169.254
        assert_blocked("http://[::ffff:127.0.0.1]/", IpClass::Loopback);
        assert_blocked("http://[::ffff:7f00:1]/", IpClass::Loopback);
        assert_blocked("http://[::ffff:a9fe:a9fe]/", IpClass::Reserved);
    }

    #[tokio::test]
    async fn policy_refuses_non_http_schemes() {
        let policy = SsrfPolicy::new();
        for raw in ["ftp://8.8.8.8/", "gopher://8.8.8.8:70/", "ws://8.8.8.8/"] {
            let url = Url::parse(raw).unwrap();
            match policy.resolve_and_check(&url).await {
                Err(SsrfError::UnsupportedScheme(s)) => assert_eq!(s, url.scheme()),
                other => panic!("{raw}: expected UnsupportedScheme, got {other:?}"),
            }
        }
    }

    #[test]
    fn policy_refuses_when_any_resolved_address_is_blocked() {
        // A name answering with one public and one private address: the
        // client could connect to either, so the whole answer is refused.
        let policy = SsrfPolicy::new();
        let url = Url::parse("https://mixed.example/").unwrap();
        let ips: [IpAddr; 3] = [
            "8.8.8.8".parse().unwrap(),
            "2001:4860:4860::8888".parse().unwrap(),
            "10.0.0.7".parse().unwrap(),
        ];
        match policy.check_resolved(&url, &ips) {
            Err(SsrfError::BlockedClass { ip, class, .. }) => {
                assert_eq!(ip, ips[2]);
                assert_eq!(class, IpClass::Private);
            }
            other => panic!("expected BlockedClass(Private), got {other:?}"),
        }
        // The same answer without the private address is approved, with
        // every address kept for pinning and the scheme's port applied.
        let ok = policy.check_resolved(&url, &ips[..2]).unwrap();
        assert_eq!(
            ok.addrs(),
            &[
                SocketAddr::new(ips[0], 443),
                SocketAddr::new(ips[1], 443)
            ]
        );
        assert_eq!(ok.host(), "mixed.example");
    }

    #[test]
    fn policy_refuses_an_empty_answer() {
        let url = Url::parse("https://nothing.example/").unwrap();
        assert!(matches!(
            SsrfPolicy::new().check_resolved(&url, &[]),
            Err(SsrfError::NoAddresses { .. })
        ));
    }

    #[test]
    fn policy_toggles_unlock_only_their_class() {
        let url = Url::parse("http://relay.internal:7777/").unwrap();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let ten: IpAddr = "10.0.0.1".parse().unwrap();
        let loopback_only = SsrfPolicy::new().with_allow_loopback(true);
        assert!(loopback_only.check_resolved(&url, &[lo]).is_ok());
        assert!(loopback_only.check_resolved(&url, &[lo, ten]).is_err());
        // No toggle unlocks metadata.
        let all = SsrfPolicy::new()
            .with_allow_loopback(true)
            .with_allow_private(true)
            .with_allow_link_local(true);
        let meta: IpAddr = "169.254.169.254".parse().unwrap();
        assert!(all.check_resolved(&url, &[meta]).is_err());
    }

    #[tokio::test]
    async fn approve_judges_literals_without_dns() {
        for raw in [
            "http://2130706433/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::a00:1]/",
            "https://[2001::1]/",
        ] {
            assert!(
                matches!(
                    approve_url(raw).await,
                    Err(SsrfError::BlockedClass { .. })
                ),
                "{raw} must be refused"
            );
        }
        let ok = approve_url("https://[2001:4860:4860::8888]:8443/x").await.unwrap();
        assert_eq!(
            ok.addr(),
            "[2001:4860:4860::8888]:8443".parse::<SocketAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn approve_refuses_metadata_names_and_localhost() {
        assert!(matches!(
            approve_url("http://metadata.google.internal/").await,
            Err(SsrfError::BlockedClass {
                class: IpClass::Reserved,
                ..
            })
        ));
        // `localhost` resolves (to loopback) on every conformant host.
        match approve_url("http://localhost:1/").await {
            Err(SsrfError::BlockedClass { class, .. }) => assert_eq!(class, IpClass::Loopback),
            Err(SsrfError::DnsFailure { .. }) | Err(SsrfError::NoAddresses { .. }) => {}
            other => panic!("localhost must be refused, got {other:?}"),
        }
    }

    /// The pinned client reaches the approved address even though the name
    /// never resolves: it does not consult DNS again, so a second answer
    /// cannot redirect the connection.
    #[cfg(feature = "ssrf-client")]
    #[tokio::test]
    async fn pinned_client_connects_only_to_the_approved_address() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
        });
        let url = Url::parse(&format!("http://never-resolves.invalid:{port}/")).unwrap();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let target = SsrfPolicy::new()
            .with_allow_loopback(true)
            .check_resolved(&url, &[lo])
            .unwrap();
        let client = pinned_client_builder(&target).build().unwrap();
        let rsp = client.get(url.as_str()).send().await.unwrap();
        assert_eq!(rsp.status().as_u16(), 204);
    }

    #[test]
    fn default_policy_blocks_private() {
        let p = SsrfPolicy::new();
        assert!(!p.allow_private);
        assert!(!p.allow_loopback);
        assert!(!p.allow_link_local);
    }

    // ----- Sprint 9 row 114: free-function primitives -------------------

    fn assert_blocked(url: &str, want_class: IpClass) {
        match is_safe_url(url) {
            Err(SsrfError::BlockedClass { class, .. }) => assert_eq!(
                class, want_class,
                "url {url} blocked with {class:?}, wanted {want_class:?}"
            ),
            Err(other) => panic!("url {url} rejected with unexpected error: {other}"),
            Ok(()) => panic!("url {url} accepted but expected block for {want_class:?}"),
        }
    }

    #[test]
    fn blocks_rfc1918_addresses() {
        let cases = [
            "http://10.0.0.1/",
            "http://10.255.255.255/",
            "http://172.16.0.1/",
            "http://172.31.255.255/",
            "http://192.168.0.1/",
            "http://192.168.255.255/",
            "http://[fc00::1]/",
            "http://[fd00::1]/",
        ];
        for url in cases {
            assert_blocked(url, IpClass::Private);
        }
    }

    #[test]
    fn blocks_loopback() {
        assert_blocked("http://127.0.0.1/", IpClass::Loopback);
        assert_blocked("http://127.255.255.254/", IpClass::Loopback);
        assert_blocked("http://[::1]/", IpClass::Loopback);
    }

    #[test]
    fn blocks_link_local() {
        assert_blocked("http://169.254.1.1/", IpClass::LinkLocal);
        assert_blocked("http://169.254.254.254/", IpClass::LinkLocal);
        assert_blocked("http://[fe80::1]/", IpClass::LinkLocal);
    }

    #[test]
    fn blocks_aws_metadata_ip() {
        // AWS/Azure/GCP all share the 169.254.169.254 literal.
        assert_blocked(
            "http://169.254.169.254/latest/meta-data/",
            IpClass::Reserved,
        );
        assert_blocked(
            "http://[fd00:ec2::254]/latest/meta-data/",
            IpClass::Reserved,
        );
    }

    #[tokio::test]
    async fn blocks_aws_metadata_hostname() {
        assert_blocked(
            "http://metadata.google.internal/computeMetadata/v1/",
            IpClass::Reserved,
        );
        match resolve_and_check("metadata.google.internal").await {
            Err(SsrfError::BlockedClass { class, .. }) => assert_eq!(class, IpClass::Reserved),
            other => panic!("expected BlockedClass for metadata.google.internal, got {other:?}"),
        }
        match resolve_and_check("metadata").await {
            Err(SsrfError::BlockedClass { class, .. }) => assert_eq!(class, IpClass::Reserved),
            other => panic!("expected BlockedClass for bare 'metadata', got {other:?}"),
        }
    }

    #[test]
    fn allows_public_ipv4() {
        assert!(is_safe_url("https://8.8.8.8/").is_ok());
        assert!(is_safe_url("https://1.1.1.1/").is_ok());
        assert!(is_safe_url("https://93.184.216.34/").is_ok());
    }

    #[test]
    fn allows_public_ipv6() {
        assert!(is_safe_url("https://[2001:4860:4860::8888]/").is_ok());
        assert!(is_safe_url("https://[2606:4700:4700::1111]/").is_ok());
    }

    #[test]
    fn rejects_malformed_url() {
        match is_safe_url("not a url") {
            Err(SsrfError::MissingHost(_)) => {}
            other => panic!("expected MissingHost for malformed url, got {other:?}"),
        }
        match is_safe_url("") {
            Err(SsrfError::MissingHost(_)) => {}
            other => panic!("expected MissingHost for empty url, got {other:?}"),
        }
    }

    #[test]
    fn rejects_http_without_host() {
        match is_safe_url("file:///etc/passwd") {
            Err(SsrfError::MissingHost(_)) => {}
            other => panic!("expected MissingHost for file URL, got {other:?}"),
        }
    }

    // ----- Sprint 12: DNS resolution failure blocks request ----------------
    //
    // JSS commit 4dbf039: when DNS resolution fails the request must be
    // blocked — never fall through to a permissive default.

    #[tokio::test]
    async fn dns_failure_blocks_request() {
        // Use an unresolvable hostname (RFC 6761 §6.4: `.invalid` is
        // guaranteed to never resolve).
        let result = resolve_and_check("this-host-does-not-exist.invalid").await;
        match result {
            Err(SsrfError::DnsFailure { host, .. }) => {
                assert_eq!(host, "this-host-does-not-exist.invalid");
            }
            Err(SsrfError::NoAddresses { host, .. }) => {
                // Some resolvers return empty results instead of an
                // error — both are acceptable block outcomes.
                assert_eq!(host, "this-host-does-not-exist.invalid");
            }
            Err(other) => {
                panic!("expected DnsFailure or NoAddresses for unresolvable host, got {other:?}")
            }
            Ok(ip) => panic!("expected DNS failure for unresolvable host, got Ok({ip})"),
        }
    }

    #[tokio::test]
    async fn policy_dns_failure_blocks_request() {
        // Same test through the SsrfPolicy aggregate.
        let policy = SsrfPolicy::new();
        let url =
            Url::parse("https://this-host-does-not-exist.invalid/resource").expect("valid URL");
        let result = policy.resolve_and_check(&url).await;
        match result {
            Err(SsrfError::DnsFailure { host, .. }) => {
                assert!(host.contains("this-host-does-not-exist.invalid"));
            }
            Err(SsrfError::NoAddresses { host, .. }) => {
                assert!(host.contains("this-host-does-not-exist.invalid"));
            }
            Err(other) => panic!("expected DnsFailure/NoAddresses through policy, got {other:?}"),
            Ok(ip) => panic!("expected DNS failure through policy, got Ok({ip})"),
        }
    }
}
