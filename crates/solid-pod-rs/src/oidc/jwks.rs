//! SSRF-guarded JWKS + OIDC discovery fetcher (Sprint 5 P0-2).
//!
//! Upstream hazard this module closes: `verify_access_token` currently
//! takes a caller-supplied HS256 secret. JSS parity requires the pod
//! to fetch the OP's signing keys via OIDC discovery — a *network*
//! operation touching attacker-influenceable URLs. Without an SSRF
//! guard on both the issuer URL and the indirected `jwks_uri`, a
//! malicious or mis-registered OP can pivot the fetch at cloud
//! metadata, internal services, or loopback.
//!
//! Defences layered here (all required for the module to be safe):
//!
//! 1. **`SsrfPolicy::resolve_and_check`** runs twice — once for the
//!    issuer URL and *again* for the jwks_uri returned by discovery.
//!    Approval of the issuer does not grant approval for the jwks_uri.
//! 2. **TCP pinning** via `reqwest::ClientBuilder::resolve` — the
//!    connect-time DNS lookup is replaced with the IP the policy
//!    approved, defeating DNS-rebinding between check and connect.
//! 3. **Issuer fixation** — the `issuer` field of the discovery
//!    document must equal the URL the pod fetched it from (modulo
//!    trailing-slash), matching OIDC Core §3 and RFC 8414 §3.3.
//! 4. **Bounded timeouts** — per-request 10s hard cap so a wedged OP
//!    cannot tie up the pod's request queue.
//! 5. **Cache with TTL** — successful discovery documents and JWKS
//!    are memoised for 900s (JSS parity), amortising the cost of the
//!    SSRF resolve+connect handshake across many verifications.
//! 6. **No redirects** — discovery and JWKS endpoints must respond
//!    directly. A redirect destination has not passed the policy check
//!    or address pinning, so automatic redirect following is disabled.
//!
//! This module is feature-gated behind `oidc`. The aggregate entry
//! point for callers is [`CachedFetcher`]; the bare [`fetch_oidc_config`]
//! / [`fetch_jwks`] functions are exposed for tests and specialised
//! call sites that manage their own caching strategy.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::JwkSet;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tracing::debug;
use url::Url;

use crate::error::PodError;
use crate::security::ssrf::SsrfPolicy;

/// Default fetch timeout. Chosen to match JSS upstream (10s) and to
/// stay well below typical HTTP handler budgets.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest discovery document or JWKS body accepted, in bytes. Real
/// documents are a few kilobytes; the cap stops a hostile OP from making
/// the pod buffer an arbitrarily large response.
const MAX_FETCH_BODY_BYTES: usize = 256 * 1024;

/// Most issuers each cache holds. Insertion drops expired entries first and
/// then the oldest, so an attacker presenting many distinct issuers cannot
/// grow either map without bound.
const MAX_CACHE_ENTRIES: usize = 1024;

/// Insert into a TTL map within [`MAX_CACHE_ENTRIES`]: expired entries are
/// dropped, and if the map is still full the oldest entry makes room.
fn insert_bounded<V>(
    map: &mut HashMap<String, V>,
    key: String,
    value: V,
    ttl: Duration,
    fetched: impl Fn(&V) -> Instant,
) {
    map.retain(|_, v| fetched(v).elapsed() <= ttl);
    if !map.contains_key(&key) && map.len() >= MAX_CACHE_ENTRIES {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| fetched(v))
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
    map.insert(key, value);
}

/// Default cache TTL for both discovery docs and JWKS, matching JSS.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(900);

// ---------------------------------------------------------------------------
// Discovery document
// ---------------------------------------------------------------------------

/// Minimal deserialisation shape for the OP's
/// `/.well-known/openid-configuration` response. Only fields the pod
/// actually consults are strongly-typed; anything else an OP publishes
/// round-trips through `serde(flatten)` so we never reject on unknown
/// fields.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OidcDiscoveryDoc {
    pub issuer: String,
    pub jwks_uri: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub registration_endpoint: Option<String>,
    #[serde(default)]
    pub scopes_supported: Option<Vec<String>>,
    /// Preserve OP-specific metadata the pod doesn't currently
    /// interpret. Keeps us forward-compatible with OP extensions.
    #[serde(flatten, default)]
    pub extra: HashMap<String, serde_json::Value>,
}

// ---------------------------------------------------------------------------
// Caches
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CachedConfig {
    fetched: Instant,
    doc: OidcDiscoveryDoc,
}

#[derive(Clone)]
struct CachedJwks {
    fetched: Instant,
    set: JwkSet,
}

/// TTL cache keyed by issuer URL (as a string) holding
/// [`OidcDiscoveryDoc`] entries.
pub struct OidcConfigCache {
    ttl: Duration,
    inner: Arc<RwLock<HashMap<String, CachedConfig>>>,
}

impl OidcConfigCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Returns the cached document if present and still fresh.
    pub fn get(&self, issuer: &str) -> Option<OidcDiscoveryDoc> {
        let guard = self.inner.read().ok()?;
        let entry = guard.get(issuer)?;
        if entry.fetched.elapsed() <= self.ttl {
            Some(entry.doc.clone())
        } else {
            None
        }
    }

    fn put(&self, issuer: String, doc: OidcDiscoveryDoc) {
        if let Ok(mut guard) = self.inner.write() {
            insert_bounded(
                &mut guard,
                issuer,
                CachedConfig {
                    fetched: Instant::now(),
                    doc,
                },
                self.ttl,
                |c| c.fetched,
            );
        }
    }
}

impl Default for OidcConfigCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_TTL)
    }
}

/// TTL cache keyed by issuer URL holding [`JwkSet`] entries.
pub struct JwksCache {
    ttl: Duration,
    inner: Arc<RwLock<HashMap<String, CachedJwks>>>,
}

impl JwksCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Returns the cached JwkSet if present and still fresh.
    pub fn get(&self, issuer: &str) -> Option<JwkSet> {
        let guard = self.inner.read().ok()?;
        let entry = guard.get(issuer)?;
        if entry.fetched.elapsed() <= self.ttl {
            Some(entry.set.clone())
        } else {
            None
        }
    }

    fn put(&self, issuer: String, set: JwkSet) {
        if let Ok(mut guard) = self.inner.write() {
            insert_bounded(
                &mut guard,
                issuer,
                CachedJwks {
                    fetched: Instant::now(),
                    set,
                },
                self.ttl,
                |c| c.fetched,
            );
        }
    }
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_TTL)
    }
}

// ---------------------------------------------------------------------------
// Core fetch primitives
// ---------------------------------------------------------------------------

/// Normalise an issuer URL to its string form with no trailing slash,
/// for comparison against the `issuer` field of the discovery doc.
fn canonical_issuer(u: &Url) -> String {
    u.as_str().trim_end_matches('/').to_string()
}

/// Build a reqwest client whose DNS resolver for `host` is pinned to
/// `ip:port`. This defeats DNS rebinding between the SSRF check and
/// the subsequent TCP connect: the kernel connects to the approved IP
/// even if the OS resolver would now hand back a different address.
fn pinned_client(
    base: &Client,
    host: &str,
    ip: std::net::IpAddr,
    port: u16,
) -> reqwest::Result<Client> {
    // We deliberately build a fresh client rather than clone-and-mutate
    // `base` because reqwest's builder consumes itself. The base client
    // is retained so call sites can carry shared connection-pool
    // settings (e.g. tls configuration) — we mirror its timeout.
    let _ = base; // reserved for future shared config
    reqwest::Client::builder()
        // Never via an environment proxy (it would bypass the pin).
        .no_proxy()
        .resolve(host, SocketAddr::new(ip, port))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(FETCH_TIMEOUT)
        .build()
}

/// Read a response body, refusing more than [`MAX_FETCH_BODY_BYTES`]. A
/// declared `Content-Length` over the cap is refused before any read; the
/// chunked read enforces the same cap when the length is absent or false.
async fn read_capped(mut resp: reqwest::Response, what: &str) -> Result<Vec<u8>, PodError> {
    let too_large = || {
        PodError::Backend(format!(
            "{what} body too large (over {MAX_FETCH_BODY_BYTES} bytes)"
        ))
    };
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_FETCH_BODY_BYTES as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| PodError::Backend(format!("{what} read failed: {e}")))?
    {
        if body.len() + chunk.len() > MAX_FETCH_BODY_BYTES {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Fetch the OP's OIDC discovery document with SSRF enforcement and
/// issuer-fixation validation. The returned doc is *not* cached — call
/// [`CachedFetcher::config`] if you want caching.
pub async fn fetch_oidc_config(
    issuer: &Url,
    ssrf: &SsrfPolicy,
    client: &Client,
) -> Result<OidcDiscoveryDoc, PodError> {
    let approved_ip = ssrf
        .resolve_and_check(issuer)
        .await
        .map_err(|e| PodError::Nip98(format!("issuer SSRF: {e}")))?;

    let host = issuer
        .host_str()
        .ok_or_else(|| PodError::Nip98(format!("issuer URL missing host: {issuer}")))?
        .to_string();
    let port = issuer
        .port_or_known_default()
        .unwrap_or(match issuer.scheme() {
            "https" => 443,
            _ => 80,
        });

    let pinned = pinned_client(client, &host, approved_ip, port)
        .map_err(|e| PodError::Backend(format!("reqwest client build failed: {e}")))?;

    // Build the `/.well-known/openid-configuration` URL by joining
    // against the issuer base. `Url::join` handles trailing slashes
    // correctly.
    let discovery_url = {
        // Ensure base has a trailing slash so `join` appends rather
        // than replaces the final segment.
        let base = if issuer.path().ends_with('/') {
            issuer.clone()
        } else {
            let mut u = issuer.clone();
            u.set_path(&format!("{}/", u.path()));
            u
        };
        base.join(".well-known/openid-configuration")?
    };

    let resp = pinned
        .get(discovery_url.clone())
        .send()
        .await
        .map_err(|e| PodError::Backend(format!("discovery fetch failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(PodError::Backend(format!(
            "discovery returned HTTP {}",
            resp.status()
        )));
    }
    let bytes = read_capped(resp, "discovery").await?;
    let doc: OidcDiscoveryDoc = serde_json::from_slice(&bytes)
        .map_err(|e| PodError::Backend(format!("discovery parse failed: {e}")))?;

    // Issuer-fixation defence (OIDC Core §3, RFC 8414 §3.3). A
    // malicious OP that hijacks an issuer URL cannot substitute its
    // own identifier and get it accepted.
    let expected = canonical_issuer(issuer);
    let claimed = doc.issuer.trim_end_matches('/');
    if claimed != expected {
        return Err(PodError::Nip98(format!(
            "issuer fixation: discovery doc issuer '{claimed}' does not match fetch URL '{expected}'"
        )));
    }

    debug!(issuer = %expected, jwks_uri = %doc.jwks_uri, "fetched OIDC discovery doc");
    Ok(doc)
}

/// Fetch the JWKS for an issuer, running SSRF checks on *both* the
/// issuer URL and the indirected `jwks_uri`. The jwks_uri approval is
/// independent: an attacker who controls the discovery doc cannot
/// cause a second fetch to bypass policy by reusing the first
/// approval.
pub async fn fetch_jwks(
    issuer: &Url,
    ssrf: &SsrfPolicy,
    client: &Client,
) -> Result<JwkSet, PodError> {
    let doc = fetch_oidc_config(issuer, ssrf, client).await?;
    fetch_jwks_for_doc(issuer, &doc, ssrf, client).await
}

/// Fetch the JWKS named by an already validated discovery document.
async fn fetch_jwks_for_doc(
    issuer: &Url,
    doc: &OidcDiscoveryDoc,
    ssrf: &SsrfPolicy,
    client: &Client,
) -> Result<JwkSet, PodError> {
    let jwks_url = Url::parse(&doc.jwks_uri)
        .map_err(|e| PodError::Nip98(format!("malformed jwks_uri '{}': {e}", doc.jwks_uri)))?;

    // Re-run the SSRF guard. DO NOT reuse the issuer approval; the
    // jwks_uri host may legitimately differ from the issuer host (and,
    // more importantly, an attacker may want it to).
    let approved_ip = ssrf
        .resolve_and_check(&jwks_url)
        .await
        .map_err(|e| PodError::Nip98(format!("jwks_uri SSRF: {e}")))?;

    let host = jwks_url
        .host_str()
        .ok_or_else(|| PodError::Nip98(format!("jwks_uri missing host: {jwks_url}")))?
        .to_string();
    let port = jwks_url
        .port_or_known_default()
        .unwrap_or(match jwks_url.scheme() {
            "https" => 443,
            _ => 80,
        });

    let pinned = pinned_client(client, &host, approved_ip, port)
        .map_err(|e| PodError::Backend(format!("reqwest client build failed: {e}")))?;

    let resp = pinned
        .get(jwks_url.clone())
        .send()
        .await
        .map_err(|e| PodError::Backend(format!("jwks fetch failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(PodError::Backend(format!(
            "jwks returned HTTP {}",
            resp.status()
        )));
    }
    let bytes = read_capped(resp, "jwks").await?;
    let set: JwkSet = serde_json::from_slice(&bytes)
        .map_err(|e| PodError::Backend(format!("jwks parse failed: {e}")))?;

    debug!(issuer = %canonical_issuer(issuer), keys = set.keys.len(), "fetched JWKS");
    Ok(set)
}

// ---------------------------------------------------------------------------
// Aggregate cached fetcher
// ---------------------------------------------------------------------------

/// Caching wrapper around [`fetch_oidc_config`] and [`fetch_jwks`]. A
/// single instance is safe to share across tasks (all state is behind
/// `Arc`/`RwLock`). The struct owns its caches and the SSRF policy.
pub struct CachedFetcher {
    config_cache: OidcConfigCache,
    jwks_cache: JwksCache,
    ssrf: Arc<SsrfPolicy>,
    client: Client,
}

impl CachedFetcher {
    pub fn new(
        config_cache: OidcConfigCache,
        jwks_cache: JwksCache,
        ssrf: Arc<SsrfPolicy>,
        client: Client,
    ) -> Self {
        Self {
            config_cache,
            jwks_cache,
            ssrf,
            client,
        }
    }

    /// Construct a fetcher with default (900s) TTLs and a shared SSRF
    /// policy. Convenience for operator code that does not need fine
    /// control over cache sizes.
    pub fn with_defaults(ssrf: Arc<SsrfPolicy>, client: Client) -> Self {
        Self::new(
            OidcConfigCache::default(),
            JwksCache::default(),
            ssrf,
            client,
        )
    }

    /// Fetch the discovery document for `issuer`, consulting the cache
    /// first. A cache miss triggers a full SSRF-guarded fetch.
    pub async fn config(&self, issuer: &Url) -> Result<OidcDiscoveryDoc, PodError> {
        let key = canonical_issuer(issuer);
        if let Some(cached) = self.config_cache.get(&key) {
            return Ok(cached);
        }
        let doc = fetch_oidc_config(issuer, &self.ssrf, &self.client).await?;
        self.config_cache.put(key, doc.clone());
        Ok(doc)
    }

    /// Fetch the JWKS for `issuer`, consulting the cache first. A
    /// cache miss runs both SSRF checks (issuer + jwks_uri) and both
    /// network fetches.
    pub async fn jwks(&self, issuer: &Url) -> Result<JwkSet, PodError> {
        let key = canonical_issuer(issuer);
        if let Some(cached) = self.jwks_cache.get(&key) {
            return Ok(cached);
        }
        // Reuse (and populate) the discovery cache rather than refetching.
        let doc = self.config(issuer).await?;
        let set = fetch_jwks_for_doc(issuer, &doc, &self.ssrf, &self.client).await?;
        self.jwks_cache.put(key, set.clone());
        Ok(set)
    }
}

impl CachedFetcher {
    /// Verify an access token by resolving the issuer's JWKS through the
    /// cache. Combines JWKS cache lookup with
    /// [`super::verify_access_token`] — call sites that previously
    /// fetched the JWKS on every request can switch to this single method
    /// to gain per-issuer caching.
    ///
    /// `dpop_jkt` and `now` are forwarded to the underlying verifier.
    pub async fn verify_access_token_cached(
        &self,
        token: &str,
        issuer: &str,
        dpop_jkt: &str,
        now: u64,
    ) -> Result<super::AccessTokenVerified, crate::error::PodError> {
        self.verify_access_token_cached_with_policy(
            token,
            issuer,
            dpop_jkt,
            now,
            &super::AccessTokenPolicy::default(),
        )
        .await
    }

    /// As [`Self::verify_access_token_cached`] with an explicit
    /// [`super::AccessTokenPolicy`] (expected audience).
    pub async fn verify_access_token_cached_with_policy(
        &self,
        token: &str,
        issuer: &str,
        dpop_jkt: &str,
        now: u64,
        policy: &super::AccessTokenPolicy,
    ) -> Result<super::AccessTokenVerified, crate::error::PodError> {
        let issuer_url = Url::parse(issuer)
            .map_err(|e| crate::error::PodError::Nip98(format!("bad issuer URL: {e}")))?;
        let keyset = self.jwks(&issuer_url).await?;
        let key = super::TokenVerifyKey::Asymmetric(keyset);
        super::verify_access_token_with_policy(token, &key, issuer, dpop_jkt, now, policy)
    }
}

/// Default per-issuer JWKS cache TTL used by
/// [`CachedFetcher::with_short_ttl`] — 5 minutes. Shorter than the
/// default 900s to bound how long a rotated key remains trusted.
pub const SHORT_CACHE_TTL: Duration = Duration::from_secs(300);

impl CachedFetcher {
    /// Construct a fetcher with short (5 min) TTLs for both discovery
    /// and JWKS caches. Suitable for resource servers that verify tokens
    /// on every request and want freshness within a key-rotation window.
    pub fn with_short_ttl(ssrf: Arc<SsrfPolicy>, client: Client) -> Self {
        Self::new(
            OidcConfigCache::new(SHORT_CACHE_TTL),
            JwksCache::new(SHORT_CACHE_TTL),
            ssrf,
            client,
        )
    }
}

// ---------------------------------------------------------------------------
// Unit tests (fast, no network)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A client that reads `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` carries a
    /// proxy matcher, which reqwest's `Debug` shows as `proxies`; one built
    /// with `.no_proxy()` does not. A pinned client must have none, or the
    /// pinned address would not be the one connected to (review A4).
    #[test]
    fn the_pinned_client_uses_no_proxy() {
        let base = Client::new();
        let client =
            pinned_client(&base, "op.example", "203.0.113.5".parse().unwrap(), 443).unwrap();
        assert!(!format!("{client:?}").contains("proxies"), "{client:?}");
    }

    #[test]
    fn canonical_issuer_strips_trailing_slash() {
        let u = Url::parse("https://op.example/").unwrap();
        assert_eq!(canonical_issuer(&u), "https://op.example");
        let u2 = Url::parse("https://op.example").unwrap();
        assert_eq!(canonical_issuer(&u2), "https://op.example");
    }

    #[test]
    fn config_cache_misses_when_empty() {
        let c = OidcConfigCache::new(Duration::from_secs(60));
        assert!(c.get("https://op.example").is_none());
    }

    #[test]
    fn config_cache_hits_within_ttl() {
        let c = OidcConfigCache::new(Duration::from_secs(60));
        let doc = OidcDiscoveryDoc {
            issuer: "https://op.example".into(),
            jwks_uri: "https://op.example/jwks".into(),
            authorization_endpoint: "https://op.example/authorize".into(),
            token_endpoint: "https://op.example/token".into(),
            registration_endpoint: None,
            scopes_supported: None,
            extra: HashMap::new(),
        };
        c.put("https://op.example".into(), doc);
        assert!(c.get("https://op.example").is_some());
    }

    #[test]
    fn config_cache_expires_after_ttl() {
        let c = OidcConfigCache::new(Duration::from_nanos(1));
        let doc = OidcDiscoveryDoc {
            issuer: "https://op.example".into(),
            jwks_uri: "https://op.example/jwks".into(),
            authorization_endpoint: "https://op.example/authorize".into(),
            token_endpoint: "https://op.example/token".into(),
            registration_endpoint: None,
            scopes_supported: None,
            extra: HashMap::new(),
        };
        c.put("https://op.example".into(), doc);
        std::thread::sleep(Duration::from_millis(5));
        assert!(c.get("https://op.example").is_none());
    }

    #[test]
    fn jwks_cache_misses_when_empty() {
        let c = JwksCache::new(Duration::from_secs(60));
        assert!(c.get("https://op.example").is_none());
    }

    #[test]
    fn jwks_cache_hits_within_ttl() {
        let c = JwksCache::new(Duration::from_secs(60));
        let set = JwkSet { keys: vec![] };
        c.put("https://op.example".into(), set);
        let cached = c.get("https://op.example");
        assert!(cached.is_some());
        assert_eq!(cached.unwrap().keys.len(), 0);
    }

    #[test]
    fn jwks_cache_expires_after_ttl() {
        let c = JwksCache::new(Duration::from_nanos(1));
        let set = JwkSet { keys: vec![] };
        c.put("https://op.example".into(), set);
        std::thread::sleep(Duration::from_millis(5));
        assert!(c.get("https://op.example").is_none());
    }

    fn doc_for(i: usize) -> OidcDiscoveryDoc {
        OidcDiscoveryDoc {
            issuer: format!("https://op{i}.example"),
            jwks_uri: format!("https://op{i}.example/jwks"),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            registration_endpoint: None,
            scopes_supported: None,
            extra: HashMap::new(),
        }
    }

    #[test]
    fn config_cache_is_bounded_and_evicts_oldest() {
        let c = OidcConfigCache::new(Duration::from_secs(60));
        for i in 0..MAX_CACHE_ENTRIES + 10 {
            c.put(format!("https://op{i}.example"), doc_for(i));
        }
        assert_eq!(c.inner.read().unwrap().len(), MAX_CACHE_ENTRIES);
        assert!(c.get("https://op0.example").is_none(), "oldest evicted");
        let newest = format!("https://op{}.example", MAX_CACHE_ENTRIES + 9);
        assert!(c.get(&newest).is_some());
    }

    #[test]
    fn config_cache_drops_expired_entries_on_insert() {
        let c = OidcConfigCache::new(Duration::from_nanos(1));
        for i in 0..50 {
            c.put(format!("https://op{i}.example"), doc_for(i));
        }
        std::thread::sleep(Duration::from_millis(5));
        c.put("https://fresh.example".into(), doc_for(99));
        assert_eq!(c.inner.read().unwrap().len(), 1);
    }

    #[test]
    fn jwks_cache_is_bounded_and_drops_expired() {
        let c = JwksCache::new(Duration::from_secs(60));
        for i in 0..MAX_CACHE_ENTRIES + 10 {
            c.put(format!("https://op{i}.example"), JwkSet { keys: vec![] });
        }
        assert_eq!(c.inner.read().unwrap().len(), MAX_CACHE_ENTRIES);
        assert!(c.get("https://op0.example").is_none());
        let c = JwksCache::new(Duration::from_nanos(1));
        for i in 0..50 {
            c.put(format!("https://op{i}.example"), JwkSet { keys: vec![] });
        }
        std::thread::sleep(Duration::from_millis(5));
        c.put("https://fresh.example".into(), JwkSet { keys: vec![] });
        assert_eq!(c.inner.read().unwrap().len(), 1);
    }

    #[test]
    fn short_cache_ttl_is_300_seconds() {
        assert_eq!(super::SHORT_CACHE_TTL, Duration::from_secs(300));
    }

    #[test]
    fn default_cache_ttl_is_900_seconds() {
        assert_eq!(super::DEFAULT_CACHE_TTL, Duration::from_secs(900));
    }
}
