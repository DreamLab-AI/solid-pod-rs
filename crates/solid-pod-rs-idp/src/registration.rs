//! Dynamic Client Registration + Client Identifier Documents (rows 75, 78).
//!
//! JSS parity: `src/idp/provider.js:22-85` (the `fetchClientDocument`
//! helper) plus the `registration` feature in oidc-provider's config
//! (`src/idp/provider.js:147-156`).
//!
//! Two modes:
//!
//! 1. **Opaque client id (RFC 7591)** — caller POSTs registration
//!    metadata, server mints a `client_id` of the form
//!    `client_<base36-timestamp>_<random>` (matches JSS
//!    `idFactory` in `provider.js:150-153`).
//!
//! 2. **Client Identifier Document (Solid-OIDC §5.1)** — caller
//!    supplies the URL of a JSON-LD document containing
//!    `client_id` + `redirect_uris`. The server fetches it (SSRF-
//!    guarded), verifies the document's `client_id` equals the URL,
//!    and caches the resolved metadata for
//!    [`CLIENT_CACHE_TTL`].
//!
//! The document fetch goes through the store's [`SsrfPolicy`]
//! ([`SsrfPolicy::approve`], strict by default; see
//! [`ClientStore::with_ssrf_policy`]) and connects only to the addresses it
//! approved. The body is capped at [`MAX_CLIENT_DOCUMENT_BYTES`]. The cache
//! holds at most [`MAX_CLIENT_CACHE_ENTRIES`] documents, and a failed fetch
//! is remembered for [`CLIENT_FAILURE_CACHE_TTL`] so that a URL that fails
//! cannot be used to make the server fetch it on every request.
//!
//! Dynamically registered (opaque) clients ([`register_client`]) are bounded
//! the same way: at most [`MAX_REGISTERED_CLIENTS`]. A registration counts as
//! **used** only when an authorization code issued to it is redeemed at the
//! token endpoint (a completed login), never on a lookup: `/authorize` looks
//! the client up before any login check, so counting lookups let anyone mark
//! their own registrations used. A never-used registration lapses after
//! [`UNUSED_REGISTRATION_TTL`] and a used one after [`REGISTRATION_IDLE_TTL`]
//! without a redemption, and a full store drops lapsed registrations first,
//! then the oldest never-used one, then the least recently used. So a flood
//! of registrations, with or without unauthenticated `/authorize` calls,
//! displaces its own entries and other registrations that have not yet
//! completed a login, never a client that has. A displaced client gets
//! `invalid_client` ("unknown: <id>") at `/authorize` and must register
//! again. Clients inserted with [`ClientStore::insert`] (boot-time
//! configuration) are never dropped.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use reqwest::Client as HttpClient;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use solid_pod_rs::security::ssrf::{pinned_client_builder, SsrfPolicy};

/// JSS mirrors this with `CLIENT_CACHE_TTL = 5 * 60 * 1000` in
/// `src/idp/provider.js:14`.
pub const CLIENT_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

/// How long a failed Client Identifier Document fetch is remembered. Within
/// it, a lookup of the same URL answers the same error without fetching, so
/// a URL that fails (slowly, or by being refused) cannot make the server
/// fetch it on every request.
pub const CLIENT_FAILURE_CACHE_TTL: Duration = Duration::from_secs(30);

/// Largest Client Identifier Document body read (256 KiB). A declared
/// `Content-Length` over it is refused before reading; a streamed body is
/// refused as soon as it passes it. Real documents are a few hundred bytes.
pub const MAX_CLIENT_DOCUMENT_BYTES: usize = 256 * 1024;

/// Most entries (fetched documents and remembered failures together) the
/// Client Identifier Document cache holds. Inserting drops expired entries
/// first, then the oldest, so many distinct URLs cannot grow it without
/// bound.
pub const MAX_CLIENT_CACHE_ENTRIES: usize = 1024;

/// Most dynamically registered (opaque) clients a [`ClientStore`] holds.
pub const MAX_REGISTERED_CLIENTS: usize = 4096;

/// A dynamically registered client that has not completed a login (no code
/// issued to it redeemed) lapses after this (one hour): a real client
/// registers and then logs in within minutes.
pub const UNUSED_REGISTRATION_TTL: Duration = Duration::from_secs(60 * 60);

/// A dynamically registered client lapses after this long (30 days) without
/// a completed login (a code issued to it redeemed).
pub const REGISTRATION_IDLE_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Timeout for one Client Identifier Document fetch.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Incoming registration body (RFC 7591 §2). Also used to re-render
/// fetched Client Identifier Documents.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegistrationRequest {
    /// Opaque-registration path leaves this unset. CID-document path
    /// sets this to the fetched URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tos_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub response_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_type: Option<String>,
}

/// Registered client record (post-registration).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientDocument {
    /// Opaque id or document URL.
    pub client_id: String,
    /// `None` for public clients (`token_endpoint_auth_method=none`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Unix seconds of registration.
    pub client_id_issued_at: u64,
    /// Redirect URIs (at minimum 1 required for code flow).
    pub redirect_uris: Vec<String>,
    /// Free-form display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// Grant types this client is authorised to use.
    pub grant_types: Vec<String>,
    /// Response types (Solid-OIDC always `["code"]`).
    pub response_types: Vec<String>,
    /// Auth method at `/token`.
    pub token_endpoint_auth_method: String,
    /// Application type — `"web"` or `"native"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_type: Option<String>,
    /// Requested scope string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// If this client was registered from a Client Identifier
    /// Document, the URL at which the source document lives. Used
    /// by `/reg` to return a deep link.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id_document_url: Option<String>,
}

impl ClientDocument {
    fn now_secs() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Errors emitted by the registration surface.
#[derive(Debug, Clone, Error)]
pub enum RegError {
    /// Caller passed a bad request body.
    #[error("invalid registration: {0}")]
    InvalidRequest(String),

    /// Client Identifier Document fetch blocked by SSRF policy.
    #[error("SSRF-blocked: {0}")]
    Ssrf(String),

    /// HTTP fetch of the CID document failed.
    #[error("fetch failed: {0}")]
    Fetch(String),

    /// The CID document is malformed.
    #[error("invalid client document: {0}")]
    InvalidDocument(String),
}

/// In-memory store of registered clients.
///
/// `find_by_id` is used by the `/auth` and `/token` endpoints. When
/// the id looks like a URL and isn't known, the store will attempt
/// to fetch a Client Identifier Document (SSRF-guarded) and cache
/// the result for [`CLIENT_CACHE_TTL`].
#[derive(Clone)]
pub struct ClientStore {
    inner: Arc<RwLock<ClientStoreInner>>,
    http: Option<HttpClient>,
    /// When `true`, [`ClientStore::fetch_client_document`] skips the
    /// SSRF pre-flight. Only for tests / local dev fixtures that
    /// need to resolve `http://127.0.0.1:PORT/...` URLs to a
    /// wiremock server. Production deployments MUST leave this off.
    allow_unsafe_urls: bool,
    /// The outbound policy every document fetch is approved by.
    ssrf: SsrfPolicy,
}

impl Default for ClientStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
struct ClientStoreInner {
    /// Registered clients (opaque id path): boot-time ones and, at most
    /// [`MAX_REGISTERED_CLIENTS`], dynamic ones.
    registered: HashMap<String, Registered>,
    /// Fetched Client Identifier Documents and remembered failures, keyed by
    /// URL; at most [`MAX_CLIENT_CACHE_ENTRIES`].
    cache: HashMap<String, CacheEntry>,
}

/// One registered (opaque) client.
struct Registered {
    doc: ClientDocument,
    /// `None` for a boot-time client ([`ClientStore::insert`]), which never
    /// lapses; otherwise when it was registered and when a code issued to it
    /// was last redeemed.
    dynamic: Option<Usage>,
}

#[derive(Clone, Copy)]
struct Usage {
    registered_at: Instant,
    last_used: Option<Instant>,
}

impl Usage {
    fn live(&self, now: Instant) -> bool {
        match self.last_used {
            None => now.saturating_duration_since(self.registered_at) < UNUSED_REGISTRATION_TTL,
            Some(t) => now.saturating_duration_since(t) < REGISTRATION_IDLE_TTL,
        }
    }

    /// Eviction order when full: never-used before used, then oldest first.
    fn eviction_key(&self) -> (bool, Instant) {
        match self.last_used {
            None => (false, self.registered_at),
            Some(t) => (true, t),
        }
    }
}

/// One cached Client Identifier Document lookup.
struct CacheEntry {
    outcome: Result<ClientDocument, RegError>,
    at: Instant,
}

impl CacheEntry {
    /// A document lives for [`CLIENT_CACHE_TTL`], a failure for
    /// [`CLIENT_FAILURE_CACHE_TTL`].
    fn ttl(&self) -> Duration {
        if self.outcome.is_ok() {
            CLIENT_CACHE_TTL
        } else {
            CLIENT_FAILURE_CACHE_TTL
        }
    }

    fn live(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.at) < self.ttl()
    }
}

impl ClientStoreInner {
    /// Hold a dynamically registered client within
    /// [`MAX_REGISTERED_CLIENTS`]: lapsed registrations are dropped first,
    /// then the oldest never-used one, then the least recently used.
    fn register(&mut self, doc: ClientDocument, now: Instant) {
        self.registered
            .retain(|_, r| r.dynamic.is_none_or(|u| u.live(now)));
        let dynamic = self
            .registered
            .values()
            .filter(|r| r.dynamic.is_some())
            .count();
        if dynamic >= MAX_REGISTERED_CLIENTS && !self.registered.contains_key(&doc.client_id) {
            if let Some(victim) = self
                .registered
                .iter()
                .filter_map(|(k, r)| r.dynamic.map(|u| (u.eviction_key(), k)))
                .min()
                .map(|(_, k)| k.clone())
            {
                self.registered.remove(&victim);
            }
        }
        self.registered.insert(
            doc.client_id.clone(),
            Registered {
                doc,
                dynamic: Some(Usage {
                    registered_at: now,
                    last_used: None,
                }),
            },
        );
    }

    /// The registered client `client_id`, without marking it used; a lapsed
    /// one is dropped and not returned.
    fn lookup_registered(&mut self, client_id: &str, now: Instant) -> Option<ClientDocument> {
        let entry = self.registered.get(client_id)?;
        match entry.dynamic {
            Some(u) if !u.live(now) => {
                self.registered.remove(client_id);
                None
            }
            _ => Some(entry.doc.clone()),
        }
    }

    /// Mark a dynamic registration used: a code issued to it was redeemed.
    /// A lapsed one is dropped instead.
    fn redeemed(&mut self, client_id: &str, now: Instant) {
        let Some(entry) = self.registered.get_mut(client_id) else {
            return;
        };
        match entry.dynamic.as_mut() {
            Some(u) if u.live(now) => u.last_used = Some(now),
            Some(_) => {
                self.registered.remove(client_id);
            }
            None => {}
        }
    }

    /// Cache `outcome` for `url` within [`MAX_CLIENT_CACHE_ENTRIES`]: expired
    /// entries are dropped, then the oldest if the cache is still full.
    fn remember(&mut self, url: &str, outcome: Result<ClientDocument, RegError>, now: Instant) {
        self.cache.retain(|_, e| e.live(now));
        if !self.cache.contains_key(url) && self.cache.len() >= MAX_CLIENT_CACHE_ENTRIES {
            if let Some(oldest) = self
                .cache
                .iter()
                .min_by_key(|(_, e)| e.at)
                .map(|(k, _)| k.clone())
            {
                self.cache.remove(&oldest);
            }
        }
        self.cache
            .insert(url.to_string(), CacheEntry { outcome, at: now });
    }
}

impl ClientStore {
    /// Construct a store with the default reqwest HTTP client. Use
    /// [`ClientStore::with_http`] to supply a custom client (timeout,
    /// proxy, rustls roots, etc.).
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(ClientStoreInner::default())),
            http: HttpClient::builder()
                // Never via an environment proxy (it would bypass the pin).
                .no_proxy()
                .timeout(FETCH_TIMEOUT)
                // CID documents are terminal JSON-LD resources — never a
                // redirect. Disabling redirects closes the SSRF hole where
                // a 3xx to an internal target is auto-followed past the
                // resolve-and-pin guard in `fetch_client_document`.
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .ok(),
            allow_unsafe_urls: false,
            ssrf: SsrfPolicy::new(),
        }
    }

    /// Approve every Client Identifier Document fetch with `policy` instead
    /// of the strict default ([`SsrfPolicy::new`]: only public addresses, no
    /// lists). Pass the deployment's policy (for example
    /// [`SsrfPolicy::from_env`]) so that its allowlist, denylist and toggles
    /// apply here as they do to every other outbound fetch.
    #[must_use]
    pub fn with_ssrf_policy(mut self, policy: SsrfPolicy) -> Self {
        self.ssrf = policy;
        self
    }

    /// Use a caller-supplied HTTP client (e.g. with custom SSRF-aware
    /// transport).
    pub fn with_http(mut self, client: HttpClient) -> Self {
        self.http = Some(client);
        self
    }

    /// Test-only escape hatch: disable the SSRF pre-flight on CID
    /// document fetches so unit tests can resolve wiremock URLs
    /// (`http://127.0.0.1:PORT/...`). Production deployments MUST
    /// NOT call this.
    #[doc(hidden)]
    pub fn allow_unsafe_urls_for_testing(mut self) -> Self {
        self.allow_unsafe_urls = true;
        self
    }

    /// Explicitly insert a registered client (test / boot-time). Such a
    /// client is never dropped by the [`MAX_REGISTERED_CLIENTS`] bound.
    pub fn insert(&self, client: ClientDocument) {
        let mut inner = self.inner.write();
        inner.registered.insert(
            client.client_id.clone(),
            Registered {
                doc: client,
                dynamic: None,
            },
        );
    }

    /// Hold a dynamically registered client (see [`register_client`]),
    /// within [`MAX_REGISTERED_CLIENTS`].
    fn insert_registered(&self, client: ClientDocument) {
        self.inner.write().register(client, Instant::now());
    }

    /// How many registered (opaque) clients are held, boot-time and dynamic.
    #[must_use]
    pub fn registered_len(&self) -> usize {
        self.inner.read().registered.len()
    }

    /// Record that an authorization code issued to `client_id` was redeemed:
    /// the only thing that marks a dynamic registration used (see the module
    /// documentation). Called by the provider's token endpoint once every
    /// grant check has passed.
    pub(crate) fn record_redemption(&self, client_id: &str) {
        self.inner.write().redeemed(client_id, Instant::now());
    }

    /// Look up a client by id. If the id is a URL and not locally
    /// registered, attempt to resolve it as a Client Identifier
    /// Document. A lookup does not mark a registration used.
    pub async fn find(&self, client_id: &str) -> Result<Option<ClientDocument>, RegError> {
        // Registered (opaque) client hit.
        if let Some(doc) = self
            .inner
            .write()
            .lookup_registered(client_id, Instant::now())
        {
            return Ok(Some(doc));
        }

        // URL shape? → try Client Identifier Document path.
        if client_id.starts_with("http://") || client_id.starts_with("https://") {
            // Cache hit: a document, or a failure remembered briefly.
            {
                let inner = self.inner.read();
                if let Some(entry) = inner.cache.get(client_id) {
                    if entry.live(Instant::now()) {
                        return entry.outcome.clone().map(Some);
                    }
                }
            }
            let outcome = self.fetch_client_document(client_id).await;
            self.inner
                .write()
                .remember(client_id, outcome.clone(), Instant::now());
            return outcome.map(Some);
        }

        Ok(None)
    }

    async fn fetch_client_document(&self, url: &str) -> Result<ClientDocument, RegError> {
        // Parse first so we can validate the scheme and pull the host/port
        // for the SSRF pre-flight. JSS's `validateExternalUrl` enforces
        // `requireHttps:true`; we accept http-or-https since the DNS-level
        // SSRF check below catches the internal-address case anyway and
        // some Solid test rigs use plain HTTP for localhost fixtures. A
        // guard for host-less / exotic schemes (`file:`, `gopher:`, …)
        // stays regardless.
        let parsed =
            Url::parse(url).map_err(|e| RegError::InvalidDocument(format!("URL parse: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(RegError::InvalidDocument(format!(
                "unsupported scheme: {}",
                parsed.scheme()
            )));
        }

        let resp = if self.allow_unsafe_urls {
            // Test / local-dev path: no SSRF pre-flight and no IP pin, so
            // wiremock fixtures on `http://127.0.0.1:PORT/...` resolve. The
            // store's client still has redirects disabled. Production MUST
            // NOT enable this (`allow_unsafe_urls_for_testing`).
            let http = self
                .http
                .as_ref()
                .ok_or_else(|| RegError::Fetch("no HTTP client configured".into()))?;
            http.get(url)
                .header("Accept", "application/ld+json, application/json")
                .send()
                .await
                .map_err(|e| RegError::Fetch(e.to_string()))?
        } else {
            // Production path: the store's SSRF policy resolves the host and
            // judges *every* resolved address (`SsrfPolicy::approve`, the
            // check every outbound fetch shares, so the deployment's lists
            // and toggles apply). The connection is then PINNED to the
            // approved addresses, so a rebinding DNS record cannot swap in an
            // internal address between this check and the connect, with no
            // environment proxy and redirects disabled, so a 3xx to an
            // internal target cannot be followed past the guard.
            let target = self
                .ssrf
                .approve(&parsed)
                .await
                .map_err(|e| RegError::Ssrf(e.to_string()))?;
            let client = pinned_client_builder(&target)
                .timeout(FETCH_TIMEOUT)
                .build()
                .map_err(|e| RegError::Fetch(e.to_string()))?;
            client
                .get(url)
                .header("Accept", "application/ld+json, application/json")
                .send()
                .await
                .map_err(|e| RegError::Fetch(e.to_string()))?
        };

        if !resp.status().is_success() {
            return Err(RegError::Fetch(format!(
                "HTTP {} from {url}",
                resp.status()
            )));
        }

        let bytes = read_capped(resp).await?;
        let body: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| RegError::InvalidDocument(format!("JSON parse: {e}")))?;

        // JSS check (provider.js:55-58): if the document declares a
        // client_id, it MUST equal the URL we fetched from.
        if let Some(declared) = body.get("client_id").and_then(|v| v.as_str()) {
            if declared != url {
                return Err(RegError::InvalidDocument(format!(
                    "client_id mismatch: document says {declared}, URL is {url}"
                )));
            }
        }

        // Redirect URIs are mandatory for Solid-OIDC clients
        // (authorization-code flow won't work without at least one).
        let redirect_uris: Vec<String> = body
            .get("redirect_uris")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        if redirect_uris.is_empty() {
            return Err(RegError::InvalidDocument(
                "Client Identifier Document is missing redirect_uris".into(),
            ));
        }

        let client_name = body
            .get("client_name")
            .and_then(|v| v.as_str())
            .or_else(|| body.get("name").and_then(|v| v.as_str()))
            .map(str::to_string);

        let scope = body
            .get("scope")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| Some("openid webid".into()));

        Ok(ClientDocument {
            client_id: url.to_string(),
            client_secret: None,
            client_id_issued_at: ClientDocument::now_secs(),
            redirect_uris,
            client_name,
            // Solid-OIDC code-flow defaults (mirror JSS
            // `src/idp/provider.js:64-75`).
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
            response_types: vec!["code".into()],
            token_endpoint_auth_method: "none".into(),
            application_type: Some("web".into()),
            scope,
            client_id_document_url: Some(url.to_string()),
        })
    }
}

/// Register a client by opaque id. Returns the server-assigned
/// [`ClientDocument`] and persists it into `store`.
///
/// JSS parity: `provider.js:147-156` (the `registration.idFactory`
/// block) — format matches `client_<base36-ts>_<random-b36>`.
pub async fn register_client(
    store: &ClientStore,
    req: RegistrationRequest,
) -> Result<ClientDocument, RegError> {
    // If the caller supplied a URL client_id, delegate to the CID
    // path (fetch + cache) — this keeps the `register_client` entry
    // point uniform even when the underlying mechanism differs.
    if let Some(id) = req.client_id.as_deref() {
        if id.starts_with("http://") || id.starts_with("https://") {
            // Reuse the ClientStore fetch logic; cache it on hit.
            if let Some(doc) = store.find(id).await? {
                return Ok(doc);
            }
            return Err(RegError::InvalidDocument(
                "Client Identifier Document fetch returned no document".into(),
            ));
        }
    }

    if req.redirect_uris.is_empty() {
        return Err(RegError::InvalidRequest(
            "redirect_uris is required for authorization-code flow".into(),
        ));
    }

    // Mirror JSS idFactory shape: `client_<ts36>_<rand36>`.
    let id_ts = u128::from(ClientDocument::now_secs()).max(1);
    let ts36 = to_base36(id_ts);
    let rand_tail: String = rand_base36(8);
    let client_id = format!("client_{ts36}_{rand_tail}");

    let auth_method = req
        .token_endpoint_auth_method
        .clone()
        .unwrap_or_else(|| "none".into());
    let client_secret = if auth_method == "none" {
        None
    } else {
        Some(format!("secret-{}", uuid::Uuid::new_v4()))
    };

    let grant_types = if req.grant_types.is_empty() {
        vec!["authorization_code".into(), "refresh_token".into()]
    } else {
        req.grant_types.clone()
    };
    let response_types = if req.response_types.is_empty() {
        vec!["code".into()]
    } else {
        req.response_types.clone()
    };

    let doc = ClientDocument {
        client_id,
        client_secret,
        client_id_issued_at: ClientDocument::now_secs(),
        redirect_uris: req.redirect_uris,
        client_name: req.client_name,
        grant_types,
        response_types,
        token_endpoint_auth_method: auth_method,
        application_type: req.application_type.or_else(|| Some("web".into())),
        scope: req.scope.or_else(|| Some("openid webid".into())),
        client_id_document_url: None,
    };
    store.insert_registered(doc.clone());
    Ok(doc)
}

fn to_base36(mut n: u128) -> String {
    if n == 0 {
        return "0".into();
    }
    const ALPHA: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = Vec::new();
    while n > 0 {
        out.push(ALPHA[(n % 36) as usize]);
        n /= 36;
    }
    out.reverse();
    // Safe: bytes are pure ASCII from ALPHA.
    String::from_utf8(out).unwrap_or_default()
}

fn rand_base36(len: usize) -> String {
    use rand::Rng;
    const ALPHA: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| ALPHA[rng.gen_range(0..36)] as char)
        .collect()
}

/// Read a Client Identifier Document body, refusing more than
/// [`MAX_CLIENT_DOCUMENT_BYTES`]. A declared `Content-Length` over the cap is
/// refused before any read; the chunked read enforces the same cap when the
/// length is absent or false.
async fn read_capped(mut resp: reqwest::Response) -> Result<Vec<u8>, RegError> {
    let too_large = || {
        RegError::Fetch(format!(
            "Client Identifier Document too large (over {MAX_CLIENT_DOCUMENT_BYTES} bytes)"
        ))
    };
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_CLIENT_DOCUMENT_BYTES as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| RegError::Fetch(format!("read failed: {e}")))?
    {
        if body.len() + chunk.len() > MAX_CLIENT_DOCUMENT_BYTES {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A flood of registrations stays within the bound and displaces its own
    /// never-used entries, not a client in use or a boot-time one.
    #[test]
    fn dynamic_registrations_are_bounded_and_a_flood_displaces_only_itself() {
        let mut inner = ClientStoreInner::default();
        let t0 = Instant::now();
        inner.registered.insert(
            "boot".into(),
            Registered {
                doc: doc("boot"),
                dynamic: None,
            },
        );
        inner.register(doc("in-use"), t0);
        inner.redeemed("in-use", t0);
        for i in 0..(MAX_REGISTERED_CLIENTS * 2) {
            inner.register(
                doc(&format!("flood-{i}")),
                t0 + Duration::from_millis(i as u64),
            );
        }
        let dynamic = inner
            .registered
            .values()
            .filter(|r| r.dynamic.is_some())
            .count();
        assert_eq!(dynamic, MAX_REGISTERED_CLIENTS);
        assert!(inner.registered.contains_key("boot"));
        assert!(inner.registered.contains_key("in-use"));
        assert!(
            !inner.registered.contains_key("flood-0"),
            "oldest unused went first"
        );
        assert!(inner
            .registered
            .contains_key(&format!("flood-{}", MAX_REGISTERED_CLIENTS * 2 - 1)));
    }

    /// Lapsed registrations are dropped and no longer found.
    #[test]
    fn unused_and_idle_registrations_lapse() {
        let mut inner = ClientStoreInner::default();
        let t0 = Instant::now();
        inner.register(doc("never-used"), t0);
        inner.register(doc("used"), t0);
        inner.redeemed("used", t0);
        // A lookup is not a use.
        assert!(inner.lookup_registered("never-used", t0).is_some());
        let later = t0 + UNUSED_REGISTRATION_TTL;
        assert!(inner.lookup_registered("never-used", later).is_none());
        assert!(!inner.registered.contains_key("never-used"));
        assert!(inner.lookup_registered("used", later).is_some());
        let idle = t0 + REGISTRATION_IDLE_TTL;
        assert!(inner.lookup_registered("used", idle).is_none());
    }

    #[tokio::test]
    async fn register_client_goes_through_the_bound() {
        let store = ClientStore::new();
        let req = RegistrationRequest {
            redirect_uris: vec!["https://app.example/cb".into()],
            ..RegistrationRequest::default()
        };
        let a = register_client(&store, req).await.unwrap();
        assert_eq!(store.registered_len(), 1);
        assert!(store.inner.read().registered[&a.client_id]
            .dynamic
            .is_some());
        assert_eq!(
            store.find(&a.client_id).await.unwrap().unwrap().client_id,
            a.client_id
        );
    }

    #[test]
    fn the_pinned_cid_client_uses_no_proxy() {
        let url = Url::parse("https://app.example/id").unwrap();
        let target = SsrfPolicy::new()
            .check_resolved(&url, &["93.184.216.34".parse().unwrap()])
            .unwrap();
        let c = pinned_client_builder(&target)
            .timeout(FETCH_TIMEOUT)
            .build()
            .unwrap();
        assert!(!format!("{c:?}").contains("proxies"), "{c:?}");
    }

    /// A client with a proxy matcher shows `proxies` in `Debug`; the guarded
    /// clients are built with `.no_proxy()` so a proxy cannot bypass the pin
    /// (review A4).
    #[test]
    fn guarded_clients_use_no_proxy() {
        let store = ClientStore::new();
        let c = format!("{:?}", store.http);
        assert!(!c.contains("proxies"), "{c}");
    }
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn opaque_registration_assigns_prefixed_client_id() {
        let store = ClientStore::new();
        let req = RegistrationRequest {
            redirect_uris: vec!["https://app.example/cb".into()],
            client_name: Some("App".into()),
            ..Default::default()
        };
        let doc = register_client(&store, req).await.unwrap();
        assert!(doc.client_id.starts_with("client_"));
        // Public clients (default `none`) must not be issued a secret.
        assert!(doc.client_secret.is_none());
        // Round-trip through the store.
        let again = store.find(&doc.client_id).await.unwrap().unwrap();
        assert_eq!(again.client_id, doc.client_id);
    }

    #[tokio::test]
    async fn registration_without_redirect_uris_is_rejected() {
        let store = ClientStore::new();
        let err = register_client(
            &store,
            RegistrationRequest {
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RegError::InvalidRequest(_)));
    }

    #[tokio::test]
    async fn client_identifier_document_is_fetched_and_cached() {
        let server = MockServer::start().await;
        let cid_url = format!("{}/client#id", server.uri());

        let body = serde_json::json!({
            "@context": "https://www.w3.org/ns/solid/oidc-context.jsonld",
            "client_id": cid_url,
            "client_name": "Federated App",
            "redirect_uris": ["https://app.example/cb"],
            "grant_types": ["authorization_code", "refresh_token"],
            "scope": "openid webid profile"
        });

        Mock::given(method("GET"))
            .and(path("/client"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
            .expect(1) // Must be fetched exactly once — cache must work.
            .mount(&server)
            .await;

        let store = ClientStore::new().allow_unsafe_urls_for_testing();
        let doc = store.find(&cid_url).await.unwrap().unwrap();
        assert_eq!(doc.client_id, cid_url);
        assert_eq!(
            doc.redirect_uris,
            vec!["https://app.example/cb".to_string()]
        );
        assert_eq!(doc.client_name.as_deref(), Some("Federated App"));
        assert_eq!(
            doc.client_id_document_url.as_deref(),
            Some(cid_url.as_str())
        );

        // Second lookup MUST be cache-served (mock `.expect(1)` above).
        let _ = store.find(&cid_url).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn client_identifier_document_rejects_id_mismatch() {
        let server = MockServer::start().await;
        let cid_url = format!("{}/client", server.uri());

        Mock::given(method("GET"))
            .and(path("/client"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "client_id": "https://malicious.example/evil",
                "redirect_uris": ["https://malicious.example/cb"]
            })))
            .mount(&server)
            .await;

        let store = ClientStore::new().allow_unsafe_urls_for_testing();
        let err = store.find(&cid_url).await.unwrap_err();
        assert!(matches!(err, RegError::InvalidDocument(_)));
    }

    #[tokio::test]
    async fn client_identifier_document_does_not_follow_redirects() {
        // A CID fetch that receives a 3xx MUST NOT auto-follow it — that
        // is the redirect leg of the SSRF chain (a public URL 302-ing to
        // the metadata endpoint). With redirects disabled the 302 surfaces
        // as a fetch failure instead of a metadata-endpoint hit.
        let server = MockServer::start().await;
        let cid_url = format!("{}/client", server.uri());
        Mock::given(method("GET"))
            .and(path("/client"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "http://169.254.169.254/latest/meta-data"),
            )
            .mount(&server)
            .await;

        let store = ClientStore::new().allow_unsafe_urls_for_testing();
        let err = store.find(&cid_url).await.unwrap_err();
        assert!(matches!(err, RegError::Fetch(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn client_identifier_document_rejects_private_ip() {
        // No wiremock involvement — SSRF guard MUST trip before any
        // HTTP request is attempted.
        let store = ClientStore::new();
        let err = store.find("http://127.0.0.1/client").await.unwrap_err();
        assert!(matches!(err, RegError::Ssrf(_)));
    }

    #[tokio::test]
    async fn client_identifier_document_requires_redirect_uris() {
        let server = MockServer::start().await;
        let cid_url = format!("{}/client", server.uri());

        Mock::given(method("GET"))
            .and(path("/client"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "client_id": cid_url,
                "client_name": "Incomplete"
            })))
            .mount(&server)
            .await;

        let store = ClientStore::new().allow_unsafe_urls_for_testing();
        let err = store.find(&cid_url).await.unwrap_err();
        assert!(matches!(err, RegError::InvalidDocument(_)));
    }

    fn cid_body(url: &str) -> serde_json::Value {
        serde_json::json!({
            "client_id": url,
            "redirect_uris": ["https://app.example/cb"]
        })
    }

    /// A Client Identifier Document larger than 256 KiB is refused, whether
    /// the server declares its length or streams it.
    #[tokio::test]
    async fn client_identifier_document_over_the_body_cap_is_refused() {
        let server = MockServer::start().await;
        let cid_url = format!("{}/big", server.uri());
        let mut body = cid_body(&cid_url);
        body["padding"] = serde_json::Value::String("x".repeat(300 * 1024));
        Mock::given(method("GET"))
            .and(path("/big"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        let store = ClientStore::new().allow_unsafe_urls_for_testing();
        let err = store.find(&cid_url).await.unwrap_err();
        assert!(
            matches!(&err, RegError::Fetch(m) if m.contains("too large")),
            "got {err:?}"
        );
    }

    /// Distinct document URLs cannot grow the cache past its bound.
    #[tokio::test]
    async fn client_document_cache_is_bounded() {
        use wiremock::matchers::path_regex;
        let server = MockServer::start().await;
        let base = server.uri();
        Mock::given(method("GET"))
            .and(path_regex("^/c/[0-9]+$"))
            .respond_with(move |req: &wiremock::Request| {
                ResponseTemplate::new(200)
                    .set_body_json(cid_body(&format!("{base}{}", req.url.path())))
            })
            .mount(&server)
            .await;
        let store = ClientStore::new().allow_unsafe_urls_for_testing();
        for i in 0..1024 + 20 {
            let url = format!("{}/c/{i}", server.uri());
            store.find(&url).await.unwrap().unwrap();
        }
        let len = store.inner.read().cache.len();
        assert!(len <= 1024, "cache grew to {len} entries");
        // The newest document is still cached.
        let newest = format!("{}/c/{}", server.uri(), 1024 + 19);
        assert!(store.inner.read().cache.contains_key(&newest));
    }

    /// A failed fetch is remembered for a short time: a second lookup of
    /// the same URL does not fetch again.
    #[tokio::test]
    async fn a_failed_client_document_fetch_is_cached_briefly() {
        let server = MockServer::start().await;
        let cid_url = format!("{}/broken", server.uri());
        Mock::given(method("GET"))
            .and(path("/broken"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;
        let store = ClientStore::new().allow_unsafe_urls_for_testing();
        let first = store.find(&cid_url).await.unwrap_err();
        assert!(matches!(first, RegError::Fetch(_)), "got {first:?}");
        let second = store.find(&cid_url).await.unwrap_err();
        assert!(matches!(second, RegError::Fetch(_)), "got {second:?}");
    }

    fn doc(url: &str) -> ClientDocument {
        ClientDocument {
            client_id: url.into(),
            client_secret: None,
            client_id_issued_at: 0,
            redirect_uris: vec!["https://app.example/cb".into()],
            client_name: None,
            grant_types: vec![],
            response_types: vec![],
            token_endpoint_auth_method: "none".into(),
            application_type: None,
            scope: None,
            client_id_document_url: Some(url.into()),
        }
    }

    /// Inserting drops expired entries (documents after five minutes,
    /// failures after thirty seconds) and keeps live ones.
    #[test]
    fn remembering_drops_expired_documents_and_failures() {
        let now = Instant::now();
        let mut inner = ClientStoreInner::default();
        let long_ago = now - CLIENT_CACHE_TTL - Duration::from_secs(1);
        let a_minute_ago = now - Duration::from_secs(60);
        inner.remember(
            "https://old.example/id",
            Ok(doc("https://old.example/id")),
            long_ago,
        );
        inner.remember(
            "https://failed.example/id",
            Err(RegError::Fetch("HTTP 500".into())),
            a_minute_ago,
        );
        inner.remember(
            "https://live.example/id",
            Ok(doc("https://live.example/id")),
            a_minute_ago,
        );
        inner.remember(
            "https://new.example/id",
            Ok(doc("https://new.example/id")),
            now,
        );
        let mut keys: Vec<_> = inner.cache.keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["https://live.example/id", "https://new.example/id"]);
    }

    /// A remembered failure is answered within its 30 s and fetched again
    /// after it.
    #[test]
    fn a_remembered_failure_expires_after_its_short_ttl() {
        let now = Instant::now();
        let fail = CacheEntry {
            outcome: Err(RegError::Fetch("HTTP 500".into())),
            at: now - CLIENT_FAILURE_CACHE_TTL + Duration::from_secs(1),
        };
        assert!(fail.live(now));
        let stale = CacheEntry {
            outcome: Err(RegError::Fetch("HTTP 500".into())),
            at: now - CLIENT_FAILURE_CACHE_TTL,
        };
        assert!(!stale.live(now));
        let document = CacheEntry {
            outcome: Ok(doc("https://a.example/id")),
            at: now - CLIENT_FAILURE_CACHE_TTL,
        };
        assert!(document.live(now), "a document keeps its five minutes");
    }

    /// When full of live entries, the oldest makes room.
    #[test]
    fn a_full_cache_evicts_its_oldest_entry() {
        let now = Instant::now();
        let mut inner = ClientStoreInner::default();
        for i in 0..MAX_CLIENT_CACHE_ENTRIES {
            let url = format!("https://c{i}.example/id");
            let at = now - Duration::from_secs(60) + Duration::from_millis(i as u64);
            inner.remember(&url, Ok(doc(&url)), at);
        }
        inner.remember(
            "https://next.example/id",
            Ok(doc("https://next.example/id")),
            now,
        );
        assert_eq!(inner.cache.len(), MAX_CLIENT_CACHE_ENTRIES);
        assert!(!inner.cache.contains_key("https://c0.example/id"));
        assert!(inner.cache.contains_key("https://c1.example/id"));
        assert!(inner.cache.contains_key("https://next.example/id"));
    }

    /// The production path (no test escape hatch) goes through the store's
    /// `SsrfPolicy::approve`: an operator policy that allows loopback reaches
    /// a local server, and the same policy with the host denylisted refuses
    /// before any request is made.
    #[tokio::test]
    async fn the_document_fetch_goes_through_the_store_ssrf_policy() {
        let server = MockServer::start().await;
        let cid_url = format!("{}/client", server.uri());
        Mock::given(method("GET"))
            .and(path("/client"))
            .respond_with(ResponseTemplate::new(200).set_body_json(cid_body(&cid_url)))
            .expect(1)
            .mount(&server)
            .await;

        // The strict default refuses loopback without a request.
        let strict = ClientStore::new();
        assert!(matches!(
            strict.find(&cid_url).await.unwrap_err(),
            RegError::Ssrf(_)
        ));

        let denied = ClientStore::new().with_ssrf_policy(
            SsrfPolicy::new()
                .with_allow_loopback(true)
                .with_denylist(vec!["127.0.0.1".into()]),
        );
        let err = denied.find(&cid_url).await.unwrap_err();
        assert!(
            matches!(&err, RegError::Ssrf(m) if m.contains("denylisted")),
            "got {err:?}"
        );

        let allowed =
            ClientStore::new().with_ssrf_policy(SsrfPolicy::new().with_allow_loopback(true));
        let got = allowed.find(&cid_url).await.unwrap().unwrap();
        assert_eq!(got.client_id, cid_url);
    }

    /// An SSRF refusal is remembered like any other failure.
    #[tokio::test]
    async fn an_ssrf_refusal_is_remembered() {
        let store = ClientStore::new();
        let url = "http://127.0.0.1:9/client";
        assert!(matches!(store.find(url).await, Err(RegError::Ssrf(_))));
        assert!(store
            .inner
            .read()
            .cache
            .get(url)
            .is_some_and(|e| matches!(e.outcome, Err(RegError::Ssrf(_)))));
    }

    #[test]
    fn base36_encode_sanity() {
        assert_eq!(to_base36(0), "0");
        assert_eq!(to_base36(35), "z");
        assert_eq!(to_base36(36), "10");
    }
}
