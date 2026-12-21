//! Solid-OIDC 0.1 — server-side.
//!
//! This module is feature-gated (`oidc`) because it pulls in
//! `jsonwebtoken` for DPoP verification and `openidconnect` for
//! types/primitives that consumer crates may want to reuse.
//!
//! Responsibilities:
//!
//! - **Dynamic Client Registration** (RFC 7591).
//! - **OIDC Discovery** document (`/.well-known/openid-configuration`).
//! - **DPoP-bound access token verification** per Solid-OIDC 0.1.
//!   The bearer token is a JWT; the `cnf.jkt` claim is compared
//!   against the SHA-256 thumbprint of the DPoP proof's `jwk` header.
//! - **WebID extraction** from either the `webid` claim or the URL
//!   form of `sub`.
//! - **Token introspection** (RFC 7662) response builder.
//!
//! Reference: <https://solid.github.io/solid-oidc/>
//! Reference: <https://datatracker.ietf.org/doc/html/rfc9449> (DPoP)

#![cfg(feature = "oidc")]

use std::collections::{BTreeMap, HashMap};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL;
use base64::Engine;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
// `debug!` is referenced only from the test-only HS256+oct DPoP arm.
#[cfg(any(test, feature = "dpop-symmetric-test"))]
use tracing::debug;

use crate::error::PodError;

// F5 (Sprint 4): DPoP jti replay cache, gated behind
// `dpop-replay-cache`. The module compiles to nothing without the
// feature so pre-F5 consumers see zero surface change.
#[cfg(feature = "dpop-replay-cache")]
pub mod replay;

#[cfg(feature = "dpop-replay-cache")]
pub use replay::{
    DpopReplayCache, JtiReplayCache, ReplayError, ReplayRejectedCounter,
    DPOP_REPLAY_REJECTED_TOTAL, JTI_DEFAULT_CAPACITY, JTI_DEFAULT_TTL,
};

// Sprint 5 P0-2: SSRF-guarded JWKS + OIDC discovery fetcher.
pub mod jwks;

// ---------------------------------------------------------------------------
// Dynamic Client Registration (RFC 7591)
// ---------------------------------------------------------------------------

/// Client registration request body (RFC 7591 §2).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClientRegistrationRequest {
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub client_uri: Option<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub response_types: Vec<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    /// Solid-OIDC §5.1: presence of this implies the client is a
    /// public app identified by a public client id document.
    #[serde(default)]
    pub application_type: Option<String>,
}

/// Client registration response body (RFC 7591 §3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientRegistrationResponse {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_id_issued_at: u64,
    pub client_secret_expires_at: u64,
    #[serde(flatten)]
    pub metadata: HashMap<String, serde_json::Value>,
}

/// Register a client. Real servers persist this; callers should wrap
/// with their own storage.
pub fn register_client(req: &ClientRegistrationRequest, now: u64) -> ClientRegistrationResponse {
    let client_id = format!("client-{}", uuid::Uuid::new_v4());
    let client_secret = match req.token_endpoint_auth_method.as_deref() {
        Some("none") => None,
        _ => Some(format!("secret-{}", uuid::Uuid::new_v4())),
    };
    let mut metadata = HashMap::new();
    metadata.insert(
        "redirect_uris".into(),
        serde_json::to_value(&req.redirect_uris).unwrap_or_default(),
    );
    if let Some(name) = &req.client_name {
        metadata.insert(
            "client_name".into(),
            serde_json::Value::String(name.clone()),
        );
    }
    if let Some(scope) = &req.scope {
        metadata.insert("scope".into(), serde_json::Value::String(scope.clone()));
    }
    if !req.grant_types.is_empty() {
        metadata.insert(
            "grant_types".into(),
            serde_json::to_value(&req.grant_types).unwrap_or_default(),
        );
    }
    if !req.response_types.is_empty() {
        metadata.insert(
            "response_types".into(),
            serde_json::to_value(&req.response_types).unwrap_or_default(),
        );
    }
    ClientRegistrationResponse {
        client_id,
        client_secret,
        client_id_issued_at: now,
        client_secret_expires_at: 0,
        metadata,
    }
}

// ---------------------------------------------------------------------------
// Discovery document
// ---------------------------------------------------------------------------

/// OIDC discovery document subset used by Solid-OIDC clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub registration_endpoint: String,
    pub introspection_endpoint: String,
    pub scopes_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub dpop_signing_alg_values_supported: Vec<String>,
    pub solid_oidc_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
}

/// Build the Solid-OIDC discovery document for an issuer.
pub fn discovery_for(issuer: &str) -> DiscoveryDocument {
    let b = issuer.trim_end_matches('/');
    DiscoveryDocument {
        issuer: b.to_string(),
        authorization_endpoint: format!("{b}/authorize"),
        token_endpoint: format!("{b}/token"),
        userinfo_endpoint: format!("{b}/userinfo"),
        jwks_uri: format!("{b}/jwks"),
        registration_endpoint: format!("{b}/register"),
        introspection_endpoint: format!("{b}/introspect"),
        scopes_supported: vec![
            "openid".into(),
            "profile".into(),
            "webid".into(),
            "offline_access".into(),
        ],
        response_types_supported: vec!["code".into(), "id_token".into()],
        grant_types_supported: vec![
            "authorization_code".into(),
            "refresh_token".into(),
            "client_credentials".into(),
        ],
        token_endpoint_auth_methods_supported: vec![
            "client_secret_basic".into(),
            "client_secret_post".into(),
            "private_key_jwt".into(),
            "none".into(),
        ],
        dpop_signing_alg_values_supported: vec!["ES256".into(), "RS256".into()],
        solid_oidc_supported: vec!["https://solidproject.org/TR/solid-oidc".into()],
        id_token_signing_alg_values_supported: vec!["RS256".into(), "ES256".into()],
    }
}

// ---------------------------------------------------------------------------
// JWK thumbprint (RFC 7638)
// ---------------------------------------------------------------------------

/// Minimal JWK representation (Solid-OIDC only cares about the
/// canonical member set for thumbprint computation).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    #[serde(rename = "use")]
    pub use_: Option<String>,

    // EC keys
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,

    // RSA keys
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,

    // Symmetric (for testing)
    #[serde(default)]
    pub k: Option<String>,
}

impl Jwk {
    /// RFC 7638 JWK thumbprint — SHA-256 over the canonical JSON of
    /// the key-type-specific required members.
    ///
    /// # Canonicalisation
    ///
    /// Per RFC 7638 §3.2, the thumbprint input is the JSON encoding
    /// of an object whose members are EXACTLY the required members
    /// for the key type (any optional member — `alg`, `kid`, `use`,
    /// etc. — is excluded) sorted lexicographically with no
    /// whitespace. We build the object with `BTreeMap<&str, &str>`
    /// + `serde_json::to_vec` to guarantee:
    ///
    /// - lexicographic ordering of member names,
    /// - minimal whitespace (the `serde_json` default for `to_vec`),
    /// - no stray members leaking in if the struct layout changes.
    ///
    /// # Key types
    ///
    /// - **EC** (RFC 7638 §3.2 example 2):
    ///   `{"crv":...,"kty":"EC","x":...,"y":...}`
    /// - **RSA** (RFC 7638 §3.1 worked example):
    ///   `{"e":...,"kty":"RSA","n":...}`
    /// - **OKP** (Ed25519 / Ed448):
    ///   `{"crv":...,"kty":"OKP","x":...}`
    /// - **oct** (symmetric — for test-only HS256 flows):
    ///   `{"k":...,"kty":"oct"}`
    ///
    /// Unknown key types are rejected with [`PodError::Unsupported`].
    pub fn thumbprint(&self) -> Result<String, PodError> {
        let mut map: BTreeMap<&str, &str> = BTreeMap::new();
        match self.kty.as_str() {
            "EC" => {
                let crv = self
                    .crv
                    .as_deref()
                    .ok_or_else(|| PodError::Unsupported("EC JWK missing crv".into()))?;
                let x = self
                    .x
                    .as_deref()
                    .ok_or_else(|| PodError::Unsupported("EC JWK missing x".into()))?;
                let y = self
                    .y
                    .as_deref()
                    .ok_or_else(|| PodError::Unsupported("EC JWK missing y".into()))?;
                map.insert("crv", crv);
                map.insert("kty", "EC");
                map.insert("x", x);
                map.insert("y", y);
            }
            "RSA" => {
                let e = self
                    .e
                    .as_deref()
                    .ok_or_else(|| PodError::Unsupported("RSA JWK missing e".into()))?;
                let n = self
                    .n
                    .as_deref()
                    .ok_or_else(|| PodError::Unsupported("RSA JWK missing n".into()))?;
                map.insert("e", e);
                map.insert("kty", "RSA");
                map.insert("n", n);
            }
            "OKP" => {
                let crv = self
                    .crv
                    .as_deref()
                    .ok_or_else(|| PodError::Unsupported("OKP JWK missing crv".into()))?;
                let x = self
                    .x
                    .as_deref()
                    .ok_or_else(|| PodError::Unsupported("OKP JWK missing x".into()))?;
                map.insert("crv", crv);
                map.insert("kty", "OKP");
                map.insert("x", x);
            }
            "oct" => {
                let k = self
                    .k
                    .as_deref()
                    .ok_or_else(|| PodError::Unsupported("oct JWK missing k".into()))?;
                map.insert("k", k);
                map.insert("kty", "oct");
            }
            other => {
                return Err(PodError::Unsupported(format!(
                    "unsupported JWK kty: {other}"
                )));
            }
        };
        let bytes = serde_json::to_vec(&map)
            .map_err(|e| PodError::Nip98(format!("JWK thumbprint canonical JSON: {e}")))?;
        let hash = Sha256::digest(&bytes);
        Ok(BASE64_URL.encode(hash))
    }
}

// ---------------------------------------------------------------------------
// DPoP proof verification
// ---------------------------------------------------------------------------

/// DPoP proof header claims that matter for the server.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DpopHeader {
    pub typ: String,
    pub alg: String,
    pub jwk: Jwk,
}

/// DPoP proof body claims that matter for the server.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DpopClaims {
    pub htu: String,
    pub htm: String,
    pub iat: u64,
    pub jti: String,
    /// Access token hash — required when the DPoP proof is sent with
    /// an access token (RFC 9449 §4.3).
    #[serde(default)]
    pub ath: Option<String>,
}

/// Verified DPoP proof.
#[derive(Debug, Clone)]
pub struct DpopVerified {
    pub jkt: String,
    pub htm: String,
    pub htu: String,
    pub iat: u64,
    pub jti: String,
    /// Access-token-hash claim if present on the proof (RFC 9449 §4.3).
    /// When the caller passes an expected hash to
    /// [`verify_dpop_proof_with_ath`] the value surfaced here is
    /// guaranteed to equal it; otherwise it is the raw claim.
    pub ath: Option<String>,
}

/// Verify a DPoP proof against an expected URL + method. The proof
/// itself is HS256-signed by the caller's key for tests; real flows
/// use ES256 or RS256 — the implementation dispatches on the `alg`
/// header.
///
/// `replay_cache` is an optional jti-replay tracker (Solid-OIDC §5.2,
/// added in Sprint 4 / F5). Pass `None` to preserve pre-F5 behaviour
/// (no replay detection); pass `Some(&cache)` to reject a DPoP proof
/// whose `jti` was already seen inside the cache's TTL window.
///
/// When the `dpop-replay-cache` feature is disabled, the cache type
/// is unavailable and this function reduces to its historical
/// 5-argument form.
#[cfg(feature = "dpop-replay-cache")]
pub async fn verify_dpop_proof(
    proof: &str,
    expected_htu: &str,
    expected_htm: &str,
    now: u64,
    skew: u64,
    replay_cache: Option<&DpopReplayCache>,
) -> Result<DpopVerified, PodError> {
    verify_dpop_proof_with_ath(
        proof,
        expected_htu,
        expected_htm,
        now,
        skew,
        None,
        replay_cache,
    )
    .await
}

/// Extended DPoP verification that ALSO enforces the RFC 9449 §4.3
/// `ath` binding between the DPoP proof and the access token.
///
/// When `expected_ath` is `Some(hash)`, the proof MUST carry an `ath`
/// claim whose value equals `hash` (base64url SHA-256 of the raw
/// access-token bytes). When `expected_ath` is `None`, this behaves
/// identically to [`verify_dpop_proof`] and preserves pre-Sprint-9
/// call sites unchanged.
#[cfg(feature = "dpop-replay-cache")]
pub async fn verify_dpop_proof_with_ath(
    proof: &str,
    expected_htu: &str,
    expected_htm: &str,
    now: u64,
    skew: u64,
    expected_ath: Option<&str>,
    replay_cache: Option<&DpopReplayCache>,
) -> Result<DpopVerified, PodError> {
    let verified =
        verify_dpop_proof_core(proof, expected_htu, expected_htm, now, skew, expected_ath)?;

    // F5: replay check after signature/claim validation so we never
    // admit a tampered proof into the cache.
    if let Some(cache) = replay_cache {
        record_dpop_jti(cache, &verified.jti).await?;
    }

    Ok(verified)
}

/// The one client-facing message for a DPoP proof refused by the replay
/// cache, whether the `jti` was replayed or the cache is full. The two must
/// not be distinguishable from outside (a full cache must not reveal its
/// size or lifetime); the detail goes to the server log only.
pub const DPOP_REPLAY_REFUSED_MESSAGE: &str = "DPoP proof rejected";

/// A DPoP proof whose signature and claims verified but whose `jti` is not yet
/// spent. Returned by [`verify_dpop_proof_unrecorded`].
///
/// The claims are not readable from this type. The only way to obtain the
/// [`DpopVerified`] needed to issue a token is [`PendingDpopProof::record`],
/// which spends the `jti` in a [`DpopReplayCache`] and fails on a replay or a
/// full cache. Through this API forgetting to record is a type error (the claims never
/// appear), and dropping the value without recording is flagged by
/// `#[must_use]`. [`verify_dpop_proof`] with `None` as its cache still returns
/// unrecorded claims by design (an opt-out of replay detection); this type
/// guards only the `_unrecorded` path.
#[cfg(feature = "dpop-replay-cache")]
#[must_use = "a verified DPoP proof is replayable until `.record(cache)` spends its jti"]
#[derive(Debug)]
pub struct PendingDpopProof {
    verified: DpopVerified,
}

#[cfg(feature = "dpop-replay-cache")]
impl PendingDpopProof {
    /// Spend the proof's `jti` in `cache` and hand back the verified claims.
    ///
    /// A replayed `jti` and a full cache both fail closed with the same
    /// [`DPOP_REPLAY_REFUSED_MESSAGE`]; the specific reason is logged only.
    ///
    /// # Errors
    ///
    /// [`PodError::Nip98`] when the `jti` was already seen inside the cache's
    /// lifetime, or the cache has no room for a live entry.
    pub async fn record(self, cache: &DpopReplayCache) -> Result<DpopVerified, PodError> {
        record_dpop_jti(cache, &self.verified.jti).await?;
        Ok(self.verified)
    }
}

/// Verify a DPoP proof (signature, `typ`, `htu`, `htm`, `iat` window) WITHOUT
/// touching any replay cache.
///
/// For callers that must finish their own authorisation before the `jti` is
/// spent (the IdP token endpoint: an unauthenticated client invents the proof
/// key, so recording at this point would let it fill the cache with valid
/// proofs). The result is a [`PendingDpopProof`]: call
/// [`PendingDpopProof::record`] once the caller's own checks pass, and issue
/// nothing if that fails.
///
/// # Errors
///
/// [`PodError::Nip98`] when the proof's signature, `typ`, `htu`, `htm` or `iat`
/// does not verify.
#[cfg(feature = "dpop-replay-cache")]
pub fn verify_dpop_proof_unrecorded(
    proof: &str,
    expected_htu: &str,
    expected_htm: &str,
    now: u64,
    skew: u64,
) -> Result<PendingDpopProof, PodError> {
    verify_dpop_proof_core(proof, expected_htu, expected_htm, now, skew, None)
        .map(|verified| PendingDpopProof { verified })
}

/// Record a verified proof's `jti` in `cache`, refusing a replay.
///
/// A replayed `jti` and a full cache both fail closed with the same
/// [`DPOP_REPLAY_REFUSED_MESSAGE`]; the specific reason is logged only.
#[cfg(feature = "dpop-replay-cache")]
async fn record_dpop_jti(cache: &DpopReplayCache, jti: &str) -> Result<(), PodError> {
    match cache.check_and_record(jti).await {
        Ok(()) => Ok(()),
        Err(e) => {
            if matches!(e, ReplayError::Replayed { .. }) {
                DPOP_REPLAY_REJECTED_TOTAL.increment();
            }
            tracing::warn!("DPoP proof refused by the replay cache: {e}");
            Err(PodError::Nip98(DPOP_REPLAY_REFUSED_MESSAGE.into()))
        }
    }
}

/// Pre-F5 synchronous signature, retained when the replay-cache
/// feature is disabled. Callers who were already on this path keep
/// compiling without changes.
#[cfg(not(feature = "dpop-replay-cache"))]
pub fn verify_dpop_proof(
    proof: &str,
    expected_htu: &str,
    expected_htm: &str,
    now: u64,
    skew: u64,
) -> Result<DpopVerified, PodError> {
    verify_dpop_proof_core(proof, expected_htu, expected_htm, now, skew, None)
}

/// Sync variant of [`verify_dpop_proof_with_ath`] for the
/// no-replay-cache build.
#[cfg(not(feature = "dpop-replay-cache"))]
pub fn verify_dpop_proof_with_ath(
    proof: &str,
    expected_htu: &str,
    expected_htm: &str,
    now: u64,
    skew: u64,
    expected_ath: Option<&str>,
) -> Result<DpopVerified, PodError> {
    verify_dpop_proof_core(proof, expected_htu, expected_htm, now, skew, expected_ath)
}

/// Core DPoP proof verification — shared between the feature-gated
/// async wrapper and the feature-off sync form above.
///
/// # Security invariants
///
/// 1. **Signature verified** against `header.jwk`. A proof whose
///    signature does not match the embedded public key is rejected
///    before any claim is trusted. This is the difference between a
///    DPoP proof (authenticated) and arbitrary JSON.
///
/// 2. **Algorithm whitelist.** The `alg` header MUST be one of
///    ES256, ES384, RS256, PS256, or EdDSA (RFC 9449 §5). `alg=none`,
///    HS256, HS384 and HS512 are unconditionally rejected: symmetric
///    MAC algorithms cannot authenticate a public-key JWK, and the
///    alg-confusion attack (public key re-fed as an HMAC secret)
///    only exists because some verifiers silently accept them. The
///    one carve-out is `HS256 + kty=oct`, which is the test-only
///    path the Sprint-4 replay-cache fixtures already rely on. Every
///    other `(alg, kty)` combination returns `PodError::Nip98`.
///
///    `jsonwebtoken::Algorithm` does not expose ES512, so while the
///    RFC lists it as a supported curve for DPoP, the Rust crate
///    cannot build a `DecodingKey` for it; we therefore document it
///    as out-of-scope for this build rather than silently mislabelling
///    the crate's capability.
///
/// 3. **Thumbprint derived from the JWK**, not the alg — [`DpopVerified::jkt`]
///    is RFC 7638 over the canonical member set of `header.jwk`, so
///    the pod binds the access token's `cnf.jkt` to the same key
///    that actually signed this proof.
///
/// 4. **`ath` binding (RFC 9449 §4.3).** When `expected_ath` is
///    `Some(hash)`, the proof's `ath` claim MUST be present AND equal
///    the caller-supplied hash in constant time. A proof that omits
///    `ath` when one was expected is rejected, as is a mismatched
///    hash. `None` disables the binding (used by endpoints that see a
///    DPoP proof without an access token, e.g. the token endpoint).
fn verify_dpop_proof_core(
    proof: &str,
    expected_htu: &str,
    expected_htm: &str,
    now: u64,
    skew: u64,
    expected_ath: Option<&str>,
) -> Result<DpopVerified, PodError> {
    let header = decode_header(proof)
        .map_err(|e| PodError::Nip98(format!("DPoP header decode failed: {e}")))?;
    if header.typ.as_deref() != Some("dpop+jwt") {
        return Err(PodError::Nip98("DPoP typ must be dpop+jwt".into()));
    }
    let jwk_json = header
        .jwk
        .as_ref()
        .ok_or_else(|| PodError::Nip98("DPoP header missing jwk".into()))?;

    // Two views of the same jwk: one in our local `Jwk` shape for
    // thumbprint computation, one in jsonwebtoken's shape for signing
    // key construction. The local parse is also what catches
    // structurally broken jwks (missing x/y for EC, etc.) before we
    // try to build a DecodingKey from them.
    let jwk_val = serde_json::to_value(jwk_json)
        .map_err(|e| PodError::Nip98(format!("DPoP jwk serialisation failed: {e}")))?;
    let jwk: Jwk = serde_json::from_value(jwk_val.clone())
        .map_err(|e| PodError::Nip98(format!("DPoP jwk parse failed: {e}")))?;
    let jkt = jwk.thumbprint()?;

    // Algorithm dispatch — reject anything we do not explicitly
    // whitelist. `decode_header` above already rejects `alg=none`
    // (jsonwebtoken's `Algorithm` enum has no `None` variant), but we
    // assert it here too for defence in depth.
    //
    // RFC 9449 §5 lists ES256, ES384, ES512, PS256, PS384, PS512,
    // RS256, RS384, RS512, EdDSA as permitted. jsonwebtoken 9.x and 10.x
    // exposes ES256, ES384, PS256, PS384, PS512, RS256, RS384, RS512,
    // EdDSA (it does not expose ES512). We allow the crate's full
    // asymmetric set so operators have the widest possible JWK
    // compatibility without opening the HMAC alg-confusion door.
    let alg = header.alg;
    match alg {
        Algorithm::ES256
        | Algorithm::ES384
        | Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::PS256
        | Algorithm::PS384
        | Algorithm::PS512
        | Algorithm::EdDSA => {
            // Asymmetric family — signature is verified against
            // `header.jwk` below. No further gating needed here.
        }
        // TEST-ONLY: a `kty=oct` jwk is a symmetric key, unusable for
        // authenticated DPoP and an RFC 9449 §5 alg-confusion vector if
        // accepted in production. The replay-cache tests rely on HS256+oct,
        // so the arm is compiled ONLY under `cfg(test)` (this crate's unit
        // tests) or the non-default `dpop-symmetric-test` feature (its
        // integration tests, which link the lib built without `cfg(test)`).
        // No production feature enables it, so a release build has HS256 fall
        // through to the `other =>` reject arm below — symmetric DPoP refused.
        #[cfg(any(test, feature = "dpop-symmetric-test"))]
        Algorithm::HS256 if jwk.kty == "oct" => {
            debug!(
                "DPoP proof using HS256+oct (test-only path); \
                not compiled into production builds"
            );
        }
        other => {
            return Err(PodError::Nip98(format!(
                "DPoP alg {other:?} is not permitted (RFC 9449 §5: ES256/ES384/\
                RS256/RS384/RS512/PS256/PS384/PS512/EdDSA only; HS* symmetric \
                algs are rejected — alg-confusion mitigation)"
            )));
        }
    }

    // Build the signing key from the embedded jwk, then have
    // `jsonwebtoken::decode` verify the signature AND return the
    // claim set in a single shot. Anything that doesn't match is
    // surfaced as a signature failure.
    let jwt_jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwk_val)
        .map_err(|e| PodError::Nip98(format!("DPoP jwk → jsonwebtoken parse failed: {e}")))?;
    let key = DecodingKey::from_jwk(&jwt_jwk)
        .map_err(|e| PodError::Nip98(format!("DPoP jwk → DecodingKey failed: {e}")))?;

    let mut validation = Validation::new(alg);
    validation.required_spec_claims.clear();
    validation.validate_exp = false; // DPoP proofs have no `exp`
    validation.validate_aud = false;

    let data = decode::<DpopClaims>(proof, &key, &validation)
        .map_err(|e| PodError::Nip98(format!("DPoP proof signature verification failed: {e}")))?;
    let claims = data.claims;

    // RFC 9449 §4.2 / §4.3: `htm` is the HTTP method as sent, and HTTP
    // methods are case-sensitive (RFC 9110 §9.1): compare exactly.
    if claims.htm != expected_htm {
        return Err(PodError::Nip98(format!(
            "DPoP htm mismatch: {} vs {}",
            claims.htm, expected_htm
        )));
    }
    if !htu_matches(&claims.htu, expected_htu) {
        return Err(PodError::Nip98(format!(
            "DPoP htu mismatch: {} vs {}",
            claims.htu, expected_htu
        )));
    }
    // The two saturating_sub branches are mutually exclusive (one
    // returns 0 unless the other is 0), so an `&&` here was always
    // false and the gate never fired. Use `||` so iat outside
    // tolerance in either direction trips the rejection.
    if now.saturating_sub(claims.iat) > skew || claims.iat.saturating_sub(now) > skew {
        return Err(PodError::Nip98("DPoP iat outside tolerance".into()));
    }

    // RFC 9449 §4.3: when the proof is sent alongside an access
    // token, the server MUST verify that the proof's `ath` claim is
    // the base64url-encoded SHA-256 of the access token. We hand this
    // off to the caller — only they hold the raw token bytes — but
    // enforce the comparison in constant time so a malicious proof
    // cannot use a timing oracle to learn the expected hash.
    if let Some(want) = expected_ath {
        let got = claims.ath.as_deref().ok_or_else(|| {
            PodError::Nip98("DPoP proof missing ath but access token present".into())
        })?;
        if !constant_time_eq(got.as_bytes(), want.as_bytes()) {
            return Err(PodError::Nip98(
                "DPoP ath does not match access-token hash".into(),
            ));
        }
    }

    Ok(DpopVerified {
        jkt,
        htm: claims.htm,
        htu: claims.htu,
        iat: claims.iat,
        jti: claims.jti,
        ath: claims.ath,
    })
}

/// Constant-time byte comparison via [`subtle::ConstantTimeEq`]. Unequal
/// lengths compare unequal (the length of the expected hash is not a secret —
/// it is always 43 bytes for SHA-256 base64url).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

use crate::auth::htu::htu_matches;

// ---------------------------------------------------------------------------
// Access token verification
// ---------------------------------------------------------------------------

/// Solid-OIDC access-token claims (partial — only what the pod uses).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SolidOidcClaims {
    pub iss: String,
    pub sub: String,
    pub aud: serde_json::Value,
    pub exp: u64,
    pub iat: u64,
    #[serde(default)]
    pub webid: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub cnf: Option<CnfClaim>,
    #[serde(default)]
    pub scope: Option<String>,
}

/// `cnf` binding — contains the SHA-256 thumbprint of the DPoP key.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CnfClaim {
    pub jkt: String,
}

/// Verified Solid-OIDC access token.
#[derive(Debug, Clone)]
pub struct AccessTokenVerified {
    pub webid: String,
    pub client_id: Option<String>,
    pub iss: String,
    pub jkt: String,
    pub scope: Option<String>,
    pub exp: u64,
}

/// Key material supplied to [`verify_access_token`].
///
/// Production deployments MUST use `Asymmetric(JwkSet)` populated
/// from the IdP's `jwks_uri`. The symmetric variant exists only for
/// tests and local dev fixtures — if an external OIDC issuer ever
/// returns a token with `alg=HS256`, [`verify_access_token`] refuses
/// to verify it against an asymmetric keyset.
#[derive(Debug, Clone)]
pub enum TokenVerifyKey {
    /// Shared secret path. HMAC-SHA256 only. Intended for integration
    /// tests that issue their own tokens.
    Symmetric(Vec<u8>),
    /// Public-key path. The JWK set is usually fetched from the IdP's
    /// `jwks_uri` and rotated on cache expiry.
    Asymmetric(jsonwebtoken::jwk::JwkSet),
}

/// Verify a Solid-OIDC access token.
///
/// # Security invariants
///
/// 1. **Header-alg dispatch.** The token's `alg` header drives which
///    verification path runs. `alg=none` is unconditionally rejected
///    (jsonwebtoken's `Algorithm` enum has no `None` variant — decode
///    fails early). `HS256` is accepted only under
///    [`TokenVerifyKey::Symmetric`]; any attempt to verify an HS256
///    token against an asymmetric keyset is refused with an explicit
///    "HS256 not permitted for external OIDC" error. This blocks the
///    alg-confusion attack where an RSA public key is re-used as an
///    HMAC secret.
///
/// 2. **Asymmetric keys are selected by `kid`** from the configured
///    [`jsonwebtoken::jwk::JwkSet`], falling back to a match on
///    algorithm family when the token omits `kid`.
///
/// 3. **`cnf.jkt` MUST match the DPoP thumbprint** passed by the
///    caller. This is the Solid-OIDC bearer-bound-to-DPoP invariant.
///
/// 4. **`exp` is checked manually** so the error is a
///    [`PodError::Nip98`] — callers surface this as a `401` with an
///    RFC 6750 `error="invalid_token"` challenge.
pub fn verify_access_token(
    token: &str,
    keyset: &TokenVerifyKey,
    expected_issuer: &str,
    dpop_jkt: &str,
    now: u64,
) -> Result<AccessTokenVerified, PodError> {
    verify_access_token_with_policy(
        token,
        keyset,
        expected_issuer,
        dpop_jkt,
        now,
        &AccessTokenPolicy::default(),
    )
}

/// Largest `exp`/`nbf` leeway an [`AccessTokenPolicy`] honours, in seconds.
/// A larger configured value is clamped to this, so no setting can make an
/// expired token usable for long.
pub const MAX_CLOCK_LEEWAY_SECS: u64 = 300;

/// Default `exp`/`nbf` leeway in seconds: the DPoP `iat` skew
/// (`replay::DPOP_DEFAULT_SKEW_SECS` when `dpop-replay-cache` is on), kept
/// here so the `oidc` feature builds without that module.
const DEFAULT_CLOCK_LEEWAY_SECS: u64 = 60;

/// Audience every Solid-OIDC access token is expected to carry.
pub const SOLID_OIDC_AUDIENCE: &str = "solid";

/// Per-deployment access-token acceptance policy.
///
/// The default requires `aud` to be (or, for an array, to contain)
/// [`SOLID_OIDC_AUDIENCE`]. Deployments whose IdP mints a different
/// audience must say so explicitly via [`AccessTokenPolicy::new`];
/// there is deliberately no "accept anything" setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTokenPolicy {
    /// The audience value the token's `aud` claim must match.
    pub expected_audience: String,
    /// Clock-skew leeway, in seconds, applied to `exp` and `nbf`
    /// (RFC 7519 §4.1.4 and §4.1.5 allow "a small leeway"). A token is
    /// refused once `now >= exp + leeway` and while `nbf > now + leeway`.
    /// Defaults to 60 s, the DPoP skew (`replay::DPOP_DEFAULT_SKEW_SECS`), the same tolerance DPoP `iat` gets; `0` restores strict comparison. Values above
    /// [`MAX_CLOCK_LEEWAY_SECS`] are clamped, by the setter and again at the
    /// comparison (the field is public).
    pub clock_leeway_secs: u64,
}

impl AccessTokenPolicy {
    /// Policy that requires `expected_audience` in the token's `aud`.
    #[must_use]
    pub fn new(expected_audience: impl Into<String>) -> Self {
        Self {
            expected_audience: expected_audience.into(),
            clock_leeway_secs: DEFAULT_CLOCK_LEEWAY_SECS,
        }
    }

    /// The same policy with a different `exp`/`nbf` leeway in seconds,
    /// clamped to [`MAX_CLOCK_LEEWAY_SECS`] (300 s).
    #[must_use]
    pub fn with_clock_leeway_secs(mut self, secs: u64) -> Self {
        self.clock_leeway_secs = secs.min(MAX_CLOCK_LEEWAY_SECS);
        self
    }
}

impl Default for AccessTokenPolicy {
    fn default() -> Self {
        Self::new(SOLID_OIDC_AUDIENCE)
    }
}

/// `true` when `aud` (a JSON string or array of strings) names `expected`.
fn audience_matches(aud: &serde_json::Value, expected: &str) -> bool {
    match aud {
        serde_json::Value::String(s) => s == expected,
        serde_json::Value::Array(items) => items
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s == expected)),
        _ => false,
    }
}

/// `true` when the JWK's key family (and, if declared, its `alg`) is
/// usable for the JOSE algorithm `alg` named in the token header.
fn jwk_matches_alg(jwk: &jsonwebtoken::jwk::Jwk, alg: Algorithm) -> bool {
    use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, OctetKeyPairType};
    let family_ok = match (&jwk.algorithm, alg) {
        (AlgorithmParameters::RSA(_), Algorithm::RS256) => true,
        (AlgorithmParameters::EllipticCurve(ec), Algorithm::ES256) => {
            ec.curve == EllipticCurve::P256
        }
        (AlgorithmParameters::OctetKeyPair(okp), Algorithm::EdDSA) => {
            okp.key_type == OctetKeyPairType::OctetKeyPair && okp.curve == EllipticCurve::Ed25519
        }
        _ => false,
    };
    if !family_ok {
        return false;
    }
    match jwk.common.key_algorithm {
        None => true,
        Some(declared) => declared.to_string().parse::<Algorithm>().ok() == Some(alg),
    }
}

/// [`verify_access_token`] with an explicit [`AccessTokenPolicy`].
///
/// In addition to the invariants documented on [`verify_access_token`]:
///
/// * `aud` must match `policy.expected_audience` (string or array member);
/// * a JWK selected by `kid` must belong to the key family of the header
///   `alg` (RSA↔RS256, EC P-256↔ES256, OKP↔EdDSA) and, if it declares an
///   `alg`, that must equal the header `alg`. A mismatch is rejected rather
///   than handed to the signature primitive.
///
/// **Not checked here:** that the `webid` claim's profile lists `iss` as an
/// `solid:oidcIssuer`. That needs a profile fetch; use
/// [`verify_webid_issuer_binding`] after this call.
pub fn verify_access_token_with_policy(
    token: &str,
    keyset: &TokenVerifyKey,
    expected_issuer: &str,
    dpop_jkt: &str,
    now: u64,
    policy: &AccessTokenPolicy,
) -> Result<AccessTokenVerified, PodError> {
    let header = decode_header(token)
        .map_err(|e| PodError::Nip98(format!("access token header decode failed: {e}")))?;
    let alg = header.alg;

    // Resolve a DecodingKey based on (alg, keyset).
    let key = match (alg, keyset) {
        // Symmetric test path.
        (Algorithm::HS256, TokenVerifyKey::Symmetric(secret)) => {
            DecodingKey::from_secret(secret)
                .map_err(|e| PodError::Nip98(format!("HS256 secret rejected: {e}")))?
        }
        (Algorithm::HS256, TokenVerifyKey::Asymmetric(_)) => {
            return Err(PodError::Nip98(
                "HS256 not permitted for external OIDC — asymmetric keyset required".into(),
            ));
        }

        // Asymmetric production path.
        (Algorithm::RS256, TokenVerifyKey::Asymmetric(set))
        | (Algorithm::ES256, TokenVerifyKey::Asymmetric(set))
        | (Algorithm::EdDSA, TokenVerifyKey::Asymmetric(set)) => {
            // Prefer exact `kid` match; fall back to the first JWK
            // that advertises the same algorithm family.
            let jwk = if let Some(kid) = header.kid.as_deref() {
                let jwk = set.find(kid).ok_or_else(|| {
                    PodError::Nip98(format!(
                        "access token kid '{kid}' not present in configured JwkSet"
                    ))
                })?;
                if !jwk_matches_alg(jwk, alg) {
                    return Err(PodError::Nip98(format!(
                        "access token kid '{kid}' resolves to a key that is not \
                        valid for alg {alg:?}"
                    )));
                }
                jwk
            } else {
                set.keys
                    .iter()
                    .find(|j| jwk_matches_alg(j, alg))
                    .ok_or_else(|| {
                        PodError::Nip98(format!(
                            "access token alg {alg:?} has no matching JWK in keyset"
                        ))
                    })?
            };
            DecodingKey::from_jwk(jwk)
                .map_err(|e| PodError::Nip98(format!("JwkSet → DecodingKey failed: {e}")))?
        }
        (Algorithm::RS256, TokenVerifyKey::Symmetric(_))
        | (Algorithm::ES256, TokenVerifyKey::Symmetric(_))
        | (Algorithm::EdDSA, TokenVerifyKey::Symmetric(_)) => {
            return Err(PodError::Nip98(format!(
                "access token uses asymmetric alg {alg:?} but only a symmetric \
                keyset is configured"
            )));
        }

        (other, _) => {
            return Err(PodError::Nip98(format!(
                "access token alg {other:?} not permitted (ES256/RS256/EdDSA \
                for production, HS256 for test-only)"
            )));
        }
    };

    let mut validation = Validation::new(alg);
    validation.set_issuer(&[expected_issuer]);
    validation.validate_exp = false; // we check manually to return `Nip98`
                                     // `aud` is checked below against the configured policy.
    validation.validate_aud = false;

    // `nbf` is not part of the public claim struct; read it beside it so the
    // caller-supplied `now` (not jsonwebtoken's system clock) is the reference.
    #[derive(Deserialize)]
    struct Wire {
        #[serde(flatten)]
        claims: SolidOidcClaims,
        #[serde(default)]
        nbf: Option<u64>,
    }
    let data = decode::<Wire>(token, &key, &validation)
        .map_err(|e| PodError::Nip98(format!("access token decode failed: {e}")))?;
    let Wire { claims, nbf } = data.claims;

    // RFC 7519 §4.1.4: the token must not be accepted on or after `exp`,
    // allowing the policy's small clock-skew leeway (saturating: a huge
    // `exp` or leeway cannot wrap into the past).
    let leeway = policy.clock_leeway_secs.min(MAX_CLOCK_LEEWAY_SECS);
    if claims.exp.saturating_add(leeway) <= now {
        return Err(PodError::Nip98("access token expired".into()));
    }
    // RFC 7519 §4.1.5: nor before `nbf`, with the same leeway.
    if nbf.is_some_and(|nbf| nbf > now.saturating_add(leeway)) {
        return Err(PodError::Nip98("access token not yet valid (nbf)".into()));
    }

    if !audience_matches(&claims.aud, &policy.expected_audience) {
        return Err(PodError::Nip98(format!(
            "access token aud does not include '{}'",
            policy.expected_audience
        )));
    }

    let cnf = claims
        .cnf
        .as_ref()
        .ok_or_else(|| PodError::Nip98("access token missing cnf".into()))?;
    if cnf.jkt != dpop_jkt {
        return Err(PodError::Nip98(
            "cnf.jkt does not match DPoP thumbprint".into(),
        ));
    }

    let webid = extract_webid(&claims)?;
    Ok(AccessTokenVerified {
        webid,
        client_id: claims.client_id,
        iss: claims.iss,
        jkt: cnf.jkt.clone(),
        scope: claims.scope,
        exp: claims.exp,
    })
}

/// Source of WebID profile documents, supplied by the server so the
/// library stays free of network policy (SSRF guards, caching, timeouts).
#[async_trait::async_trait]
pub trait WebIdProfileSource: Send + Sync {
    /// Fetch the raw profile document for `webid`: an HTML page with an
    /// embedded `application/ld+json` island (the shape
    /// [`crate::webid::extract_oidc_issuer`] reads).
    async fn fetch_profile(&self, webid: &str) -> Result<Vec<u8>, PodError>;
}

/// Check that the WebID profile document `profile` declares
/// `solid:oidcIssuer` equal to `iss` (trailing slashes ignored).
///
/// This is the pure, fetch-free half of the Solid-OIDC issuer binding:
/// the caller supplies the profile bytes. Only the single issuer that
/// [`crate::webid::extract_oidc_issuer`] surfaces is compared; a profile
/// with no declared issuer is rejected, because otherwise any IdP could
/// assert any WebID.
#[deprecated(
    since = "0.5.0-alpha.29",
    note = "does not bind the WebID subject or the expanded predicate; use check_webid_profile_declares_issuer"
)]
pub fn check_profile_declares_issuer(profile: &[u8], iss: &str) -> Result<(), PodError> {
    let declared = crate::webid::extract_oidc_issuer(profile)
        .map_err(|e| PodError::Nip98(format!("WebID profile unreadable: {e}")))?
        .ok_or_else(|| PodError::Nip98("WebID profile declares no solid:oidcIssuer".into()))?;
    if declared.trim_end_matches('/') == iss.trim_end_matches('/') {
        Ok(())
    } else {
        Err(PodError::Nip98(format!(
            "token issuer '{iss}' is not the WebID's declared solid:oidcIssuer"
        )))
    }
}

/// Check that the profile document `profile` of `webid` declares `iss` as
/// one of that WebID's `solid:oidcIssuer` values (trailing slashes ignored).
///
/// The profile is read as RDF ([`crate::webid::extract_oidc_issuers_for_webid`]):
/// only triples whose subject is exactly `webid` and whose predicate is the
/// expanded `http://www.w3.org/ns/solid/terms#oidcIssuer` count, so a compact
/// key under an unrelated subject or a rebound prefix is refused. A profile
/// with no declared issuer is rejected, because otherwise any IdP could
/// assert any WebID.
pub fn check_webid_profile_declares_issuer(
    profile: &[u8],
    webid: &str,
    iss: &str,
) -> Result<(), PodError> {
    let declared = crate::webid::extract_oidc_issuers_for_webid(profile, webid)
        .map_err(|e| PodError::Nip98(format!("WebID profile unreadable: {e}")))?;
    if declared.is_empty() {
        return Err(PodError::Nip98(
            "WebID profile declares no solid:oidcIssuer for the WebID".into(),
        ));
    }
    let want = iss.trim_end_matches('/');
    if declared.iter().any(|d| d.trim_end_matches('/') == want) {
        Ok(())
    } else {
        Err(PodError::Nip98(format!(
            "token issuer '{iss}' is not the WebID's declared solid:oidcIssuer"
        )))
    }
}

/// Fetch the profile for `verified.webid` through `source` and require that
/// WebID to declare `verified.iss` as its OIDC issuer (see
/// [`check_webid_profile_declares_issuer`]). Call after
/// [`verify_access_token`] / [`verify_access_token_with_policy`]; without
/// this a compromised or unrelated IdP can mint tokens for any WebID.
pub async fn verify_webid_issuer_binding(
    source: &dyn WebIdProfileSource,
    verified: &AccessTokenVerified,
) -> Result<(), PodError> {
    let profile = source.fetch_profile(&verified.webid).await?;
    check_webid_profile_declares_issuer(&profile, &verified.webid, &verified.iss)
}

/// Backwards-compat shim — delegates to [`verify_access_token`] with
/// a [`TokenVerifyKey::Symmetric`] keyset. New code should call the
/// dispatching form directly; this exists so pre-Sprint-5 integration
/// tests keep compiling.
#[deprecated(
    since = "0.4.0-alpha.2",
    note = "use verify_access_token with TokenVerifyKey::Symmetric"
)]
pub fn verify_access_token_hs256(
    token: &str,
    secret: &[u8],
    expected_issuer: &str,
    dpop_jkt: &str,
    now: u64,
) -> Result<AccessTokenVerified, PodError> {
    let ks = TokenVerifyKey::Symmetric(secret.to_vec());
    verify_access_token(token, &ks, expected_issuer, dpop_jkt, now)
}

/// Extract a WebID from an access-token claim set.
///
/// Solid-OIDC makes the `webid` claim the user's WebID, so a `webid` claim
/// that is **present** must be an `http(s)` URL: a present-but-malformed claim
/// (`""`, `"not-a-url"`, a `did:`) is an invalid token and is refused, never
/// skipped in favour of `sub` (SP-OIDC-06). Only an **absent** (or `null`)
/// claim falls back to a URL-shaped `sub`, the WebID-OIDC predecessor
/// convention this crate documents (compatibility matrix, ADR-2003).
pub fn extract_webid(claims: &SolidOidcClaims) -> Result<String, PodError> {
    // An absolute http(s) URL with a host: a bare `https://` prefix is not enough.
    // The lower-case prefix test stays: an upper-case scheme is still refused.
    let is_http = |s: &str| {
        (s.starts_with("http://") || s.starts_with("https://"))
            && url::Url::parse(s)
                .map(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
                .unwrap_or(false)
    };
    match &claims.webid {
        Some(w) if is_http(w) => return Ok(w.clone()),
        Some(_) => {
            return Err(PodError::Nip98(
                "webid claim is present but is not an http(s) URL".into(),
            ))
        }
        None => {}
    }
    if is_http(&claims.sub) {
        return Ok(claims.sub.clone());
    }
    Err(PodError::Nip98(
        "no WebID present in access token (neither webid claim nor url-shaped sub)".into(),
    ))
}

// ---------------------------------------------------------------------------

/// Response body for a successful introspection call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntrospectionResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<CnfClaim>,
}

impl IntrospectionResponse {
    /// Build a response body from a verified access token.
    pub fn from_verified(v: &AccessTokenVerified) -> Self {
        Self {
            active: true,
            webid: Some(v.webid.clone()),
            client_id: v.client_id.clone(),
            exp: Some(v.exp),
            iss: Some(v.iss.clone()),
            scope: v.scope.clone(),
            cnf: Some(CnfClaim { jkt: v.jkt.clone() }),
        }
    }

    /// Inactive response.
    pub fn inactive() -> Self {
        Self {
            active: false,
            webid: None,
            client_id: None,
            exp: None,
            iss: None,
            scope: None,
            cnf: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[test]
    fn constant_time_eq_matches_plain_equality() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(!constant_time_eq(b"ab", b"abc"));
    }

    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};

    #[test]
    fn discovery_contains_standard_endpoints() {
        let d = discovery_for("https://op.example/");
        assert_eq!(d.issuer, "https://op.example");
        assert!(d.authorization_endpoint.ends_with("/authorize"));
        assert!(d.registration_endpoint.ends_with("/register"));
        assert!(d.solid_oidc_supported[0].contains("solid-oidc"));
    }

    #[test]
    fn dynamic_registration_returns_client_id() {
        let req = ClientRegistrationRequest {
            redirect_uris: vec!["https://app.example/cb".into()],
            client_name: Some("App".into()),
            client_uri: None,
            grant_types: vec!["authorization_code".into()],
            response_types: vec!["code".into()],
            scope: Some("openid webid".into()),
            token_endpoint_auth_method: Some("none".into()),
            application_type: Some("web".into()),
        };
        let resp = register_client(&req, 1_700_000_000);
        assert!(resp.client_id.starts_with("client-"));
        assert!(resp.client_secret.is_none()); // "none" auth
    }

    #[test]
    fn jwk_ec_thumbprint_is_stable() {
        let jwk = Jwk {
            kty: "EC".into(),
            alg: None,
            kid: None,
            use_: None,
            crv: Some("P-256".into()),
            x: Some("fooX".into()),
            y: Some("fooY".into()),
            n: None,
            e: None,
            k: None,
        };
        let t1 = jwk.thumbprint().unwrap();
        let t2 = jwk.thumbprint().unwrap();
        assert_eq!(t1, t2);
        assert!(!t1.is_empty());
    }

    #[test]
    fn extract_webid_from_explicit_claim() {
        let c = SolidOidcClaims {
            iss: "https://op".into(),
            sub: "0xabc".into(),
            aud: serde_json::json!("solid"),
            exp: 0,
            iat: 0,
            webid: Some("https://me.example/profile#me".into()),
            client_id: None,
            cnf: None,
            scope: None,
        };
        assert_eq!(extract_webid(&c).unwrap(), "https://me.example/profile#me");
    }

    #[test]
    fn extract_webid_falls_back_to_sub_when_url() {
        let c = SolidOidcClaims {
            iss: "https://op".into(),
            sub: "https://me.example/profile#me".into(),
            aud: serde_json::json!("solid"),
            exp: 0,
            iat: 0,
            webid: None,
            client_id: None,
            cnf: None,
            scope: None,
        };
        assert_eq!(extract_webid(&c).unwrap(), "https://me.example/profile#me");
    }

    #[test]
    fn extract_webid_refuses_a_present_but_malformed_webid_claim() {
        for bad in [
            "",
            " ",
            "not-a-url",
            "did:nostr:abc",
            "HTTPS://me.example/p",
        ] {
            let c = SolidOidcClaims {
                iss: "https://op".into(),
                sub: "https://me.example/profile#me".into(),
                aud: serde_json::json!("solid"),
                exp: 0,
                iat: 0,
                webid: Some(bad.into()),
                client_id: None,
                cnf: None,
                scope: None,
            };
            assert!(extract_webid(&c).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn extract_webid_fails_when_no_webid() {
        let c = SolidOidcClaims {
            iss: "https://op".into(),
            sub: "0xabc".into(),
            aud: serde_json::json!("solid"),
            exp: 0,
            iat: 0,
            webid: None,
            client_id: None,
            cnf: None,
            scope: None,
        };
        assert!(extract_webid(&c).is_err());
    }

    fn issue_hs256_access_token(secret: &[u8], issuer: &str, jkt: &str, exp: u64) -> String {
        // `saturating_sub` avoids overflow when tests set `exp=100`
        // to force the expired path without caring about `iat`.
        let claims = SolidOidcClaims {
            iss: issuer.to_string(),
            sub: "https://me.example/profile#me".into(),
            aud: serde_json::json!("solid"),
            exp,
            iat: exp.saturating_sub(3600),
            webid: Some("https://me.example/profile#me".into()),
            client_id: Some("client-123".into()),
            cnf: Some(CnfClaim {
                jkt: jkt.to_string(),
            }),
            scope: Some("openid webid".into()),
        };
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(secret).expect("HS256 secret accepted"),
        )
        .unwrap()
    }

    #[test]
    fn access_token_binds_to_dpop_jkt() {
        let secret = b"test-secret";
        let jkt = "THUMB-OK";
        let token = issue_hs256_access_token(secret, "https://op", jkt, 9_999_999_999);
        let ks = TokenVerifyKey::Symmetric(secret.to_vec());
        let verified = verify_access_token(&token, &ks, "https://op", jkt, 1_700_000_000).unwrap();
        assert_eq!(verified.webid, "https://me.example/profile#me");
        assert_eq!(verified.client_id.as_deref(), Some("client-123"));
    }

    #[test]
    fn access_token_rejects_wrong_jkt() {
        let secret = b"test-secret";
        let token = issue_hs256_access_token(secret, "https://op", "THUMB-OK", 9_999_999_999);
        let ks = TokenVerifyKey::Symmetric(secret.to_vec());
        let err = verify_access_token(&token, &ks, "https://op", "WRONG", 1_700_000_000)
            .err()
            .unwrap();
        assert!(matches!(err, PodError::Nip98(_)));
    }

    #[test]
    fn access_token_rejects_expired() {
        let secret = b"test-secret";
        let token = issue_hs256_access_token(secret, "https://op", "T", 100);
        let ks = TokenVerifyKey::Symmetric(secret.to_vec());
        let err = verify_access_token(&token, &ks, "https://op", "T", 1_700_000_000)
            .err()
            .unwrap();
        assert!(matches!(err, PodError::Nip98(_)));
    }

    /// HS256 access token over raw claim JSON, so a test can set `nbf` (not a
    /// field of [`SolidOidcClaims`]) or a malformed `webid`.
    fn hs256_token_from(secret: &[u8], claims: serde_json::Value) -> String {
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(secret).expect("HS256 secret accepted"),
        )
        .unwrap()
    }

    fn base_claims() -> serde_json::Value {
        serde_json::json!({
            "iss": "https://op",
            "sub": "https://me.example/profile#me",
            "aud": "solid",
            "exp": 2_000u64,
            "iat": 1_000u64,
            "cnf": { "jkt": "T" },
        })
    }

    #[test]
    fn access_token_expires_at_exp_not_after() {
        // RFC 7519 §4.1.4: the token must not be accepted on or after `exp`.
        let secret = b"test-secret";
        let ks = TokenVerifyKey::Symmetric(secret.to_vec());
        let token = hs256_token_from(secret, base_claims());
        let strict = AccessTokenPolicy::default().with_clock_leeway_secs(0);
        let at =
            |now| verify_access_token_with_policy(&token, &ks, "https://op", "T", now, &strict);
        assert!(at(1_999).is_ok());
        assert!(at(2_000).is_err(), "exp == now is expired");
        assert!(at(2_001).is_err());
    }

    #[test]
    fn access_token_exp_and_nbf_take_a_configurable_leeway() {
        // SP-TOKEN-CLOCK-SKEW: the default leeway equals the DPoP skew.
        assert_eq!(
            AccessTokenPolicy::default().clock_leeway_secs,
            DEFAULT_CLOCK_LEEWAY_SECS
        );
        #[cfg(feature = "dpop-replay-cache")]
        assert_eq!(DEFAULT_CLOCK_LEEWAY_SECS, replay::DPOP_DEFAULT_SKEW_SECS);
        let secret = b"test-secret";
        let ks = TokenVerifyKey::Symmetric(secret.to_vec());
        let mut claims = base_claims();
        claims["nbf"] = serde_json::json!(1_500u64);
        let token = hs256_token_from(secret, claims);
        let run = |now, leeway| {
            verify_access_token_with_policy(
                &token,
                &ks,
                "https://op",
                "T",
                now,
                &AccessTokenPolicy::default().with_clock_leeway_secs(leeway),
            )
        };
        // exp = 2000, leeway 5: valid through 2004, expired at 2005.
        assert!(run(2_004, 5).is_ok());
        assert!(run(2_005, 5).is_err());
        assert!(run(2_000, 0).is_err());
        // nbf = 1500, leeway 5: valid from 1495.
        assert!(run(1_495, 5).is_ok());
        assert!(run(1_494, 5).is_err());
        assert!(run(1_499, 0).is_err());
        // The default (60 s) applies through `verify_access_token`.
        assert!(verify_access_token(&token, &ks, "https://op", "T", 2_059).is_ok());
        assert!(verify_access_token(&token, &ks, "https://op", "T", 2_060).is_err());
        // The leeway is clamped: a huge setting is MAX_CLOCK_LEEWAY_SECS (300).
        assert_eq!(
            AccessTokenPolicy::default()
                .with_clock_leeway_secs(u64::MAX)
                .clock_leeway_secs,
            MAX_CLOCK_LEEWAY_SECS
        );
        assert!(run(2_299, u64::MAX).is_ok());
        assert!(
            run(2_300, u64::MAX).is_err(),
            "exp + 300 is expired however large the setting"
        );
        assert!(run(1_200, u64::MAX).is_ok(), "nbf - 300 accepted");
        assert!(run(1_199, u64::MAX).is_err(), "nbf - 301 refused");
        // A public field set past the maximum is clamped at the comparison.
        let raw = AccessTokenPolicy {
            clock_leeway_secs: u64::MAX,
            ..AccessTokenPolicy::default()
        };
        assert!(
            verify_access_token_with_policy(&token, &ks, "https://op", "T", 2_300, &raw).is_err()
        );
        // Default boundaries, accepting and refusing sides (exp = 2000, nbf = 1500).
        assert!(
            verify_access_token(&token, &ks, "https://op", "T", 2_059).is_ok(),
            "exp + 59"
        );
        assert!(
            verify_access_token(&token, &ks, "https://op", "T", 2_061).is_err(),
            "exp + 61"
        );
        assert!(
            verify_access_token(&token, &ks, "https://op", "T", 1_440).is_ok(),
            "nbf - 60"
        );
        assert!(
            verify_access_token(&token, &ks, "https://op", "T", 1_439).is_err(),
            "nbf - 61"
        );
    }

    #[test]
    fn access_token_rejects_future_nbf() {
        // RFC 7519 §4.1.5: not valid before `nbf`.
        let secret = b"test-secret";
        let ks = TokenVerifyKey::Symmetric(secret.to_vec());
        let mut claims = base_claims();
        claims["nbf"] = serde_json::json!(1_500u64);
        let token = hs256_token_from(secret, claims);
        let strict = AccessTokenPolicy::default().with_clock_leeway_secs(0);
        let at =
            |now| verify_access_token_with_policy(&token, &ks, "https://op", "T", now, &strict);
        assert!(at(1_499).is_err(), "now < nbf is not yet valid");
        assert!(at(1_500).is_ok());
        assert!(at(1_600).is_ok());
        // No `nbf` at all stays valid.
        let plain = hs256_token_from(secret, base_claims());
        assert!(verify_access_token(&plain, &ks, "https://op", "T", 1_100).is_ok());
    }

    #[test]
    fn access_token_requires_exp_and_matching_iss_under_jsonwebtoken_10() {
        // Pins the claims `jsonwebtoken` itself still enforces after the
        // v9 -> v10 move: `iss` equality and presence of `exp` (the
        // default `required_spec_claims`), even though the `exp` *value*
        // is checked by hand against the caller-supplied `now`.
        let secret = b"test-secret";
        let ks = TokenVerifyKey::Symmetric(secret.to_vec());
        let ok = hs256_token_from(secret, base_claims());
        assert!(verify_access_token(&ok, &ks, "https://op", "T", 1_100).is_ok());

        let mut no_exp = base_claims();
        no_exp.as_object_mut().unwrap().remove("exp");
        let token = hs256_token_from(secret, no_exp);
        assert!(verify_access_token(&token, &ks, "https://op", "T", 1_100).is_err());

        assert!(verify_access_token(&ok, &ks, "https://other-op", "T", 1_100).is_err());
    }

    #[test]
    fn audience_must_match_policy() {
        let secret = b"test-secret";
        let ks = TokenVerifyKey::Symmetric(secret.to_vec());
        let mk = |aud: serde_json::Value| {
            let claims = SolidOidcClaims {
                iss: "https://op".into(),
                sub: "https://me.example/profile#me".into(),
                aud,
                exp: 9_999_999_999,
                iat: 0,
                webid: None,
                client_id: None,
                cnf: Some(CnfClaim { jkt: "T".into() }),
                scope: None,
            };
            encode(
                &Header::new(Algorithm::HS256),
                &claims,
                &EncodingKey::from_secret(secret).expect("HS256 secret accepted"),
            )
            .unwrap()
        };
        let ok = |aud| verify_access_token(&mk(aud), &ks, "https://op", "T", 1).is_ok();
        assert!(ok(serde_json::json!("solid")));
        assert!(ok(serde_json::json!(["other", "solid"])));
        assert!(!ok(serde_json::json!("https://other.example")));
        assert!(!ok(serde_json::json!([])));
        assert!(!ok(serde_json::json!(12345)));
        assert!(!ok(serde_json::json!(null)));
        // Explicit non-default audience.
        let policy = AccessTokenPolicy::new("https://pod.example");
        let t = mk(serde_json::json!("https://pod.example"));
        assert!(verify_access_token_with_policy(&t, &ks, "https://op", "T", 1, &policy).is_ok());
        assert!(verify_access_token(&t, &ks, "https://op", "T", 1).is_err());
    }

    #[test]
    fn kid_resolving_to_wrong_key_family_is_rejected() {
        // Header says ES256, kid points at an RSA JWK.
        let set: jsonwebtoken::jwk::JwkSet = serde_json::from_value(serde_json::json!({
            "keys": [{
                "kty": "RSA", "kid": "rsa-1", "n": "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1Wl",
                "e": "AQAB"
            }]
        }))
        .unwrap();
        let hdr = BASE64_URL.encode(br#"{"alg":"ES256","typ":"JWT","kid":"rsa-1"}"#);
        let body = BASE64_URL.encode(br#"{"iss":"https://op"}"#);
        let token = format!("{hdr}.{body}.AAAA");
        let err = verify_access_token(
            &token,
            &TokenVerifyKey::Asymmetric(set),
            "https://op",
            "T",
            1,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("not valid for alg"),
            "unexpected error: {err}"
        );
    }

    fn html_profile(json_ld: &str) -> Vec<u8> {
        format!("<html><script type=\"application/ld+json\">{json_ld}</script></html>").into_bytes()
    }

    #[test]
    #[allow(deprecated)]
    fn issuer_binding_requires_declared_issuer() {
        let profile = html_profile(r#"{"solid:oidcIssuer":{"@id":"https://op/"}}"#);
        let profile = profile.as_slice();
        assert!(check_profile_declares_issuer(profile, "https://op").is_ok());
        assert!(check_profile_declares_issuer(profile, "https://evil").is_err());
        assert!(
            check_profile_declares_issuer(&html_profile(r#"{"@id":"x"}"#), "https://op").is_err()
        );
        assert!(check_profile_declares_issuer(b"not json", "https://op").is_err());
    }

    #[tokio::test]
    async fn issuer_binding_uses_the_supplied_source() {
        struct Fixed(Vec<u8>);
        #[async_trait::async_trait]
        impl WebIdProfileSource for Fixed {
            async fn fetch_profile(&self, _w: &str) -> Result<Vec<u8>, PodError> {
                Ok(self.0.clone())
            }
        }
        let v = AccessTokenVerified {
            webid: "https://me.example/profile#me".into(),
            client_id: None,
            iss: "https://op".into(),
            jkt: "t".into(),
            scope: None,
            exp: 0,
        };
        let card = |iss: &str| {
            html_profile(&format!(
                r#"{{{SOLID_NS_CTX},"@id":"https://me.example/profile#me","solid:oidcIssuer":{{"@id":"{iss}"}}}}"#
            ))
        };
        let good = Fixed(card("https://op"));
        let bad = Fixed(card("https://other"));
        assert!(verify_webid_issuer_binding(&good, &v).await.is_ok());
        assert!(verify_webid_issuer_binding(&bad, &v).await.is_err());
    }

    struct FixedProfile(Vec<u8>);
    #[async_trait::async_trait]
    impl WebIdProfileSource for FixedProfile {
        async fn fetch_profile(&self, _w: &str) -> Result<Vec<u8>, PodError> {
            Ok(self.0.clone())
        }
    }

    fn verified_for(webid: &str) -> AccessTokenVerified {
        AccessTokenVerified {
            webid: webid.into(),
            client_id: None,
            iss: "https://op".into(),
            jkt: "t".into(),
            scope: None,
            exp: 0,
        }
    }

    const SOLID_NS_CTX: &str = r#""@context":{"solid":"http://www.w3.org/ns/solid/terms#"}"#;

    /// SP-OIDC-05: the issuer must be declared by the WebID subject, with the
    /// expanded `solid:oidcIssuer` predicate.
    #[tokio::test]
    async fn issuer_binding_requires_subject_and_expanded_predicate() {
        let me = "https://me.example/profile#me";
        let v = verified_for(me);
        // Accepted: right subject, prefix bound to the Solid namespace.
        let ok =
            format!(r#"{{{SOLID_NS_CTX},"@id":"{me}","solid:oidcIssuer":{{"@id":"https://op"}}}}"#);
        assert!(
            verify_webid_issuer_binding(&FixedProfile(html_profile(&ok)), &v)
                .await
                .is_ok()
        );
        // Refused: the issuer hangs off an unrelated subject.
        let other = format!(
            r#"{{{SOLID_NS_CTX},"@id":"https://stranger.example/#me","solid:oidcIssuer":{{"@id":"https://op"}}}}"#
        );
        assert!(
            verify_webid_issuer_binding(&FixedProfile(html_profile(&other)), &v)
                .await
                .is_err()
        );
        // Refused: the context assigns the `solid` prefix elsewhere.
        let rebound = format!(
            r#"{{"@context":{{"solid":"https://evil.example/ns#"}},"@id":"{me}","solid:oidcIssuer":{{"@id":"https://op"}}}}"#
        );
        assert!(
            verify_webid_issuer_binding(&FixedProfile(html_profile(&rebound)), &v)
                .await
                .is_err()
        );
        // Refused: a literal compact key with no context at all.
        let bare = format!(r#"{{"@id":"{me}","solid:oidcIssuer":{{"@id":"https://op"}}}}"#);
        assert!(
            verify_webid_issuer_binding(&FixedProfile(html_profile(&bare)), &v)
                .await
                .is_err()
        );
        // Accepted: the full predicate IRI as the key, and several issuers.
        let full = format!(
            r#"{{"@id":"{me}","http://www.w3.org/ns/solid/terms#oidcIssuer":[{{"@id":"https://x"}},{{"@id":"https://op/"}}]}}"#
        );
        assert!(
            verify_webid_issuer_binding(&FixedProfile(html_profile(&full)), &v)
                .await
                .is_ok()
        );
    }

    /// The cards this crate writes itself (the JSON-LD card and the legacy
    /// HTML card) still bind their issuer under the RDF reading of SP-OIDC-05.
    #[test]
    fn the_cards_this_crate_generates_still_bind_their_issuer() {
        let pk = "a".repeat(64);
        let base = "https://pod.example";
        let jsonld = crate::webid::generate_webid_jsonld_string(
            "alice",
            Some(&pk),
            None,
            base,
            Some("https://op.example"),
        );
        let webid = crate::webid::webid_jsonld_url(base, "alice");
        check_webid_profile_declares_issuer(jsonld.as_bytes(), &webid, "https://op.example")
            .expect("JSON-LD card binds");
        let html = crate::webid::generate_webid_html_with_issuer(
            &pk,
            None,
            base,
            Some("https://op.example"),
        );
        let webid = crate::webid::webid_url(base, &pk);
        check_webid_profile_declares_issuer(html.as_bytes(), &webid, "https://op.example/")
            .expect("HTML card binds");
    }

    /// SP-WEBID-SCHEME-ONLY: a WebID must parse as an absolute http(s) URL
    /// with a host, not merely start with the scheme.
    #[test]
    fn extract_webid_requires_a_parsed_http_url_with_a_host() {
        let claims = |webid: Option<&str>, sub: &str| -> SolidOidcClaims {
            serde_json::from_value(serde_json::json!({
                "iss": "https://op", "sub": sub, "aud": "solid", "exp": 1, "iat": 1,
                "webid": webid,
            }))
            .unwrap()
        };
        for bad in ["https://", "http://#me", "https://exa mple.com/"] {
            assert!(extract_webid(&claims(Some(bad), "x")).is_err(), "{bad}");
            assert!(extract_webid(&claims(None, bad)).is_err(), "sub {bad}");
        }
        assert_eq!(
            extract_webid(&claims(Some("https://me.example/#me"), "x")).unwrap(),
            "https://me.example/#me"
        );
        assert_eq!(
            extract_webid(&claims(None, "http://me.example/card#me")).unwrap(),
            "http://me.example/card#me"
        );
    }

    #[test]
    fn introspection_active_contains_webid() {
        let v = AccessTokenVerified {
            webid: "https://me".into(),
            client_id: Some("c".into()),
            iss: "https://op".into(),
            jkt: "t".into(),
            scope: Some("openid".into()),
            exp: 0,
        };
        let r = IntrospectionResponse::from_verified(&v);
        assert!(r.active);
        assert_eq!(r.webid.as_deref(), Some("https://me"));
    }

    #[test]
    fn introspection_inactive_is_minimal() {
        let r = IntrospectionResponse::inactive();
        assert!(!r.active);
        assert!(r.webid.is_none());
    }
}
