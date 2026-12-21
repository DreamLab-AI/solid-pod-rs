//! Authentication bridge — converts a `Basic nostr:<token>` request
//! header into a NIP-98 verification call, mirroring the JSS behaviour
//! where a `Basic` auth line whose username is `nostr` and whose
//! password is a base64-encoded NIP-98 event is accepted by the git
//! handler (PARITY row 69).
//!
//! The JSS server layers this bridge on top of the normal NIP-98
//! `Authorization: Nostr <b64>` scheme so that off-the-shelf
//! HTTP-Basic Git clients (e.g. the stock `git` CLI with a credential
//! helper) can still push/pull against a Nostr-authenticated pod.
//!
//! # Replay
//!
//! Every verified event goes through a partitioned NIP-98 replay guard
//! (`solid_pod_rs::auth::replay_guard`, SP-NIP98-REPLAY-FILL). A git client
//! reuses one credential across the requests of a clone, fetch or push, so
//! an event signed for method `*` may serve up to the guard's
//! `session_max_uses` requests inside its window, and only from the client
//! address of its first use; any other event is single-use. Without an
//! explicit guard ([`BasicNostrExtractor::with_replay_guard`]) every
//! extractor in the process shares one guard built from the environment.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use solid_pod_rs::auth::replay_guard::{ClientOrigin, Nip98ReplayGuard};
use solid_pod_rs::auth::replay_store::{ReplayError, ReplayScope};
use thiserror::Error;

/// The guard every [`BasicNostrExtractor`] without its own shares.
static PROCESS_GUARD: LazyLock<Nip98ReplayGuard> = LazyLock::new(Nip98ReplayGuard::from_env);

use crate::service::GitRequest;

/// Auth failures exposed to the HTTP surface.
#[derive(Debug, Error)]
pub enum AuthError {
    /// No `Authorization` header on a write request.
    #[error("missing Authorization header")]
    Missing,

    /// The `Authorization` header was present but malformed.
    #[error("malformed Authorization header: {0}")]
    Malformed(String),

    /// The credential decoded cleanly but the NIP-98 verifier
    /// rejected it (bad sig, URL mismatch, stale, …). The inner
    /// string is the verifier's error text.
    #[error("NIP-98 verification failed: {0}")]
    Verification(String),
}

/// Why [`BasicNostrExtractor::authorise_from`] refused a request.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum GitAuthRefusal {
    /// The credential is missing, malformed, did not verify, is not on the
    /// allow-list, or was already used (a replay).
    #[error(transparent)]
    Auth(#[from] AuthError),

    /// The credential verified, but its partition of the replay guard (its
    /// signing key, or the client's address or network) is full. Answer `429`
    /// with `Retry-After: retry_after`.
    #[error("NIP-98 {scope} partition full; retry after {retry_after:?}")]
    RateLimited {
        /// Which partition was full.
        scope: ReplayScope,
        /// When a slot in it frees.
        retry_after: Duration,
    },
}

/// Pluggable authoriser invoked by the service on write operations.
///
/// The default implementation ([`BasicNostrExtractor`]) fits the JSS
/// behaviour. Consumers embedding the service in a server that has
/// its own richer auth stack can supply their own implementation.
#[async_trait]
pub trait GitAuth: Send + Sync {
    /// Inspect `req` and either return `Ok(webid_or_pubkey)` — the
    /// identity string the CGI layer will expose in `REMOTE_USER` —
    /// or `Err(AuthError)`.
    ///
    /// Knows no client address. For [`BasicNostrExtractor`] every caller of
    /// this method shares one replay partition of 10,000 live ids (the
    /// guard's `max_unaddressed`): about 82 future-dated NIP-98 events a
    /// second from anyone refuse every such caller, and a git session token
    /// first used here can be reused by any other caller without an address.
    /// Call [`BasicNostrExtractor::authorise_from`] with the client's address
    /// instead. ([`crate::GitHttpService::handle`] calls this method, so an
    /// embedder that wants per-address accounting authorises with
    /// `authorise_from` before handing the request to the service.)
    #[deprecated(
        since = "0.5.0-alpha.29",
        note = "knows no client address: with BasicNostrExtractor every caller shares one \
                10,000-id replay partition, so about 82 future-dated NIP-98 events a second \
                from anyone refuse every caller; use BasicNostrExtractor::authorise_from with \
                the client's address"
    )]
    async fn authorise(&self, req: &GitRequest) -> Result<String, AuthError>;
}

/// The canonical JSS-parity authoriser.
///
/// Parses `Authorization: Basic <b64(nostr:<token>)>` headers,
/// base64-decodes, splits on the first `:`, verifies the username is
/// literally `nostr`, then treats the remainder as a NIP-98 event
/// token and delegates to `solid_pod_rs::auth::nip98::verify_at`.
///
/// The URL verified against is reconstructed from the request's
/// scheme/host/path; see [`GitRequest::auth_url`].
#[derive(Clone, Debug, Default)]
pub struct BasicNostrExtractor {
    /// Allow-list of pubkeys. Empty means accept any valid NIP-98
    /// signature (the JSS default).
    allowed_pubkeys: Option<Arc<Vec<String>>>,
    /// Replay guard; `None` is the process-wide one.
    replay: Option<Nip98ReplayGuard>,
}

impl BasicNostrExtractor {
    /// Construct a default extractor (no pubkey allow-list).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restrict to the given hex pubkeys (lowercase).
    #[must_use]
    pub fn with_allowed(mut self, pubkeys: Vec<String>) -> Self {
        self.allowed_pubkeys = Some(Arc::new(
            pubkeys.into_iter().map(|p| p.to_lowercase()).collect(),
        ));
        self
    }

    /// Use `guard` for replay checks (an embedding server passes the guard
    /// its other NIP-98 routes use, so an event is single-use across all of
    /// them).
    #[must_use]
    pub fn with_replay_guard(mut self, guard: Nip98ReplayGuard) -> Self {
        self.replay = Some(guard);
        self
    }

    /// The replay guard in use.
    #[must_use]
    pub fn replay_guard(&self) -> &Nip98ReplayGuard {
        self.replay.as_ref().unwrap_or(&PROCESS_GUARD)
    }

    /// Authorise `req` (as [`GitAuth::authorise`]) with the client address
    /// the embedding server trusts for it (the socket peer, or the last
    /// forwarded entry behind a configured trusted proxy), so the replay
    /// guard can partition by address and bind a git session token to it.
    /// `client` is an `Option<IpAddr>` (`None`: one shared, capped
    /// unaddressed client) or a [`ClientOrigin`].
    ///
    /// # Errors
    ///
    /// [`GitAuthRefusal::RateLimited`] when the credential verified but its
    /// partition of the guard is full; [`GitAuthRefusal::Auth`] otherwise.
    pub fn authorise_from(
        &self,
        req: &GitRequest,
        client: impl Into<ClientOrigin>,
    ) -> Result<String, GitAuthRefusal> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.authorise_at(req, client, now)
    }

    /// [`Self::authorise_from`] at an explicit Unix time (for tests).
    ///
    /// # Errors
    ///
    /// As [`Self::authorise_from`].
    pub fn authorise_at(
        &self,
        req: &GitRequest,
        client: impl Into<ClientOrigin>,
        now: u64,
    ) -> Result<String, GitAuthRefusal> {
        let client = client.into();
        // Pull the Authorization header (case-insensitive match).
        let auth_header = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str())
            .ok_or(AuthError::Missing)?;

        let token = if let Some(stripped) = auth_header.strip_prefix("Basic ") {
            // Re-use the Basic-scheme extractor.
            Self::extract_nostr_token(&format!("Basic {stripped}"))?
        } else if let Some(stripped) = auth_header.strip_prefix("Nostr ") {
            // Also accept a raw Nostr scheme — JSS git.js hands the
            // request through to the normal NIP-98 middleware which
            // handles this.
            stripped.trim().to_string()
        } else {
            return Err(AuthError::Malformed("unknown Authorization scheme".into()).into());
        };

        // Wrap the raw token back into the `Nostr ` header shape that
        // the core verifier expects.
        let nostr_header = format!("Nostr {token}");
        let guard = self.replay_guard();

        let verified = solid_pod_rs::auth::nip98::verify_at_with_window(
            &nostr_header,
            &req.auth_url(),
            &req.method,
            // body hashing: git push bodies are large & binary; the
            // JSS bridge verifies structure + URL + method only for
            // compatibility with stock git clients that cannot sign
            // the body (they have no Nostr keypair during push).
            None,
            now,
            // Git push signs method `*` + repo base URL across the
            // multi-request smart protocol; accept that leniency here
            // (JSS git.js parity). Schnorr is still fully verified.
            solid_pod_rs::auth::nip98::MatchPolicy::GitLenient,
            guard.window(),
        )
        .map_err(|e| AuthError::Verification(format!("{e:?}")))?;

        if let Some(allowed) = &self.allowed_pubkeys {
            let pk = verified.pubkey.to_lowercase();
            if !allowed.contains(&pk) {
                return Err(
                    AuthError::Verification(format!("pubkey not in allow-list: {pk}")).into(),
                );
            }
        }

        // Only now, with the whole event verified, is its id recorded.
        match guard.admit_session_origin(&verified, client, now) {
            Ok(()) => Ok(verified.pubkey),
            Err(ReplayError::RateLimited { scope, retry_after }) => {
                Err(GitAuthRefusal::RateLimited { scope, retry_after })
            }
            Err(e) => Err(AuthError::Verification(format!("replay guard: {e}")).into()),
        }
    }

    /// Strip the `Basic ` prefix, base64-decode, split on the first
    /// colon, and validate the username is `nostr`. Returns the raw
    /// NIP-98 token (the password half).
    pub fn extract_nostr_token(header_value: &str) -> Result<String, AuthError> {
        let b64 = header_value
            .strip_prefix("Basic ")
            .ok_or_else(|| AuthError::Malformed("not a Basic scheme".into()))?
            .trim();

        let decoded = BASE64
            .decode(b64)
            .map_err(|e| AuthError::Malformed(format!("base64 decode: {e}")))?;
        let creds = String::from_utf8(decoded)
            .map_err(|e| AuthError::Malformed(format!("utf-8 decode: {e}")))?;

        let (user, pass) = creds
            .split_once(':')
            .ok_or_else(|| AuthError::Malformed("no colon in credentials".into()))?;
        if user != "nostr" {
            return Err(AuthError::Malformed(format!(
                "expected username 'nostr', got '{user}'"
            )));
        }
        if pass.is_empty() {
            return Err(AuthError::Malformed("empty token".into()));
        }
        Ok(pass.to_string())
    }
}

#[async_trait]
impl GitAuth for BasicNostrExtractor {
    /// [`BasicNostrExtractor::authorise_from`] with no client address: the
    /// replay guard partitions by key only, and a full partition is reported
    /// as [`AuthError::Verification`].
    async fn authorise(&self, req: &GitRequest) -> Result<String, AuthError> {
        self.authorise_from(req, ClientOrigin::Unknown)
            .map_err(|e| match e {
                GitAuthRefusal::Auth(a) => a,
                other => AuthError::Verification(other.to_string()),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_rejects_non_basic_scheme() {
        let err = BasicNostrExtractor::extract_nostr_token("Bearer abc").unwrap_err();
        assert!(matches!(err, AuthError::Malformed(_)));
    }

    #[test]
    fn extract_rejects_bad_base64() {
        let err = BasicNostrExtractor::extract_nostr_token("Basic !!!not-base64!!!").unwrap_err();
        assert!(matches!(err, AuthError::Malformed(_)));
    }

    #[test]
    fn extract_rejects_missing_colon() {
        // base64("nostronlynocolon")
        let b64 = BASE64.encode(b"nostronlynocolon");
        let err = BasicNostrExtractor::extract_nostr_token(&format!("Basic {b64}")).unwrap_err();
        assert!(matches!(err, AuthError::Malformed(_)));
    }

    #[test]
    fn extract_rejects_wrong_user() {
        let b64 = BASE64.encode(b"alice:sometoken");
        let err = BasicNostrExtractor::extract_nostr_token(&format!("Basic {b64}")).unwrap_err();
        assert!(matches!(err, AuthError::Malformed(_)));
    }

    #[test]
    fn extract_rejects_empty_token() {
        let b64 = BASE64.encode(b"nostr:");
        let err = BasicNostrExtractor::extract_nostr_token(&format!("Basic {b64}")).unwrap_err();
        assert!(matches!(err, AuthError::Malformed(_)));
    }

    #[test]
    fn extract_accepts_valid_shape() {
        let b64 = BASE64.encode(b"nostr:someopaquetoken");
        let tok = BasicNostrExtractor::extract_nostr_token(&format!("Basic {b64}")).unwrap();
        assert_eq!(tok, "someopaquetoken");
    }
}
