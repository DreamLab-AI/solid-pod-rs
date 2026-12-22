//! Caller-identity resolution for forge requests.
//!
//! Three schemes, tried in order (cites JSS `forge` auth by name only):
//!
//! 1. **Forge push token** — `Authorization: Bearer f1.…` verified by
//!    [`crate::token::verify`] (cheap HMAC, no signature per call).
//! 2. **Pod session** — the embedding server's own `getAgent`/WAC layer
//!    resolves a pod account and passes a [`ForgeAgent::Pod`] directly to
//!    [`crate::ForgeService::handle`]; this module does not re-resolve it.
//! 3. **NIP-98** — `Authorization: Nostr <base64>` verified by the core
//!    [`solid_pod_rs::auth::nip98`] verifier (real Schnorr when the
//!    `nip98-schnorr` feature is unified in, fail-closed otherwise).
//!
//! Any failure resolves to [`ForgeAgent::Anonymous`]; the service's
//! guards then decide, fail-closed. The one exception is a verified NIP-98
//! event whose partition of the replay guard (its signing key, or the
//! client's address or network) is full: [`resolve_agent_guarded`] returns
//! that as [`ReplayError::RateLimited`] so the server can answer `429`
//! (SP-NIP98-REPLAY-FILL).

use solid_pod_rs::auth::replay_guard::{ClientOrigin, Nip98ReplayGuard};
use solid_pod_rs::auth::replay_store::ReplayError;
use solid_pod_rs::auth::{nip98, replay::ReplayStore};
use solid_pod_rs::did_nostr_types::is_valid_hex_pubkey;

use crate::ownership::ForgeAgent;
use crate::request::ForgeRequest;

const _: () = solid_pod_rs::auth::nip98::assert_schnorr_verification_enabled();

/// Resolve a [`ForgeAgent`] from the request's `Authorization` header, with
/// the partitioned replay guard.
///
/// `token_key` is the forge instance HMAC key; `client` is the address the
/// embedding server trusts for the request (the socket peer, or the last
/// forwarded entry behind a configured trusted proxy), as an
/// `Option<IpAddr>` (`None`: one shared, capped unaddressed client) or a
/// [`ClientOrigin`]; `now` is the current Unix time (injected for deterministic testing).
/// NIP-98 is verified with the guard's window, and the event id is recorded
/// only once the whole event verified.
///
/// # Errors
///
/// [`ReplayError::RateLimited`] when the event verified but its partition of
/// the guard is full; the embedding server should answer `429` with
/// `Retry-After`. Every other failure is `Ok(ForgeAgent::Anonymous)`.
pub fn resolve_agent_guarded(
    req: &ForgeRequest,
    token_key: &[u8],
    guard: &Nip98ReplayGuard,
    client: impl Into<ClientOrigin>,
    now: u64,
) -> Result<ForgeAgent, ReplayError> {
    let client = client.into();
    let Some(authz) = req.header("authorization") else {
        return Ok(ForgeAgent::Anonymous);
    };

    // Scheme 1: forge push token.
    if let Some(bearer) = authz.strip_prefix("Bearer ") {
        let bearer = bearer.trim();
        if bearer.starts_with("f1.") {
            return Ok(
                crate::token::verify(token_key, bearer, now).unwrap_or(ForgeAgent::Anonymous)
            );
        }
    }

    // Scheme 3: NIP-98 (scheme 2, pod session, is injected by the server).
    if authz.starts_with(nip98_prefix()) {
        let url = req.absolute_url();
        if let Ok(v) = nip98::verify_received_at(
            authz,
            &url,
            &req.method.to_uppercase(),
            &req.raw_body,
            now,
            nip98::MatchPolicy::Strict,
            guard.window(),
        ) {
            if is_valid_hex_pubkey(&v.pubkey) {
                match guard.admit_origin(&v, client, now) {
                    Ok(()) => {
                        return Ok(ForgeAgent::Nostr {
                            pubkey_hex: v.pubkey,
                        })
                    }
                    Err(e @ ReplayError::RateLimited { .. }) => return Err(e),
                    Err(_) => {}
                }
            }
        }
    }

    Ok(ForgeAgent::Anonymous)
}

/// Resolve a [`ForgeAgent`] from the request's `Authorization` header.
/// `token_key` is the forge instance HMAC key; `now` is the current Unix
/// time (injected for deterministic testing).
///
/// Records NIP-98 event ids in `replay`, one store shared by every caller:
/// whoever fills it (about 82 valid signed events a second at the
/// `Nip98ReplayCache` defaults) refuses every later NIP-98 caller.
#[deprecated(
    since = "0.5.0-alpha.29",
    note = "use resolve_agent_guarded with a Nip98ReplayGuard: a shared ReplayStore lets one \
            party's events refuse every NIP-98 caller (SP-NIP98-REPLAY-FILL)"
)]
#[must_use]
pub async fn resolve_agent(
    req: &ForgeRequest,
    token_key: &[u8],
    replay: &dyn ReplayStore,
    now: u64,
) -> ForgeAgent {
    let Some(authz) = req.header("authorization") else {
        return ForgeAgent::Anonymous;
    };

    // Scheme 1: forge push token.
    if let Some(bearer) = authz.strip_prefix("Bearer ") {
        let bearer = bearer.trim();
        if bearer.starts_with("f1.") {
            if let Ok(agent) = crate::token::verify(token_key, bearer, now) {
                return agent;
            }
            return ForgeAgent::Anonymous;
        }
    }

    // Scheme 3: NIP-98 (scheme 2, pod session, is injected by the server).
    if authz.starts_with(nip98_prefix()) {
        let url = req.absolute_url();
        if let Ok(v) = nip98::verify_received_at(
            authz,
            &url,
            &req.method.to_uppercase(),
            &req.raw_body,
            now,
            nip98::MatchPolicy::Strict,
            nip98::Nip98Window::DEFAULT,
        ) {
            if is_valid_hex_pubkey(&v.pubkey) && replay.check_and_record(&v.event_id).await.is_ok()
            {
                return ForgeAgent::Nostr {
                    pubkey_hex: v.pubkey,
                };
            }
        }
    }

    ForgeAgent::Anonymous
}

fn nip98_prefix() -> &'static str {
    "Nostr "
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    /// The guarded resolver with no client address, so these tests keep the
    /// shape of the unguarded one they replaced.
    #[allow(clippy::unused_async)]
    async fn resolve_agent(
        req: &ForgeRequest,
        token_key: &[u8],
        guard: &Nip98ReplayGuard,
        now: u64,
    ) -> ForgeAgent {
        resolve_agent_guarded(req, token_key, guard, ClientOrigin::Unknown, now)
            .expect("no partition is full")
    }

    const KEY: &[u8] = b"forge-instance-hmac-key-0123456789";

    fn req_with_auth(authz: Option<&str>) -> ForgeRequest {
        ForgeRequest {
            method: "GET".into(),
            path: "/forge/x".into(),
            query: String::new(),
            headers: authz
                .map(|a| vec![("authorization".to_string(), a.to_string())])
                .unwrap_or_default(),
            raw_body: Bytes::new(),
            host_url: Some("https://pod.example".into()),
        }
    }

    #[tokio::test]
    async fn no_header_is_anonymous() {
        let replay = Nip98ReplayGuard::default();
        assert_eq!(
            resolve_agent(&req_with_auth(None), KEY, &replay, 0).await,
            ForgeAgent::Anonymous
        );
    }

    #[tokio::test]
    async fn valid_forge_token_resolves() {
        let replay = Nip98ReplayGuard::default();
        let agent = ForgeAgent::Nostr {
            pubkey_hex: "c".repeat(64),
        };
        let tok = crate::token::mint(KEY, &agent, 1000, 3600).unwrap();
        let req = req_with_auth(Some(&format!("Bearer {tok}")));
        assert_eq!(resolve_agent(&req, KEY, &replay, 1500).await, agent);
    }

    #[tokio::test]
    async fn expired_or_tampered_token_is_anonymous() {
        let replay = Nip98ReplayGuard::default();
        let agent = ForgeAgent::Nostr {
            pubkey_hex: "c".repeat(64),
        };
        let tok = crate::token::mint(KEY, &agent, 1000, 10).unwrap();
        let req = req_with_auth(Some(&format!("Bearer {tok}")));
        // Expired.
        assert_eq!(
            resolve_agent(&req, KEY, &replay, 9999).await,
            ForgeAgent::Anonymous
        );
        // Wrong key.
        assert_eq!(
            resolve_agent(&req, b"different-key-abcdefghijklmn", &replay, 1500).await,
            ForgeAgent::Anonymous
        );
    }

    #[tokio::test]
    async fn non_forge_bearer_is_anonymous() {
        let replay = Nip98ReplayGuard::default();
        let req = req_with_auth(Some("Bearer some-oauth-jwt"));
        assert_eq!(
            resolve_agent(&req, KEY, &replay, 0).await,
            ForgeAgent::Anonymous
        );
    }

    #[tokio::test]
    async fn malformed_nip98_is_anonymous() {
        let replay = Nip98ReplayGuard::default();
        // Without the nip98-schnorr feature unified in, verification fails
        // closed; with a garbage token it is Anonymous regardless.
        let req = req_with_auth(Some("Nostr bm90LWEtdmFsaWQ="));
        assert_eq!(
            resolve_agent(&req, KEY, &replay, 0).await,
            ForgeAgent::Anonymous
        );
    }

    const SIGNER: &str = "5555555555555555555555555555555555555555555555555555555555555555";

    /// Re-sign a base64 NIP-98 event after `edit`, with `SIGNER`.
    fn resigned(token: &str, edit: impl FnOnce(&mut nip98::Nip98Event)) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut ev: nip98::Nip98Event =
            serde_json::from_slice(&b64.decode(token).unwrap()).unwrap();
        edit(&mut ev);
        ev.id = nip98::compute_event_id(&ev);
        let sk = k256::schnorr::SigningKey::from_slice(&hex::decode(SIGNER).unwrap()).unwrap();
        let id: [u8; 32] = hex::decode(&ev.id).unwrap().try_into().unwrap();
        ev.sig = hex::encode(sk.sign_raw(&id, &[0u8; 32]).unwrap().to_bytes());
        format!("Nostr {}", b64.encode(serde_json::to_vec(&ev).unwrap()))
    }

    /// Property (SP-NIP98-REPLAY-FILL): the forge records an event id only
    /// after the event's signature, kind, URL, method and time window all
    /// verified. Each refused event leaves a fresh store empty.
    #[tokio::test]
    async fn nothing_enters_the_replay_store_before_the_event_fully_verifies() {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let t = 1_000_000u64;
        let good = nip98::mint("https://pod.example/forge/x", "GET", SIGNER, t).unwrap();
        let unsigned = {
            let mut ev: nip98::Nip98Event =
                serde_json::from_slice(&b64.decode(&good).unwrap()).unwrap();
            ev.sig = "0".repeat(128);
            format!("Nostr {}", b64.encode(serde_json::to_vec(&ev).unwrap()))
        };
        let other_url = resigned(&good, |e| {
            for tag in &mut e.tags {
                if tag[0] == "u" {
                    tag[1] = "https://elsewhere.example/forge/x".into();
                }
            }
        });
        let other_method = resigned(&good, |e| {
            for tag in &mut e.tags {
                if tag[0] == "method" {
                    tag[1] = "POST".into();
                }
            }
        });
        for (what, header) in [
            ("unsigned", unsigned),
            ("wrong kind", resigned(&good, |e| e.kind = 1)),
            ("other URL", other_url),
            ("other method", other_method),
            (
                "outside the window",
                resigned(&good, |e| e.created_at = t - 600),
            ),
            ("in the future", resigned(&good, |e| e.created_at = t + 600)),
        ] {
            let replay = Nip98ReplayGuard::default();
            let req = req_with_auth(Some(&header));
            assert_eq!(
                resolve_agent(&req, KEY, &replay, t).await,
                ForgeAgent::Anonymous,
                "{what}"
            );
            assert!(replay.is_empty(), "{what} entered the replay store");
        }
        let replay = Nip98ReplayGuard::default();
        let req = req_with_auth(Some(&format!("Nostr {good}")));
        assert!(matches!(
            resolve_agent(&req, KEY, &replay, t).await,
            ForgeAgent::Nostr { .. }
        ));
        assert_eq!(replay.len(), 1);
    }

    /// SP-NIP98-REPLAY-FILL: a flood of fresh keys from one address fills
    /// only that address's partition; an honest key elsewhere still resolves.
    #[test]
    fn a_full_partition_is_rate_limited_and_refuses_no_one_else() {
        use solid_pod_rs::auth::replay_guard::Nip98GuardConfig;
        use solid_pod_rs::auth::replay_store::ReplayScope;
        let t = 1_000_000u64;
        let mut cfg = Nip98GuardConfig::default();
        cfg.max_per_address = 3;
        let guard = Nip98ReplayGuard::new(cfg);
        let flooder: Option<std::net::IpAddr> = Some("192.0.2.1".parse().unwrap());
        let signed = |i: u8| {
            let tok = nip98::mint(
                "https://pod.example/forge/x",
                "GET",
                &hex::encode([i; 32]),
                t,
            )
            .unwrap();
            req_with_auth(Some(&format!("Nostr {tok}")))
        };
        for i in 1..=3 {
            assert!(matches!(
                resolve_agent_guarded(&signed(i), KEY, &guard, flooder, t),
                Ok(ForgeAgent::Nostr { .. })
            ));
        }
        assert!(matches!(
            resolve_agent_guarded(&signed(4), KEY, &guard, flooder, t),
            Err(ReplayError::RateLimited {
                scope: ReplayScope::Address,
                ..
            })
        ));
        let honest: Option<std::net::IpAddr> = Some("198.51.100.7".parse().unwrap());
        assert!(matches!(
            resolve_agent_guarded(&signed(9), KEY, &guard, honest, t),
            Ok(ForgeAgent::Nostr { .. })
        ));
    }

    /// The deprecated store-based resolver still works for embedders.
    #[tokio::test]
    #[allow(deprecated)]
    async fn the_deprecated_store_resolver_still_records_single_use() {
        let replay = solid_pod_rs::auth::replay::Nip98ReplayCache::default();
        let token = nip98::mint("https://pod.example/forge/x", "GET", SIGNER, 1_000).unwrap();
        let req = req_with_auth(Some(&format!("Nostr {token}")));
        assert!(matches!(
            super::resolve_agent(&req, KEY, &replay, 1_000).await,
            ForgeAgent::Nostr { .. }
        ));
        assert_eq!(
            super::resolve_agent(&req, KEY, &replay, 1_000).await,
            ForgeAgent::Anonymous
        );
    }

    /// AUD-010, for embedders still on the deprecated resolver: the body it is
    /// given must be the one the event was signed for.
    #[tokio::test]
    #[allow(deprecated)]
    async fn the_deprecated_store_resolver_binds_the_body() {
        let replay = solid_pod_rs::auth::replay::Nip98ReplayCache::default();
        let post = |signed: Option<&[u8]>, sent: &'static [u8]| {
            let url = "https://pod.example/forge/x";
            let token = nip98::mint_with_payload(url, "POST", signed, SIGNER, 1_000).unwrap();
            ForgeRequest {
                method: "POST".into(),
                raw_body: Bytes::from_static(sent),
                ..req_with_auth(Some(&format!("Nostr {token}")))
            }
        };
        for (what, req) in [
            ("replaced", post(Some(b"signed"), b"another")),
            ("untagged", post(None, b"signed")),
            ("removed", post(Some(b"signed"), b"")),
        ] {
            assert_eq!(
                super::resolve_agent(&req, KEY, &replay, 1_000).await,
                ForgeAgent::Anonymous,
                "{what}"
            );
        }
        // The refusals spent nothing: the request as signed is accepted.
        assert!(matches!(
            super::resolve_agent(&post(Some(b"signed"), b"signed"), KEY, &replay, 1_000).await,
            ForgeAgent::Nostr { .. }
        ));
    }

    #[tokio::test]
    async fn nip98_event_is_single_use() {
        const SECRET: &str = "4444444444444444444444444444444444444444444444444444444444444444";
        let replay = Nip98ReplayGuard::default();
        let token = nip98::mint("https://pod.example/forge/x", "GET", SECRET, 1_000).unwrap();
        let req = req_with_auth(Some(&format!("Nostr {token}")));

        assert!(matches!(
            resolve_agent(&req, KEY, &replay, 1_000).await,
            ForgeAgent::Nostr { .. }
        ));
        assert_eq!(
            resolve_agent(&req, KEY, &replay, 1_000).await,
            ForgeAgent::Anonymous
        );
    }
}
