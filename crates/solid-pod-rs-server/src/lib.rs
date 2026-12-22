//! # solid-pod-rs-server
//!
//! Drop-in Solid Pod server binary wrapping
//! [`solid-pod-rs`](https://crates.io/crates/solid-pod-rs) with
//! [actix-web](https://docs.rs/actix-web). This crate is both a
//! library (for integration-test reuse) and a binary.
//!
//! ## Public types
//!
//! - [`AppState`]  — Shared actix-web application state (storage, dotfile policy, body cap).
//! - [`build_app`] — Builds the fully-configured `actix_web::App` with all routes and middleware.
//! - [`NodeInfoMeta`] — NodeInfo 2.1 metadata inputs.
//! - [`PathTraversalGuard`] — Middleware that rejects `..` path-traversal attempts.
//! - [`DotfileGuard`] — Middleware that enforces the dotfile allowlist.
//! - [`ErrorLoggingMiddleware`] — Middleware that logs 5xx responses with full error chains.
//! - [`body_cap_from_env`] — Reads `JSS_MAX_REQUEST_BODY` from the environment.
//! - [`cli`] — CLI argument definitions (clap derive).
//!
//! ## Route table
//!
//! | Method   | Path                                     | Handler              |
//! |----------|------------------------------------------|----------------------|
//! | GET/HEAD | `/{tail:.*}`                             | `handle_get`         |
//! | GET      | `/{folder}/*`                            | Glob merged Turtle   |
//! | PUT      | `/{tail:.*}`                             | `handle_put`         |
//! | PUT      | `/{tail:.*}/` + `Link: BasicContainer`   | Container creation   |
//! | POST     | `/{tail:.*}/`                            | `handle_post`        |
//! | PATCH    | `/{tail:.*}`                             | `handle_patch`       |
//! | DELETE   | `/{tail:.*}`                             | `handle_delete`      |
//! | COPY     | `/{tail:.*}` + `Source` header           | `handle_copy`        |
//! | OPTIONS  | `/{tail:.*}`                             | `handle_options`     |
//! | POST     | `/api/accounts/new`                      | Pod provisioning     |
//! | GET      | `/pods/check/{name}`                     | Pod existence check  |
//! | POST     | `/login/password`                        | Credentials login    |
//! | POST     | `/account/password/reset`                | Password reset       |
//! | POST     | `/account/password/change`               | Password change      |
//! | GET      | `/.well-known/solid`                     | Solid discovery      |
//! | GET      | `/.well-known/webfinger`                 | WebFinger JRD        |
//! | GET      | `/.well-known/nodeinfo`                  | NodeInfo discovery   |
//! | GET      | `/.well-known/nodeinfo/2.1`              | NodeInfo 2.1         |
//! | GET      | `/.well-known/did/nostr/{pubkey}.json`   | DID:nostr document   |
//! | GET      | `/pay/.info`                             | Payment discovery    |
//! | GET      | `/pay/.balance`                          | Web-Ledger balance   |
//! | POST     | `/pay/.deposit`                          | TXO + MRC20 deposit  |
//! | GET      | `/pay/.address`                          | Tweaked deposit addr |
//! | GET/POST | `/pay/.offers` `.sell` `.swap` `.pool`   | Order book + AMM     |
//! | POST     | `/pay/.buy` `.withdraw` `.withdraw-sats` | Token mint/voucher   |
//! | GET      | `/{pod}/{path}.prov.ttl`                 | PROV-O git-mark sidecar |
//! | GET      | `/{pod}/_prov/{commit_sha}`              | Resolve a git-mark   |
//! | POST     | `/{pod}/_prov/anchor`                    | Upgrade to Bitcoin anchor |
//! | GET      | `/api/exports/all`                       | JSON-LD pod export (`export-jsonld`, `acl:Control`-gated) |
//! | GET/POST | `/{pod}/info/refs` `…/git-{upload,receive}-pack` | Git smart-HTTP (WAC-gated) |
//! | GET/POST | `/forge` `/forge/{tail:.*}`               | Git forge — browse, issues, push tokens (`forge` feature, namespace-scoped, not WAC-gated) |
//!
//! The `/pay/*` HTTP-402 economy routes (`handlers::pay`) wire the
//! `solid-pod-rs` Web-Ledger / order-book / AMM core onto actix; the `_prov`
//! routes (`handlers::prov`, `--features git`) expose the git-mark +
//! block-trail provenance API (ADR-059). Block-trail anchor verification and
//! broadcast go through the native [`mempool`] client (mempool.space testnet4
//! by default), with trail persistence via [`trail_store`]. Every LDP
//! `PUT`/`POST`/`PATCH` to a git-backed pod additionally fires the always-on
//! git-mark write hook (`git_mark_write`, when built with `--features git`).
//!
//! The `/forge/*` git forge (JSS `forge` plugin port; `solid_pod_rs_forge`)
//! is mounted under `--features forge`, which implies `git` (the forge
//! reuses the smart-HTTP CGI). `forge-anchoring` adds the Blocktrails tier
//! (`solid_pod_rs::mrc20`); `forge-announce` adds NIP-34 discovery
//! publication over `solid-pod-rs-nostr`. Forge routes are registered
//! *before* the pod-git smart-HTTP catch-all so
//! `/forge/<owner>/<repo>.git/info/refs` resolves to the forge's own CGI
//! forwarding rather than the pod-git handler. Unlike `handle_git`, the
//! forge does **not** go through the pod's WAC ACL evaluator: it enforces
//! its own fail-closed namespace-ownership guard (an agent may only
//! push/comment into the namespace matching its own `did:nostr` pubkey or
//! pod username; see `solid_pod_rs_forge::ownership`) plus an own-area SSRF
//! check on pod-hosted issue/PR bodies. Repository browsing (tree/blob/
//! commits/issues list) is unauthenticated-public by design.
//!
//! ## Middleware stack (applied in order)
//!
//! Outermost first, as a request meets them:
//!
//! 1. `ErrorLoggingMiddleware` -- structured 5xx logging of every response.
//! 2. `DotfileGuard` -- rejects `.env` etc unless on the allowlist, and
//!    refuses a `Host` outside `allowed_hosts`.
//! 3. `PathTraversalGuard` -- defence-in-depth `..` re-check.
//! 4. `NormalizePath` -- collapse `//` (trailing slash kept).
//! 5. `CorsHeaders` -- the JSS CORS envelope.
//! 6. `PayloadConfig` -- enforces `JSS_MAX_REQUEST_BODY` body cap.
//! 7. WAC -- every handler checks the grant its method needs.
//!
//! ## Security posture (closeout, 0.5.0-alpha.4)
//!
//! - **NIP-98 single-use replay guard** — every request runs through one
//!   shared process-local `Nip98ReplayGuard` (also given to the forge and the
//!   git bridge), so a captured token cannot be replayed while it verifies
//!   (a replay is unauthenticated, so the WAC gate answers 401). Its
//!   accounting is partitioned per signing key, client address and client
//!   network: a full partition answers `429` with `Retry-After` to that
//!   partition, and at the guard's global bound every new credential is
//!   `429` (scope `global`) from everyone (SP-NIP98-REPLAY-FILL). Sizes and window via the
//!   `SOLID_POD_NIP98_*` variables (`solid_pod_rs::auth::replay_guard`). The
//!   guard is per-process; multi-replica deployments share no state.
//! - **Fail-open compile guard** — this binary references
//!   `solid_pod_rs::auth::nip98::assert_schnorr_verification_enabled` in const
//!   context, so a build that ever dropped BIP-340 signature verification from
//!   the NIP-98 verifier is a **compile error**, not a silently fail-open
//!   server.
//! - **WAC `acl:origin` gate** — the request `Origin` header is threaded into
//!   the evaluator (`enforce_read_ctx` / `enforce_write_ctx`), so ACLs bearing
//!   `acl:origin` triples gate cross-origin access. Plain ACLs are unaffected;
//!   `acl:Control` bypasses the origin gate by design.

#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
#![warn(rust_2018_idioms)]

pub mod acl_layout_report;
#[cfg(feature = "activitypub")]
pub mod activitypub;
/// CLI argument definitions (clap derive structs).
pub mod cli;
pub mod cross_identity;
pub mod nostr_mount;
pub mod notifications_ws;
pub mod remotestorage;
pub mod scheme;
pub mod webrtc_mount;

pub(crate) mod hardened_git;

/// HTTP request handlers grouped by domain. Currently hosts the payment
/// routing layer ([`handlers::pay`]) which wires the orphaned
/// `solid-pod-rs` order-book / AMM / Web-Ledger logic onto actix routes
/// with JSS-parity JSON.
mod handlers;

#[cfg(feature = "jev")]
pub mod jev;
/// MCP (Model Context Protocol) server subsystem — `POST /mcp`, mounted
/// only when [`AppState::mcp_enabled`] (`--mcp` / `JSS_MCP`, JSS #490).
mod mcp;

/// Native mempool.space REST client (provenance-upgrade Phase 3). Concrete
/// [`solid_pod_rs::mrc20::MempoolLookup`] + the verify-side
/// [`solid_pod_rs::provenance::BlockAnchorer`]. Server-side only (builds a
/// `reqwest::Client`); wasm consumers implement the trait over `fetch`.
pub mod mempool;

/// MRC20 trail persistence (provenance-upgrade Phase 4). Loads/saves a
/// token's Bitcoin-anchored state chain at `/.well-known/token/{ticker}.json`
/// via the pod's [`solid_pod_rs::storage::Storage`] backend (JSS
/// `token.js:189-208`). Native-only; holds the issuer secret off the public
/// [`solid_pod_rs::mrc20::Mrc20Trail`] type.
pub mod trail_store;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use actix_web::body::{BoxBody, EitherBody};
use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::{header, StatusCode};
use actix_web::middleware::{NormalizePath, TrailingSlash};
use actix_web::{web, App, Error as ActixError, HttpRequest, HttpResponse};
use bytes::Bytes;
use futures_util::future::{ready, LocalBoxFuture, Ready};
use futures_util::StreamExt;
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use solid_pod_rs::{
    // `ReplayStore` is the seam the process-local replay cache implements
    // (ADR-060 Decision 2); it must be in scope to call `check_and_record`
    // through the trait rather than an inherent method.
    auth::{nip98, replay_guard::Nip98ReplayGuard},
    config::sources::parse_size,
    interop,
    ldp::{self, cache_control_for_response, PatchCreateOutcome, ResponseAudience},
    mashlib::{self, MashlibConfig},
    provenance::{ProvenanceReceipt, ProvenanceSkip},
    security::DotfileAllowlist,
    storage::Storage,
    wac::{
        self, conditions::RequestContext, effective_acl_target, parse_jsonld_acl,
        protected_resource_for_acl, AccessMode,
    },
    PodError,
};

// ---------------------------------------------------------------------------
// F3 compile guard — refuse to build a fail-open NIP-98 auth path.
// ---------------------------------------------------------------------------
//
// `assert_schnorr_verification_enabled` is a `const fn` that exists ONLY
// under the core crate's `nip98-schnorr` feature. Referencing it in const
// context here makes this binary impossible to build if BIP-340 signature
// verification is ever dropped from the NIP-98 verifier — a dependency
// change or a feature-unification regression that removed it becomes a
// compile error rather than a server that silently accepts any forged
// pubkey after structural checks alone.
const _: () = solid_pod_rs::auth::nip98::assert_schnorr_verification_enabled();

/// Process-local NIP-98 replay guard (F3, SP-NIP98-REPLAY-FILL). One guard
/// serves every NIP-98 route of this process: the pod routes, the forge
/// ([`forge_service`]) and the git bridge ([`handle_git`]), so a token is
/// single-use across all three and memory has one bound. Configured from the
/// `SOLID_POD_NIP98_*` environment variables
/// (`solid_pod_rs::auth::replay_guard`). Process-local: multi-replica
/// deployments share no state.
pub(crate) static NIP98_GUARD: std::sync::LazyLock<Nip98ReplayGuard> =
    std::sync::LazyLock::new(Nip98ReplayGuard::from_env);

/// A NIP-98 credential that verified but was not admitted because its
/// partition of the replay guard (its signing key, or the client's address or
/// network) is full, or the guard holds its global bound (scope `global`;
/// nothing is evicted), or the event is dated before the guard started,
/// inside its first window (scope `restart`: sign a new event). Answered
/// `429 Too Many Requests` with `Retry-After` (SP-NIP98-REPLAY-FILL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nip98Throttled {
    /// Which partition was full.
    pub scope: solid_pod_rs::auth::replay_store::ReplayScope,
    /// Seconds until the partition's oldest id expires (for `restart`: how
    /// far the event is dated before the start).
    pub retry_after_secs: u64,
}

impl std::fmt::Display for Nip98Throttled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "too many NIP-98 requests from this {}; retry after {} s",
            self.scope, self.retry_after_secs
        )
    }
}

impl actix_web::ResponseError for Nip98Throttled {
    fn status_code(&self) -> StatusCode {
        StatusCode::TOO_MANY_REQUESTS
    }

    fn error_response(&self) -> HttpResponse {
        let (error, reason) =
            if self.scope == solid_pod_rs::auth::replay_store::ReplayScope::Restart {
                (
                    "NIP-98 event dated before this server started; sign a new event and retry",
                    "nip98_event_predates_start",
                )
            } else {
                ("too many NIP-98 requests", "nip98_rate_limited")
            };
        HttpResponse::TooManyRequests()
            .insert_header((header::RETRY_AFTER, self.retry_after_secs.to_string()))
            .json(serde_json::json!({
                "error": error,
                "reason": reason,
                "scope": self.scope.as_str(),
                "retry_after": self.retry_after_secs,
            }))
    }
}

/// Serialises every local payment-state transition in this process (the
/// cross-process half is [`lock_payment_state`]). The
/// storage API has no cross-resource CAS primitive, so handlers must hold
/// this guard across replay checks, ledger/order/pool/trail mutation, and
/// persistence. Durable intent records add crash recovery where an external
/// broadcast is involved.
pub(crate) static PAYMENT_STATE_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// The cross-process lock key of the payment state (see
/// [`lock_payment_state`]). The `state:` prefix gives it a lock file of its
/// own, never a resource stripe.
const PAYMENT_STATE_LOCK_KEY: &str = "state:payments";

/// Take the payment-state lock: [`PAYMENT_STATE_LOCK`] (this process), then the
/// backend's cross-process lock, in the same order as a resource write. Every
/// payment read-modify-write of the ledger documents holds the returned guard,
/// so two server processes on one data root cannot overwrite each other's
/// balance with a stale copy. Busy past the wait is `503`.
pub(crate) async fn lock_payment_state(storage: &dyn Storage) -> Result<ResourceGuard, LockError> {
    lock_payment_state_wait(storage, CROSS_PROCESS_LOCK_WAIT).await
}

/// [`lock_payment_state`], waiting at most `wait` for another process.
pub(crate) async fn lock_payment_state_wait(
    storage: &dyn Storage,
    wait: std::time::Duration,
) -> Result<ResourceGuard, LockError> {
    lock_pair(&PAYMENT_STATE_LOCK, storage, PAYMENT_STATE_LOCK_KEY, wait).await
}

/// Number of stripes in [`RESOURCE_WRITE_LOCKS`].
const RESOURCE_WRITE_LOCK_STRIPES: usize = 256;

/// Serialises writes to one resource in this process (JSS
/// `src/handlers/resource.js:1191-1215`, #633). PATCH is read-modify-write:
/// without this, concurrent PATCHes all read the old body and the last
/// write wins (the 2026-11-01 audit kept 3–4 of 20 concurrent inserts, every
/// one answered 204). Stripes keyed by a hash of the storage path bound the
/// memory; two paths that share a stripe merely serialise. A handler holds at
/// most one stripe, so stripes cannot deadlock.
static RESOURCE_WRITE_LOCKS: std::sync::LazyLock<Vec<tokio::sync::Mutex<()>>> =
    std::sync::LazyLock::new(|| {
        (0..RESOURCE_WRITE_LOCK_STRIPES)
            .map(|_| tokio::sync::Mutex::new(()))
            .collect()
    });

/// Take the write lock for the resource at storage path `path`. Hold the
/// guard across the read, the precondition check and the write.
///
/// Taken, keyed on the resource the request names, by LDP PUT (including
/// container creation), PATCH, POST, DELETE and COPY (destination, then its
/// ACL sidecar, one at a time), by pod and account creation (the pod root),
/// and by the MCP `write`, `create`, `delete` and `write_acl` tools. Writes a
/// handler makes to *other* keys while holding it are not separately locked:
/// pod provisioning's containers, `.meta` and ACL documents, and the
/// git-mark PROV-O sidecar. Request paths are already canonical here
/// (`NormalizePath` merges `//`, and [`PathTraversalGuard`] refuses `.` and
/// `..` segments), so one stored resource maps to one key.
pub(crate) async fn lock_resource_pod(
    storage: &dyn Storage,
    path: &str,
) -> Result<ResourceGuard, LockError> {
    lock_resource_pod_wait(storage, path, CROSS_PROCESS_LOCK_WAIT).await
}

/// [`lock_resource_pod`] with an explicit wait for another process's lock.
pub(crate) async fn lock_resource_pod_wait(
    storage: &dyn Storage,
    path: &str,
    wait: std::time::Duration,
) -> Result<ResourceGuard, LockError> {
    lock_pair(
        &RESOURCE_WRITE_LOCKS[resource_stripe(path)],
        storage,
        path,
        wait,
    )
    .await
}

/// The in-process stripe of `path`. Keyed per process, so a client cannot
/// choose a path that shares a given resource's stripe.
fn resource_stripe(path: &str) -> usize {
    use std::hash::BuildHasher;
    static STRIPE_KEY: std::sync::LazyLock<std::collections::hash_map::RandomState> =
        std::sync::LazyLock::new(std::collections::hash_map::RandomState::new);
    (STRIPE_KEY.hash_one(path) as usize) % RESOURCE_WRITE_LOCK_STRIPES
}

/// How often a writer retries the cross-process lock while another process
/// holds it.
const LOCK_RETRY: std::time::Duration = std::time::Duration::from_millis(10);

/// Take `mutex` (in-process), then the backend's lock on `key`
/// (cross-process), in that order, so two server processes on one data root
/// cannot interleave a read-modify-write (SP-PAR-275). The in-process mutex is
/// never held while waiting for another process: the cross-process lock is
/// tried without waiting under the mutex, and on a miss the mutex is released
/// before sleeping and the pair retried, so one slow remote holder does not
/// queue every in-process writer on the stripe behind it. The lock order
/// (in-process, then backend) is unchanged, and a task holds at most one such
/// pair at a time, so the order cannot deadlock. Waits at most `wait`, then
/// [`LockError::Busy`].
async fn lock_pair(
    mutex: &'static tokio::sync::Mutex<()>,
    storage: &dyn Storage,
    key: &str,
    wait: std::time::Duration,
) -> Result<ResourceGuard, LockError> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        let held = mutex.lock().await;
        match storage.lock_exclusive(key, std::time::Duration::ZERO).await {
            Ok(lock) => {
                return Ok(ResourceGuard {
                    _storage_lock: lock,
                    _mutex: held,
                })
            }
            Err(PodError::Conflict(msg)) => {
                drop(held);
                if std::time::Instant::now() >= deadline {
                    return Err(LockError::Busy(msg));
                }
                tokio::time::sleep(LOCK_RETRY).await;
            }
            Err(e) => return Err(LockError::Pod(e)),
        }
    }
}

/// How long a write waits for another process's lock on the same resource
/// before answering `503` with `Retry-After`.
pub(crate) const CROSS_PROCESS_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Both halves of a resource write lock; released together on drop (the
/// cross-process lock first, then the in-process mutex).
pub(crate) struct ResourceGuard {
    _storage_lock: Option<solid_pod_rs::storage::StorageLock>,
    _mutex: tokio::sync::MutexGuard<'static, ()>,
}

/// Why a write lock was not obtained.
#[derive(Debug)]
pub(crate) enum LockError {
    /// Another process held the lock for the whole wait: `503`, retry.
    Busy(String),
    /// The backend failed.
    Pod(PodError),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy(msg) => write!(f, "{msg}"),
            Self::Pod(e) => write!(f, "{e}"),
        }
    }
}

impl From<PodError> for LockError {
    fn from(e: PodError) -> Self {
        Self::Pod(e)
    }
}

impl From<LockError> for ActixError {
    /// `Busy` is `503` with `Retry-After: 1`; anything else maps as a
    /// [`PodError`] does.
    fn from(e: LockError) -> Self {
        match e {
            LockError::Busy(msg) => {
                let rsp = HttpResponse::ServiceUnavailable()
                    .insert_header((header::RETRY_AFTER, "1"))
                    .body(msg.clone());
                actix_web::error::InternalError::from_response(msg, rsp).into()
            }
            LockError::Pod(e) => to_actix(e),
        }
    }
}

/// [`lock_resource_pod`] for a handler: a lock held by another process past
/// the wait is `503` with `Retry-After: 1`.
pub(crate) async fn lock_resource(
    storage: &dyn Storage,
    path: &str,
) -> Result<ResourceGuard, ActixError> {
    Ok(lock_resource_pod(storage, path).await?)
}

/// Attempts [`mint_and_lock_target`] makes before refusing with 409.
const MINT_LOCK_ATTEMPTS: usize = 64;

/// Mint a free name for a new child (see [`mint_unique_target`]) and return
/// it together with its write lock, held.
///
/// Minting probes storage and then writes, so on its own two concurrent
/// creators can pick the same free name and the second silently replaces
/// the first. Under the lock the name is re-checked; if another writer took
/// it first, the lock is released and a fresh name minted. Only one stripe
/// is held at any moment. Running out of names is `409` (a
/// [`PodError::Conflict`]); a lock another process holds past the wait is
/// [`LockError::Busy`], `503`, as on every other write path. The wait is one
/// deadline for the whole mint, however many names are tried.
pub(crate) async fn mint_and_lock_target(
    storage: &dyn Storage,
    target: &str,
) -> Result<(String, ResourceGuard), LockError> {
    mint_and_lock_target_wait(storage, target, CROSS_PROCESS_LOCK_WAIT).await
}

async fn mint_and_lock_target_wait(
    storage: &dyn Storage,
    target: &str,
    wait: std::time::Duration,
) -> Result<(String, ResourceGuard), LockError> {
    // One deadline for the whole mint, not one wait per attempt: otherwise a
    // name taken under each lock in turn could hold the request for up to
    // MINT_LOCK_ATTEMPTS times the wait (SP-LEDGER-LOCK-TIMEOUT-403).
    let deadline = std::time::Instant::now() + wait;
    let mut previous: Option<String> = None;
    for _ in 0..MINT_LOCK_ATTEMPTS {
        let candidate = mint_unique_target(storage, target).await;
        // The same taken name twice means the suffixes are exhausted (the
        // last resort is a deterministic hash): stop rather than re-probe.
        if previous.as_deref() == Some(candidate.as_str()) {
            break;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let guard = lock_resource_pod_wait(storage, &candidate, remaining).await?;
        // A failed probe is not evidence the name is free: refuse rather
        // than risk overwriting.
        if !storage.exists(&candidate).await? {
            return Ok((candidate, guard));
        }
        drop(guard);
        previous = Some(candidate);
    }
    Err(PodError::Conflict(format!("no free name for {target}")).into())
}

/// Refuse a write whose `If-Match` / `If-None-Match` precondition fails
/// against the stored ETag (RFC 9110 §13; JSS `resource.js:1246-1255`).
/// Call while holding [`lock_resource`] so the ETag cannot change between the
/// check and the write.
async fn check_write_preconditions(
    req: &HttpRequest,
    state: &AppState,
    path: &str,
) -> Result<(), ActixError> {
    let value = |name| req.headers().get(name).and_then(|v| v.to_str().ok());
    let (if_match, if_none_match) = (value(header::IF_MATCH), value(header::IF_NONE_MATCH));
    if if_match.is_none() && if_none_match.is_none() {
        return Ok(());
    }
    let current = match state.storage.head(path).await {
        Ok(meta) => Some(meta.etag),
        Err(PodError::NotFound(_)) => None,
        Err(e) => return Err(to_actix(e)),
    };
    match ldp::evaluate_preconditions(
        req.method().as_str(),
        current.as_deref(),
        if_match,
        if_none_match,
    ) {
        ldp::ConditionalOutcome::PreconditionFailed => Err(
            actix_web::error::ErrorPreconditionFailed("precondition failed"),
        ),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Shared app state
// ---------------------------------------------------------------------------

/// Actix-web shared state.
#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<dyn Storage>,
    pub dotfiles: Arc<DotfileAllowlist>,
    pub body_cap: usize,
    pub nodeinfo: NodeInfoMeta,
    pub mashlib: MashlibConfig,
    /// Legacy alias — reads from `mashlib.mode` when `Cdn`.  Deprecated;
    /// use `mashlib` directly.
    pub mashlib_cdn: Option<String>,
    /// Inject a development-only WebSocket reload client into HTML responses.
    pub live_reload: bool,
    /// Opt-out of the default sandboxing of active stored documents over LDP
    /// (`--serve-active-content` / `JSS_SERVE_ACTIVE_CONTENT`). Off by
    /// default: a stored HTML, XHTML, SVG, XML or JavaScript document is
    /// served with `Content-Security-Policy: default-src 'none'; sandbox`.
    /// On, the pod serves them as it did before (web apps hosted from pod
    /// storage). Never applies under the remoteStorage container, whose
    /// responses are always hardened.
    pub serve_active_content: bool,
    /// Path prefixes under which stored active documents are served without
    /// the sandbox, as if `serve_active_content` were on for those paths only
    /// (`--active-content-path` / `JSS_ACTIVE_CONTENT_PATHS`). Empty by
    /// default. Each entry is a canonical pod path ending in `/` (build the
    /// list with [`parse_active_content_paths`]); a request path matches when
    /// it is already canonical and starts with an entry. Set only by the
    /// operator: nothing a pod stores, and no ACL, can add to it. Never
    /// applies under the remoteStorage container.
    pub active_content_paths: Vec<String>,
    /// Payment configuration — drives `/pay/.info` and the `X-Balance` /
    /// `X-Cost` / `X-Pay-Currency` response headers on paid resources.
    pub pay_config: solid_pod_rs::payments::PayConfig,
    /// Absolute filesystem root of the pod storage tree. `Some` when the
    /// backend is `FsBackend`; `None` for in-memory or cloud-backed
    /// storage. Required by the `git` feature to locate pod directories
    /// for `GitAutoInit` (provisioning) and `GitHttpService` (serving).
    pub data_root: Option<PathBuf>,
    /// Optional atomic per-pod quota policy applied to every LDP mutation.
    pub quota: Option<Arc<dyn solid_pod_rs::quota::QuotaPolicy>>,
    /// JSS-compatible pod creation limiter: one `POST /.pods` per IP per day.
    pub pod_create_limiter: Arc<PodCreateLimiter>,
    /// When non-empty, CORS responses are only reflected for origins in this
    /// list. Origins not in the list receive no `Access-Control-Allow-Origin`
    /// header. When empty (the default), the request `Origin` is echoed back
    /// (wildcard-equivalent behaviour, suitable for local dev).
    ///
    /// Configured via `--allowed-origins` / `SOLID_ALLOWED_ORIGINS` (comma-separated).
    pub allowed_origins: Vec<String>,
    /// Pre-shared key for the `POST /_admin/provision/{pubkey}` endpoint.
    /// When `None`, the endpoint returns 403 unconditionally.
    ///
    /// Configured via `--admin-key` / `SOLID_ADMIN_KEY`.
    pub admin_key: Option<String>,
    /// When true, the MCP (Model Context Protocol) server is mounted at
    /// `POST /mcp`, exposing the pod as a tool surface for agents. OFF by
    /// default — keys-on-disk and agent write access are an opt-in
    /// security tradeoff. Configured via `--mcp` / `JSS_MCP` (JSS #490).
    pub mcp_enabled: bool,
    /// Where a container's ACL document is read, written and advertised
    /// (SP-PAR-290). Default [`wac::AclLayout::Sidecar`], the behaviour before
    /// the setting existed. Configured via `--acl-layout` / `JSS_ACL_LAYOUT`.
    pub acl_layout: wac::AclLayout,
    /// Optional override for the mempool REST base URL used by the MRC20
    /// `/pay/.deposit` anchor verification (provenance-upgrade Phase 3).
    /// `None` ⇒ the handler reads `JSS_PAY_MEMPOOL_URL` (default testnet4).
    /// Tests point this at a local fixture server so they never reach
    /// mempool.space; production leaves it `None`.
    pub mempool_url: Option<String>,
    /// Content negotiation (JSS `--conneg`). When on, `text/n3` is accepted
    /// and advertised alongside Turtle for request bodies; when off a
    /// `text/n3` body is refused with 415 as in JSS `canAcceptInput`.
    pub conneg_enabled: bool,
    /// Honour `X-Forwarded-Proto` / `cf-visitor` for the request scheme and
    /// `X-Forwarded-Host` / `Forwarded` for the host.
    /// Off by default: only enable behind a proxy that overwrites them.
    pub trust_proxy: bool,
    /// How the NIP-98 replay guard classifies a socket peer that brings no
    /// usable forwarded address: the operator's named reverse proxies
    /// (`--nip98-proxy-peers`) and whether loopback and private peers get the
    /// normal per-address partitions (`--nip98-local-clients`). Default: no
    /// named proxies; loopback and private peers exempt.
    pub nip98_peers: solid_pod_rs::auth::replay_guard::PeerPolicy,
    /// Public base URL of this server (`JSS_PUBLIC_BASE_URL`). When set it
    /// is the origin used for NIP-98 URL matching and every generated
    /// absolute URL, whatever `Host` or forwarding headers say.
    pub public_base_url: Option<String>,
    /// Hosts this server answers for (`JSS_ALLOWED_HOSTS`). Empty permits
    /// any `Host`; otherwise a request for another host gets `421`.
    pub allowed_hosts: Vec<String>,
    /// did:nostr to WebID resolver applied to NIP-98 callers. `None`
    /// disables cross-identity (the caller is the `did:nostr` agent only).
    pub cross_identity: Option<Arc<dyn cross_identity::CrossIdentityResolver>>,
    /// ActivityPub actor provider; `Some` mounts the actor route (set by the
    /// `activitypub` feature's `ApConfig`; always `None` otherwise).
    pub activitypub: Option<Arc<dyn ActorDocument>>,
    /// The `solid-0.1` notification hub. `Some` mounts `GET /.notifications`
    /// and is the only thing that makes the server send `Updates-Via`
    /// (SP-PAR-279); `None` mounts nothing and advertises nothing. On by
    /// default; `--no-notifications` clears it.
    pub notifications: Option<Arc<notifications_ws::NotifyHub>>,
    /// The embedded Nostr relay (SP-PAR-278, SP-PAR-280). `None` (the default)
    /// mounts nothing; `--nostr` sets it.
    pub nostr: Option<nostr_mount::NostrMount>,
    /// ActivityPub federation routes (SP-PAR-281): inbox, outbox, collections
    /// and signed delivery. `None` (the default) mounts none of them; the
    /// binary sets it only for `--ap-federation`, which also needs
    /// `--activitypub` and an explicit `public_base_url`.
    ///
    /// Held type-erased so the field exists in every build (and every struct
    /// literal stays valid whatever features are on); the `activitypub`
    /// feature's `activitypub::Federation` is what it holds, set through
    /// `AppState::set_ap_federation` (feature `activitypub`).
    pub ap_federation: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// remoteStorage (SP-PAR-283): `GET|HEAD|PUT|DELETE /storage/<user>/...`
    /// over the pod subtree `/remotestorage/`, authorised by owner-minted
    /// scoped bearer tokens. `None` (the default) mounts nothing;
    /// `--remotestorage` sets it.
    pub remotestorage: Option<Arc<remotestorage::RemoteStorage>>,
    /// WebRTC signalling relay (SP-PAR-282): a bounded WebSocket relay of
    /// offers, answers and candidates between authenticated peers, with no
    /// storage access. `None` (the default) mounts nothing; `--webrtc` sets it.
    pub webrtc: Option<Arc<webrtc_mount::WebRtcMount>>,
}

/// Source of the ActivityPub actor document served at
/// `GET /profile/card.jsonld` for activity+json requests.
pub trait ActorDocument: Send + Sync {
    /// The actor JSON for the site at `base_url` (`scheme://host`).
    fn actor_json(&self, base_url: &str) -> serde_json::Value;
}

#[cfg(test)]
mod nip98_request_binding_tests {
    use super::*;
    use actix_web::test::TestRequest;

    const SECRET: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[actix_web::test]
    async fn authentication_binds_the_complete_query_string() {
        let signed_url = "http://localhost:8080/private?include=true";
        let token = nip98::mint(signed_url, "GET", SECRET, now()).unwrap();
        let request = TestRequest::get()
            .uri("/private?include=true")
            .insert_header((header::AUTHORIZATION, format!("Nostr {token}")))
            .to_http_request();
        assert!(extract_pubkey(&request).await.unwrap().is_some());

        let path_only = nip98::mint("http://localhost:8080/private", "GET", SECRET, now()).unwrap();
        let request = TestRequest::get()
            .uri("/private?include=true")
            .insert_header((header::AUTHORIZATION, format!("Nostr {path_only}")))
            .to_http_request();
        assert!(extract_pubkey(&request).await.unwrap().is_none());
    }

    /// Re-sign `token` (base64 NIP-98 event) after `edit`, with `SECRET`:
    /// a validly signed event that differs only where `edit` changed it.
    fn resigned(token: &str, edit: impl FnOnce(&mut nip98::Nip98Event)) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut ev: nip98::Nip98Event =
            serde_json::from_slice(&b64.decode(token).unwrap()).unwrap();
        edit(&mut ev);
        ev.id = nip98::compute_event_id(&ev);
        let sk = k256::schnorr::SigningKey::from_slice(&hex::decode(SECRET).unwrap()).unwrap();
        let id: [u8; 32] = hex::decode(&ev.id).unwrap().try_into().unwrap();
        ev.sig = hex::encode(sk.sign_raw(&id, &[0u8; 32]).unwrap().to_bytes());
        format!("Nostr {}", b64.encode(serde_json::to_vec(&ev).unwrap()))
    }

    /// Property (SP-NIP98-REPLAY-FILL): nothing enters the replay store unless
    /// the event's signature, kind, URL, method, time window and bound body
    /// all verified. Each refused event below leaves a fresh store empty; the
    /// valid control fills one slot.
    #[actix_web::test]
    async fn nothing_enters_the_replay_store_before_the_event_fully_verifies() {
        let url = "http://localhost:8080/resource";
        let body: &[u8] = b"payload";
        let t = now();
        let good = nip98::mint_with_payload(url, "PUT", Some(body), SECRET, t).unwrap();
        let header = format!("Nostr {good}");
        let unsigned = {
            use base64::Engine as _;
            let b64 = base64::engine::general_purpose::STANDARD;
            let mut ev: nip98::Nip98Event =
                serde_json::from_slice(&b64.decode(&good).unwrap()).unwrap();
            ev.sig = "0".repeat(128);
            format!("Nostr {}", b64.encode(serde_json::to_vec(&ev).unwrap()))
        };
        let cases: Vec<(&str, String, &str, &str, &[u8])> = vec![
            ("garbage", "Nostr not-base64!".into(), url, "PUT", body),
            ("unsigned", unsigned, url, "PUT", body),
            (
                "wrong kind",
                resigned(&good, |e| e.kind = 1),
                url,
                "PUT",
                body,
            ),
            (
                "other server",
                resigned(&good, |e| {
                    for tag in &mut e.tags {
                        if tag[0] == "u" {
                            tag[1] = "http://elsewhere.example/resource".into();
                        }
                    }
                }),
                url,
                "PUT",
                body,
            ),
            ("wrong method", header.clone(), url, "DELETE", body),
            (
                "other URL here",
                header.clone(),
                "http://localhost:8080/other",
                "PUT",
                body,
            ),
            (
                "outside the window",
                resigned(&good, |e| e.created_at = t - 10 * 60),
                url,
                "PUT",
                body,
            ),
            ("other body", header.clone(), url, "PUT", b"tampered"),
        ];
        let client = Some(std::net::IpAddr::from([192, 0, 2, 1]));
        for (what, h, u, m, b) in cases {
            let guard = Nip98ReplayGuard::default();
            assert_eq!(
                nip98_verify_and_record(&guard, &h, u, m, Some(b), client, t),
                Ok(None),
                "{what} was accepted"
            );
            assert!(guard.is_empty(), "{what} entered the replay guard");
        }
        let guard = Nip98ReplayGuard::default();
        assert!(
            nip98_verify_and_record(&guard, &header, url, "PUT", Some(body), client, t)
                .unwrap()
                .is_some()
        );
        assert_eq!(guard.len(), 1);
    }

    /// SP-NIP98-REPLAY-FILL: a verified credential whose partition is full is
    /// answered 429 with `Retry-After`, a replay is unauthenticated, and
    /// another key from another address still authenticates.
    #[actix_web::test]
    async fn a_full_partition_is_429_with_retry_after_for_that_partition_only() {
        use actix_web::ResponseError as _;
        use solid_pod_rs::auth::replay_guard::Nip98GuardConfig;
        let url = "http://localhost:8080/resource";
        let t = now();
        let mut cfg = Nip98GuardConfig::default();
        cfg.max_per_address = 2;
        let guard = Nip98ReplayGuard::new(cfg);
        let flooder = Some(std::net::IpAddr::from([192, 0, 2, 1]));
        let key = |i: u8| hex::encode([i; 32]);
        let auth = |i: u8| format!("Nostr {}", nip98::mint(url, "GET", &key(i), t).unwrap());
        for i in 1..=2 {
            assert!(
                nip98_verify_and_record(&guard, &auth(i), url, "GET", None, flooder, t)
                    .unwrap()
                    .is_some()
            );
        }
        let throttled = nip98_verify_and_record(&guard, &auth(3), url, "GET", None, flooder, t)
            .expect_err("the flooding address is full");
        let response = throttled.error_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .expect("Retry-After in whole seconds");
        assert!((1..=61).contains(&retry_after), "{retry_after}");
        // A replay of an admitted token is unauthenticated (401 path), not 429.
        assert_eq!(
            nip98_verify_and_record(&guard, &auth(1), url, "GET", None, flooder, t),
            Ok(None)
        );
        let honest = Some(std::net::IpAddr::from([198, 51, 100, 7]));
        assert!(
            nip98_verify_and_record(&guard, &auth(9), url, "GET", None, honest, t)
                .unwrap()
                .is_some()
        );
    }

    /// SP-NIP98-REPLAY-FILL, the many-address case under the trusted-proxy
    /// rule: a flooder cannot mint new address partitions by writing
    /// `X-Forwarded-For`. Without `--trust-proxy` the header is ignored (the
    /// socket peer counts); behind a trusted proxy only the entry the proxy
    /// appended counts. Only real distinct addresses get distinct partitions.
    #[actix_web::test]
    async fn a_forged_forwarded_address_does_not_open_a_new_partition() {
        use solid_pod_rs::auth::replay_guard::Nip98GuardConfig;
        let url = "http://localhost:8080/resource";
        let t = now();
        let mut cfg = Nip98GuardConfig::default();
        cfg.max_per_address = 3;
        let guard = Nip98ReplayGuard::new(cfg);
        let auth = |i: u8| {
            format!(
                "Nostr {}",
                nip98::mint(url, "GET", &hex::encode([i; 32]), t).unwrap()
            )
        };
        let request = |i: u8, trust: bool| {
            let req = TestRequest::get()
                .peer_addr("203.0.113.66:4000".parse().unwrap())
                .insert_header(("x-forwarded-for", format!("198.18.0.{i}, 203.0.113.66")))
                .to_http_request();
            scheme::client_ip_with(&req, trust)
        };
        for trust in [false, true] {
            let mut refused = 0;
            for i in 1..=6u8 {
                let k = if trust { i + 100 } else { i };
                if nip98_verify_and_record(&guard, &auth(k), url, "GET", None, request(i, trust), t)
                    .is_err()
                {
                    refused += 1;
                }
            }
            assert_eq!(refused, if trust { 6 } else { 3 }, "trust_proxy={trust}");
        }
    }

    #[actix_web::test]
    async fn authentication_binds_the_exact_raw_body() {
        let expected = br#"{"value":"authorised"}"#;
        let token = nip98::mint_with_payload(
            "http://localhost:8080/resource",
            "PUT",
            Some(expected),
            SECRET,
            now(),
        )
        .unwrap();
        let request = TestRequest::put()
            .uri("/resource")
            .insert_header((header::AUTHORIZATION, format!("Nostr {token}")))
            .to_http_request();

        assert!(
            extract_pubkey_with_body(&request, Some(br#"{"value":"tampered"}"#))
                .await
                .unwrap()
                .is_none()
        );
        assert!(extract_pubkey_with_body(&request, Some(expected))
            .await
            .unwrap()
            .is_some());
    }

    /// Gate review of 21 December 2026, finding 1: every request refused
    /// because its window had passed was logged here at `warn`, once per
    /// request. The guard now logs those refusals itself, at most once a
    /// minute with a count, so the server adds no line of its own.
    #[test]
    fn window_refusals_are_not_logged_once_per_request() {
        use solid_pod_rs::auth::replay_store::ReplayError;
        #[derive(Clone, Default)]
        struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..50 {
                let refused = nip98_admission(Err(ReplayError::WindowPassed {
                    behind: std::time::Duration::from_secs(3_530),
                }));
                assert_eq!(refused, Ok(false));
            }
        });
        let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(log.is_empty(), "the server logged per request:\n{log}");
    }
}

/// NodeInfo 2.1 body inputs. Kept here so tests can override them.
#[derive(Clone, Debug)]
pub struct NodeInfoMeta {
    pub software_name: String,
    pub software_version: String,
    pub open_registrations: bool,
    pub total_users: u64,
    pub base_url: String,
}

impl Default for NodeInfoMeta {
    fn default() -> Self {
        Self {
            software_name: "solid-pod-rs-server".to_string(),
            software_version: env!("CARGO_PKG_VERSION").to_string(),
            open_registrations: false,
            total_users: 0,
            base_url: "http://localhost".to_string(),
        }
    }
}

/// Discover the body cap from the environment. Accepts values like
/// `50MB`, `1.5GB`, or a bare integer (bytes). Falls back to 50 MiB.
pub const DEFAULT_BODY_CAP: usize = 50 * 1024 * 1024;

/// Read `JSS_MAX_REQUEST_BODY` (or, as a drop-in-config alias, upstream
/// JSS's `JSS_BODY_LIMIT`, #474/#543) and parse via [`parse_size`]. The
/// canonical name wins when both are set. On any failure, returns
/// [`DEFAULT_BODY_CAP`].
pub fn body_cap_from_env() -> usize {
    match std::env::var("JSS_MAX_REQUEST_BODY").or_else(|_| std::env::var("JSS_BODY_LIMIT")) {
        Ok(v) => parse_size(&v)
            .map(|u| u as usize)
            .unwrap_or(DEFAULT_BODY_CAP),
        Err(_) => DEFAULT_BODY_CAP,
    }
}

impl AppState {
    /// Mount ActivityPub federation (SP-PAR-281).
    #[cfg(feature = "activitypub")]
    pub fn set_ap_federation(&mut self, federation: Arc<activitypub::Federation>) {
        self.ap_federation = Some(federation);
    }

    /// The pod origin ACL IRIs resolve against (SP-PAR-288, SP-PAR-289),
    /// from `public_base_url` only: never a request `Host` or a forwarding
    /// header. `None` (unset, or not a bare `scheme://authority`) keeps the
    /// evaluator fail-closed for absolute and relative targets.
    pub fn acl_base(&self) -> Option<wac::AclBase> {
        self.public_base_url.as_deref().and_then(wac::AclBase::new)
    }

    /// The configured public origin (`scheme://authority`), if any.
    pub fn public_origin(&self) -> Option<String> {
        self.public_base_url
            .as_deref()
            .and_then(scheme::normalise_origin)
    }

    /// Convenience constructor for tests and the binary. Callers may
    /// replace fields after creation since `AppState` is a plain struct.
    pub fn new(storage: Arc<dyn Storage>) -> Self {
        Self {
            storage,
            dotfiles: Arc::new(DotfileAllowlist::from_env()),
            body_cap: body_cap_from_env(),
            nodeinfo: NodeInfoMeta::default(),
            mashlib: MashlibConfig::default(),
            mashlib_cdn: None,
            live_reload: false,
            serve_active_content: false,
            active_content_paths: Vec::new(),
            pay_config: solid_pod_rs::payments::PayConfig::default(),
            data_root: None,
            quota: None,
            pod_create_limiter: Arc::new(PodCreateLimiter::default()),
            allowed_origins: Vec::new(),
            admin_key: None,
            mcp_enabled: false,
            acl_layout: wac::AclLayout::Sidecar,
            mempool_url: None,
            conneg_enabled: false,
            trust_proxy: false,
            nip98_peers: solid_pod_rs::auth::replay_guard::PeerPolicy::default(),
            public_base_url: None,
            allowed_hosts: Vec::new(),
            cross_identity: None,
            activitypub: None,
            notifications: Some(notifications_ws::NotifyHub::new()),
            nostr: None,
            ap_federation: None,
            remotestorage: None,
            webrtc: None,
        }
    }
}

const LIVE_RELOAD_SCRIPT: &str = "<script>(function(){var ws=new WebSocket((location.protocol==='https:'?'wss:':'ws:')+'//'+location.host+'/.notifications');ws.onopen=function(){ws.send('sub '+location.href)};ws.onmessage=function(e){if(e.data.startsWith('pub '))location.reload()};ws.onclose=function(){setTimeout(function(){location.reload()},1000)}})();</script>";

fn inject_live_reload(html: impl AsRef<[u8]>, enabled: bool) -> Vec<u8> {
    let bytes = html.as_ref();
    if !enabled {
        return bytes.to_vec();
    }
    let html = String::from_utf8_lossy(bytes);
    if let Some(index) = html.find("</body>") {
        let mut out = String::with_capacity(html.len() + LIVE_RELOAD_SCRIPT.len());
        out.push_str(&html[..index]);
        out.push_str(LIVE_RELOAD_SCRIPT);
        out.push_str(&html[index..]);
        out.into_bytes()
    } else {
        format!("{html}{LIVE_RELOAD_SCRIPT}").into_bytes()
    }
}

#[cfg(test)]
mod live_reload_tests {
    use super::*;

    #[test]
    fn injects_before_body_close_and_is_disabled_by_default() {
        let html = b"<html><body>ok</body></html>";
        assert_eq!(inject_live_reload(html, false), html);
        let injected = String::from_utf8(inject_live_reload(html, true)).unwrap();
        assert!(injected.contains("/.notifications"));
        assert!(injected.find("<script>").unwrap() < injected.find("</body>").unwrap());
    }
}

#[cfg(all(test, feature = "dev-bearer"))]
mod dev_bearer_tests {
    use super::*;
    use base64::Engine as _;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use std::sync::Mutex;

    static ENV: Mutex<()> = Mutex::new(());

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn token_with(iat: u64, exp: u64, aud: Option<&str>) -> String {
        let mut claims = serde_json::json!({"webId":"https://alice.example/profile/card#me","iat":iat,"exp":exp});
        if let Some(a) = aud {
            claims["aud"] = serde_json::json!(a);
        }
        let data = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string());
        let mut mac = Hmac::<Sha256>::new_from_slice(b"01234567890123456789012345678901").unwrap();
        mac.update(data.as_bytes());
        let sig =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{data}.{sig}")
    }

    fn token(exp: u64) -> String {
        token_with(now().saturating_sub(10), exp, Some(DEV_BEARER_AUDIENCE))
    }

    #[test]
    fn simple_bearer_verifies_signature_and_expiry() {
        let _guard = ENV.lock().unwrap();
        std::env::set_var("TOKEN_SECRET", "01234567890123456789012345678901");
        assert_eq!(
            verify_dev_bearer(&token(now() + 3600)).as_deref(),
            Some("https://alice.example/profile/card#me")
        );
        assert!(verify_dev_bearer(&(token(now() + 3600) + "x")).is_none());
        assert!(verify_dev_bearer(&token(2)).is_none());
        std::env::remove_var("TOKEN_SECRET");
    }

    #[test]
    fn dev_bearer_enforces_audience_and_max_lifetime() {
        let _guard = ENV.lock().unwrap();
        std::env::set_var("TOKEN_SECRET", "01234567890123456789012345678901");
        let n = now();
        // Missing and wrong audience are refused.
        assert!(verify_dev_bearer(&token_with(n, n + 60, None)).is_none());
        assert!(verify_dev_bearer(&token_with(n, n + 60, Some("solid"))).is_none());
        // Exactly 24 h is the ceiling; one second more is refused.
        assert!(verify_dev_bearer(&token_with(
            n,
            n + DEV_BEARER_MAX_LIFETIME_SECS,
            Some(DEV_BEARER_AUDIENCE)
        ))
        .is_some());
        assert!(verify_dev_bearer(&token_with(
            n,
            n + DEV_BEARER_MAX_LIFETIME_SECS + 1,
            Some(DEV_BEARER_AUDIENCE)
        ))
        .is_none());
        // A back-dated iat cannot stretch the lifetime beyond 24 h from now.
        assert!(verify_dev_bearer(&token_with(1, n + 3600, Some(DEV_BEARER_AUDIENCE))).is_none());
        assert!(
            verify_dev_bearer(&token_with(1, u64::MAX / 2, Some(DEV_BEARER_AUDIENCE))).is_none()
        );
        std::env::remove_var("TOKEN_SECRET");
    }
}

/// In-process sliding-window limiter for JSS-compatible `POST /.pods`.
#[derive(Debug)]
pub struct PodCreateLimiter {
    hits: Mutex<HashMap<IpAddr, Instant>>,
    window: Duration,
}

impl Default for PodCreateLimiter {
    fn default() -> Self {
        Self {
            hits: Mutex::new(HashMap::new()),
            window: Duration::from_secs(24 * 60 * 60),
        }
    }
}

impl PodCreateLimiter {
    fn check(&self, ip: IpAddr) -> Result<(), u64> {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap();
        if let Some(last) = hits.get(&ip).copied() {
            let elapsed = now.saturating_duration_since(last);
            if elapsed < self.window {
                return Err(self.window.saturating_sub(elapsed).as_secs().max(1));
            }
        }
        hits.insert(ip, now);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Error translation
// ---------------------------------------------------------------------------

pub(crate) fn to_actix(e: PodError) -> ActixError {
    match e {
        PodError::NotFound(_) => actix_web::error::ErrorNotFound(e.to_string()),
        PodError::BadRequest(_) => actix_web::error::ErrorBadRequest(e.to_string()),
        PodError::Unsupported(_) => actix_web::error::ErrorUnsupportedMediaType(e.to_string()),
        PodError::Forbidden => actix_web::error::ErrorForbidden(e.to_string()),
        PodError::Unauthenticated => actix_web::error::ErrorUnauthorized(e.to_string()),
        PodError::PreconditionFailed(_) => actix_web::error::ErrorPreconditionFailed(e.to_string()),
        PodError::Conflict(_) => actix_web::error::ErrorConflict(e.to_string()),
        PodError::PayloadTooLarge(_) => actix_web::error::ErrorPayloadTooLarge(e.to_string()),
        _ => actix_web::error::ErrorInternalServerError(e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Auth helper — shared across handlers
// ---------------------------------------------------------------------------

/// Attempt NIP-98 bearer verification; returns the pubkey on success.
///
/// Runs the full structural + BIP-340 signature check and then the
/// **single-use replay check** on the canonical event id: a token whose id
/// was already seen while it still verifies is rejected (`Ok(None)`, i.e.
/// unauthenticated, so the WAC gate denies with 401). A verified token whose
/// partition of the guard is full is `Err(Nip98Throttled)`, which a handler
/// returns with `?` as `429` + `Retry-After`.
pub(crate) async fn extract_pubkey(req: &HttpRequest) -> Result<Option<String>, Nip98Throttled> {
    extract_pubkey_with_body(req, None).await
}

/// NIP-98 verification for a request whose raw body is available.
/// Supplying the bytes requires a signature-bound `payload` tag and prevents
/// an otherwise valid token from being replayed with altered content.
pub(crate) async fn extract_pubkey_with_body(
    req: &HttpRequest,
    body: Option<&[u8]>,
) -> Result<Option<String>, Nip98Throttled> {
    let Some(header_val) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Ok(None);
    };
    if let Some(_token) = header_val.strip_prefix("Bearer ") {
        // The home-made HMAC bearer exists only in `dev-bearer` builds.
        // Production builds treat every `Bearer` header as unauthenticated.
        #[cfg(feature = "dev-bearer")]
        return Ok(verify_dev_bearer(_token));
        #[cfg(not(feature = "dev-bearer"))]
        return Ok(None);
    }
    // Reconstruct the request URL the NIP-98 event was signed over. The
    // scheme must reflect the externally-visible scheme (honouring
    // `X-Forwarded-Proto`, only behind `trust_proxy`) — a pod behind TLS
    // or a federation reverse proxy is reached at `https://`, and the agent
    // signs that URL. Hardcoding `http://` would break URL matching for
    // every TLS-fronted deployment. Mirrors the base-URI construction used
    // elsewhere in this file (see `conn.scheme()` call sites).
    // Scope the actix `Ref<ConnectionInfo>` guard to a block so it is dropped
    // before the `.await` below (clippy::await_holding_refcell_ref keys on
    // lexical scope, not liveness, so an explicit `drop` does not suffice).
    // Origin from configuration or the plain Host header, never from
    // client-controlled forwarding headers (`scheme::request_url`).
    let url = scheme::request_url(req);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    nip98_verify_and_record(
        &NIP98_GUARD,
        header_val,
        &url,
        req.method().as_str(),
        body,
        scheme::nip98_origin(req),
        now,
    )
}

/// Verify a NIP-98 `Authorization` header and, only once it has verified,
/// record its event id as used; returns the pubkey.
///
/// Property: nothing is recorded in `store` unless `nip98::verify_at` accepted
/// the event: kind 27235, well-formed fields, `created_at` within the window,
/// the `u` tag equal to this server's URL for the request, the method, the
/// payload hash when a body is bound, and the BIP-340 signature. So filling
/// the store takes events signed for this server's URL inside the window
/// (from any key; see ADR-2002, SP-NIP98-REPLAY-FILL).
///
/// F3 replay guard: a re-presented token (same signature-bound event id while
/// it still verifies) is refused (`Ok(None)`), as is an event whose window
/// ends where the guard has already forgotten ids (after a clock step). A token whose signing
/// key, client address or client network already holds its share of the
/// guard is `Err(Nip98Throttled)` for that partition; while the guard holds
/// its global bound every new token is `Err(Nip98Throttled)` with scope
/// `global`, from every caller; an event dated before the guard started,
/// inside its first window, is scope `restart` (SP-NIP98-REPLAY-FILL). The
/// guard never evicts a live id; it logs refusals itself, rate-limited and
/// without full keys or addresses.
pub(crate) fn nip98_verify_and_record(
    guard: &Nip98ReplayGuard,
    header: &str,
    url: &str,
    method: &str,
    body: Option<&[u8]>,
    client: impl Into<solid_pod_rs::auth::replay_guard::ClientOrigin>,
    now: u64,
) -> Result<Option<String>, Nip98Throttled> {
    let client = client.into();
    let Ok(verified) = nip98::verify_at_with_window(
        header,
        url,
        method,
        body,
        now,
        nip98::MatchPolicy::Strict,
        guard.window(),
    ) else {
        return Ok(None);
    };
    nip98_admission(guard.admit_origin(&verified, client, now))
        .map(|ok| ok.then_some(verified.pubkey))
}

/// Map a guard's answer: admitted is `Ok(true)`, a replay (or any refusal that
/// is not a full partition) `Ok(false)`, a full partition `Err`.
pub(crate) fn nip98_admission(
    result: Result<(), solid_pod_rs::auth::replay_store::ReplayError>,
) -> Result<bool, Nip98Throttled> {
    use solid_pod_rs::auth::replay_store::ReplayError;
    match result {
        Ok(()) => Ok(true),
        Err(ReplayError::RateLimited { scope, retry_after }) => Err(Nip98Throttled {
            scope,
            retry_after_secs: retry_after.as_secs().max(1),
        }),
        Err(ReplayError::Replayed { .. }) => {
            tracing::warn!("NIP-98 replay rejected: token id already used while it verifies");
            Ok(false)
        }
        // After a clock step every request can land here; the guard logs it
        // itself, at most once a minute with a count.
        Err(ReplayError::WindowPassed { .. }) => Ok(false),
        Err(e) => {
            tracing::warn!(error = %e, "NIP-98 replay guard refused the credential");
            Ok(false)
        }
    }
}

pub(crate) fn agent_uri(pubkey: Option<&String>) -> Option<String> {
    pubkey.map(|pk| {
        if pk.starts_with("https://") || pk.starts_with("http://") {
            pk.clone()
        } else {
            format!("did:nostr:{pk}")
        }
    })
}

/// Audience a development bearer token must carry in its `aud` claim.
#[cfg(feature = "dev-bearer")]
pub const DEV_BEARER_AUDIENCE: &str = "solid-pod-rs-dev-bearer";

/// Hard ceiling on a development bearer token's lifetime (24 h), applied to
/// both `exp - iat` and `exp - now`.
#[cfg(feature = "dev-bearer")]
pub const DEV_BEARER_MAX_LIFETIME_SECS: u64 = 24 * 60 * 60;

/// Verify the development-only HMAC bearer (`<b64url claims>.<b64url mac>`,
/// HMAC-SHA256 keyed by `TOKEN_SECRET`, ≥ 32 bytes).
///
/// Compiled only with the `dev-bearer` cargo feature (off by default). Even
/// then the token must carry `aud == DEV_BEARER_AUDIENCE` and live at most
/// 24 h. There is no replay guard: it is a development convenience, not an
/// authentication scheme for production.
#[cfg(feature = "dev-bearer")]
fn verify_dev_bearer(token: &str) -> Option<String> {
    use base64::Engine as _;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let secret = std::env::var("TOKEN_SECRET").ok()?;
    if secret.len() < 32 {
        tracing::warn!("TOKEN_SECRET shorter than 32 bytes; refusing development bearer token");
        return None;
    }
    let (data, signature) = token.split_once('.')?;
    if signature.contains('.') {
        return None;
    }
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature)
        .ok()?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(data.as_bytes());
    mac.verify_slice(&signature).ok()?;

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Claims {
        web_id: String,
        iat: u64,
        exp: u64,
        #[serde(default)]
        aud: Option<String>,
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(data)
        .ok()?;
    let claims: Claims = serde_json::from_slice(&payload).ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    if claims.aud.as_deref() != Some(DEV_BEARER_AUDIENCE) {
        return None;
    }
    if claims.exp < now || claims.iat > now.saturating_add(60) || claims.exp <= claims.iat {
        return None;
    }
    if claims.exp - claims.iat > DEV_BEARER_MAX_LIFETIME_SECS
        || claims.exp - now > DEV_BEARER_MAX_LIFETIME_SECS
    {
        return None;
    }
    let url = url::Url::parse(&claims.web_id).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    Some(claims.web_id)
}

/// The request `Origin` header value, if present and valid UTF-8.
///
/// Threaded into the WAC `acl:origin` gate (F4) via the `enforce_*_ctx`
/// paths so an ACL that declares `acl:origin` triples can restrict
/// cross-origin access (CSRF defence). Requests without an `Origin` header
/// (server-to-server, git smart-protocol, curl) yield `None`, which the
/// evaluator rejects only for resources whose ACL explicitly restricts
/// origins — plain ACLs (no `acl:origin`) are unaffected.
fn req_origin(req: &HttpRequest) -> Option<&str> {
    req.headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
}

/// Canonical pod-relative path of the Web Ledger document. The
/// `acl:PaymentCondition` evaluator is fed the requesting principal's
/// satoshi balance read from this resource.
pub(crate) const WEBLEDGER_PATH: &str = "/.well-known/webledgers/webledgers.json";

/// Resolve the requesting principal's satoshi balance from the pod's
/// Web Ledger so the WAC `acl:PaymentCondition` evaluator receives a
/// concrete value instead of `None`.
///
/// Returns:
/// * `None` when there is no authenticated principal (anonymous request)
///   — a `PaymentCondition` then fails closed (402/403);
/// * `Some(0)` when the principal is authenticated but has no ledger
///   entry (or no ledger exists yet) — sufficient to satisfy only a
///   zero-cost condition;
/// * `Some(balance)` resolved from the ledger entry keyed by the
///   principal's `did:nostr` URI otherwise.
///
/// The lookup is keyed by the authenticated principal's WebID, which for
/// a NIP-98 caller is `did:nostr:<hex-pubkey>` — the same key the
/// `/pay/.deposit` credit path writes into the ledger.
async fn resolve_balance_sats(storage: &dyn Storage, agent_uri: Option<&str>) -> Option<u64> {
    let did = agent_uri?;
    use solid_pod_rs::payments::PaymentStore;
    let ledger = handlers::pay::StoragePaymentStore::new(storage)
        .read_ledger()
        .await
        .ok()?;
    Some(ledger.get_balance(did))
}

/// Return `true` when the `Accept` header includes `text/html`.
///
/// Used for container `index.html` content negotiation: if a browser
/// requests `text/html` on a container URL and that container contains
/// an `index.html` resource, the server serves the HTML file instead of
/// the RDF container listing. Solid clients that send `Accept: text/turtle`
/// or `application/ld+json` skip this path entirely.
fn accept_includes_html(accept: &str) -> bool {
    accept.split(',').any(|entry| {
        let mime = entry.split(';').next().unwrap_or("").trim();
        mime.eq_ignore_ascii_case("text/html")
    })
}

// ---------------------------------------------------------------------------
// WAC enforcement for writes (PUT / POST / PATCH / DELETE)
// ---------------------------------------------------------------------------

// `protected_resource_for_acl` and the sidecar-elevation decision now live
// in wasm-safe core (`solid_pod_rs::wac::{protected_resource_for_acl,
// effective_acl_target}`) so this server, the CF-Workers pod, and any
// downstream consumer share one policy. Imported above via the `wac::{…}`
// use; the lockout-guard call sites below and the enforcement functions
// both route through it.

/// [`effective_acl_target`] plus the server-managed-state rules. A trail file
/// holding an issuer private key (`trail_store::is_secret_trail_path`), the
/// `/.well-known/prov/` state, the `/.well-known/webledgers/` payment
/// documents (a forged ledger entry is spendable) are evaluated as `acl:Control`
/// on themselves, so only the pod's Control holder can read or overwrite them.
/// An `acl:Read` or `acl:Write` grant, including a public one on the pod root,
/// is not enough to reach them over HTTP.
pub(crate) fn guarded_acl_target(path: &str, mode: AccessMode) -> (String, AccessMode) {
    let (resource, mode) = effective_acl_target(path, mode);
    // Judge the protected-path rules on the canonical spelling, whatever the
    // caller handed in; a path that cannot be canonicalised is held to the
    // strictest mode rather than waved through.
    match canonical_pod_path(&resource) {
        Some(canon)
            if !trail_store::is_secret_trail_path(&canon)
                && !trail_store::is_prov_state_path(&canon)
                && !trail_store::is_server_state_path(&canon) =>
        {
            (resource, mode)
        }
        _ => (resource, AccessMode::Control),
    }
}

/// Whether a stored name may appear in a container listing or a pod export:
/// the dotfile policy the request guard applies (with the same `.well-known`
/// exemption) and none of the server's own state (trail secrets, provenance
/// and payment-ledger documents). The root is listed exactly as any other
/// container, so `.git/`, `.forge/`, the lock directory and other dotfiles in
/// the data root are never named.
pub(crate) fn listing_visible(state: &AppState, path: &str) -> bool {
    let Some(canon) = canonical_pod_path(path) else {
        return false;
    };
    if trail_store::is_secret_trail_path(&canon)
        || trail_store::is_prov_state_path(&canon)
        || trail_store::is_server_state_path(&canon)
    {
        return false;
    }
    match canon.strip_prefix("/.well-known") {
        // The discovery container is served; judge only what lies beneath it.
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            state.dotfiles.is_allowed(Path::new(rest))
        }
        _ => state.dotfiles.is_allowed(Path::new(&canon)),
    }
}

/// `Storage::list` of `container`, without the names [`listing_visible`] hides.
pub(crate) async fn list_visible(
    state: &AppState,
    container: &str,
) -> Result<Vec<String>, PodError> {
    let base = if container.ends_with('/') {
        container.to_string()
    } else {
        format!("{container}/")
    };
    let mut names = state.storage.list(container).await?;
    names.retain(|n| listing_visible(state, &format!("{base}{n}")));
    Ok(names)
}

/// The one canonical spelling of a pod path, or `None` to reject it.
///
/// Percent-decodes exactly once, rejects `.` and `..` segments, backslashes,
/// NUL and invalid UTF-8, collapses empty segments (`//`), forces a leading
/// `/` and keeps a trailing `/`. The permission check and the storage call
/// must both use this output, never the caller's spelling, so that a check
/// and a read cannot see different files.
pub(crate) fn canonical_pod_path(raw: &str) -> Option<String> {
    let decoded = percent_decode_str(raw).decode_utf8().ok()?;
    if decoded.contains(['\\', '\0']) {
        return None;
    }
    let mut out = String::with_capacity(decoded.len() + 1);
    for seg in decoded.split('/') {
        match seg {
            "" => {}
            "." | ".." => return None,
            _ => {
                out.push('/');
                out.push_str(seg);
            }
        }
    }
    if out.is_empty() || decoded.ends_with('/') {
        out.push('/');
    }
    Some(out)
}

/// Why a candidate ACL body may not be committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AclRefusal {
    /// The body is not an ACL document at all (neither the JSON-LD nor the
    /// Turtle reader accepts it): a malformed request body, `400`.
    Unparseable,
    /// A well-formed ACL that would not leave the caller `acl:Control` on the
    /// protected resource, or that carries an unsupported condition: a
    /// conflict with the lockout guard, `409`.
    WouldLockOut,
}

impl AclRefusal {
    /// The response for a refusal of the body the client itself sent (`PUT`,
    /// `POST`).
    fn response(self) -> HttpResponse {
        match self {
            Self::Unparseable => HttpResponse::BadRequest().body(
                "refused: the body is not a parseable ACL document \
                 (expected JSON-LD or Turtle)",
            ),
            Self::WouldLockOut => HttpResponse::Conflict().body(
                "refused: the proposed ACL would not grant Control to the caller \
                 (use an absolute WebID, foaf:Agent, or acl:AuthenticatedAgent)",
            ),
        }
    }
}

impl AclRefusal {
    /// The response for a refusal of ACL bytes the server derived (`PATCH`
    /// result, `COPY` source). `lockout` is the site's `409` message. An
    /// unparseable result is `400` here too (SP-PAR-266), as for `PUT`/`POST`.
    fn derived_response(self, lockout: &'static str) -> HttpResponse {
        match self {
            Self::Unparseable => HttpResponse::BadRequest().body(
                "refused: the resulting ACL is not a parseable ACL document \
                 (expected JSON-LD or Turtle)",
            ),
            Self::WouldLockOut => HttpResponse::Conflict().body(lockout),
        }
    }
}

/// Validate a candidate ACL with the shared bounded parser and evaluate
/// effective Control on its protected resource before committing the bytes.
/// Metadata remains Control-protected by admission, but is not an ACL body.
async fn check_proposed_acl(
    state: &AppState,
    req: &HttpRequest,
    path: &str,
    body: &[u8],
    content_type: &str,
    caller: Option<&str>,
) -> Result<(), AclRefusal> {
    if !ldp::is_acl_path(path) {
        return Ok(());
    }
    let Some(resource) = protected_resource_for_acl(path) else {
        return Err(AclRefusal::WouldLockOut);
    };
    let wac::PolicyStep::Settled(wac::PolicyOutcome::Found(doc)) =
        wac::classify_policy_read(path, wac::PolicyRead::Present { body, content_type }, false)
    else {
        return Err(AclRefusal::Unparseable);
    };
    if wac::validate_acl_document(&doc).is_err() {
        return Err(AclRefusal::WouldLockOut);
    }
    // Judge the candidate exactly as admission will read it: with the
    // configured origin its absolute and relative IRIs resolve (SP-PAR-288).
    let doc = match state.acl_base() {
        Some(base) => base.resolve_document(&doc, path),
        None => doc,
    };
    // The historical Turtle policy reader is lenient. Check its syntax with
    // the existing RDF parser as well, including COPY (which has no generic
    // request-body validation). The parsed graph is not used as a new policy
    // interpretation; enforcement still consumes the shared ACL document.
    if parse_jsonld_acl(body).is_err() {
        use solid_pod_rs::rdf_input::{parse_rdf_body, RdfInputSyntax};
        let syntax =
            RdfInputSyntax::from_content_type(content_type).unwrap_or(RdfInputSyntax::Turtle);
        let base = format!("{}{}", scheme::request_origin(req), path);
        if parse_rdf_body(syntax, body, &base).is_err() {
            return Err(AclRefusal::Unparseable);
        }
    }
    let balance = resolve_balance_sats(&*state.storage, caller).await;
    let linked = cross_identity::linked_identities(state.cross_identity.as_ref(), caller).await;
    let registry = wac::conditions::ConditionRegistry::default_with_client_and_issuer();
    let groups = wac::StaticGroupMembership::default();
    // Use the same identities, conditions and balance as request admission.
    // Control bypasses the origin restriction so the repair path stays usable.
    grant_for_identities(
        Some(&doc),
        caller,
        &linked,
        balance,
        &resource,
        AccessMode::Control,
        None,
        &groups,
        &registry,
    )
    .map(|_| ())
    .ok_or(AclRefusal::WouldLockOut)
}

/// Origin-unaware convenience wrapper (used where no HTTP `Origin` is
/// available — internal callers and unit tests). Delegates with
/// `request_origin = None`; under `acl-origin` this denies only ACLs that
/// explicitly restrict by origin, leaving plain ACLs (NoPolicySet) intact.
/// Live request handlers call [`enforce_write_ctx`] directly, so in a
/// non-test build this wrapper is exercised only by the test suite.
#[cfg_attr(not(test), allow(dead_code))]
async fn enforce_write(
    state: &AppState,
    path: &str,
    mode: AccessMode,
    agent_uri: Option<&str>,
) -> Result<(), ActixError> {
    enforce_write_ctx(state, path, mode, agent_uri, None).await
}

/// WAC write enforcement threading the request `Origin` (F4 `acl:origin`).
///
/// `request_origin` is the raw HTTP `Origin` header; it is parsed to a
/// canonical [`wac::Origin`] and passed to the evaluator so an ACL bearing
/// `acl:origin` triples gates cross-origin writes. `acl:Control` (the
/// sidecar path below) bypasses the origin gate by design so an owner can
/// always repair a mis-configured ACL from any origin.
async fn enforce_write_ctx(
    state: &AppState,
    path: &str,
    mode: AccessMode,
    agent_uri: Option<&str>,
    request_origin: Option<&str>,
) -> Result<(), ActixError> {
    enforce_write_inner(state, path, mode, agent_uri, request_origin, true).await
}

/// [`enforce_write_ctx`] with the payment debit switchable: `charge = false`
/// answers "would this be granted" without billing the caller, so a handler
/// can ask whether a caller holds a stronger mode than the one it is about to
/// charge for.
async fn enforce_write_inner(
    state: &AppState,
    path: &str,
    mode: AccessMode,
    agent_uri: Option<&str>,
    request_origin: Option<&str>,
    charge: bool,
) -> Result<(), ActixError> {
    let origin = request_origin.and_then(wac::Origin::parse);
    // P0-2 / P0-4: an `.acl`/`.meta` sidecar governs *another* resource's
    // permissions. Authorising its mutation as plain `Write`/`Append` on
    // the sidecar path lets any writer rewrite the ACL and self-escalate
    // (privilege escalation). WAC §4.3.5 requires `acl:Control` on the
    // PROTECTED resource. That elevation is no longer hand-rolled here:
    // `wac::effective_acl_target` is the single source of truth, shared
    // with the read path (`enforce_read_ctx`) and any wasm runtime. For an
    // ordinary resource it returns `(path, mode)` unchanged; for a sidecar
    // it returns `(protected_resource, Control)`. The lockout guard
    // (`check_proposed_acl`) still runs at the PUT/POST/PATCH
    // handler call sites, keyed on the same `protected_resource_for_acl`.
    let (resource, eff_mode) = guarded_acl_target(path, mode);

    // SP-PAR-290: under `inner` and `both` the sidecar form `<c>.acl` of a
    // container is (or can become) a live container ACL, so writing it needs
    // `acl:Control` on the container `<c>/` under the active layout as well,
    // exactly as writing the inner form `<c>/.acl` does. Without it a caller
    // holding Control only through a parent's `acl:default` could plant a
    // sidecar that the resolver reads first, overriding an inner ACL that
    // excludes them. The default layout is untouched. `charge = false`: one
    // request is billed once.
    if state.acl_layout != wac::AclLayout::Sidecar
        && path.ends_with(".acl")
        && !path.ends_with("/.acl")
        && path != "/.acl"
    {
        if let Some(protected) = protected_resource_for_acl(path) {
            let container_form = format!("{}/.acl", protected.trim_end_matches('/'));
            Box::pin(enforce_write_inner(
                state,
                &container_form,
                mode,
                agent_uri,
                request_origin,
                false,
            ))
            .await?;
        }
    }

    // `StorageAclResolver` is generic over a concrete backend. `state`
    // holds an `Arc<dyn Storage>`; `find_effective_acl_dyn` wraps it in a
    // trait-object-friendly adapter so the resolver runs against the
    // effective resource (the sidecar's governed resource, or `path`).
    // ADR-2005: resolve with typed outcomes. A missing policy inherits (the
    // walk already did that); an invalid or unreadable one denies here and is
    // never allowed to fall through to a broader ancestor grant.
    let outcome = resolve_policy_dyn(
        &*state.storage,
        &resource,
        state.acl_base().as_ref(),
        state.acl_layout,
    )
    .await;
    if outcome.is_failure() {
        return Err(policy_failure_to_actix(&outcome, &resource));
    }
    let acl_doc = outcome.document().cloned();

    // Resolve the principal's satoshi balance from the Web Ledger so a
    // sat-priced resource (`acl:PaymentCondition`) is actually gated.
    // `None` only for anonymous callers (no `did:nostr` principal), in
    // which case any PaymentCondition fails closed.
    let payment_balance_sats = resolve_balance_sats(&*state.storage, agent_uri).await;

    let registry = wac::conditions::ConditionRegistry::default_with_client_and_issuer();
    let groups: wac::StaticGroupMembership = wac::StaticGroupMembership::default();
    // Row 60: a did:nostr caller with a verified WebID link presents as
    // both, so an ACL naming either matches.
    let linked = cross_identity::linked_identities(state.cross_identity.as_ref(), agent_uri).await;
    let Some(ctx) = grant_for_identities(
        acl_doc.as_ref(),
        agent_uri,
        &linked,
        payment_balance_sats,
        &resource,
        eff_mode,
        origin.as_ref(),
        &groups,
        &registry,
    ) else {
        return Err(acl_denial(acl_doc.as_ref(), agent_uri, &resource));
    };
    // Sat-gating consumption applies only to a non-elevated (ordinary)
    // write. A sidecar elevation demands `acl:Control` on the protected
    // resource — the owner-repair path — and is never itself a metered
    // write, matching the pre-unification behaviour where the Control
    // pre-check returned `Ok` without a Web-Ledger debit. `resource ==
    // path` iff `effective_acl_target` did NOT elevate a sidecar.
    if charge && resource.as_str() == path {
        // A granted write whose authorising rule carried an
        // `acl:PaymentCondition` debits the caller's Web Ledger by the
        // matched rule's cost. The WAC gate above already proved `balance
        // >= cost`, so a debit failure can only mean a concurrent spend
        // raced the balance below cost — fail closed, never serve unpaid.
        charge_granted_payment(
            state,
            acl_doc.as_ref(),
            &ctx,
            &resource,
            eff_mode,
            &groups,
            &registry,
            agent_uri,
        )
        .await?;
    }
    Ok(())
}

/// Apply the `acl:PaymentCondition` debit for a request the WAC gate has
/// already granted. Computes the cost of the single granting rule via
/// [`wac::granted_payment_cost`] and, when that cost is non-zero and the
/// caller is an authenticated principal, debits their Web Ledger exactly
/// once. A zero cost (no PaymentCondition on the granting rule) is a
/// no-op. A debit the ledger refuses (insufficient balance after a
/// concurrent spend) is the WAC denial the caller would have received; a
/// payment-state lock held elsewhere past the wait is `503` and a ledger I/O
/// failure `500` (SP-LEDGER-LOCK-TIMEOUT-403). The request is never served
/// unpaid.
#[allow(clippy::too_many_arguments)]
async fn charge_granted_payment(
    state: &AppState,
    acl_doc: Option<&wac::AclDocument>,
    ctx: &RequestContext<'_>,
    path: &str,
    mode: AccessMode,
    groups: &wac::StaticGroupMembership,
    registry: &wac::conditions::ConditionRegistry,
    payer: Option<&str>,
) -> Result<(), ActixError> {
    let cost = wac::granted_payment_cost(acl_doc, ctx, path, mode, groups, registry);
    if cost == 0 {
        return Ok(());
    }
    // The ledger is keyed by the authenticated principal (`payer`), which is
    // the `did:nostr` agent even when a linked WebID is what the ACL granted.
    if let Some(did) = payer {
        if let Err(e) = debit_ledger(&*state.storage, did, cost).await {
            return Err(charge_failure(e, acl_doc, payer, path));
        }
    }
    Ok(())
}

/// The answer to a payment debit that failed for a request WAC granted.
///
/// Only a ledger refusal (the balance no longer covers the cost, after a
/// concurrent spend) is the caller's WAC denial. A payment-state lock another
/// process held past the wait is `503` with `Retry-After`, so a client knows
/// to retry rather than treat its grant as gone; a ledger that cannot be read
/// or written is `500`. Neither serves the resource unpaid.
fn charge_failure(
    err: handlers::pay::ChargeError,
    acl_doc: Option<&wac::AclDocument>,
    payer: Option<&str>,
    path: &str,
) -> ActixError {
    use solid_pod_rs::payments::PaymentError;
    match err {
        handlers::pay::ChargeError::Lock(e) => {
            tracing::warn!(path, error = %e, "payment-state lock not obtained for a paid request");
            e.into()
        }
        handlers::pay::ChargeError::Ledger(PaymentError::Store(detail)) => {
            tracing::error!(path, error = %detail, "payment ledger unavailable for a paid request");
            actix_web::error::ErrorInternalServerError("payment ledger unavailable")
        }
        handlers::pay::ChargeError::Ledger(_) => acl_denial(acl_doc, payer, path),
    }
}

/// Evaluate WAC for the principal and each identity linked to it (row 60),
/// returning the request context of the first identity the ACL grants.
///
/// Evaluating identities one at a time (rather than widening a single
/// agent match) keeps every ACL rule, `acl:origin` gate and payment
/// condition evaluated exactly as for an ordinary single-identity caller.
#[allow(clippy::too_many_arguments)]
pub(crate) fn grant_for_identities<'a>(
    acl_doc: Option<&wac::AclDocument>,
    primary: Option<&'a str>,
    linked: &'a [String],
    payment_balance_sats: Option<u64>,
    resource: &str,
    mode: AccessMode,
    origin: Option<&wac::Origin>,
    groups: &wac::StaticGroupMembership,
    registry: &wac::conditions::ConditionRegistry,
) -> Option<RequestContext<'a>> {
    std::iter::once(primary)
        .chain(linked.iter().map(|s| Some(s.as_str())))
        .map(|web_id| RequestContext {
            web_id,
            client_id: None,
            issuer: None,
            payment_balance_sats,
        })
        .find(|ctx| {
            wac::evaluate_access_ctx_with_registry(
                acl_doc, ctx, resource, mode, origin, groups, registry,
            )
        })
}

/// The `WWW-Authenticate` challenge on an unauthenticated resource denial:
/// exactly the schemes `extract_pubkey` accepts.
#[cfg(not(feature = "dev-bearer"))]
pub const RESOURCE_AUTH_CHALLENGE: &str = "Nostr realm=\"Solid\"";
/// The `WWW-Authenticate` challenge on an unauthenticated resource denial:
/// exactly the schemes `extract_pubkey` accepts (the development bearer is
/// compiled in).
#[cfg(feature = "dev-bearer")]
pub const RESOURCE_AUTH_CHALLENGE: &str = "Nostr realm=\"Solid\", Bearer realm=\"Solid\"";

/// Build the WAC denial `actix_web::Error` shared by the read and write
/// enforcement paths: `401` (with a `WWW-Authenticate` challenge) for an
/// unauthenticated caller so a retry with credentials is signalled, or
/// `403` for an authenticated caller the ACL does not grant. Both carry
/// the advisory `WAC-Allow` header describing the effective permissions.
fn acl_denial(
    acl_doc: Option<&wac::AclDocument>,
    agent_uri: Option<&str>,
    path: &str,
) -> ActixError {
    let allow_header = wac::wac_allow_header(acl_doc, agent_uri, path);
    let (status, body, unauthenticated) = if agent_uri.is_none() {
        (StatusCode::UNAUTHORIZED, "authentication required", true)
    } else {
        (StatusCode::FORBIDDEN, "access forbidden", false)
    };
    let mut rsp = HttpResponse::new(status);
    rsp.headers_mut().insert(
        header::HeaderName::from_static("wac-allow"),
        header::HeaderValue::from_str(&allow_header)
            .unwrap_or(header::HeaderValue::from_static("")),
    );
    if unauthenticated {
        // Advertise only the auth schemes resource admission honours, so an
        // unauthenticated agent is not sent down a path that cannot succeed.
        // `extract_pubkey` verifies NIP-98 (`Authorization: Nostr
        // <base64(kind-27235 event)>`), which is how a `did:nostr` agent
        // authenticates. It dispatches no OIDC/DPoP access token (SP-OIDC-02,
        // ADR-2003), so `DPoP` is not advertised; `Bearer` is honoured only by
        // the development HMAC bearer, compiled in with `dev-bearer`.
        rsp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static(RESOURCE_AUTH_CHALLENGE),
        );
    }
    actix_web::error::InternalError::from_response(body, rsp).into()
}

/// P0-1: WAC `acl:Read` enforcement for GET / HEAD / container listing.
///
/// Mirror of [`enforce_write`] for the `Read` mode. Before this guard the
/// GET path resolved an advisory `WAC-Allow` header but returned the
/// resource body verbatim with no read-authz check, so every private
/// resource was world-readable. Returns `Ok(())` on grant; on deny a
/// `401`/`403` matching the write path's denial shape.
/// Origin-unaware convenience wrapper (see [`enforce_write`]). Delegates
/// with `request_origin = None`. Live handlers call [`enforce_read_ctx`]
/// directly, so in a non-test build this is exercised only by tests.
#[cfg_attr(not(test), allow(dead_code))]
async fn enforce_read(
    state: &AppState,
    path: &str,
    agent_uri: Option<&str>,
) -> Result<ResponseAudience, ActixError> {
    enforce_read_ctx(state, path, agent_uri, None).await
}

/// WAC read enforcement threading the request `Origin` (F4 `acl:origin`).
/// See [`enforce_write_ctx`] for the origin-gate semantics.
async fn enforce_read_ctx(
    state: &AppState,
    path: &str,
    agent_uri: Option<&str>,
    request_origin: Option<&str>,
) -> Result<ResponseAudience, ActixError> {
    enforce_read_inner(state, path, agent_uri, request_origin, true).await
}

/// [`enforce_read_ctx`] with the payment step selectable. With
/// `charge == false` a read whose authorising rule carries an
/// `acl:PaymentCondition` is refused instead of debited, for callers that
/// would otherwise bill one request many times (glob GET).
async fn enforce_read_inner(
    state: &AppState,
    path: &str,
    agent_uri: Option<&str>,
    request_origin: Option<&str>,
    charge: bool,
) -> Result<ResponseAudience, ActixError> {
    let origin = request_origin.and_then(wac::Origin::parse);
    // P0-3: reading an `.acl`/`.meta` sidecar discloses the full
    // authorization graph of the resource it governs — every WebID,
    // `acl:agentGroup` IRI, `acl:origin`, and `acl:PaymentCondition`
    // amount. WAC §4.3.5 requires `acl:Control` on the PROTECTED resource
    // to read (as well as write) its ACL — the invariant a downstream
    // forum previously got wrong on the READ side. This elevation is now
    // the SAME shared `wac::effective_acl_target` the write path uses
    // (base mode `Read`), so read and write can no longer drift: an
    // ordinary resource stays `(path, Read)`; a sidecar becomes
    // `(protected_resource, Control)`, gating ACL disclosure on Control
    // exactly as JSS does (`auth/middleware.js:93`).
    let (resource, eff_mode) = guarded_acl_target(path, AccessMode::Read);
    // ADR-2005: see `enforce_write_ctx` — invalid/unavailable policy denies
    // rather than inheriting an ancestor's broader grant.
    let outcome = resolve_policy_dyn(
        &*state.storage,
        &resource,
        state.acl_base().as_ref(),
        state.acl_layout,
    )
    .await;
    if outcome.is_failure() {
        return Err(policy_failure_to_actix(&outcome, &resource));
    }
    let acl_doc = outcome.document().cloned();
    let payment_balance_sats = resolve_balance_sats(&*state.storage, agent_uri).await;
    let registry = wac::conditions::ConditionRegistry::default_with_client_and_issuer();
    let groups: wac::StaticGroupMembership = wac::StaticGroupMembership::default();
    let linked = cross_identity::linked_identities(state.cross_identity.as_ref(), agent_uri).await;
    let Some(ctx) = grant_for_identities(
        acl_doc.as_ref(),
        agent_uri,
        &linked,
        payment_balance_sats,
        &resource,
        eff_mode,
        origin.as_ref(),
        &groups,
        &registry,
    ) else {
        return Err(acl_denial(acl_doc.as_ref(), agent_uri, &resource));
    };
    // Sat-gating consumption applies only to a non-elevated (ordinary)
    // read; a sidecar Control elevation is never metered (see
    // `enforce_write_ctx`). `resource == path` iff no elevation happened.
    if resource.as_str() == path && !charge {
        if wac::granted_payment_cost(
            acl_doc.as_ref(),
            &ctx,
            &resource,
            eff_mode,
            &groups,
            &registry,
        ) > 0
        {
            return Err(acl_denial(acl_doc.as_ref(), agent_uri, &resource));
        }
    } else if resource.as_str() == path {
        // A granted read whose authorising rule carried an
        // `acl:PaymentCondition` debits the caller's Web Ledger by the
        // matched rule's cost (fail-closed on a raced balance). See
        // `charge_granted_payment`.
        charge_granted_payment(
            state,
            acl_doc.as_ref(),
            &ctx,
            &resource,
            eff_mode,
            &groups,
            &registry,
            agent_uri,
        )
        .await?;
    }
    // ADR-2002: classify the response's audience so the caller can mark it
    // uncacheable. The question is not "what media type is this?" but "could
    // an anonymous client have received the same body?" — so re-evaluate the
    // SAME already-resolved ACL with no principal. Pure; no extra I/O.
    //
    // A sidecar read (elevated to Control) is never public regardless of what
    // the ACL says, and a payment-gated read fails the anonymous evaluation
    // (no balance), so both correctly classify as private.
    let anon_ctx = RequestContext {
        web_id: None,
        client_id: None,
        issuer: None,
        payment_balance_sats: None,
    };
    let anonymous_would_be_granted = wac::evaluate_access_ctx_with_registry(
        acl_doc.as_ref(),
        &anon_ctx,
        &resource,
        eff_mode,
        origin.as_ref(),
        &groups,
        &registry,
    );
    Ok(if anonymous_would_be_granted && resource.as_str() == path {
        ResponseAudience::Public
    } else {
        ResponseAudience::Private
    })
}

/// Debit `cost` satoshis from `did`'s Web Ledger entry and persist the
/// updated ledger document, deducting exactly once for a granted
/// payment-gated request.
///
/// Uses the same canonical store and transaction lock as `/pay/*`.
/// Any failure refuses the request (see [`charge_failure`] for the status).
async fn debit_ledger(
    storage: &dyn Storage,
    did: &str,
    cost: u64,
) -> Result<(), handlers::pay::ChargeError> {
    handlers::pay::StoragePaymentStore::new(storage)
        .charge_access(did, cost)
        .await
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Set the `Link` headers for `path`, and `Accept-Ranges` (`none` on a
/// container, `bytes` on a resource, as JSS does on every LDP response).
fn set_link_headers(rsp: &mut HttpResponse, path: &str, layout: wac::AclLayout) {
    let links = ldp::link_headers_with_layout(path, layout).join(", ");
    if let Ok(value) = header::HeaderValue::from_str(&links) {
        rsp.headers_mut()
            .insert(header::HeaderName::from_static("link"), value);
    }
    let ranges = if ldp::is_container(path) {
        "none"
    } else {
        "bytes"
    };
    rsp.headers_mut().insert(
        header::HeaderName::from_static("accept-ranges"),
        header::HeaderValue::from_static(ranges),
    );
}

fn set_wac_allow(rsp: &mut HttpResponse, header_value: &str) {
    if let Ok(v) = header::HeaderValue::from_str(header_value) {
        rsp.headers_mut()
            .insert(header::HeaderName::from_static("wac-allow"), v);
    }
}

/// Advertise the notification gateway, but only when the route that serves it
/// is mounted.
fn set_updates_via(rsp: &mut HttpResponse, state: &AppState) {
    if state.notifications.is_none() {
        return;
    }
    let base_url = state.nodeinfo.base_url.as_str();
    let ws_base = base_url
        .replacen("https://", "wss://", 1)
        .replacen("http://", "ws://", 1);
    let ws_url = format!("{}/.notifications", ws_base.trim_end_matches('/'));
    if let Ok(v) = header::HeaderValue::from_str(&ws_url) {
        rsp.headers_mut()
            .insert(header::HeaderName::from_static("updates-via"), v);
    }
}

/// Surface a [`ProvenanceReceipt`] to the caller on the write's response
/// (ADR-2004).
///
/// The LDP write has already succeeded, so the status code must not change —
/// but the client is entitled to know which provenance tier its write actually
/// reached. `X-Provenance` carries the stage (`resource-stored`,
/// `local-mark-committed`, `anchor-submitted`, `anchor-confirmed`, `skipped`)
/// plus any failure detail; `X-Provenance-Commit` carries the git SHA when one
/// exists. A failed mark is therefore visible in the response rather than only
/// in the server log.
fn set_provenance_headers(rsp: &mut HttpResponse, receipt: &ProvenanceReceipt) {
    if let Ok(v) = header::HeaderValue::from_str(&receipt.summary()) {
        rsp.headers_mut()
            .insert(header::HeaderName::from_static("x-provenance"), v);
    }
    if let Some(sha) = receipt.commit_sha() {
        if let Ok(v) = header::HeaderValue::from_str(sha) {
            rsp.headers_mut()
                .insert(header::HeaderName::from_static("x-provenance-commit"), v);
        }
    }
}

/// Apply the ADR-2002 cache policy to a response.
///
/// A response that an anonymous client would not have received is marked
/// `private, no-store` so no shared cache may store or re-serve it, and
/// `Vary: Authorization` is set so a cache keyed on the request cannot fuse
/// an authenticated response with an anonymous one. Public responses keep the
/// media-type policy (RDF gets `private, no-cache, must-revalidate`; public
/// binaries are left to ordinary caching).
///
/// Never overwrites a `Cache-Control` a handler has already set deliberately
/// (the mashlib HTML wrapper sets `no-store` of its own).
fn set_cache_policy(rsp: &mut HttpResponse, content_type: &str, audience: ResponseAudience) {
    if audience == ResponseAudience::Private {
        // Vary matters even when the body is uncacheable: an intermediary
        // that ignores `no-store` must at least not key this response for an
        // anonymous requester.
        append_vary(rsp, "Authorization");
    }
    if rsp.headers().contains_key(header::CACHE_CONTROL) {
        return;
    }
    if let Some(value) = cache_control_for_response(content_type, audience) {
        rsp.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static(value),
        );
    }
}

/// Add `field` to the response's `Vary` header, preserving any existing value.
fn append_vary(rsp: &mut HttpResponse, field: &str) {
    let existing = rsp
        .headers()
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if existing
        .split(',')
        .any(|f| f.trim().eq_ignore_ascii_case(field))
    {
        return;
    }
    let merged = if existing.trim().is_empty() {
        field.to_string()
    } else {
        format!("{existing}, {field}")
    };
    if let Ok(v) = header::HeaderValue::from_str(&merged) {
        rsp.headers_mut().insert(header::VARY, v);
    }
}

/// Validate operator-supplied path prefixes for
/// [`AppState::active_content_paths`].
///
/// Each prefix is made canonical (`canonical_pod_path`: percent-decoded once,
/// empty segments collapsed, leading `/`) and given a trailing `/`, so it
/// matches whole segments only (`/app/` never matches `/apple/`). A prefix
/// that is empty, relative, has a `.` or `..` segment, a backslash or NUL, or
/// lies under the remoteStorage container is refused, so a typo cannot
/// silently widen or miss.
///
/// # Errors
///
/// The first prefix refused, with the reason.
///
/// # Example
///
/// ```
/// let p = solid_pod_rs_server::parse_active_content_paths(&["/alice/apps".into()]).unwrap();
/// assert_eq!(p, ["/alice/apps/"]);
/// assert!(solid_pod_rs_server::parse_active_content_paths(&["apps/".into()]).is_err());
/// ```
pub fn parse_active_content_paths(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for p in raw {
        let p = p.trim();
        if !p.starts_with('/') {
            return Err(format!(
                "active content path {p:?} must be an absolute pod path starting with '/'"
            ));
        }
        let mut canon = canonical_pod_path(p).ok_or_else(|| {
            format!("active content path {p:?} is not a plain pod path (no '.', '..', '\\' or NUL)")
        })?;
        if !canon.ends_with('/') {
            canon.push('/');
        }
        if remotestorage::under_container(&canon) {
            return Err(format!(
                "active content path {p:?} is under the remoteStorage container, which is always sandboxed"
            ));
        }
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    Ok(out)
}

/// Whether `path`, the exact path a stored document was read at, is under an
/// operator-listed active-content prefix. Only a path that is already in its
/// canonical spelling can match, so the check and the read can never see
/// different resources; any other spelling stays sandboxed.
fn active_content_opted_in(state: &AppState, path: &str) -> bool {
    !state.active_content_paths.is_empty()
        && !remotestorage::under_container(path)
        && canonical_pod_path(path).as_deref() == Some(path)
        && state
            .active_content_paths
            .iter()
            .any(|prefix| path.starts_with(prefix.as_str()))
}

/// Sandbox a response that carries bytes read from pod storage.
///
/// Property: unless the operator opted out (`serve_active_content`), a stored
/// document is sandboxed unless its `Content-Type` is exactly one MIME type on
/// the passive allowlist (see [`remotestorage::is_passive_type`]; missing,
/// multi-valued, unparseable and unlisted types are sandboxed), so it is never rendered with the pod origin's
/// authority: the response carries `Content-Security-Policy: default-src
/// 'none'; sandbox`, which makes the page an opaque-origin, script-less
/// document that still renders. Called only where stored bytes are sent, so
/// pages the server generates itself (Mashlib wrapper, forge, IdP) keep their
/// own headers. The remoteStorage container is hardened separately and
/// unconditionally by [`remotestorage::harden_ldp`].
fn sandbox_stored(rsp: &mut HttpResponse, state: &AppState, path: &str) {
    if state.serve_active_content || active_content_opted_in(state, path) {
        return;
    }
    let passive = rsp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(remotestorage::is_passive_type);
    if !passive {
        rsp.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            header::HeaderValue::from_static(remotestorage::STORAGE_CSP),
        );
    }
}

/// `GET`/`HEAD` over LDP. Anything under the remoteStorage container gets the
/// storage route's protective headers (sandboxing CSP, `nosniff`, download for
/// active types) whatever the ACL says and whether or not the feature is on:
/// the documents are written by token holders, not by the pod owner.
async fn handle_get(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ActixError> {
    let path = req.uri().path().to_string();
    match handle_get_inner(req, state).await {
        Ok(rsp) => Ok(remotestorage::harden_ldp(&path, rsp)),
        // A refusal under the container is hardened too; elsewhere the error
        // goes through the normal error pipeline unchanged.
        Err(e) if remotestorage::under_container(&path) => {
            Ok(remotestorage::harden_ldp(&path, e.error_response()))
        }
        Err(e) => Err(e),
    }
}

async fn handle_get_inner(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ActixError> {
    let path = req.uri().path().to_string();

    // JSS server.js 545-570: the dedicated `/profile/card.jsonld` route
    // answers ActivityPub-flavoured Accept headers with the actor document
    // and defers to the normal resource handler otherwise. Public, like
    // the JSS route.
    #[cfg(feature = "activitypub")]
    if let (Some(ap), "/profile/card.jsonld") = (state.activitypub.as_ref(), path.as_str()) {
        let accept = req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if solid_pod_rs_activitypub::negotiate_actor_format(accept)
            == solid_pod_rs_activitypub::ActorFormat::ActivityJson
        {
            let doc = ap.actor_json(&scheme::request_origin(&req));
            return Ok(HttpResponse::Ok()
                .content_type("application/activity+json")
                .insert_header((header::VARY, "Accept"))
                .json(doc));
        }
    }

    if path.contains('*') {
        return handle_glob_get(req, state).await;
    }

    let auth_pk = extract_pubkey(&req).await?;
    let agent = agent_uri(auth_pk.as_ref());

    // P0-1: enforce WAC `acl:Read` before serving any bytes. This guards
    // both resource GETs and the RDF container listing below, and — since
    // HEAD is routed to this same handler — HEAD requests too. Without it
    // a private resource is world-readable.
    let audience = enforce_read_ctx(&state, &path, agent.as_deref(), req_origin(&req)).await?;

    let wac_allow = wac::wac_allow_header(None, agent.as_deref(), &path);

    if ldp::is_container(&path) {
        let accept = req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        // Content negotiation: when a browser requests text/html, check
        // whether the container has an index.html child resource. If so,
        // serve it directly instead of the RDF container listing. This is
        // standard HTTP content negotiation — browsers get HTML, Solid
        // clients get RDF.
        if accept_includes_html(accept) {
            let index_path = format!("{path}index.html");
            // The child has its own ACL: Read on the container does not entitle
            // the caller to it. On denial fall through to the listing.
            let index_audience =
                enforce_read_ctx(&state, &index_path, agent.as_deref(), req_origin(&req))
                    .await
                    .ok();
            if let (Some(index_audience), Ok((body, _meta))) =
                (index_audience, state.storage.get(&index_path).await)
            {
                let mut rsp = HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(inject_live_reload(&body, state.live_reload));
                sandbox_stored(&mut rsp, &state, &index_path);
                set_cache_policy(&mut rsp, "text/html", index_audience);
                set_wac_allow(&mut rsp, &wac_allow);
                set_updates_via(&mut rsp, &state);
                set_link_headers(&mut rsp, &path, state.acl_layout);
                return Ok(rsp);
            }
        }

        let children = list_visible(&state, &path).await.map_err(to_actix)?;
        let v = ldp::render_container(&path, &children);

        // Mashlib: serve HTML wrapper for browser navigation.
        let sec_fetch_dest = req
            .headers()
            .get("sec-fetch-dest")
            .and_then(|v| v.to_str().ok());
        if mashlib::should_serve(
            accept,
            sec_fetch_dest,
            "application/ld+json",
            state.mashlib.enabled,
        ) {
            let json_ld = serde_json::to_string(&v).ok();
            let html = mashlib::generate_html(&path, &state.mashlib, json_ld.as_deref());
            let mut rsp = HttpResponse::Ok()
                .content_type("text/html; charset=utf-8")
                .insert_header(("X-Frame-Options", "DENY"))
                .insert_header(("Content-Security-Policy", "frame-ancestors 'none'"))
                .insert_header(("Cache-Control", "no-store"))
                .body(inject_live_reload(html, state.live_reload));
            set_cache_policy(&mut rsp, "text/html", audience);
            set_wac_allow(&mut rsp, &wac_allow);
            set_updates_via(&mut rsp, &state);
            set_link_headers(&mut rsp, &path, state.acl_layout);
            return Ok(rsp);
        }

        let mut rsp = HttpResponse::Ok().json(v);
        rsp.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/ld+json"),
        );
        set_cache_policy(&mut rsp, "application/ld+json", audience);
        set_wac_allow(&mut rsp, &wac_allow);
        set_updates_via(&mut rsp, &state);
        set_link_headers(&mut rsp, &path, state.acl_layout);
        return Ok(rsp);
    }

    match state.storage.get(&path).await {
        Ok((body, meta)) => {
            // Mashlib: serve HTML wrapper for browser navigation to RDF resources.
            let accept = req
                .headers()
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let sec_fetch_dest = req
                .headers()
                .get("sec-fetch-dest")
                .and_then(|v| v.to_str().ok());
            if mashlib::should_serve(
                accept,
                sec_fetch_dest,
                &meta.content_type,
                state.mashlib.enabled,
            ) {
                let embed = if body.len() <= state.mashlib.data_island_max_bytes {
                    std::str::from_utf8(&body).ok().map(|s| s.to_string())
                } else {
                    None
                };
                let html = mashlib::generate_html(&path, &state.mashlib, embed.as_deref());
                let mut rsp = HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .insert_header(("X-Frame-Options", "DENY"))
                    .insert_header(("Content-Security-Policy", "frame-ancestors 'none'"))
                    .insert_header(("Cache-Control", "no-store"))
                    .body(inject_live_reload(html, state.live_reload));
                set_cache_policy(&mut rsp, "text/html", audience);
                set_wac_allow(&mut rsp, &wac_allow);
                set_updates_via(&mut rsp, &state);
                set_link_headers(&mut rsp, &path, state.acl_layout);
                return Ok(rsp);
            }

            // RDF content negotiation: when the client explicitly asks for
            // a concrete RDF serialisation that differs from how the
            // resource is stored, transcode it. KG resources persist as
            // N-Triples (see the PATCH handler), so an agent or extractor
            // can GET the same graph as Turtle, N-Triples, or JSON-LD on
            // demand (PRD-014 Seam C / C4). Non-RDF resources, unparseable
            // bodies, and wildcard/`*/*` Accepts fall through to verbatim.
            if let Some((negotiated_body, negotiated_ct)) = rdf_content_negotiate(
                &body,
                &meta.content_type,
                accept,
                &format!("{}{path}", scheme::request_origin(&req)),
            ) {
                let mut rsp = HttpResponse::Ok().body(negotiated_body);
                rsp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_str(negotiated_ct)
                        .unwrap_or_else(|_| header::HeaderValue::from_static("text/turtle")),
                );
                rsp.headers_mut()
                    .insert(header::VARY, header::HeaderValue::from_static("Accept"));
                if let Ok(etag) = header::HeaderValue::from_str(&format!("\"{}\"", meta.etag)) {
                    rsp.headers_mut().insert(header::ETAG, etag);
                }
                sandbox_stored(&mut rsp, &state, &path);
                set_cache_policy(&mut rsp, negotiated_ct, audience);
                set_wac_allow(&mut rsp, &wac_allow);
                set_updates_via(&mut rsp, &state);
                set_link_headers(&mut rsp, &path, state.acl_layout);
                return Ok(rsp);
            }

            let response_body = if meta.content_type.starts_with("text/html") {
                inject_live_reload(&body, state.live_reload)
            } else {
                body.to_vec()
            };
            let mut rsp = HttpResponse::Ok().body(response_body);
            rsp.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_str(&meta.content_type).unwrap_or_else(|_| {
                    header::HeaderValue::from_static("application/octet-stream")
                }),
            );
            if let Ok(etag) = header::HeaderValue::from_str(&format!("\"{}\"", meta.etag)) {
                rsp.headers_mut().insert(header::ETAG, etag);
            }
            sandbox_stored(&mut rsp, &state, &path);
            set_cache_policy(&mut rsp, &meta.content_type, audience);
            set_wac_allow(&mut rsp, &wac_allow);
            set_updates_via(&mut rsp, &state);
            set_link_headers(&mut rsp, &path, state.acl_layout);
            Ok(rsp)
        }
        Err(PodError::NotFound(_)) => Ok(HttpResponse::NotFound().finish()),
        Err(e) => Err(to_actix(e)),
    }
}

fn has_basic_container_link(req: &HttpRequest) -> bool {
    req.headers()
        .get_all(header::LINK)
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.contains("http://www.w3.org/ns/ldp#BasicContainer") && v.contains("rel=\"type\"")
        })
}

/// Validate a Turtle / N3 request body (parity row 35).
///
/// `text/turtle` bodies must parse (400 on a syntax error). `text/n3` is
/// accepted only with conneg on (415 otherwise, JSS `canAcceptInput`), and
/// N3 formulas, variables and rules are refused with 415. The base IRI is
/// the request URL of the resource being written. Other content types pass
/// through untouched. The parsed graph is discarded: the stored bytes are
/// the client's own representation.
fn validate_rdf_body(
    req: &HttpRequest,
    state: &AppState,
    resource_path: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), ActixError> {
    use solid_pod_rs::rdf_input::{parse_rdf_body, RdfInputSyntax};
    let Some(syntax) = RdfInputSyntax::from_content_type(content_type) else {
        return Ok(());
    };
    if syntax == RdfInputSyntax::N3 && !state.conneg_enabled {
        return Err(actix_web::error::ErrorUnsupportedMediaType(
            "text/n3 request bodies require content negotiation (conneg) to be enabled",
        ));
    }
    let base = format!("{}{}", scheme::request_origin(req), resource_path);
    match parse_rdf_body(syntax, body, &base) {
        Ok(_) => Ok(()),
        Err(solid_pod_rs::PodError::PayloadTooLarge(m)) => {
            Err(actix_web::error::ErrorPayloadTooLarge(m))
        }
        Err(e) => Err(to_actix(e)),
    }
}

async fn handle_put(
    req: HttpRequest,
    body: web::Bytes,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ActixError> {
    let path = req.uri().path().to_string();

    if ldp::is_container(&path) {
        if has_basic_container_link(&req) {
            let auth_pk = extract_pubkey_with_body(&req, Some(&body)).await?;
            let agent = agent_uri(auth_pk.as_ref());
            enforce_write_ctx(
                &state,
                &path,
                AccessMode::Write,
                agent.as_deref(),
                req_origin(&req),
            )
            .await?;
            let _write_guard = lock_resource(&*state.storage, &path).await?;
            let meta = state
                .storage
                .create_container(&path)
                .await
                .map_err(to_actix)?;
            let mut rsp = HttpResponse::Created().finish();
            if let Ok(etag) = header::HeaderValue::from_str(&format!("\"{}\"", meta.etag)) {
                rsp.headers_mut().insert(header::ETAG, etag);
            }
            set_link_headers(&mut rsp, &path, state.acl_layout);
            return Ok(rsp);
        }
        return Ok(HttpResponse::MethodNotAllowed().body("cannot PUT to a container"));
    }

    let auth_pk = extract_pubkey_with_body(&req, Some(&body)).await?;
    let agent = agent_uri(auth_pk.as_ref());
    enforce_write_ctx(
        &state,
        &path,
        AccessMode::Write,
        agent.as_deref(),
        req_origin(&req),
    )
    .await?;

    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream");

    // P0-2 lockout guard: when writing an `.acl`/`.meta` sidecar, refuse a
    // proposed ACL that would strip the caller's own Control — the same
    // footgun the MCP `write_acl` path blocks (mcp/tools.rs:511). Without
    // this a Control holder could lock themselves (and everyone) out.
    if protected_resource_for_acl(&path).is_some() {
        if let Err(refusal) =
            check_proposed_acl(&state, &req, &path, &body, ct, agent.as_deref()).await
        {
            return Ok(refusal.response());
        }
    }

    validate_rdf_body(&req, &state, &path, ct, &body)?;

    let _write_guard = lock_resource(&*state.storage, &path).await?;
    check_write_preconditions(&req, &state, &path).await?;
    let quota = reserve_quota_for_size(&state, &path, body.len() as u64).await?;
    let write = state
        .storage
        .put(&path, Bytes::from(body.to_vec()), ct)
        .await;
    finish_quota_reservation(&state, quota, write.is_ok()).await;
    let meta = write.map_err(to_actix)?;
    // git-mark (Phase 2): commit + PROV-O sidecar on git-backed pods. Runs
    // AFTER the write succeeded; additive + best-effort (errors swallowed),
    // git-backed-only, never changes the response.
    let provenance = git_mark_write(&state, &path, agent.as_deref(), "PUT").await;
    let mut rsp = HttpResponse::Created().finish();
    if let Ok(etag) = header::HeaderValue::from_str(&format!("\"{}\"", meta.etag)) {
        rsp.headers_mut().insert(header::ETAG, etag);
    }
    set_provenance_headers(&mut rsp, &provenance);
    set_link_headers(&mut rsp, &path, state.acl_layout);
    Ok(rsp)
}

/// P1-k: probe storage for `target` and, if it already exists, append
/// `-1`, `-2`, … before the file extension (or at the end when there is no
/// extension) until a free name is found — mirroring JSS
/// `generateUniqueFilename` so an LDP POST never overwrites a sibling. The
/// probe is bounded; on the practically-unreachable ceiling it falls back
/// to a content-hash suffix so the write still lands on a fresh name.
async fn mint_unique_target(storage: &dyn Storage, target: &str) -> String {
    if !storage.exists(target).await.unwrap_or(false) {
        return target.to_string();
    }
    // A container key keeps its trailing slash after the suffix.
    let (name, slash) = match target.strip_suffix('/') {
        Some(name) => (name, "/"),
        None => (target, ""),
    };
    // Split stem/ext at the last '.' that falls after the last '/', so a
    // leading-dot filename (e.g. `/c/.keep`) is treated as extension-less.
    let seg_start = name.rfind('/').map(|s| s + 1).unwrap_or(0);
    let (stem, ext) = match name.rfind('.') {
        Some(dot) if dot > seg_start => (&name[..dot], &name[dot..]),
        _ => (name, ""),
    };
    for n in 1..10_000u32 {
        let candidate = format!("{stem}-{n}{ext}{slash}");
        if !storage.exists(&candidate).await.unwrap_or(false) {
            return candidate;
        }
    }
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    target.hash(&mut h);
    format!("{stem}-{:x}{ext}{slash}", h.finish())
}

async fn handle_post(
    req: HttpRequest,
    body: web::Bytes,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ActixError> {
    let path = req.uri().path().to_string();
    // POST route only matches container paths (trailing slash) via the
    // `POST /{tail:.*}/` registration.
    let auth_pk = extract_pubkey_with_body(&req, Some(&body)).await?;
    let agent = agent_uri(auth_pk.as_ref());
    enforce_write_ctx(
        &state,
        &path,
        AccessMode::Append,
        agent.as_deref(),
        req_origin(&req),
    )
    .await?;

    let slug = req
        .headers()
        .get(header::HeaderName::from_static("slug"))
        .and_then(|v| v.to_str().ok());
    let mut target = match ldp::resolve_slug(&path, slug) {
        Ok(p) => p,
        Err(e) => return Err(to_actix(e)),
    };
    // A Slug may not mint a name the dotfile guard refuses for every other
    // method (`.git`, `.env`, `x.meta.json`): nothing could read or remove it
    // afterwards. JSS accepts such slugs; this is a deliberate difference.
    if !state.dotfiles.is_allowed(Path::new(&target)) {
        return Ok(HttpResponse::BadRequest()
            .body("refused: the Slug names a path the dotfile policy does not allow"));
    }
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream");

    // P0-4: POST authorised only `Append` on the container. If the client's
    // Slug resolves to an `.acl`/`.meta` sidecar, that sidecar governs
    // ANOTHER resource's permissions — minting it from Append-only rights is
    // privilege escalation (an attacker self-grants Control on a sibling).
    // Elevate exactly as the PUT path does: require `acl:Control` on the
    // protected resource AND run the lockout guard on the proposed body.
    // (This gap is shared with JSS, which keys its Control guard on the
    // container path, not the resolved `.acl` — candidate upstream PR.)
    let _write_guard = if protected_resource_for_acl(&target).is_some() {
        enforce_write_ctx(
            &state,
            &target,
            AccessMode::Write,
            agent.as_deref(),
            req_origin(&req),
        )
        .await?;
        if let Err(refusal) =
            check_proposed_acl(&state, &req, &target, &body, ct, agent.as_deref()).await
        {
            return Ok(refusal.response());
        }
        lock_resource(&*state.storage, &target).await?
    } else {
        // P1-k: LDP POST must CREATE a new resource, never overwrite one.
        // `resolve_slug` joins the Slug verbatim, so a repeated `Slug: note`
        // would clobber the first note (silent data loss). Mint a unique
        // target by probing existence and appending `-1`, `-2`, … exactly as
        // JSS `generateUniqueFilename` does, and hold its lock to the write
        // so a concurrent POST cannot mint the same name.
        let (minted, guard) = mint_and_lock_target(&*state.storage, &target)
            .await
            .map_err(ActixError::from)?;
        target = minted;
        guard
    };

    validate_rdf_body(&req, &state, &target, ct, &body)?;

    let quota = reserve_quota_for_size(&state, &target, body.len() as u64).await?;
    let write = state
        .storage
        .put(&target, Bytes::from(body.to_vec()), ct)
        .await;
    finish_quota_reservation(&state, quota, write.is_ok()).await;
    let meta = write.map_err(to_actix)?;
    // git-mark (Phase 2): commit + PROV-O sidecar for the newly-created child.
    // Additive + best-effort, git-backed-only.
    let provenance = git_mark_write(&state, &target, agent.as_deref(), "POST").await;
    let mut rsp = HttpResponse::Created().finish();
    if let Ok(loc) = header::HeaderValue::from_str(&target) {
        rsp.headers_mut().insert(header::LOCATION, loc);
    }
    if let Ok(etag) = header::HeaderValue::from_str(&format!("\"{}\"", meta.etag)) {
        rsp.headers_mut().insert(header::ETAG, etag);
    }
    set_provenance_headers(&mut rsp, &provenance);
    set_link_headers(&mut rsp, &target, state.acl_layout);
    Ok(rsp)
}

/// Refusal for an RDF PATCH whose resulting ACL carries `acl:condition`.
const CONDITIONAL_ACL_PATCH_REFUSED: &str =
    "refused: the patched ACL carries acl:condition, which an RDF PATCH cannot \
     preserve (the N-Triples write-back turns an inline condition into a blank \
     node the WAC reader does not resolve); PUT the whole ACL document instead";

/// True when `graph` holds an `acl:condition` statement. Such an ACL is
/// refused on RDF PATCH rather than written back in a form whose conditions
/// would no longer parse.
fn graph_has_acl_condition(graph: &ldp::Graph) -> bool {
    const CONDITION: &str = "http://www.w3.org/ns/auth/acl#condition";
    graph
        .triples()
        .any(|t| matches!(&t.predicate, ldp::Term::Iri(p) if p == CONDITION))
}

/// Content type an RDF PATCH result is stored under. The `.acl` lockout
/// guard evaluates the patched bytes under this same type, because that is
/// how the WAC resolver reads them back; guarding them as N-Triples, which
/// the resolver does not accept by type, refused every ACL PATCH.
const PATCHED_RDF_CONTENT_TYPE: &str = "text/turtle";

async fn handle_patch(
    req: HttpRequest,
    body: web::Bytes,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ActixError> {
    let path = req.uri().path().to_string();
    if ldp::is_container(&path) {
        return Ok(HttpResponse::MethodNotAllowed().body("cannot PATCH a container"));
    }
    let auth_pk = extract_pubkey_with_body(&req, Some(&body)).await?;
    let agent = agent_uri(auth_pk.as_ref());
    // Parse before authorising, without answering yet: whether the patch
    // inspects the resource decides whether it also needs Read, and that
    // check has to precede the Write check, which may debit a
    // `PaymentCondition`. Parse failures are answered after authorisation,
    // so an unauthorised caller still gets 401/403 first.
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let dialect = ldp::patch_dialect_from_mime(&ct);
    let body_str = std::str::from_utf8(&body).map(str::to_string);
    // Relative IRIs in the patch and in a Turtle-stored body resolve against
    // the resource URL, as a client expects (JSS `buildResourceUrl`).
    let base_iri = format!("{}{path}", scheme::request_origin(&req));
    let n3_parsed = match (dialect, &body_str) {
        (Some(ldp::PatchDialect::N3), Ok(text)) => Some(ldp::N3Patch::parse(text, Some(&base_iri))),
        _ => None,
    };
    // A patch whose outcome depends on what the resource holds inspects it,
    // so it needs Read as well as Write (Solid Protocol §5.3.1): an N3 Patch
    // with deletes or a `where` clause (204 vs 409), any JSON Patch
    // (`test`, `remove`, `replace`, `move` and `copy` all fail on absent
    // content), and any SPARQL Update with a `WHERE` clause or a `DELETE DATA`
    // that names triples (its 409 says whether they exist). `INSERT DATA` and
    // an empty `DELETE DATA` do not inspect the resource.
    // Checked without charging, so a paid Read refuses rather than billing
    // the PATCH twice.
    let inspects = match dialect {
        Some(ldp::PatchDialect::N3) => {
            matches!(&n3_parsed, Some(Ok(p)) if !p.is_insert_only())
        }
        Some(ldp::PatchDialect::JsonPatch) => body_str.is_ok(),
        // A SPARQL Update with a `WHERE` clause is evaluated against the
        // resource (and may copy bound values into new triples), and one that
        // deletes named triples answers 409 when one is absent, so it reads
        // the resource: Read as well as Write.
        Some(ldp::PatchDialect::SparqlUpdate) => {
            matches!(&body_str, Ok(text) if ldp::sparql_update_inspects(text))
        }
        _ => false,
    };
    if inspects {
        enforce_read_inner(&state, &path, agent.as_deref(), req_origin(&req), false).await?;
    }
    // A PATCH that provably inserts and deletes nothing (an N3 Patch with no
    // `solid:deletes` and no `solid:where`; a SPARQL Update made only of
    // `INSERT DATA`) is authorised as `acl:Append`, as the Solid Protocol and
    // JSS do. Everything else (any delete, any `where`, JSON Patch, a body
    // that does not parse or is not UTF-8) still needs full `acl:Write`, so
    // an Append-only agent cannot overwrite or remove content through PATCH.
    // A sidecar (`.acl`, `.meta`) or server-state path is elevated to Control
    // inside `enforce_write_ctx` whatever mode is asked for here.
    let insert_only = match (dialect, &n3_parsed, &body_str) {
        (Some(ldp::PatchDialect::N3), Some(Ok(p)), _) => p.is_insert_only(),
        (Some(ldp::PatchDialect::SparqlUpdate), _, Ok(text)) => {
            ldp::sparql_update_is_insert_only(text)
        }
        _ => false,
    };
    enforce_write_ctx(
        &state,
        &path,
        if insert_only {
            AccessMode::Append
        } else {
            AccessMode::Write
        },
        agent.as_deref(),
        req_origin(&req),
    )
    .await?;
    // Append without Write: the caller may only add. Probed without charging;
    // a sidecar or server-state path is elevated to Control by the same
    // function, so those never take the append-only route.
    let append_only = insert_only
        && enforce_write_inner(
            &state,
            &path,
            AccessMode::Write,
            agent.as_deref(),
            req_origin(&req),
            false,
        )
        .await
        .is_err();

    let Some(dialect) = dialect else {
        return Ok(HttpResponse::UnsupportedMediaType()
            .body(format!("unsupported patch dialect for content-type {ct:?}")));
    };
    let Ok(body_str) = body_str else {
        return Ok(HttpResponse::BadRequest().body("patch body is not valid UTF-8"));
    };
    // An Append-only caller must not be able to choose the IRI space its
    // insert lands in. `base_iri` comes from the request's `Host` unless a
    // public origin is configured, so without one the patch is read with no
    // base and a relative IRI is refused. Done before the existence check so
    // the answer does not depend on what the resource holds.
    let n3_parsed = match (&n3_parsed, append_only, state.public_origin()) {
        (Some(_), true, None) => Some(ldp::N3Patch::parse(&body_str, None)),
        _ => n3_parsed,
    };
    let n3_patch = match n3_parsed {
        Some(parsed) => Some(parsed.map_err(patch_parse_err)?),
        None => None,
    };
    let acl_origin = protected_resource_for_acl(&path)
        .is_some()
        .then(|| scheme::request_origin(&req));

    // Serialise the read-modify-write; check `If-Match` / `If-None-Match`
    // against the ETag that this PATCH will actually replace.
    let _write_guard = lock_resource(&*state.storage, &path).await?;
    check_write_preconditions(&req, &state, &path).await?;

    // Existing resource?
    let existing = state.storage.get(&path).await;
    match existing {
        Ok((current_body, meta)) if append_only => {
            let inserted = match (&n3_patch, dialect) {
                (Some(p), _) => p.apply(ldp::Graph::new()),
                (None, ldp::PatchDialect::SparqlUpdate) => {
                    ldp::apply_sparql_patch(ldp::Graph::new(), &body_str)
                }
                _ => Err(PodError::Unsupported(
                    "unexpected dialect for an append-only patch".into(),
                )),
            }
            .map_err(patch_parse_err)?
            .graph;
            let Some(bytes) = append_to_stored(&current_body, &meta.content_type, &inserted)?
            else {
                return Ok(HttpResponse::NoContent().finish());
            };
            let quota = reserve_quota_for_size(&state, &path, bytes.len() as u64).await?;
            let write = state
                .storage
                .put(&path, Bytes::from(bytes), &meta.content_type)
                .await;
            finish_quota_reservation(&state, quota, write.is_ok()).await;
            let _ = write.map_err(to_actix)?;
            let provenance = git_mark_write(&state, &path, agent.as_deref(), "PATCH").await;
            let mut rsp = HttpResponse::NoContent().finish();
            set_provenance_headers(&mut rsp, &provenance);
            Ok(rsp)
        }
        Ok((current_body, meta)) => {
            // Seed the working graph from the EXISTING resource body so the
            // mutation lands on top of the triples already stored, rather
            // than on an empty graph (which silently discarded everything
            // on every incremental write — the data-loss bug fixed here;
            // PRD-014 Seam C / DDD-012 A2 non-destructive-write invariant).
            // The body is read as Turtle against the resource URL (see
            // `seed_graph_from_patch_target`); a body that is not readable
            // RDF is refused, not overwritten — fail closed rather than
            // destroy.
            let out = match dialect {
                ldp::PatchDialect::N3 => {
                    let seed = seed_graph_from_patch_target(&current_body, &base_iri)?;
                    n3_patch
                        .as_ref()
                        .expect("parsed above for the N3 dialect")
                        .apply(seed)
                        .map_err(patch_parse_err)
                }
                ldp::PatchDialect::SparqlUpdate => {
                    let seed = seed_graph_from_patch_target(&current_body, &base_iri)?;
                    ldp::apply_sparql_patch(seed, &body_str).map_err(patch_parse_err)
                }
                ldp::PatchDialect::JsonPatch => {
                    let mut json: serde_json::Value = match serde_json::from_slice(&current_body) {
                        Ok(v) => v,
                        Err(_) => serde_json::json!({}),
                    };
                    let patch: serde_json::Value = match serde_json::from_str(&body_str) {
                        Ok(v) => v,
                        Err(e) => return Err(to_actix(PodError::BadRequest(e.to_string()))),
                    };
                    ldp::apply_json_patch(&mut json, &patch).map_err(to_actix)?;
                    let bytes = serde_json::to_vec(&json)
                        .map_err(PodError::from)
                        .map_err(to_actix)?;
                    if let Err(refusal) = check_proposed_acl(
                        &state,
                        &req,
                        &path,
                        &bytes,
                        &meta.content_type,
                        agent.as_deref(),
                    )
                    .await
                    {
                        return Ok(refusal.derived_response(
                            "refused: the patched ACL would not grant Control to the caller",
                        ));
                    }
                    let quota = reserve_quota_for_size(&state, &path, bytes.len() as u64).await?;
                    let write = state
                        .storage
                        .put(&path, Bytes::from(bytes), &meta.content_type)
                        .await;
                    finish_quota_reservation(&state, quota, write.is_ok()).await;
                    let _ = write.map_err(to_actix)?;
                    let provenance = git_mark_write(&state, &path, agent.as_deref(), "PATCH").await;
                    let mut rsp = HttpResponse::NoContent().finish();
                    set_provenance_headers(&mut rsp, &provenance);
                    return Ok(rsp);
                }
            };
            let mut outcome = out?;
            if let Some(origin) = &acl_origin {
                outcome.graph = acl_targets_as_paths(outcome.graph, origin);
            }
            // Round-trip the updated graph back to Turtle so the next
            // GET reflects the mutation.
            if acl_origin.is_some() && graph_has_acl_condition(&outcome.graph) {
                return Ok(HttpResponse::Conflict().body(CONDITIONAL_ACL_PATCH_REFUSED));
            }
            let serialised = graph_to_turtle(&outcome.graph);
            // F7: PATCHing an `.acl`/`.meta` sidecar already required Control
            // (enforced above), but — unlike PUT — the POST-patch result was
            // never checked against the lockout guard, so a Control holder
            // could strip every principal's Control in one patch. Apply the
            // same guard PUT uses, on the serialised post-patch ACL.
            if protected_resource_for_acl(&path).is_some() {
                if let Err(refusal) = check_proposed_acl(
                    &state,
                    &req,
                    &path,
                    serialised.as_bytes(),
                    PATCHED_RDF_CONTENT_TYPE,
                    agent.as_deref(),
                )
                .await
                {
                    return Ok(refusal.derived_response(
                        "refused: the patched ACL would not grant Control to the caller \
                         (use an absolute WebID, foaf:Agent, or acl:AuthenticatedAgent)",
                    ));
                }
            }
            let quota = reserve_quota_for_size(&state, &path, serialised.len() as u64).await?;
            let write = state
                .storage
                .put(
                    &path,
                    Bytes::from(serialised.into_bytes()),
                    PATCHED_RDF_CONTENT_TYPE,
                )
                .await;
            finish_quota_reservation(&state, quota, write.is_ok()).await;
            let _ = write.map_err(to_actix)?;
            let provenance = git_mark_write(&state, &path, agent.as_deref(), "PATCH").await;
            let mut rsp = HttpResponse::NoContent().finish();
            set_provenance_headers(&mut rsp, &provenance);
            Ok(rsp)
        }
        Err(PodError::NotFound(_)) => {
            // PATCH against an absent resource — create it.
            let graph = match &n3_patch {
                Some(p) => p.apply(ldp::Graph::new()).map_err(patch_parse_err)?.graph,
                None => {
                    let create =
                        ldp::apply_patch_to_absent(dialect, &body_str).map_err(patch_parse_err)?;
                    let PatchCreateOutcome::Created { graph, .. } = create else {
                        return Err(to_actix(PodError::Unsupported(
                            "unexpected patch outcome on absent resource".into(),
                        )));
                    };
                    graph
                }
            };
            let graph = match &acl_origin {
                Some(origin) => acl_targets_as_paths(graph, origin),
                None => graph,
            };
            if acl_origin.is_some() && graph_has_acl_condition(&graph) {
                return Ok(HttpResponse::Conflict().body(CONDITIONAL_ACL_PATCH_REFUSED));
            }
            let serialised = graph_to_turtle(&graph);
            // F7: same lockout guard on the create-via-PATCH `.acl` path.
            if protected_resource_for_acl(&path).is_some() {
                if let Err(refusal) = check_proposed_acl(
                    &state,
                    &req,
                    &path,
                    serialised.as_bytes(),
                    PATCHED_RDF_CONTENT_TYPE,
                    agent.as_deref(),
                )
                .await
                {
                    return Ok(refusal.derived_response(
                        "refused: the patched ACL would not grant Control to the caller \
                         (use an absolute WebID, foaf:Agent, or acl:AuthenticatedAgent)",
                    ));
                }
            }
            let quota = reserve_quota_for_size(&state, &path, serialised.len() as u64).await?;
            let write = state
                .storage
                .put(
                    &path,
                    Bytes::from(serialised.into_bytes()),
                    PATCHED_RDF_CONTENT_TYPE,
                )
                .await;
            finish_quota_reservation(&state, quota, write.is_ok()).await;
            let _ = write.map_err(to_actix)?;
            let provenance = git_mark_write(&state, &path, agent.as_deref(), "PATCH").await;
            let mut rsp = HttpResponse::Created().finish();
            set_provenance_headers(&mut rsp, &provenance);
            Ok(rsp)
        }
        Err(e) => Err(to_actix(e)),
    }
}

/// Map a PATCH body parse error to 400 Bad Request. Distinguishes
/// "client sent garbage in a supported dialect" (400) from "client
/// chose an unsupported dialect" (415 — handled by the dispatcher).
fn patch_parse_err(e: PodError) -> ActixError {
    match e {
        PodError::Unsupported(msg) | PodError::BadRequest(msg) => {
            actix_web::error::ErrorBadRequest(msg)
        }
        other => to_actix(other),
    }
}

/// Serialise a graph to N-Triples so the next GET reflects PATCH
/// mutations verbatim. Delegates to the library's canonical serialiser
/// — the handler does not add its own formatting.
fn graph_to_turtle(g: &ldp::Graph) -> String {
    g.to_ntriples()
}

/// Parse an `Accept` header and return the highest-q *explicit* RDF
/// format named by the client. Unlike `ldp::negotiate_format`, wildcard
/// media ranges (`*/*`, `text/*`, `application/*`) are NOT mapped to a
/// default: a request that names no concrete RDF type yields `None`, so
/// the GET handler serves the stored representation verbatim instead of
/// surprising a browser (which sends `*/*`) with a transcode.
fn best_explicit_rdf_format(accept: &str) -> Option<ldp::RdfFormat> {
    let mut best: Option<(f32, ldp::RdfFormat)> = None;
    for entry in accept.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let mut parts = entry.split(';').map(|s| s.trim());
        let mime = match parts.next() {
            Some(m) => m,
            None => continue,
        };
        let mut q: f32 = 1.0;
        for token in parts {
            if let Some(v) = token.strip_prefix("q=") {
                if let Ok(parsed) = v.parse::<f32>() {
                    q = parsed;
                }
            }
        }
        // `from_mime` rejects wildcards, so only concrete RDF media types
        // ever enter the running.
        if let Some(format) = ldp::RdfFormat::from_mime(mime) {
            match best {
                None => best = Some((q, format)),
                Some((bq, _)) if q > bq => best = Some((q, format)),
                _ => {}
            }
        }
    }
    best.map(|(_, f)| f)
}

/// RDF content negotiation for GET. When a client explicitly asks (via
/// `Accept`) for a concrete RDF serialisation different from how the
/// resource is stored, transcode the body and return the negotiated
/// `(bytes, content-type)`. KG resources persist as N-Triples (see the
/// PATCH handler), so an agent or extractor can GET the same graph as
/// Turtle, N-Triples, or JSON-LD on demand (PRD-014 Seam C / C4).
///
/// Returns `None` — meaning "serve the stored body verbatim" — when:
///   * the `Accept` header is empty,
///   * the stored content-type is not an RDF media type,
///   * the client named no concrete RDF type (only wildcards),
///   * the requested format equals the stored format (no transcode),
///   * the stored body does not parse (as Turtle or N-Triples, or as JSON-LD for a
///     stored `application/ld+json` resource, whose `@graph` is read in full
///     and whose remote contexts are never fetched; GET fails soft to
///     verbatim — it never destroys or misrepresents), or
///   * the requested target has no serialiser (RDF/XML).
fn rdf_content_negotiate(
    body: &[u8],
    stored_ct: &str,
    accept: &str,
    base_iri: &str,
) -> Option<(Vec<u8>, &'static str)> {
    if accept.trim().is_empty() {
        return None;
    }
    let stored_format = ldp::RdfFormat::from_mime(stored_ct)?;
    let target = best_explicit_rdf_format(accept)?;
    if target == stored_format {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    let graph = match stored_format {
        ldp::RdfFormat::JsonLd => solid_pod_rs::rdf_input::parse_jsonld(body, base_iri).ok()?,
        // Turtle is a superset of N-Triples. Reading it against the URL the
        // resource is being read from resolves any relative IRI a PATCH or a
        // Turtle PUT left in the stored body, so a transcode never emits a
        // relative IRI into N-Triples. The lenient N-Triples reader is the
        // fallback for bodies the Turtle reader refuses.
        _ => solid_pod_rs::rdf_input::parse_turtle(body, base_iri)
            .ok()
            .or_else(|| ldp::Graph::parse_ntriples(text).ok())?,
    };
    match target {
        // N-Triples is a syntactic subset of Turtle; the canonical
        // serialiser emits N-Triples, which is valid Turtle.
        ldp::RdfFormat::Turtle => Some((
            graph.to_ntriples().into_bytes(),
            ldp::RdfFormat::Turtle.mime(),
        )),
        ldp::RdfFormat::NTriples => Some((
            graph.to_ntriples().into_bytes(),
            ldp::RdfFormat::NTriples.mime(),
        )),
        ldp::RdfFormat::JsonLd => {
            let json = serde_json::to_vec(&graph.to_jsonld()).ok()?;
            Some((json, ldp::RdfFormat::JsonLd.mime()))
        }
        // The hand-rolled graph has no RDF/XML serialiser; decline.
        ldp::RdfFormat::RdfXml => None,
    }
}

/// The one refusal an Append-only PATCH gives for a stored body it cannot
/// extend. Generic on purpose: an agent without Read must not learn whether
/// the body is RDF, UTF-8 or neither.
const APPEND_UNSUPPORTED: &str = "existing resource cannot be appended to";

/// Base IRI for the two parses `append_to_stored` compares. A constant, never
/// derived from the request, used identically for both so relative IRIs in
/// the stored body resolve the same way in each.
const APPEND_CHECK_BASE: &str = "http://append-check.invalid/r/x";

/// Replace every blank node with one placeholder, so graphs can be compared
/// without depending on blank-node identity (the parser invents labels for
/// anonymous nodes).
fn blank_agnostic(g: &ldp::Graph) -> std::collections::BTreeMap<ldp::Triple, usize> {
    let norm = |t: &ldp::Term| match t {
        ldp::Term::BlankNode(_) => ldp::Term::BlankNode("_".into()),
        other => other.clone(),
    };
    let mut m = std::collections::BTreeMap::new();
    for t in g.triples() {
        let n = ldp::Triple::new(norm(&t.subject), t.predicate.clone(), norm(&t.object));
        *m.entry(n).or_insert(0) += 1;
    }
    m
}

/// A blank-node label prefix that occurs nowhere in `text`: time and a process
/// counter make a clash practically impossible, and the one scan checks it.
fn fresh_blank_prefix(text: &str) -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    loop {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let prefix = format!("ap{n}x{nonce:x}_");
        if !text.contains(&format!("_:{prefix}")) {
            return prefix;
        }
    }
}

/// Extend a stored Turtle or N-Triples body with `inserted`, for a caller
/// holding `acl:Append` only. Every stored byte is kept and the content type
/// is the caller's to leave alone: the triples go on the end as N-Triples
/// with absolute IRIs (valid Turtle), after a newline if the body does not
/// end in one. Blank nodes are renamed to labels that occur nowhere in the
/// stored text, so they cannot merge with stored ones. `Ok(None)` means there
/// is nothing to add.
///
/// The property "stored graph plus exactly the inserted triples" is checked,
/// not assumed. The stored body must parse as Turtle (N-Triples is a subset)
/// under a fixed base, which also refuses a body truncated inside a long
/// string where appended text would be absorbed; the combined bytes are then
/// parsed again and compared with the stored graph plus the inserted triples
/// (ground triples as a set, triples with blank nodes as a multiset with
/// blank nodes folded together, and equal totals). Both parses are bounded by
/// `rdf_input::MAX_RDF_INPUT_BYTES` (4 MiB) and `MAX_RDF_TRIPLES`, so a
/// resource past that size can no longer be appended to.
///
/// Anything that is not a UTF-8, well-formed Turtle or N-Triples body, and
/// any combined result that fails the check, is refused with
/// [`APPEND_UNSUPPORTED`] (409, as the Write path does for an unreadable
/// body); nothing is written.
fn append_to_stored(
    current_body: &[u8],
    stored_content_type: &str,
    inserted: &ldp::Graph,
) -> Result<Option<Vec<u8>>, ActixError> {
    let refuse = || actix_web::error::ErrorConflict(APPEND_UNSUPPORTED);
    if !matches!(
        ldp::RdfFormat::from_mime(stored_content_type),
        Some(ldp::RdfFormat::Turtle | ldp::RdfFormat::NTriples)
    ) {
        return Err(refuse());
    }
    let text = std::str::from_utf8(current_body).map_err(|_| refuse())?;
    let stored = if text.trim().is_empty() {
        ldp::Graph::new()
    } else {
        solid_pod_rs::rdf_input::parse_turtle(current_body, APPEND_CHECK_BASE)
            .map_err(|_| refuse())?
    };
    if inserted.is_empty() {
        return Ok(None);
    }
    let prefix = fresh_blank_prefix(text);
    let mut labels: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut rename = |t: &ldp::Term| match t {
        ldp::Term::BlankNode(b) => {
            let next = labels.len();
            let fresh = labels
                .entry(b.clone())
                .or_insert_with(|| format!("{prefix}{next}"));
            ldp::Term::BlankNode(fresh.clone())
        }
        other => other.clone(),
    };
    let mut fresh = ldp::Graph::new();
    for t in inserted.triples() {
        fresh.insert(ldp::Triple::new(
            rename(&t.subject),
            t.predicate.clone(),
            rename(&t.object),
        ));
    }
    let appended = fresh.to_ntriples_checked().map_err(|_| refuse())?;
    let mut out = current_body.to_vec();
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    out.extend_from_slice(appended.as_bytes());

    let combined =
        solid_pod_rs::rdf_input::parse_turtle(&out, APPEND_CHECK_BASE).map_err(|_| refuse())?;
    let mut expected = blank_agnostic(&stored);
    for (t, n) in blank_agnostic(&fresh) {
        *expected.entry(t).or_insert(0) += n;
    }
    let is_ground = |t: &ldp::Triple| {
        !matches!(t.subject, ldp::Term::BlankNode(_))
            && !matches!(t.object, ldp::Term::BlankNode(_))
    };
    let mut expected_ground: std::collections::BTreeSet<&ldp::Triple> =
        stored.triples().filter(|t| is_ground(t)).collect();
    expected_ground.extend(fresh.triples().filter(|t| is_ground(t)));
    let got_ground: std::collections::BTreeSet<&ldp::Triple> =
        combined.triples().filter(|t| is_ground(t)).collect();
    let blank_count = |g: &ldp::Graph| g.triples().filter(|t| !is_ground(t)).count();
    let expected_len = expected_ground.len() + blank_count(&stored) + blank_count(&fresh);
    // Ground triples compare as a set (a re-sent triple is not a new one);
    // blank-node triples are all distinct, so the folded multiset must match
    // exactly. Folding merges only blank-node triples, so a multiset equal
    // on the folded form and equal in total size has the same literals and IRIs.
    let got_blank: std::collections::BTreeMap<_, _> = blank_agnostic(&combined)
        .into_iter()
        .filter(|(t, _)| is_blank_placeholder(t))
        .collect();
    let want_blank: std::collections::BTreeMap<_, _> = expected
        .into_iter()
        .filter(|(t, _)| is_blank_placeholder(t))
        .collect();
    if got_ground != expected_ground || got_blank != want_blank || combined.len() != expected_len {
        return Err(refuse());
    }
    Ok(Some(out))
}

/// True for a triple that `blank_agnostic` folded a blank node into.
fn is_blank_placeholder(t: &ldp::Triple) -> bool {
    matches!(&t.subject, ldp::Term::BlankNode(_)) || matches!(&t.object, ldp::Term::BlankNode(_))
}

/// Seed the PATCH working graph from the existing resource body so an
/// N3/SPARQL-Update mutation is applied on top of the triples already
/// stored. The body is read as Turtle with `base_iri` (the resource URL)
/// as its base, the IRI space the patch itself is resolved in; RDF this
/// server persists is N-Triples, a subset of Turtle. An empty body yields an
/// empty graph. A body that is neither empty nor readable RDF is REFUSED
/// (409) rather than silently overwritten:
/// destroying a resource the patch engine cannot read back would violate
/// the non-destructive-write invariant (PRD-014 Seam C, DDD-012 A2).
fn seed_graph_from_patch_target(
    current_body: &[u8],
    base_iri: &str,
) -> Result<ldp::Graph, ActixError> {
    let text = std::str::from_utf8(current_body).map_err(|_| {
        actix_web::error::ErrorConflict(
            "existing resource is not UTF-8 RDF; refusing destructive RDF PATCH",
        )
    })?;
    if text.trim().is_empty() {
        return Ok(ldp::Graph::new());
    }
    // Read the stored body in the same IRI space as the patch, which is
    // resolved against the resource URL: relative IRIs (`<#a>`, a path-form
    // `</alice/>`) become absolute, so a delete or `where` naming a stored
    // triple matches it. N-Triples is a subset of Turtle, so every body this
    // server wrote parses; ACL targets go back to path form after the patch
    // (`acl_targets_as_paths`). The lenient N-Triples reader, which is what
    // the server used before, is the fallback for bodies the Turtle reader
    // refuses, including stored bodies over its input bound (PUT accepts up
    // to the request body cap): those stay patchable, as they were, but a
    // relative IRI in them stays unresolved and simply fails to match
    // (409), never corrupts.
    if let Ok(graph) = solid_pod_rs::rdf_input::parse_turtle(current_body, base_iri) {
        return Ok(graph);
    }
    ldp::Graph::parse_ntriples(text).map_err(|_| {
        actix_web::error::ErrorConflict(
            "existing resource is not Turtle or N-Triples RDF and cannot be \
                 non-destructively patched; PUT an RDF representation or use a JSON Patch",
        )
    })
}

/// Rewrite the `acl:accessTo` / `acl:default` targets of a patched ACL that
/// name this server's own origin as server-root paths.
///
/// The WAC evaluator matches targets against the request *path*, and every
/// ACL this server provisions uses path-form targets (`</alice/>`). PATCH
/// resolves IRIs against the resource URL, so without this a PATCH to an
/// ACL would store `<https://host/alice/>`, which the evaluator never
/// matches, and lock the owner out. Agents keep their full WebIDs; targets
/// on another origin are left alone and so never match.
fn acl_targets_as_paths(graph: ldp::Graph, origin: &str) -> ldp::Graph {
    const ACCESS_TO: &str = "http://www.w3.org/ns/auth/acl#accessTo";
    const DEFAULT: &str = "http://www.w3.org/ns/auth/acl#default";
    let origin = origin.trim_end_matches('/');
    let mut out = ldp::Graph::new();
    for t in graph.triples() {
        let object = match (&t.predicate, &t.object) {
            (ldp::Term::Iri(p), ldp::Term::Iri(o)) if p == ACCESS_TO || p == DEFAULT => o
                .strip_prefix(origin)
                .filter(|rest| rest.starts_with('/'))
                .map(|rest| ldp::Term::Iri(rest.to_string()))
                .unwrap_or_else(|| t.object.clone()),
            _ => t.object.clone(),
        };
        out.insert(ldp::Triple::new(
            t.subject.clone(),
            t.predicate.clone(),
            object,
        ));
    }
    out
}

/// Walk the storage tree from `path` upward, returning the first
/// `*.acl` document that parses as JSON-LD or Turtle.
///
/// Object-safe equivalent of `StorageAclResolver::find_effective_acl` — the
/// latter is generic over a concrete `Storage`, whereas the binary holds an
/// `Arc<dyn Storage>`.
///
/// **ADR-2005.** The walk itself is no longer duplicated here. Both this
/// function and `StorageAclResolver` now delegate to the single implementation
/// in `solid_pod_rs::wac::resolve_policy_from_storage`, so the native and
/// object-safe paths cannot drift apart on the missing / invalid / unavailable
/// distinction. This wrapper keeps the historical `Result<Option<_>, _>` shape
/// for callers that do not need the typed outcome; a malformed or unreadable
/// `.acl` now surfaces as `Err` instead of silently inheriting an ancestor's
/// broader grant.
pub(crate) async fn find_effective_acl_dyn(
    storage: &dyn Storage,
    resource_path: &str,
    base: Option<&wac::AclBase>,
    layout: wac::AclLayout,
) -> Result<Option<wac::AclDocument>, PodError> {
    resolve_policy_dyn(storage, resource_path, base, layout)
        .await
        .into_result()
}

/// Typed-outcome resolution against a trait-object backend (ADR-2005).
///
/// The enforcement paths use this directly so they can deny on
/// `Invalid` / `Unavailable` rather than inheriting past them.
pub(crate) async fn resolve_policy_dyn(
    storage: &dyn Storage,
    resource_path: &str,
    base: Option<&wac::AclBase>,
    layout: wac::AclLayout,
) -> wac::PolicyOutcome {
    wac::resolve_policy_with_layout(storage, resource_path, base, layout).await
}

/// Map a failed [`wac::PolicyOutcome`] onto the response the WAC gate must
/// return, and log it.
///
/// `Invalid` is the operator's own unparseable policy: deny with 403, exactly
/// as if the policy had granted nothing. Inheriting past it (the pre-ADR-2005
/// behaviour) would hand the caller an ancestor's broader rights.
/// `Unavailable` is a backend fault: the policy is unknown, so the request
/// cannot be authorised — 503, which is retryable and not mistakable for a
/// deliberate denial.
fn policy_failure_to_actix(outcome: &wac::PolicyOutcome, resource: &str) -> ActixError {
    match outcome {
        wac::PolicyOutcome::Invalid {
            policy_path,
            reason,
        } => {
            tracing::warn!(
                target: "solid_pod_rs_server::wac",
                resource = %resource,
                policy = %policy_path,
                "denying: effective ACL is invalid and MUST NOT inherit: {reason}"
            );
            actix_web::error::ErrorForbidden("access forbidden: governing ACL is invalid")
        }
        wac::PolicyOutcome::Unavailable {
            policy_path,
            detail,
        } => {
            tracing::error!(
                target: "solid_pod_rs_server::wac",
                resource = %resource,
                policy = %policy_path,
                "denying: effective ACL could not be read: {detail}"
            );
            actix_web::error::ErrorServiceUnavailable(
                "access control unavailable: governing ACL could not be read",
            )
        }
        // Not a failure — callers only reach here via `is_failure()`.
        _ => actix_web::error::ErrorInternalServerError("policy resolution error"),
    }
}

async fn handle_delete(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ActixError> {
    let path = req.uri().path().to_string();
    let auth_pk = extract_pubkey(&req).await?;
    let agent = agent_uri(auth_pk.as_ref());
    enforce_write_ctx(
        &state,
        &path,
        AccessMode::Write,
        agent.as_deref(),
        req_origin(&req),
    )
    .await?;

    let _write_guard = lock_resource(&*state.storage, &path).await?;
    check_write_preconditions(&req, &state, &path).await?;
    let quota = reserve_quota_for_size(&state, &path, 0).await?;
    match state.storage.delete(&path).await {
        Ok(()) => {
            finish_quota_reservation(&state, quota, true).await;
            Ok(HttpResponse::NoContent().finish())
        }
        Err(PodError::NotFound(_)) => Ok(HttpResponse::NotFound().finish()),
        Err(e) => Err(to_actix(e)),
    }
}

async fn handle_options(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ActixError> {
    let path = req.uri().path().to_string();
    let o = ldp::options_for_conneg(&path, state.conneg_enabled);
    let mut rsp = HttpResponse::NoContent().finish();
    if let Ok(v) = header::HeaderValue::from_str(&o.allow.join(", ")) {
        rsp.headers_mut()
            .insert(header::HeaderName::from_static("allow"), v);
    }
    if let Some(ap) = o.accept_post {
        if let Ok(v) = header::HeaderValue::from_str(ap) {
            rsp.headers_mut()
                .insert(header::HeaderName::from_static("accept-post"), v);
        }
    }
    if let Ok(v) = header::HeaderValue::from_str(o.accept_patch) {
        rsp.headers_mut()
            .insert(header::HeaderName::from_static("accept-patch"), v);
    }
    if let Ok(v) = header::HeaderValue::from_str(o.accept_ranges) {
        rsp.headers_mut()
            .insert(header::HeaderName::from_static("accept-ranges"), v);
    }
    set_updates_via(&mut rsp, &state);
    Ok(rsp)
}

// ---------------------------------------------------------------------------
// .well-known handlers
// ---------------------------------------------------------------------------

async fn handle_well_known_solid(state: web::Data<AppState>) -> HttpResponse {
    let mut doc = serde_json::to_value(interop::well_known_solid(
        &state.nodeinfo.base_url,
        &state.nodeinfo.base_url,
    ))
    .unwrap_or_default();
    // Name the notification gateway only when it is served (SP-PAR-279).
    if state.notifications.is_none() {
        if let Some(o) = doc.as_object_mut() {
            o.remove("notificationGateway");
            o.remove("notification_gateway");
        }
    }
    // Name no OIDC issuer (SP-WELLKNOWN-OIDC-ISSUER): resource admission
    // verifies NIP-98 only (`extract_pubkey`) and this server serves no
    // OpenID discovery, so a DPoP-bound access token from any issuer would
    // be refused. Advertising one sends clients down a path that cannot
    // succeed.
    if let Some(o) = doc.as_object_mut() {
        o.remove("solid_oidc_issuer");
    }
    HttpResponse::Ok()
        .content_type("application/ld+json")
        .json(doc)
}

#[derive(Debug, Deserialize)]
struct WebFingerQuery {
    resource: Option<String>,
}

async fn handle_well_known_webfinger(
    state: web::Data<AppState>,
    q: web::Query<WebFingerQuery>,
) -> HttpResponse {
    let resource = q.resource.clone().unwrap_or_else(|| {
        format!(
            "acct:anonymous@{}",
            state
                .nodeinfo
                .base_url
                .trim_start_matches("http://")
                .trim_start_matches("https://")
        )
    });
    let layout = match solid_pod_rs::webid::profile_layout(&*state.storage, "").await {
        Ok(layout) => layout,
        Err(_) => return HttpResponse::ServiceUnavailable().finish(),
    };
    let webid = format!(
        "{}{}#me",
        state.nodeinfo.base_url.trim_end_matches('/'),
        layout.card_path()
    );
    // Extra links, each only for the account it describes: the ActivityPub
    // `self` link when federation is on (and then the answer is for this actor
    // alone), and the remoteStorage link for the storage user.
    let mut extra: Vec<serde_json::Value> = Vec::new();
    #[cfg(feature = "activitypub")]
    if let Some(fed) = activitypub::federation(&state) {
        if let Some(link) = fed.webfinger_actor_link(&resource) {
            extra.push(serde_json::to_value(link).unwrap_or_default());
        }
    }
    if let Some(rs) = state.remotestorage.as_ref() {
        // The configured public origin, else the advertised base URL.
        let origin = state
            .public_origin()
            .unwrap_or_else(|| state.nodeinfo.base_url.trim_end_matches('/').to_string());
        let host = origin
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        if resource.eq_ignore_ascii_case(&format!("acct:{}@{host}", rs.user())) {
            extra.push(rs.webfinger_link(&origin));
        }
    }
    match interop::webfinger_response(&resource, &state.nodeinfo.base_url, &webid) {
        Some(jrd) => {
            let mut doc = serde_json::to_value(&jrd).unwrap_or_default();
            if let Some(links) = doc.get_mut("links").and_then(|l| l.as_array_mut()) {
                links.extend(extra);
            }
            HttpResponse::Ok()
                .content_type("application/jrd+json")
                .json(doc)
        }
        None => HttpResponse::NotFound().finish(),
    }
}

async fn handle_well_known_nodeinfo(state: web::Data<AppState>) -> HttpResponse {
    let doc = interop::nodeinfo_discovery(&state.nodeinfo.base_url);
    HttpResponse::Ok()
        .content_type("application/json")
        .json(doc)
}

async fn handle_well_known_nodeinfo_2_1(state: web::Data<AppState>) -> HttpResponse {
    let doc = interop::nodeinfo_2_1(
        &state.nodeinfo.software_name,
        &state.nodeinfo.software_version,
        state.nodeinfo.open_registrations,
        state.nodeinfo.total_users,
    );
    HttpResponse::Ok()
        .content_type("application/json")
        .json(doc)
}

#[cfg(feature = "did-nostr")]
async fn handle_well_known_did_nostr(
    state: web::Data<AppState>,
    path: web::Path<String>,
) -> HttpResponse {
    let pubkey = path.into_inner();
    // did:nostr Tier-1 resolution (https://nostrcg.github.io/did-nostr/): a
    // malformed identifier is a client error that must never be cached; a
    // valid 64-char lowercase-hex key yields a deterministic offline
    // (Tier-2) document. Mirrors the JSS resolver's per-status header policy.
    let pubkey_is_valid = pubkey.len() == 64
        && pubkey
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !pubkey_is_valid {
        return HttpResponse::BadRequest()
            .insert_header(("Cache-Control", "no-store"))
            .json(serde_json::json!({
                "error": "invalid did:nostr pubkey (expected 64-char lowercase hex)"
            }));
    }
    // P1-l: this endpoint asserts an identity binding (did:nostr:<pubkey> ⇒
    // this pod's WebID via `alsoKnownAs`). Returning a document for ANY
    // well-formed pubkey asserted a FALSE binding for every key the pod
    // owner does not hold (and is flatly wrong on a multi-user pod). Resolve
    // the owner's declared Nostr key from the pod profile card and return
    // 404 ("no account claims this key", JSS behaviour) unless the queried
    // key is the owner's — mirroring the NIP-05 owner-resolution path.
    let layout = match solid_pod_rs::webid::profile_layout(&*state.storage, "").await {
        Ok(layout) => layout,
        Err(_) => {
            return HttpResponse::ServiceUnavailable()
                .insert_header(("Cache-Control", "no-store"))
                .finish()
        }
    };
    let owner_pubkey = match state.storage.get(layout.card_path()).await {
        Ok((body, _)) => solid_pod_rs::webid::extract_nostr_pubkey(&body)
            .ok()
            .flatten(),
        Err(_) => None,
    };
    let owner_claims_key = owner_pubkey
        .as_deref()
        .is_some_and(|owner| owner.eq_ignore_ascii_case(&pubkey));
    if !owner_claims_key {
        return HttpResponse::NotFound()
            .insert_header(("Cache-Control", "no-store"))
            .json(serde_json::json!({
                "error": "no account on this pod claims this did:nostr pubkey"
            }));
    }
    let also = vec![format!(
        "{}{}#me",
        state.nodeinfo.base_url.trim_end_matches('/'),
        layout.card_path()
    )];
    let doc = interop::did_nostr::did_nostr_document(&pubkey, &also);
    let body = serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_string());
    // Feature-match the JSS Tier-1 header policy: max-age=3600 (the DID doc
    // seldom changes) + a weak ETag over the deterministic body. Last-Modified
    // is intentionally omitted — the document is generated deterministically
    // from the pubkey (Tier-2), so there is no underlying mutable resource to
    // date; the ETag is the correct validator here.
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    body.hash(&mut hasher);
    let etag = format!("\"{:016x}\"", hasher.finish());
    HttpResponse::Ok()
        .content_type("application/did+json")
        .insert_header(("Cache-Control", "max-age=3600"))
        .insert_header(("ETag", etag))
        .body(body)
}

// ---------------------------------------------------------------------------
// JSS v0.0.190 Phase 1 port (issue #437) — pod-resident NIP-05 endpoint.
//
// Parity row 197. Feature `nip05-endpoint`. Resolves `?name=<local>`
// against the per-pod WebID `nostr:pubkey` triple.
// ---------------------------------------------------------------------------

#[cfg(feature = "nip05-endpoint")]
#[derive(Debug, Deserialize)]
struct Nip05Query {
    /// Optional `name=<local>` query parameter per NIP-05. When
    /// absent, defaults to `_` (the pod owner / single-user mode).
    name: Option<String>,
}

#[cfg(feature = "nip05-endpoint")]
fn nip05_name_is_valid(name: &str) -> bool {
    // NIP-05 §"Local part": ^[a-z0-9._-]+$ (case-insensitive in practice).
    // Also allow the singleton `_` which means "the pod owner".
    if name.is_empty() {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

#[cfg(feature = "nip05-endpoint")]
async fn handle_well_known_nip05(
    state: web::Data<AppState>,
    query: web::Query<Nip05Query>,
) -> HttpResponse {
    use solid_pod_rs::webid::extract_nostr_pubkey;

    // JSS Phase 1 (issue #437) parity row 197.
    let name = query.name.clone().unwrap_or_else(|| "_".to_string());
    if !nip05_name_is_valid(&name) {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "invalid NIP-05 local part",
        }));
    }

    // Single-pod-per-host: the profile card is at the pod root's `profile/`.
    // Multi-user path-based mode wires the bind via NormalizePath middleware,
    // so the lookup happens at the resolved storage path.
    // For `_` (default) we look in the root pod. For a non-special
    // name we try `/<name>/` (multi-user path layout).
    // Either way the card is at the path the pod's recorded layout names.
    let pod_prefix = if name == "_" {
        String::new()
    } else {
        format!("/{name}")
    };
    let layout = match solid_pod_rs::webid::profile_layout(&*state.storage, &pod_prefix).await {
        Ok(layout) => layout,
        Err(_) => return HttpResponse::ServiceUnavailable().finish(),
    };
    let profile_path = format!("{pod_prefix}{}", layout.card_path());

    let (body, _meta) = match state.storage.get(&profile_path).await {
        Ok(v) => v,
        Err(_) => {
            // Spec behaviour: return an empty `names` map with 200 OK
            // when the lookup yields nothing. Damus / nos.lol use this
            // shape to mean "no such user".
            return nip05_empty_response();
        }
    };

    let pubkey_hex = match extract_nostr_pubkey(&body) {
        Ok(Some(p)) => p,
        _ => return nip05_empty_response(),
    };

    let doc = interop::nip05_document([(name, pubkey_hex)]);
    HttpResponse::Ok()
        .insert_header(("Access-Control-Allow-Origin", "*"))
        .content_type("application/json")
        .json(doc)
}

#[cfg(feature = "nip05-endpoint")]
fn nip05_empty_response() -> HttpResponse {
    HttpResponse::Ok()
        .insert_header(("Access-Control-Allow-Origin", "*"))
        .content_type("application/json")
        .json(serde_json::json!({ "names": {} }))
}

// ---------------------------------------------------------------------------
// JSS v0.0.190 Phase 1 port (issue #437), parity row 198.
// JSON-LD time-chain pod export (`GET /api/exports/all`). NATIVE-ONLY:
// gated behind `export-jsonld` (default-off); the CF-Workers pod tier does
// not walk a local storage tree. `solid_pod_rs::export::export_pod_jsonld`
// is the pure-logic walker — this handler adds the HTTP surface + WAC gate.
// ---------------------------------------------------------------------------

/// `GET /api/exports/all` — export the whole pod as a JSON-LD time-chain
/// bundle. Owner-gated: the caller must hold `acl:Control` on the pod root
/// (`/`), because the bundle can expose every resource — including
/// `/private/*` when `?include_private=true` — bypassing per-resource ACLs.
/// A Control credential is therefore the correct (highest) authorisation.
#[cfg(feature = "export-jsonld")]
async fn handle_export_all(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ActixError> {
    let auth_pk = extract_pubkey(&req).await?;
    let agent = agent_uri(auth_pk.as_ref());

    // Owner gate: require `acl:Control` on the pod root. `enforce_write_ctx`
    // evaluates the passed mode against the root ACL and returns the shared
    // 401/403 WAC denial; `Control` bypasses the origin gate by design so an
    // owner can always export from any origin.
    enforce_write_ctx(
        &state,
        "/",
        AccessMode::Control,
        agent.as_deref(),
        req_origin(&req),
    )
    .await?;

    // `include_private=true` is honoured only for this Control-authorised
    // caller (the export function itself is unauthenticated — the gate above
    // is the credential the docs require before flipping the flag).
    let include_private = web::Query::<HashMap<String, String>>::from_query(req.query_string())
        .ok()
        .and_then(|q| q.get("include_private").map(|v| v == "true"))
        .unwrap_or(false);

    // Pod base URL stamped into the bundle envelope: the externally-visible
    // scheme + host (honours `X-Forwarded-Proto`), matching the URL agents
    // sign over elsewhere in this file.
    let pod_base = format!("{}/", scheme::request_origin(&req));

    let options = solid_pod_rs::ExportOptions { include_private };
    // The walk skips the same names a container listing hides: dotfiles the
    // guard refuses and the server's own state (ledgers, trail secrets).
    let visible = |p: &str| listing_visible(&state, p);
    let bundle = solid_pod_rs::export::export_pod_jsonld_filtered(
        &*state.storage,
        &pod_base,
        options,
        &visible,
    )
    .await
    .map_err(to_actix)?;

    let body = serde_json::to_vec(&bundle).map_err(|e| {
        actix_web::error::ErrorInternalServerError(format!("export serialise: {e}"))
    })?;
    Ok(HttpResponse::Ok()
        .content_type(solid_pod_rs::export::EXPORT_CONTENT_TYPE)
        .body(body))
}

// ---------------------------------------------------------------------------
// Pod management API (JSS parity: /api/accounts/*)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CreateAccountRequest {
    username: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreatePodRequest {
    name: String,
}

async fn handle_pod_check(state: web::Data<AppState>, path: web::Path<String>) -> HttpResponse {
    let pod_name = path.into_inner();
    let pod_root = format!("/{pod_name}/");
    match state.storage.exists(&pod_root).await {
        Ok(true) => HttpResponse::Ok().json(serde_json::json!({"exists": true})),
        _ => HttpResponse::NotFound().json(serde_json::json!({"exists": false})),
    }
}

/// Top-level names this server serves itself, which no pod or account may
/// take (compared case-insensitively). Pod creation writes an ACL at
/// `/<name>/`, so a tenant holding one of these would overwrite, or be handed
/// Control over, the server's own subtree: above all `remotestorage`, whose
/// owner-only ACL protects every remoteStorage document. Dotted names
/// (`.well-known`, `.pods`, `.notifications`, ...) are already refused by the
/// character set. Names with no route today (`idp`, `ap`, `nostr`,
/// `notifications`) are held back for the surfaces that use them.
///
/// The defaults of `--nostr-path` and `--webrtc-path` (`relay`, `webrtc`) are
/// in this list; a custom one is reserved by [`pod_name_allowed`] while it is
/// mounted.
const RESERVED_POD_NAMES: &[&str] = &[
    "_admin",
    "_git",
    "account",
    "ap",
    "api",
    "forge",
    "idp",
    "inbox",
    "login",
    "mcp",
    "nostr",
    "notifications",
    "pay",
    "pods",
    "private",
    "profile",
    "proxy",
    "public",
    "relay",
    "remotestorage",
    "storage",
    "webrtc",
];

pub(crate) fn valid_pod_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        && !RESERVED_POD_NAMES
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

/// [`valid_pod_name`], and not the first segment of a route this server has
/// mounted at a configurable path (`--nostr-path`, `--webrtc-path`), so a pod
/// cannot take a name a mounted service answers on
/// (SP-REMOTESTORAGE-RESIDUALS).
pub(crate) fn pod_name_allowed(state: &AppState, name: &str) -> bool {
    let mounted = [
        state.nostr.as_ref().map(|m| m.path()),
        state.webrtc.as_ref().map(|m| m.path()),
    ];
    valid_pod_name(name)
        && !mounted.into_iter().flatten().any(|path| {
            path.trim_start_matches('/')
                .split('/')
                .next()
                .is_some_and(|first| first.eq_ignore_ascii_case(name))
        })
}

fn request_ip(req: &HttpRequest) -> IpAddr {
    req.peer_addr()
        .map(|addr| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

#[derive(Debug)]
struct QuotaReservation {
    pod: String,
    delta: i64,
}

fn pod_name_from_path(path: &str) -> Option<&str> {
    path.trim_start_matches('/')
        .split('/')
        .next()
        .filter(|p| !p.is_empty())
}

async fn reserve_quota_for_size(
    state: &AppState,
    path: &str,
    new_size: u64,
) -> Result<Option<QuotaReservation>, ActixError> {
    let (Some(policy), Some(pod)) = (&state.quota, pod_name_from_path(path)) else {
        return Ok(None);
    };
    let old_size = state
        .storage
        .head(path)
        .await
        .map(|meta| meta.size)
        .unwrap_or(0);
    let delta = i128::from(new_size) - i128::from(old_size);
    let delta = delta.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    if delta > 0 {
        policy
            .reserve(pod, delta as u64)
            .await
            .map_err(|error| actix_web::error::ErrorInsufficientStorage(error.to_string()))?;
    }
    Ok(Some(QuotaReservation {
        pod: pod.to_string(),
        delta,
    }))
}

async fn finish_quota_reservation(
    state: &AppState,
    reservation: Option<QuotaReservation>,
    write_succeeded: bool,
) {
    let (Some(policy), Some(reservation)) = (&state.quota, reservation) else {
        return;
    };
    if write_succeeded {
        if reservation.delta < 0 {
            policy.record(&reservation.pod, reservation.delta).await;
        }
    } else if reservation.delta > 0 {
        policy.record(&reservation.pod, -reservation.delta).await;
    }
}

async fn handle_create_account(
    req: HttpRequest,
    state: web::Data<AppState>,
    raw: web::Bytes,
) -> Result<HttpResponse, ActixError> {
    let (body, proved) = match creation_request::<CreateAccountRequest>(&req, &raw).await {
        Ok(parsed) => parsed,
        Err(response) => return Ok(*response),
    };
    if let Some(response) = provisioning_gate(&req, &state, &body.username, proved.as_deref()).await
    {
        return Ok(response);
    }
    let pod_root = format!("/{}/", body.username);
    // Hold the pod root's lock across the check and the provisioning, so
    // two creations of one name cannot both pass the check.
    let _write_guard = lock_resource(&*state.storage, &pod_root).await?;
    if let NamedPodSlot::Taken = named_pod_slot(&state, &body.username, proved.as_deref()).await? {
        return Ok(
            HttpResponse::Conflict().json(serde_json::json!({"error": "account already exists"}))
        );
    }

    let base_uri = state.nodeinfo.base_url.trim_end_matches('/');
    let outcome = provision_named_pod(
        &state,
        &body.username,
        body.name.as_deref(),
        base_uri,
        proved.as_deref(),
    )
    .await?;
    Ok(HttpResponse::Created().json(serde_json::json!({
        "webid": outcome.webid,
        "pod_root": outcome.pod_uri,
        "username": body.username,
    })))
}

/// `true` for exactly 64 ASCII hex digits in any case.
fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse a creation request's JSON body and the NIP-98 proof that goes with it.
///
/// * A body that is not the expected JSON is `400`.
/// * With no `Authorization` header the caller is anonymous and proves no key.
/// * An `Authorization` header that **is** present must verify, **against this
///   exact body** (the signature's `payload` tag covers it, so a token signed
///   for one pod name cannot be reused for another). A header that does not
///   verify (bad signature, wrong URL, stale clock, replayed token) is `401`
///   and nothing is created: it never falls through to an anonymous creation.
/// * The proved key is returned in lower case when it is 64 hex digits; any
///   other verified subject (a development bearer's WebID) proves no key.
async fn creation_request<T: serde::de::DeserializeOwned>(
    req: &HttpRequest,
    raw: &[u8],
) -> Result<(T, Option<String>), Box<HttpResponse>> {
    let parsed: T = serde_json::from_slice(raw).map_err(|e| {
        Box::new(
            HttpResponse::BadRequest()
                .json(serde_json::json!({ "error": format!("invalid JSON body: {e}") })),
        )
    })?;
    if !req.headers().contains_key(header::AUTHORIZATION) {
        return Ok((parsed, None));
    }
    match extract_pubkey_with_body(req, Some(raw)).await {
        Err(throttled) => Err(Box::new(actix_web::ResponseError::error_response(
            &throttled,
        ))),
        Ok(Some(pk)) => Ok((
            parsed,
            Some(pk).filter(|pk| is_hex64(pk)).map(|pk| pk.to_ascii_lowercase()),
        )),
        Ok(None) => Err(Box::new(
            HttpResponse::Unauthorized()
                .insert_header((header::WWW_AUTHENTICATE, "Nostr"))
                .json(serde_json::json!({
                    "error": "The Authorization header did not verify for this request and body; nothing was created."
                })),
        )),
    }
}

/// Whether `POST /.pods` / `POST /api/accounts/new` may create `name` now.
enum NamedPodSlot {
    /// Nothing is there.
    Fresh,
    /// A previous creation by **this same party** (the same proved key, or
    /// both anonymous) recorded the pod and was interrupted.
    Resume,
    /// Not available: a finished pod, a pod from before the layout record, or
    /// an interrupted creation that somebody else began. Nothing is written.
    Taken,
}

async fn named_pod_slot(
    state: &AppState,
    name: &str,
    proved_key: Option<&str>,
) -> Result<NamedPodSlot, ActixError> {
    use solid_pod_rs::webid::{read_layout_record, LayoutRecord};
    let prefix = format!("/{name}");
    match read_layout_record(&*state.storage, &prefix).await {
        // A damaged record is never "free": 503, and the operator repairs it.
        Err(error) => Err(actix_web::error::ErrorServiceUnavailable(error.to_string())),
        Ok(Some(record @ LayoutRecord::JsonLdProvisioning { .. })) => {
            // Only whoever began the creation may finish it; a stranger, or an
            // anonymous retry of a keyed creation, writes nothing.
            if record.began_by() == proved_key {
                Ok(NamedPodSlot::Resume)
            } else {
                Ok(NamedPodSlot::Taken)
            }
        }
        Ok(Some(LayoutRecord::JsonLd)) => Ok(NamedPodSlot::Taken),
        Ok(None) => {
            // A failed probe is not evidence the name is free: provisioning
            // would overwrite an existing pod's ACL tree. A directory holding
            // only metadata sidecars is not free either.
            let root = format!("{prefix}/");
            let occupied = state.storage.exists(&root).await.map_err(to_actix)?
                || !state.storage.holds_nothing(&root).await.map_err(to_actix)?;
            if occupied {
                Ok(NamedPodSlot::Taken)
            } else {
                Ok(NamedPodSlot::Fresh)
            }
        }
    }
}

struct NamedPodOutcome {
    webid: String,
    pod_uri: String,
}

/// Apply the same closed-by-default registration policy, validation, and
/// per-IP rate limiter to every public provisioning surface.
async fn provisioning_gate(
    req: &HttpRequest,
    state: &AppState,
    name: &str,
    proved_key: Option<&str>,
) -> Option<HttpResponse> {
    if !pod_name_allowed(state, name) {
        return Some(HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid pod name. Use alphanumeric, dash, or underscore only; names the server uses itself are reserved."
        })));
    }
    // A 64-hex name reads as a Nostr key, so only the holder of that key may
    // take it (spelled in lower case): otherwise anyone could register a pod
    // named for somebody else's key, or an upper-case variant of it.
    if is_hex64(name) && proved_key != Some(name) {
        return Some(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "A 64-hex pod name is a Nostr public key: sign the request with that key (NIP-98) and spell the name in lower case."
        })));
    }

    let supplied_key = req
        .headers()
        .get("x-pod-admin-key")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    use subtle::ConstantTimeEq;
    let admin_override = state
        .admin_key
        .as_deref()
        .is_some_and(|expected| bool::from(supplied_key.as_bytes().ct_eq(expected.as_bytes())));
    let invite = req
        .headers()
        .get("x-invite-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|t| !t.is_empty());
    let closed = !state.nodeinfo.open_registrations && !admin_override;
    if closed && invite.is_none() {
        return Some(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "pod registration is closed"
        })));
    }
    // A deleted pod's name stays reserved: a new owner of the same name would
    // get the same WebID, and with it every ACL grant the old pod made.
    if let Some(root) = &state.data_root {
        if cli::pod_name_is_tombstoned(root, name) {
            return Some(HttpResponse::Conflict().json(serde_json::json!({
                "error": "This pod name belonged to a deleted pod and is reserved"
            })));
        }
    }

    if let Err(retry_after) = state.pod_create_limiter.check(request_ip(req)) {
        return Some(
            HttpResponse::TooManyRequests()
                .insert_header(("Retry-After", retry_after.to_string()))
                .json(serde_json::json!({
                    "error": "Too Many Requests",
                    "message": "Pod creation rate limit exceeded",
                    "retryAfter": retry_after
                })),
        );
    }
    // Registration is closed and the caller brought an invite: redeem it
    // (JSS `validateInvite`). The use is recorded before the pod exists, so a
    // single-use invite cannot be spent twice by racing requests; a request
    // that then fails validation downstream has still used it.
    if closed {
        let (Some(token), Some(root)) = (invite, state.data_root.as_deref()) else {
            return Some(HttpResponse::Forbidden().json(serde_json::json!({
                "error": "pod registration is closed"
            })));
        };
        let refusal =
            |why: &str| HttpResponse::Forbidden().json(serde_json::json!({ "error": why }));
        match cli::FileInviteStore::new(root).consume(token).await {
            Ok(cli::Consume::Granted) => {}
            Ok(cli::Consume::Expired) => return Some(refusal("invite has expired")),
            Ok(cli::Consume::Exhausted) => return Some(refusal("invite has been used")),
            Ok(cli::Consume::Unknown) => return Some(refusal("invalid invite code")),
            Err(e) => {
                tracing::error!("invite store: {e}");
                return Some(
                    HttpResponse::InternalServerError()
                        .json(serde_json::json!({ "error": "invite store unavailable" })),
                );
            }
        }
    }
    None
}

/// The ACL tree written with a pod created through `POST /.pods`, as
/// `(sidecar storage key, Turtle body)` pairs.
///
/// Mirrors JSS `createPodStructure` (`src/handlers/container.js:260-296`):
/// the owner has Read/Write/Control everywhere; the public may read the pod
/// root itself (not inherited), everything under `profile/` and `public/`,
/// and append to `inbox/`; `private/` and `settings/` inherit the owner-only
/// default of the root. Targets are server-root paths, the form the WAC
/// evaluator matches, and each document sits at the sibling sidecar the
/// resolver reads (`/alice/profile/` → `/alice/profile.acl`), or, under
/// `--acl-layout inner`, inside the container (`/alice/profile/.acl`).
fn named_pod_acls(name: &str, webid: &str, layout: wac::AclLayout) -> Vec<(String, String)> {
    const PREFIXES: &str = "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
                            @prefix foaf: <http://xmlns.com/foaf/0.1/> .\n";
    let owner = |target: &str| {
        format!(
            "<#owner> a acl:Authorization ;\n    acl:agent <{webid}> ;\n    \
             acl:accessTo <{target}> ;\n    acl:default <{target}> ;\n    \
             acl:mode acl:Read, acl:Write, acl:Control .\n"
        )
    };
    let public = |target: &str, mode: &str, inherited: bool| {
        let default = if inherited {
            format!("    acl:default <{target}> ;\n")
        } else {
            String::new()
        };
        format!(
            "<#public> a acl:Authorization ;\n    acl:agentClass foaf:Agent ;\n    \
             acl:accessTo <{target}> ;\n{default}    acl:mode {mode} .\n"
        )
    };

    let root = format!("/{name}/");
    let mut acls = vec![(
        solid_pod_rs::wac::acl_advertised_key(&root, layout),
        format!(
            "{PREFIXES}{}{}",
            owner(&root),
            public(&root, "acl:Read", false)
        ),
    )];
    for (container, mode) in [
        ("profile", "acl:Read"),
        ("public", "acl:Read"),
        ("inbox", "acl:Append"),
    ] {
        let target = format!("/{name}/{container}/");
        acls.push((
            solid_pod_rs::wac::acl_advertised_key(&target, layout),
            format!(
                "{PREFIXES}{}{}",
                owner(&target),
                public(&target, mode, true)
            ),
        ));
    }
    acls
}

/// Write `key` only when nothing is there, so a resumed creation never
/// replaces what an earlier, interrupted run (or the owner) already wrote.
async fn put_named_if_absent(
    state: &AppState,
    key: &str,
    body: Vec<u8>,
    content_type: &str,
) -> Result<(), ActixError> {
    if state.storage.exists(key).await.map_err(to_actix)? {
        return Ok(());
    }
    state
        .storage
        .put(key, Bytes::from(body), content_type)
        .await
        .map_err(to_actix)?;
    Ok(())
}

/// Provision only below `/{name}/`; the core `provision_pod` helper expects a
/// pod-scoped storage view and must not be called with the server's global
/// storage backend.
///
/// `proved_key` is the key the caller showed control of with NIP-98 on this
/// request. It is the **only** source of a DID link or key material in the
/// card: the pod name is a name, never a key. The caller has already checked
/// (`named_pod_slot`) that a record left by an interrupted creation was begun
/// by this same proof, so a resume completes the creation exactly as the first
/// attempt would have, key included.
async fn provision_named_pod(
    state: &AppState,
    name: &str,
    display_name: Option<&str>,
    base_uri: &str,
    proved_key: Option<&str>,
) -> Result<NamedPodOutcome, ActixError> {
    let base_uri = base_uri.trim_end_matches('/');
    let pod_uri = format!("{base_uri}/{name}/");
    let canonical_prefix = format!("{base_uri}/pods/{name}/");
    // Pods created here are JSON-LD pods (JSS v0.0.231 layout).
    let webid = format!("{pod_uri}profile/card.jsonld#me");
    let prefix = format!("/{name}");

    // Ownership is recorded before any part of the pod exists, the same way
    // `/_admin/provision` records its pods, so `account delete` finds every
    // pod an account owns with one lookup.
    if let Some(root) = &state.data_root {
        cli::record_pod_owner(root, name, cli::PodKind::Named)
            .await
            .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    }

    // The layout record comes next, in its interrupted state: any crash after
    // this leaves a pod a repeat of the request completes, and `account
    // delete` recognises. It is marked complete as the very last step.
    solid_pod_rs::webid::begin_layout_record(&*state.storage, &prefix, proved_key)
        .await
        .map_err(to_actix)?;

    // The ACL tree goes in before the `.meta` documents and any content, so
    // no resource of the new pod is ever governed by the operator's root ACL
    // (which may grant the public more than an owner would). The pod root's
    // ACL is the first write after the record.
    for (key, body) in named_pod_acls(name, &webid, state.acl_layout) {
        put_named_if_absent(state, &key, body.into_bytes(), "text/turtle").await?;
    }

    // The card follows at once, so a key the caller proved is bound in the
    // same breath as the ACL that names the card's WebID.
    let profile = solid_pod_rs::webid::generate_webid_jsonld_string(
        name,
        proved_key,
        display_name,
        base_uri,
        None,
    )
    .replace(&canonical_prefix, &pod_uri);
    put_named_if_absent(
        state,
        &format!("{prefix}/profile/card.jsonld"),
        profile.into_bytes(),
        "application/ld+json",
    )
    .await?;

    for container in ["", "profile", "inbox", "public", "private", "settings"] {
        let path = if container.is_empty() {
            prefix.clone()
        } else {
            format!("{prefix}/{container}")
        };
        put_named_if_absent(
            state,
            &format!("{path}.meta"),
            b"{}".to_vec(),
            "application/ld+json",
        )
        .await?;
    }
    // The documents the card links to: preferences, type indexes and the
    // public type index's ACL.
    for doc in solid_pod_rs::provision::settings_seed(&pod_uri, &webid) {
        put_named_if_absent(
            state,
            &format!("{prefix}{}", doc.path),
            doc.body.into_bytes(),
            doc.content_type,
        )
        .await?;
    }
    solid_pod_rs::webid::complete_layout_record(&*state.storage, &prefix)
        .await
        .map_err(to_actix)?;

    #[cfg(feature = "git")]
    if let Some(root) = &state.data_root {
        let hook = solid_pod_rs_git::init::GitAutoInit::new();
        if let Err(error) = hook.init_repo_at(&root.join(name)).await {
            tracing::warn!(pod = name, %error, "git auto-init failed after pod creation");
        }
    }

    Ok(NamedPodOutcome { webid, pod_uri })
}

async fn handle_create_pod(
    req: HttpRequest,
    state: web::Data<AppState>,
    raw: web::Bytes,
) -> Result<HttpResponse, ActixError> {
    let (body, proved) = match creation_request::<CreatePodRequest>(&req, &raw).await {
        Ok(parsed) => parsed,
        Err(response) => return Ok(*response),
    };
    if let Some(response) = provisioning_gate(&req, &state, &body.name, proved.as_deref()).await {
        return Ok(response);
    }

    let pod_root = format!("/{}/", body.name);
    // Hold the pod root's lock across the check and the provisioning, so
    // two creations of one name cannot both pass the check.
    let _write_guard = lock_resource(&*state.storage, &pod_root).await?;
    if let NamedPodSlot::Taken = named_pod_slot(&state, &body.name, proved.as_deref()).await? {
        return Ok(
            HttpResponse::Conflict().json(serde_json::json!({"error": "Pod already exists"}))
        );
    }

    let base_uri = scheme::request_origin(&req);
    let outcome =
        provision_named_pod(&state, &body.name, None, &base_uri, proved.as_deref()).await?;

    Ok(HttpResponse::Created()
        .insert_header(("Location", outcome.pod_uri.clone()))
        .json(serde_json::json!({
            "name": body.name,
            "webId": outcome.webid,
            "podUri": outcome.pod_uri,
        })))
}

// ---------------------------------------------------------------------------
// HTTP COPY (JSS parity: handlers/copy.mjs)
// ---------------------------------------------------------------------------

/// Reduce a COPY `Source` header to a pod path. An absolute URL is accepted
/// only for this server's own `host` and is stripped to its path; any other
/// host is refused, as are relative references, `.`/`..` segments (also
/// percent-encoded) and query or fragment parts. The result is the
/// [`canonical_pod_path`] spelling, decoded and cleaned. `None` means reject.
fn normalise_copy_source(raw: &str, host: &str) -> Option<String> {
    let path = if raw.starts_with("http://") || raw.starts_with("https://") {
        let url = url::Url::parse(raw).ok()?;
        let authority = match url.port() {
            Some(port) => format!("{}:{port}", url.host_str()?),
            None => url.host_str()?.to_string(),
        };
        if !authority.eq_ignore_ascii_case(host)
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return None;
        }
        url.path().to_string()
    } else if raw.starts_with('/') && !raw.contains(['?', '#']) {
        raw.to_string()
    } else {
        return None;
    };
    canonical_pod_path(&path)
}

/// The pod path a COPY reads, or the reason it names none.
///
/// The source is the `Source` header, the `source` query parameter, or both if
/// they name one resource; the parameter's value is what the header would be.
/// NIP-98 signs the URL but no header, so when `signed`, the parameter is
/// required: from the header alone, whoever held the request before this server
/// could name any other resource the signer may read.
fn copy_source(req: &HttpRequest, signed: bool) -> Result<String, &'static str> {
    let host = scheme::request_host(req);
    let read = |raw: &str| normalise_copy_source(raw, &host).ok_or("invalid Source");
    let mut in_url = url::form_urlencoded::parse(req.query_string().as_bytes())
        .filter(|(name, _)| name == "source")
        .map(|(_, value)| value);
    let named = in_url.next();
    if in_url.next().is_some() {
        return Err("more than one source parameter");
    }
    let header = match req.headers().get("source") {
        Some(v) => Some(read(v.to_str().map_err(|_| "invalid Source")?)?),
        None => None,
    };
    let Some(named) = named else {
        if signed && header.is_some() {
            return Err("a signed COPY must name its source in the signed URL: \
                        add ?source= with the percent-encoded Source value");
        }
        return header.ok_or("Source header required");
    };
    let named = read(&named)?;
    if header.is_some_and(|h| h != named) {
        return Err("the Source header and the source parameter differ");
    }
    Ok(named)
}

async fn handle_copy(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ActixError> {
    let dest = req.uri().path().to_string();
    let auth_pk = extract_pubkey(&req).await?;
    let agent = agent_uri(auth_pk.as_ref());
    enforce_write_ctx(
        &state,
        &dest,
        AccessMode::Write,
        agent.as_deref(),
        req_origin(&req),
    )
    .await?;

    // Every credential but a `Bearer` (`dev-bearer` builds) is a signature.
    let signed = auth_pk.is_some()
        && !req
            .headers()
            .get(header::AUTHORIZATION)
            .is_some_and(|v| v.as_bytes().starts_with(b"Bearer "));
    let source = match copy_source(&req, signed) {
        Ok(s) => s,
        Err(why) => return Ok(HttpResponse::BadRequest().body(why)),
    };
    if !state.dotfiles.is_allowed(Path::new(&source)) {
        return Ok(HttpResponse::Forbidden().body("dotfile path denied by allowlist"));
    }
    // The Source is a read of another resource: it needs the same `acl:Read`
    // (sidecars and trail secrets: `acl:Control`) as a plain GET of it.
    enforce_read_ctx(&state, &source, agent.as_deref(), req_origin(&req)).await?;

    let (body, meta) = match state.storage.get(&source).await {
        Ok(v) => v,
        Err(PodError::NotFound(_)) => {
            return Ok(HttpResponse::NotFound().body("source resource not found"))
        }
        Err(e) => return Err(to_actix(e)),
    };

    // Same lockout guard as `handle_put` when the destination is a sidecar.
    if protected_resource_for_acl(&dest).is_some() {
        if let Err(refusal) = check_proposed_acl(
            &state,
            &req,
            &dest,
            &body,
            &meta.content_type,
            agent.as_deref(),
        )
        .await
        {
            return Ok(refusal.derived_response(
                "refused: the proposed ACL would not grant Control to the caller \
                 (use an absolute WebID, foaf:Agent, or acl:AuthenticatedAgent)",
            ));
        }
    }

    {
        // Released before the sidecar below takes its own stripe, so this
        // handler never holds two.
        let _write_guard = lock_resource(&*state.storage, &dest).await?;
        let quota = reserve_quota_for_size(&state, &dest, body.len() as u64).await?;
        let write = state.storage.put(&dest, body, &meta.content_type).await;
        finish_quota_reservation(&state, quota, write.is_ok()).await;
        write.map_err(to_actix)?;
    }

    // Copy the ACL sidecar only for a caller who holds Control on both the
    // source (to read it) and the destination (to write it), and only if the
    // copy keeps their own Control. Otherwise it is skipped: the resource
    // copy above stands, but no one gains or loses access through COPY.
    let src_acl = format!("{}.acl", source.trim_end_matches('/'));
    let dst_acl = format!("{}.acl", dest.trim_end_matches('/'));
    if let Ok((acl_body, acl_meta)) = state.storage.get(&src_acl).await {
        let origin = req_origin(&req);
        let permitted = enforce_read_ctx(&state, &src_acl, agent.as_deref(), origin)
            .await
            .is_ok()
            && enforce_write_ctx(
                &state,
                &dst_acl,
                AccessMode::Write,
                agent.as_deref(),
                origin,
            )
            .await
            .is_ok()
            && check_proposed_acl(
                &state,
                &req,
                &dst_acl,
                &acl_body,
                &acl_meta.content_type,
                agent.as_deref(),
            )
            .await
            .is_ok();
        if permitted {
            let _write_guard = lock_resource(&*state.storage, &dst_acl).await?;
            let quota = reserve_quota_for_size(&state, &dst_acl, acl_body.len() as u64).await?;
            let write = state
                .storage
                .put(&dst_acl, acl_body, &acl_meta.content_type)
                .await;
            finish_quota_reservation(&state, quota, write.is_ok()).await;
            write.map_err(to_actix)?;
        }
    }

    let mut rsp = HttpResponse::Created().finish();
    if let Ok(loc) = header::HeaderValue::from_str(&dest) {
        rsp.headers_mut().insert(header::LOCATION, loc);
    }
    Ok(rsp)
}

// ---------------------------------------------------------------------------
// Glob GET (JSS parity: handlers/get.mjs globHandler)
// ---------------------------------------------------------------------------

async fn handle_glob_get(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ActixError> {
    let raw_path = req.uri().path().to_string();
    // JSS only supports the pattern `{folder}/*`
    if !raw_path.ends_with("/*") {
        return Ok(HttpResponse::NotFound().body("unsupported glob pattern"));
    }
    let folder = &raw_path[..raw_path.len() - 1]; // strip trailing `*`
    let folder = if folder.ends_with('/') {
        folder.to_string()
    } else {
        format!("{folder}/")
    };

    // P0-1: the glob handler merges every RDF child in `folder` — gate it
    // on `acl:Read` of the folder so `GET /private/*` cannot bypass the
    // read-authz check applied to plain container GETs.
    let auth_pk = extract_pubkey(&req).await?;
    let agent = agent_uri(auth_pk.as_ref());
    let origin = req_origin(&req);
    let audience = enforce_read_ctx(&state, &folder, agent.as_deref(), origin).await?;

    // The same filter as a container listing (SP-WELLKNOWN-LISTING-DENYLIST):
    // a dotfile or server-state name the listing hides is not merged either.
    let children = list_visible(&state, &folder).await.map_err(to_actix)?;
    let mut merged = String::new();
    let mut audience = audience;

    for child in &children {
        if child.ends_with('/')
            || child.ends_with(".acl")
            || child.ends_with(".meta")
            || child.ends_with(".prov.ttl")
        {
            continue;
        }
        let child_path = format!("{folder}{child}");
        // Each child needs its own `acl:Read`; one that is refused (or is
        // pay-per-read, which a glob must not bill once per child) is left out.
        match enforce_read_inner(&state, &child_path, agent.as_deref(), origin, false).await {
            Ok(ResponseAudience::Private) => audience = ResponseAudience::Private,
            Ok(ResponseAudience::Public) => {}
            Err(_) => continue,
        }
        if let Ok((body, meta)) = state.storage.get(&child_path).await {
            if meta.content_type.contains("turtle")
                || meta.content_type.contains("n-triples")
                || meta.content_type.contains("n3")
            {
                if let Ok(text) = std::str::from_utf8(&body) {
                    merged.push_str(text);
                    merged.push('\n');
                }
            }
        }
    }

    if merged.is_empty() {
        return Ok(HttpResponse::NotFound().body("no matching RDF resources"));
    }

    let mut rsp = HttpResponse::Ok().content_type("text/turtle").body(merged);
    set_cache_policy(&mut rsp, "text/turtle", audience);
    Ok(rsp)
}

// ---------------------------------------------------------------------------
// Login + password reset (JSS parity: wired to IdP crate)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct LoginPasswordRequest {
    username: String,
    password: String,
}

/// Password login is **not implemented** in this build. Returning a synthetic
/// `200 { "message": "login endpoint active" }` (the previous behaviour) is a
/// security hazard: a client cannot distinguish it from a genuine successful
/// authentication and may treat the caller as logged in. Until a real
/// credential verifier is wired to the IdP crate, this returns
/// `501 Not Implemented` so no caller mistakes the stub for success.
async fn handle_login_password(body: web::Json<LoginPasswordRequest>) -> HttpResponse {
    let _ = (&body.username, &body.password);
    HttpResponse::NotImplemented().json(serde_json::json!({
        "error": "password login is not implemented on this pod"
    }))
}

#[derive(Debug, Deserialize)]
struct PasswordResetRequest {
    username: String,
}

/// Password reset is **not implemented**. The prior stub returned a plausible
/// "a reset link has been sent" success; that falsely signals a working reset
/// flow. Return `501 Not Implemented` instead of faking success.
async fn handle_password_reset_request(body: web::Json<PasswordResetRequest>) -> HttpResponse {
    let _ = &body.username;
    HttpResponse::NotImplemented().json(serde_json::json!({
        "error": "password reset is not implemented on this pod"
    }))
}

#[derive(Debug, Deserialize)]
struct PasswordChangeRequest {
    token: String,
    new_password: String,
}

/// Password change is **not implemented**. The prior stub returned
/// `200 { "message": "password changed" }` without changing anything — a
/// caller could believe a new password is in effect. Return
/// `501 Not Implemented` rather than fake success.
async fn handle_password_change(body: web::Json<PasswordChangeRequest>) -> HttpResponse {
    let _ = (&body.token, &body.new_password);
    HttpResponse::NotImplemented().json(serde_json::json!({
        "error": "password change is not implemented on this pod"
    }))
}

// ---------------------------------------------------------------------------
// Payment endpoint (JSS parity: GET /pay/.info)
// ---------------------------------------------------------------------------

async fn handle_pay_info(state: web::Data<AppState>) -> HttpResponse {
    let body = solid_pod_rs::payments::pay_info(&state.pay_config);
    HttpResponse::Ok()
        .content_type("application/json")
        .json(body)
}

// ---------------------------------------------------------------------------
// WAC-gated CORS proxy endpoint — GET /proxy?url=<url>
//
// Proxies HTTP requests to external URLs after WAC authentication and
// SSRF validation. Defence-in-depth:
//   1. WAC auth required (reuses existing NIP-98 auth).
//   2. Target URL validated against SSRF blocklist (no private/loopback IPs).
//   3. Byte cap enforced (default 50 MB).
//   4. Redirect targets re-validated against SSRF blocklist.
//   5. Sensitive response headers stripped (Set-Cookie, Authorization).
//   6. X-Upstream-Authorization header forwarded if present.
// ---------------------------------------------------------------------------

/// Default byte cap for proxied responses (50 MiB).
pub const DEFAULT_PROXY_BYTE_CAP: usize = 50 * 1024 * 1024;

/// Query parameters for the proxy endpoint.
#[derive(Debug, Deserialize)]
struct ProxyQuery {
    url: String,
}

/// Headers that are stripped from the proxied response for security.
const STRIPPED_RESPONSE_HEADERS: &[&str] = &[
    "set-cookie",
    "set-cookie2",
    "authorization",
    "www-authenticate",
    "proxy-authenticate",
    "proxy-authorization",
];

/// Validate that a URL target is safe for proxying (SSRF protection) and
/// return the approved target: the URL and every address its host resolved
/// to, all of them judged.
///
/// This is the shared outbound check,
/// [`solid_pod_rs::security::ssrf::approve_url`] (strict policy): `http` and
/// `https` only; IP-literal hosts judged as parsed (decimal, octal, hex and
/// IPv4-embedding IPv6 spellings included); known metadata names refused
/// without a lookup; and a refusal if **any** resolved address is loopback,
/// private, link-local, CGNAT, multicast, reserved or metadata space. The
/// caller connects only to the approved addresses
/// ([`build_pinned_proxy_client`]) and re-runs this check on every redirect
/// hop.
// Returns the ready-to-send error response, the usual actix early-return
// shape; actix-web 4.18 grew `HttpResponse` past clippy's 128-byte threshold,
// and boxing it would only add a deref at every call site.
#[allow(clippy::result_large_err)]
async fn validate_proxy_target(
    target: &str,
) -> Result<solid_pod_rs::security::ApprovedTarget, HttpResponse> {
    use solid_pod_rs::security::SsrfError;
    if url::Url::parse(target).is_err() {
        return Err(
            HttpResponse::BadRequest().json(serde_json::json!({"error": "invalid target URL"}))
        );
    }
    match solid_pod_rs::security::approve_url(target).await {
        Ok(approved) => Ok(approved),
        Err(SsrfError::UnsupportedScheme(scheme)) => Err(HttpResponse::BadRequest()
            .json(serde_json::json!({"error": format!("unsupported scheme: {scheme}")}))),
        Err(SsrfError::MissingHost(_)) => {
            Err(HttpResponse::BadRequest()
                .json(serde_json::json!({"error": "target URL has no host"})))
        }
        Err(_) => Err(HttpResponse::Forbidden()
            .json(serde_json::json!({"error": "target URL blocked by SSRF policy"}))),
    }
}

/// Build an outbound proxy client that can reach only `target`'s approved
/// addresses: DNS pinned, no environment proxy, redirects never followed
/// (each hop is re-validated and re-pinned by the caller).
fn build_pinned_proxy_client(
    target: &solid_pod_rs::security::ApprovedTarget,
) -> Result<reqwest::Client, ActixError> {
    solid_pod_rs::security::pinned_client_builder(target)
        .build()
        .map_err(|e| actix_web::error::ErrorInternalServerError(format!("proxy client: {e}")))
}

/// `true` when `a` and `b` share scheme, host and effective port. Used to
/// decide whether a caller-supplied upstream credential may follow a redirect.
fn same_origin(a: &str, b: &str) -> bool {
    match (url::Url::parse(a), url::Url::parse(b)) {
        (Ok(a), Ok(b)) => {
            a.scheme() == b.scheme()
                && a.host_str() == b.host_str()
                && a.port_or_known_default() == b.port_or_known_default()
        }
        _ => false,
    }
}

async fn handle_proxy(
    req: HttpRequest,
    _state: web::Data<AppState>,
    query: web::Query<ProxyQuery>,
) -> Result<HttpResponse, ActixError> {
    // 1. WAC authentication — require an authenticated agent.
    let auth_pk = extract_pubkey(&req).await?;
    let agent = agent_uri(auth_pk.as_ref());
    if agent.is_none() {
        return Ok(HttpResponse::Unauthorized()
            .json(serde_json::json!({"error": "authentication required"})));
    }

    let origin_url = query.url.clone();
    let mut current_url = query.url.clone();
    let mut redirect_count = 0u8;
    const MAX_REDIRECTS: u8 = 5;
    const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
    let started = Instant::now();

    let byte_cap = std::env::var("PROXY_BYTE_CAP")
        .ok()
        .and_then(|v| {
            solid_pod_rs::config::sources::parse_size(&v)
                .map(|u| u as usize)
                .ok()
        })
        .unwrap_or(DEFAULT_PROXY_BYTE_CAP);

    loop {
        let Some(remaining) = TOTAL_TIMEOUT.checked_sub(started.elapsed()) else {
            return Ok(HttpResponse::GatewayTimeout()
                .json(serde_json::json!({"error": "proxy operation timed out"})));
        };
        // Validate + DNS-resolve EVERY hop (initial request and each redirect
        // target), then pin the outbound client to the resolved IP so the
        // socket connects to exactly the vetted address (DNS-rebinding guard).
        let approved = match validate_proxy_target(&current_url).await {
            Ok(approved) => approved,
            Err(rsp) => return Ok(rsp),
        };
        let client = build_pinned_proxy_client(&approved)?;

        let mut upstream_req = client.get(approved.url().as_str()).timeout(remaining);

        // Forward X-Upstream-Authorization if present, but only while the hop
        // still targets the original origin (scheme, host and port): a
        // redirect must never carry the credential to another origin or
        // downgrade it to cleartext.
        if let Some(auth_val) = req
            .headers()
            .get("x-upstream-authorization")
            .and_then(|v| v.to_str().ok())
            .filter(|_| same_origin(&origin_url, &current_url))
        {
            upstream_req = upstream_req.header("Authorization", auth_val);
        }

        let response = upstream_req
            .send()
            .await
            .map_err(|e| actix_web::error::ErrorBadGateway(format!("upstream error: {e}")))?;

        // Handle redirects with SSRF re-validation.
        if response.status().is_redirection() {
            if redirect_count >= MAX_REDIRECTS {
                return Ok(HttpResponse::BadGateway()
                    .json(serde_json::json!({"error": "too many redirects"})));
            }
            if let Some(location) = response.headers().get("location") {
                let loc_str = location
                    .to_str()
                    .map_err(|_| actix_web::error::ErrorBadGateway("invalid redirect location"))?;
                // Resolve relative redirects against current URL.
                let base = url::Url::parse(&current_url)
                    .map_err(|_| actix_web::error::ErrorBadGateway("invalid current URL"))?;
                let resolved = base
                    .join(loc_str)
                    .map_err(|_| actix_web::error::ErrorBadGateway("invalid redirect URL"))?;
                current_url = resolved.to_string();
                redirect_count += 1;
                continue;
            }
            return Ok(HttpResponse::BadGateway()
                .json(serde_json::json!({"error": "redirect without location"})));
        }

        // Read the response body with byte cap enforcement.
        let upstream_status = response.status().as_u16();
        let upstream_content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        if response
            .content_length()
            .is_some_and(|length| length > byte_cap as u64)
        {
            return Ok(HttpResponse::PayloadTooLarge().json(serde_json::json!({
                "error": "proxied response exceeds byte cap",
                "limit": byte_cap
            })));
        }

        // Collect response headers, stripping sensitive ones.
        let mut forwarded_headers: Vec<(String, String)> = Vec::new();
        for (name, value) in response.headers() {
            let name_lower = name.as_str().to_ascii_lowercase();
            if STRIPPED_RESPONSE_HEADERS.contains(&name_lower.as_str()) {
                continue;
            }
            // Skip hop-by-hop headers.
            if matches!(
                name_lower.as_str(),
                "transfer-encoding" | "connection" | "keep-alive" | "trailer" | "upgrade"
            ) {
                continue;
            }
            if let Ok(val_str) = value.to_str() {
                forwarded_headers.push((name_lower, val_str.to_string()));
            }
        }

        let mut stream = response.bytes_stream();
        let mut body_bytes = Vec::with_capacity(byte_cap.min(64 * 1024));
        while let Some(chunk) = stream.next().await {
            let chunk =
                chunk.map_err(|e| actix_web::error::ErrorBadGateway(format!("body read: {e}")))?;
            if body_bytes.len().saturating_add(chunk.len()) > byte_cap {
                return Ok(HttpResponse::PayloadTooLarge().json(serde_json::json!({
                    "error": "proxied response exceeds byte cap",
                    "limit": byte_cap
                })));
            }
            body_bytes.extend_from_slice(&chunk);
        }

        // Build the response.
        let mut rsp = HttpResponse::build(
            StatusCode::from_u16(upstream_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        );
        rsp.insert_header(("Content-Type", upstream_content_type.as_str()));
        rsp.insert_header(("X-Proxy-Status", upstream_status.to_string()));

        // Forward non-sensitive headers.
        for (name, value) in &forwarded_headers {
            if let Ok(hname) = header::HeaderName::from_bytes(name.as_bytes()) {
                if let Ok(hval) = header::HeaderValue::from_str(value) {
                    rsp.insert_header((hname, hval));
                }
            }
        }

        return Ok(rsp.body(body_bytes));
    }
}

// ---------------------------------------------------------------------------
// Percent-decode + dotdot re-check middleware
// ---------------------------------------------------------------------------

/// Actix middleware that rejects requests containing `..` path-traversal sequences.
pub struct PathTraversalGuard;

impl<S, B> Transform<S, ServiceRequest> for PathTraversalGuard
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;
    type Error = ActixError;
    type InitError = ();
    type Transform = PathTraversalGuardMiddleware<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(PathTraversalGuardMiddleware { service }))
    }
}

/// Per-request service instance produced by [`PathTraversalGuard`].
pub struct PathTraversalGuardMiddleware<S> {
    service: S,
}

impl<S, B> Service<ServiceRequest> for PathTraversalGuardMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;
    type Error = ActixError;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    actix_web::dev::forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        // Decode the raw path twice so that `%252e%252e` → `%2e%2e` →
        // `..` can be caught even though NormalizePath already ran once.
        let raw = req.path().to_string();
        if path_is_traversal(&raw) {
            let rsp = HttpResponse::BadRequest().body("invalid path: traversal rejected");
            let sr = req.into_response(rsp.map_into_boxed_body());
            return Box::pin(async move { Ok(sr.map_into_right_body()) });
        }
        let fut = self.service.call(req);
        Box::pin(async move {
            let resp = fut.await?;
            Ok(resp.map_into_left_body())
        })
    }
}

fn path_is_traversal(path: &str) -> bool {
    // Two passes of percent-decode catches double-encoding.
    let once: String = percent_decode_str(path).decode_utf8_lossy().into_owned();
    let twice: String = percent_decode_str(&once).decode_utf8_lossy().into_owned();
    for seg in once.split('/').chain(twice.split('/')) {
        if seg == ".." || seg == "." {
            return true;
        }
    }
    // Also flag any raw escape sequences that decode to a traversal
    // segment even when buried inside a component (e.g. `foo%2f..%2fbar`).
    twice.contains("/../") || twice.starts_with("../") || twice.ends_with("/..")
}

// ---------------------------------------------------------------------------
// JSS-compatible CORS response headers
// ---------------------------------------------------------------------------

/// Adds the same CORS envelope JSS emits from its global `onRequest` hook.
///
/// When `allowed_origins` is non-empty, the `Access-Control-Allow-Origin`
/// header is only reflected for origins in the list; requests from other
/// origins receive no ACAO header. When the list is empty (default), the
/// request `Origin` is echoed back (wildcard-equivalent, suitable for local dev).
pub struct CorsHeaders {
    pub allowed_origins: Arc<Vec<String>>,
}

impl<S, B> Transform<S, ServiceRequest> for CorsHeaders
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = ActixError;
    type InitError = ();
    type Transform = CorsHeadersMiddleware<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(CorsHeadersMiddleware {
            service,
            allowed_origins: self.allowed_origins.clone(),
        }))
    }
}

/// Per-request service instance produced by [`CorsHeaders`].
pub struct CorsHeadersMiddleware<S> {
    service: S,
    allowed_origins: Arc<Vec<String>>,
}

impl<S, B> Service<ServiceRequest> for CorsHeadersMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = ActixError;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    actix_web::dev::forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let origin = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let allowed = self.allowed_origins.clone();
        let fut = self.service.call(req);
        Box::pin(async move {
            let mut resp = fut.await?;
            add_cors_headers(resp.headers_mut(), origin.as_deref(), &allowed);
            // Never let a browser second-guess the type a writer stored: a
            // text/plain upload that sniffs as HTML would run as the pod
            // origin. Applied to every response of the app.
            if !resp.headers().contains_key(header::X_CONTENT_TYPE_OPTIONS) {
                resp.headers_mut().insert(
                    header::X_CONTENT_TYPE_OPTIONS,
                    header::HeaderValue::from_static("nosniff"),
                );
            }
            Ok(resp)
        })
    }
}

/// `Access-Control-Expose-Headers` value stamped on every pod response.
///
/// Matches JSS 0.0.221 `getCorsHeaders` (`src/ldp/headers.js`): the 0.0.221
/// delta (PR #629) adds `Accept-Query`, `Last-Modified` and `WWW-Authenticate`
/// so cross-origin clients can read the auth challenge, cache validators and
/// the query-format advertisement. `Accept-Query` is exposed for parity; this
/// server does not emit it yet (no QUERY method), so listing it is inert.
pub(crate) const CORS_EXPOSE_HEADERS: &str = "Accept-Patch, Accept-Post, Accept-Query, Accept-Ranges, Allow, Content-Length, Content-Range, Content-Type, ETag, Last-Modified, Link, Location, Updates-Via, WAC-Allow, WWW-Authenticate, X-Cost, X-Balance, X-Pay-Currency";

fn add_cors_headers(headers: &mut header::HeaderMap, origin: Option<&str>, allowed: &[String]) {
    // Handler-authoritative CORS (JSS #548 parity): the git smart-HTTP and
    // forge surfaces stamp their own deliberate `*` CORS trio (those
    // protocols are anonymously clonable by design, and browser git clients
    // need the `WWW-Authenticate` challenge to be CORS-readable even when
    // the pod's app allowlist would block the origin). When a handler has
    // already set `Access-Control-Allow-Origin`, defer to it instead of
    // clobbering — previously this was mode-dependent (wildcard mode
    // overwrote, allowlist mode preserved), which made git/forge CORS
    // inconsistent across deployments.
    if headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN) {
        return;
    }
    // Determine the effective ACAO value and whether credentials may be
    // allowed. The web platform forbids combining a credentialed response
    // (`Access-Control-Allow-Credentials: true`) with a reflected/wildcard
    // origin — doing so lets *any* site read authenticated responses. So:
    //
    //   * allowlist configured + origin in it  → reflect the origin AND allow
    //     credentials (the safe, intended cross-origin case);
    //   * allowlist configured + origin absent → emit no CORS headers (block);
    //   * no allowlist (dev/wildcard mode)      → emit `*` and DO NOT allow
    //     credentials — never reflect an arbitrary origin with credentials.
    let (origin_value, allow_credentials): (String, bool) = if allowed.is_empty() {
        ("*".to_string(), false)
    } else {
        match origin.filter(|o| allowed.iter().any(|a| a == *o)) {
            Some(o) => (o.to_string(), true),
            // Origin not in the allowlist — skip all CORS headers so the
            // browser's CORS check fails.
            None => return,
        }
    };

    let mut pairs = vec![
        ("access-control-allow-origin", origin_value.as_str()),
        (
            "access-control-allow-methods",
            "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS",
        ),
        (
            "access-control-allow-headers",
            "Accept, Authorization, Content-Type, DPoP, Git-Protocol, If-Match, If-None-Match, Link, Range, Slug, Origin",
        ),
        (
            "access-control-expose-headers",
            CORS_EXPOSE_HEADERS,
        ),
        ("access-control-max-age", "86400"),
    ];
    // Only advertise credentials support for an allowlisted, non-wildcard
    // origin. Never with `*`.
    if allow_credentials {
        pairs.push(("access-control-allow-credentials", "true"));
    }

    for (name, value) in pairs {
        if let (Ok(name), Ok(value)) = (
            header::HeaderName::from_lowercase(name.as_bytes()),
            header::HeaderValue::from_str(value),
        ) {
            headers.insert(name, value);
        }
    }
}

// ---------------------------------------------------------------------------
// Sprint 11 (row 158): top-level 5xx logging middleware.
//
// JSS ref: commit 5b34d72 (#312) — "Top-level Fastify error handler,
// full stack on 5xx". Mirror the behaviour in actix: intercept any
// response whose status is 5xx, emit a structured `tracing::error!`
// with the method, path, status, error chain, and (when
// `RUST_BACKTRACE=1`) a captured backtrace. The response body is not
// altered; we only observe.
// ---------------------------------------------------------------------------

/// Observes outbound responses and logs 5xx results with the full
/// error chain. Pass-through on 2xx/3xx/4xx. Shaped as an actix
/// [`Transform`] so it slots into the middleware stack in
/// [`build_app`].
pub struct ErrorLoggingMiddleware;

impl<S, B> Transform<S, ServiceRequest> for ErrorLoggingMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = ActixError;
    type InitError = ();
    type Transform = ErrorLoggingMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(ErrorLoggingMiddlewareService { service }))
    }
}

/// Per-request service instance produced by [`ErrorLoggingMiddleware`].
pub struct ErrorLoggingMiddlewareService<S> {
    service: S,
}

impl<S, B> Service<ServiceRequest> for ErrorLoggingMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = ActixError;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    actix_web::dev::forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        // Snapshot fields we need for the log line before the request
        // moves into the inner service.
        let method = req.method().as_str().to_string();
        let path = req.path().to_string();

        let fut = self.service.call(req);
        Box::pin(async move {
            let response = fut.await?;
            let status = response.status();
            if status.is_server_error() {
                log_5xx(&method, &path, status, response.response().error());
            }
            Ok(response)
        })
    }
}

/// Emit the structured 5xx log line. Captures a backtrace only when
/// `RUST_BACKTRACE=1` is set so production logs don't bloat unless the
/// operator opted in.
fn log_5xx(method: &str, path: &str, status: StatusCode, error: Option<&actix_web::Error>) {
    // Full error chain — include `source()` walk so downstream
    // `PodError` variants surface instead of being swallowed by
    // actix's top-level wrapper.
    let chain = match error {
        Some(e) => format_error_chain(e),
        None => "<no error attached to response>".to_string(),
    };

    let backtrace = if std::env::var("RUST_BACKTRACE").ok().as_deref() == Some("1") {
        Some(std::backtrace::Backtrace::force_capture().to_string())
    } else {
        None
    };

    tracing::error!(
        target: "solid_pod_rs_server::http",
        method = %method,
        path = %path,
        status = %status.as_u16(),
        error.chain = %chain,
        backtrace = backtrace.as_deref().unwrap_or(""),
        "5xx response"
    );
}

/// Walk an actix `Error` + its `source()` chain into a single
/// human-readable string (one segment per cause, separated by ` -> `).
///
/// `actix_web::Error` does not expose a stable `source()` accessor,
/// and `ResponseError` in actix-web 4 does not extend
/// [`std::error::Error`]. We surface the `Display` form of the
/// response error (which captures the message operators care about
/// on 5xx) and append the actix `Debug` dump for deep diagnosis —
/// the dump already includes the inner cause chain that actix-http
/// preserves internally.
fn format_error_chain(e: &actix_web::Error) -> String {
    let summary = format!("{}", e.as_response_error());
    let debug = format!("{e:?}");
    if debug == summary || debug.is_empty() {
        summary
    } else {
        format!("{summary} -> {debug}")
    }
}

// ---------------------------------------------------------------------------
// Dotfile allowlist middleware
// ---------------------------------------------------------------------------

/// The mount prefixes of compiled-in app plugins, which own every path
/// beneath them (no pod resource lives there).
#[cfg(feature = "forge")]
const PLUGIN_PREFIXES: &[&str] = &["/forge"];
#[cfg(not(feature = "forge"))]
const PLUGIN_PREFIXES: &[&str] = &[];

/// True when `path` is the mount of a compiled-in app plugin or lies under
/// it, so the [`DotfileGuard`] defers to the plugin (SP-PAR-291).
///
/// The match is on a whole path segment (`/forge` or `/forge/...`, never
/// `/forgery`), on the raw request path, and a path with a `.` or `..`
/// segment (also percent-encoded, also double-encoded) never qualifies, so a
/// plugin prefix cannot be used to walk out to a protected dotfile such as
/// `/forge/../.env`.
fn plugin_prefix_owns(path: &str) -> bool {
    if path_is_traversal(path) {
        return false;
    }
    PLUGIN_PREFIXES.iter().any(|p| {
        path.strip_prefix(p)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Actix middleware that blocks dotfile paths unless they appear on the allowlist.
pub struct DotfileGuard {
    allow: Arc<DotfileAllowlist>,
    hosts: Option<Arc<HostPolicy>>,
    notifications: bool,
}

/// `Host` allow-list enforced by [`DotfileGuard`] (security review M1).
///
/// A request whose effective host (the plain `Host` header, or the
/// forwarding headers behind `trust_proxy`) is not on the list is refused with
/// `421 Misdirected Request` before any handler runs, so a client cannot
/// address the server under a name it does not serve.
pub struct HostPolicy {
    /// Permitted hosts (`host` or `host:port`, case-insensitive).
    pub allowed: Vec<String>,
    /// Honour `X-Forwarded-Host` / `Forwarded` when computing the host.
    pub trust_proxy: bool,
}

impl DotfileGuard {
    pub fn new(allow: Arc<DotfileAllowlist>) -> Self {
        Self {
            allow,
            hosts: None,
            notifications: false,
        }
    }

    /// Let `GET /.notifications` (the WebSocket upgrade, and nothing else: no
    /// other method) through: set only when the
    /// notification route is mounted, so with it off the name stays a refused
    /// dotfile like any other (SP-PAR-279).
    pub fn with_notifications_route(mut self, mounted: bool) -> Self {
        self.notifications = mounted;
        self
    }

    /// Also enforce a `Host` allow-list; an empty list changes nothing.
    pub fn with_host_policy(mut self, policy: HostPolicy) -> Self {
        if !policy.allowed.is_empty() {
            self.hosts = Some(Arc::new(policy));
        }
        self
    }
}

impl<S, B> Transform<S, ServiceRequest> for DotfileGuard
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;
    type Error = ActixError;
    type InitError = ();
    type Transform = DotfileGuardMiddleware<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(DotfileGuardMiddleware {
            service,
            allow: self.allow.clone(),
            hosts: self.hosts.clone(),
            notifications: self.notifications,
        }))
    }
}

/// Per-request service instance produced by [`DotfileGuard`].
pub struct DotfileGuardMiddleware<S> {
    service: S,
    allow: Arc<DotfileAllowlist>,
    hosts: Option<Arc<HostPolicy>>,
    notifications: bool,
}

impl<S, B> Service<ServiceRequest> for DotfileGuardMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;
    type Error = ActixError;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    actix_web::dev::forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        if let Some(p) = &self.hosts {
            let host = scheme::host_with(req.request(), None, p.trust_proxy);
            if !scheme::host_allowed(&host, &p.allowed) {
                let rsp = HttpResponse::build(actix_web::http::StatusCode::MISDIRECTED_REQUEST)
                    .body("host not served here");
                let sr = req.into_response(rsp.map_into_boxed_body());
                return Box::pin(async move { Ok(sr.map_into_right_body()) });
            }
        }
        let path = req.path().to_string();
        // Whitelist the well-known discovery paths even though they
        // contain a dotfile component — they are part of Solid's stable
        // interop surface. `/pay/.*` is the same case: the payment control
        // surface (`.info`, `.balance`, `.deposit`, `.offers`, `.sell`,
        // `.swap`, `.pool`) is dot-prefixed protocol endpoints, not pod
        // dotfiles, so the dotfile allowlist must not shadow them.
        // An app-plugin mount (`/forge`) owns its whole prefix: its routes are
        // registered ahead of the pod handlers, so the plugin, not the pod
        // store, answers and applies its own dot-segment rules (JSS `#206`).
        let allow_system_route = path.starts_with("/.well-known/")
            || path == "/.pods"
            || path.starts_with("/pay/")
            || (self.notifications
                && path == "/.notifications"
                && req.method() == actix_web::http::Method::GET)
            || plugin_prefix_owns(&path);
        if !allow_system_route {
            let pb = PathBuf::from(&path);
            if !self.allow.is_allowed(Path::new(&pb)) {
                let rsp = HttpResponse::Forbidden().body("dotfile path denied by allowlist");
                let sr = req.into_response(rsp.map_into_boxed_body());
                return Box::pin(async move { Ok(sr.map_into_right_body()) });
            }
        }
        let fut = self.service.call(req);
        Box::pin(async move {
            let resp = fut.await?;
            Ok(resp.map_into_left_body())
        })
    }
}

// ---------------------------------------------------------------------------
// Git control panel API helpers (feature = "git")
// ---------------------------------------------------------------------------

#[cfg(feature = "git")]
pub(crate) fn pod_repo_path(state: &AppState, pubkey: &str) -> Option<PathBuf> {
    if pubkey.len() != 64 || !pubkey.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    state.data_root.as_ref().map(|root| root.join(pubkey))
}

/// Provenance composition hook (ADR-059 Phase 5): after a SUCCESSFUL LDP write
/// to a **git-backed** pod, record the write through the single canonical
/// [`ProvenanceLog::record`] path — the cheap, always-on git-mark **always**,
/// plus the expensive Bitcoin block-trail anchor **opt-in** when the resource's
/// ACL carries a `ProvenanceAnchor` condition. A PROV-O sidecar is persisted
/// at `<resource>.prov.ttl`.
///
/// **Single path — no parallel mark call.** This composes via
/// [`ProvenanceLog`]; it does *not* call `ShellGitMarker::mark_write` directly.
/// `ProvenanceLog::record` runs the git-mark, then conditionally the anchor
/// (per the resolved [`AnchorPolicy`]), binding the anchor's `state_hash` to
/// the git commit SHA (master-plan §2.3). The `Epoch` policy batches the SHA
/// into the per-pod epoch ([`handlers::prov::epoch_push_and_maybe_anchor`]) so
/// one Bitcoin tx notarises many commits (ADR-059 D5).
///
/// **Additive and best-effort by contract.** The LDP write has *already*
/// succeeded and the HTTP response is already determined when this runs. Every
/// failure — no git binary, a commit error, an anchor error, a sidecar-write
/// error — is logged at `warn` and swallowed: a provenance failure must NEVER
/// change the write's response status. A failed *anchor* never fails the write
/// and never suppresses the git-mark sidecar.
///
/// **git-backed-only.** A mark is produced only when `data_root` is configured
/// AND a git repository exists at `data_root/{pod}/.git`. Non-git / in-memory /
/// cloud-backed pods are skipped silently.
///
/// **No recursive marking.** Writes to ACL/meta/provenance sidecars
/// (`*.acl`, `*.meta`, `*.prov.ttl`) are skipped — marking a `.prov.ttl` would
/// recurse, and ACL/meta writes are control-plane, not content.
#[cfg(feature = "git")]
async fn git_mark_write(
    state: &AppState,
    resource_path: &str,
    agent: Option<&str>,
    message: &str,
) -> ProvenanceReceipt {
    use solid_pod_rs::provenance::{prov_ttl, AnchorPolicy, ProvenanceLog};
    use solid_pod_rs_git::mark::ShellGitMarker;

    // Skip control-plane / provenance sidecars — never mark these, and never
    // recurse on our own `.prov.ttl` output.
    if resource_path.ends_with(".acl")
        || resource_path.ends_with(".meta")
        || resource_path.ends_with(".prov.ttl")
    {
        return ProvenanceReceipt::skipped(resource_path, ProvenanceSkip::ExcludedPath);
    }
    // Containers (trailing slash) are not file writes — nothing to commit.
    if resource_path.ends_with('/') {
        return ProvenanceReceipt::skipped(resource_path, ProvenanceSkip::Container);
    }

    // data_root is required to locate the pod repo on disk.
    let Some(data_root) = state.data_root.as_ref() else {
        return ProvenanceReceipt::skipped(resource_path, ProvenanceSkip::NotConfigured);
    };

    // The pod is the first path segment; the repo lives at data_root/{pod}.
    let trimmed = resource_path.trim_start_matches('/');
    let mut segments = trimmed.splitn(2, '/');
    let pod = segments.next().unwrap_or("");
    let rel = segments.next().unwrap_or("");
    if pod.is_empty() || rel.is_empty() {
        return ProvenanceReceipt::skipped(resource_path, ProvenanceSkip::UnresolvablePath);
    }
    let repo = data_root.join(pod);

    // git-backed check: a `.git` dir must exist at the pod root. Non-git pods
    // are skipped silently — this is the runtime guard that keeps memory /
    // cloud pods unaffected even when the `git` feature is compiled in.
    if !repo.join(".git").is_dir() {
        return ProvenanceReceipt::skipped(resource_path, ProvenanceSkip::NotGitBacked);
    }

    let agent_did = agent.unwrap_or("urn:solid:anonymous");
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Resolve this resource's anchor policy from its effective ACL (the
    // `ProvenanceAnchor` condition → HighValue/Epoch; absent → Never).
    let (policy, ticker_override) =
        handlers::prov::resolve_anchor_policy(state, resource_path).await;

    // Build the composition log: cheap git-marker ALWAYS; expensive anchorer
    // ONLY when the policy wants it AND the pod is configured for anchoring.
    // For `Epoch` the anchorer is still needed (to anchor the batch root on
    // close), so build it for any anchoring policy.
    let marker = std::sync::Arc::new(ShellGitMarker::new());
    let anchorer_bundle = if matches!(policy, AnchorPolicy::Never) {
        None
    } else {
        handlers::prov::build_anchorer(state, ticker_override.as_deref()).await
    };
    let (log, ticker, network) = match &anchorer_bundle {
        Some((anchorer, ticker, network)) => (
            ProvenanceLog::with_anchorer(marker.clone(), anchorer.clone()),
            ticker.clone(),
            network.clone(),
        ),
        // No anchorer available (or policy Never): git-mark-only log.
        None => (
            ProvenanceLog::new(marker.clone()),
            String::new(),
            String::new(),
        ),
    };

    // `record()` anchors INLINE only for HighValue (high_value=true). Epoch
    // defers to the accumulator below, so we pass it as Never to `record` and
    // batch the SHA ourselves; HighValue/Never flow straight through.
    let record_policy = match policy {
        AnchorPolicy::Epoch => AnchorPolicy::Never,
        other => other,
    };
    let high_value = matches!(policy, AnchorPolicy::HighValue) && anchorer_bundle.is_some();

    // SINGLE canonical path: compose via ProvenanceLog::record (git-mark always,
    // anchor opt-in). A git-mark failure is the only hard error (the write
    // already succeeded, so we just log + return).
    let write_record = solid_pod_rs::provenance::WriteRecord {
        repo: &repo,
        path: rel,
        agent_did,
        message,
        policy: record_policy,
        high_value,
        ticker: &ticker,
        network: &network,
        created,
    };
    // ADR-2004: `record_receipt` reports each tier separately instead of
    // collapsing a failed git-mark into an error the caller could only log and
    // discard. The write has already succeeded; what changes here is that the
    // caller now learns WHICH provenance tier it actually got.
    let mut receipt = log.record_receipt(write_record).await;
    // `record_receipt` only sees the repo-relative path; restore the full
    // pod-relative resource path (`/{pod}/{rel}`).
    receipt.resource = resource_path.to_string();

    let Some(git) = receipt.mark.clone() else {
        // The bytes are stored but nothing records the write. Still not an
        // HTTP error (the LDP write succeeded), but no longer invisible: the
        // typed receipt goes back to the handler, which surfaces it.
        tracing::warn!(
            target: "solid_pod_rs_server::git_mark",
            resource = %resource_path,
            "provenance record failed (write already succeeded): {}",
            receipt.mark_error.as_deref().unwrap_or("unspecified")
        );
        return receipt;
    };
    if let Some(err) = &receipt.anchor_error {
        // A failed anchor never suppresses the git-mark, but it must not be
        // silently downgraded to "marked" either.
        tracing::warn!(
            target: "solid_pod_rs_server::git_mark",
            resource = %resource_path,
            commit = %git.commit_sha,
            "block-trail anchor failed (git-mark stands): {err}"
        );
    }
    let mark = solid_pod_rs::provenance::ProvenanceMark {
        resource: resource_path.to_string(),
        git: git.clone(),
        anchor: receipt.anchor.clone(),
        agent_did: agent_did.to_string(),
        created,
    };

    // Epoch policy: batch the freshly-produced commit SHA; anchor the batch
    // root once when the epoch fills (best-effort — a failed batch anchor never
    // fails the write nor the git-mark).
    if matches!(policy, AnchorPolicy::Epoch) {
        if let Some((anchorer, _, _)) = &anchorer_bundle {
            match handlers::prov::epoch_push_and_maybe_anchor(
                state,
                anchorer,
                &ticker,
                &network,
                &mark.git.commit_sha,
            )
            .await
            {
                Ok(Some(closed)) => tracing::debug!(
                    target: "solid_pod_rs_server::git_mark",
                    root = %closed.root,
                    n = closed.commits.len(),
                    "epoch anchored (one tx notarises {} commits)", closed.commits.len()
                ),
                Ok(None) => {}
                Err(e) => tracing::warn!(
                    target: "solid_pod_rs_server::git_mark",
                    "epoch batch/anchor failed (swallowed): {e}"
                ),
            }
        }
    }

    // Persist the PROV-O sidecar at <resource>.prov.ttl. This write also fires
    // the FS-watch StorageEvent the `Updates-via` notification stream relays,
    // so subscribers see the new mark. It ends in `.prov.ttl`, so the skip
    // guard above prevents any recursion.
    let ttl = prov_ttl(&mark);
    let sidecar = format!("{resource_path}.prov.ttl");
    if let Err(e) = state
        .storage
        .put(&sidecar, Bytes::from(ttl.into_bytes()), "text/turtle")
        .await
    {
        tracing::warn!(
            target: "solid_pod_rs_server::git_mark",
            sidecar = %sidecar,
            "provenance sidecar write failed: {e}"
        );
        // The commit stands, so the receipt keeps its `local-mark-committed`
        // stage; the sidecar fault is reported alongside it.
        receipt.mark_error = Some(format!("PROV-O sidecar write failed: {e}"));
        return receipt;
    }

    tracing::debug!(
        target: "solid_pod_rs_server::git_mark",
        resource = %resource_path,
        commit = %mark.git.commit_sha,
        stage = %receipt.stage(),
        "provenance recorded"
    );
    receipt
}

/// No-op shim when the `git` feature is disabled, so the write handlers can
/// call `git_mark_write(...)` unconditionally without per-call-site `cfg`.
#[cfg(not(feature = "git"))]
#[inline]
async fn git_mark_write(
    _state: &AppState,
    resource_path: &str,
    _agent: Option<&str>,
    _message: &str,
) -> ProvenanceReceipt {
    ProvenanceReceipt::skipped(resource_path, ProvenanceSkip::NotConfigured)
}

/// The pod owner's pubkey when the request's NIP-98 credential names it;
/// otherwise the answer to send: `401` ("Authentication required"), or `429`
/// when the credential's replay-guard partition is full.
///
/// For reads. A route that takes a body calls [`require_pod_owner_with_body`]:
/// this one cannot tell whether the body is the one the owner signed.
#[cfg(feature = "git")]
// Returns the ready-to-send refusal, the usual actix early-return shape (as
// `handlers::pay::require_did`); boxing it would only add a deref per caller.
#[allow(clippy::result_large_err)]
pub(crate) async fn require_pod_owner(
    req: &HttpRequest,
    pod_pubkey: &str,
) -> Result<String, HttpResponse> {
    require_pod_owner_with_body(req, pod_pubkey, None).await
}

/// [`require_pod_owner`] for a request with a body: the credential must also
/// carry a `payload` tag equal to the hash of `body` (AUD-010).
#[cfg(feature = "git")]
// Returns the ready-to-send refusal, the usual actix early-return shape (as
// `handlers::pay::require_did`); boxing it would only add a deref per caller.
#[allow(clippy::result_large_err)]
pub(crate) async fn require_pod_owner_with_body(
    req: &HttpRequest,
    pod_pubkey: &str,
    body: Option<&[u8]>,
) -> Result<String, HttpResponse> {
    match extract_pubkey_with_body(req, body).await {
        Err(throttled) => Err(actix_web::ResponseError::error_response(&throttled)),
        Ok(Some(caller)) if caller == pod_pubkey => Ok(caller),
        Ok(_) => Err(git_json_err("Authentication required", 401)),
    }
}

#[cfg(feature = "git")]
fn git_json_err(msg: &str, status: u16) -> HttpResponse {
    HttpResponse::build(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .json(serde_json::json!({ "error": msg }))
}

/// The answer to a failed git control-panel operation: the error class's
/// fixed message and status, with the detail (backend stderr, absolute
/// repository paths) in the log only (SP-GIT-03).
#[cfg(feature = "git")]
fn git_op_err(e: &solid_pod_rs_git::GitError) -> HttpResponse {
    tracing::warn!(error = %e, "git control-panel operation failed");
    git_json_err(e.public_message(), e.status_code())
}

// Request body types for git control panel endpoints.
#[cfg(feature = "git")]
#[derive(serde::Deserialize)]
struct GitStageBody {
    paths: Option<Vec<String>>,
    all: Option<bool>,
}

#[cfg(feature = "git")]
#[derive(serde::Deserialize)]
struct GitCommitBody {
    message: String,
    author_name: Option<String>,
    author_email: Option<String>,
}

#[cfg(feature = "git")]
#[derive(serde::Deserialize)]
struct GitBranchBody {
    name: String,
}

// ── Control panel handlers ──────────────────────────────────────────────────

#[cfg(feature = "git")]
async fn handle_git_status(
    path: web::Path<String>,
    req: HttpRequest,
    state: web::Data<AppState>,
) -> HttpResponse {
    let pubkey = path.into_inner();
    if let Err(refusal) = require_pod_owner(&req, &pubkey).await {
        return refusal;
    }
    let Some(repo) = pod_repo_path(&state, &pubkey) else {
        return git_json_err("Git not available (no FS backend)", 501);
    };
    match solid_pod_rs_git::api::git_status(&repo).await {
        Ok(s) => HttpResponse::Ok()
            .content_type("application/json")
            .body(serde_json::to_string(&s).unwrap_or_default()),
        Err(e) => git_op_err(&e),
    }
}

#[cfg(feature = "git")]
async fn handle_git_log(
    path: web::Path<String>,
    req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<std::collections::HashMap<String, String>>,
) -> HttpResponse {
    let pubkey = path.into_inner();
    if let Err(refusal) = require_pod_owner(&req, &pubkey).await {
        return refusal;
    }
    let Some(repo) = pod_repo_path(&state, &pubkey) else {
        return git_json_err("Git not available (no FS backend)", 501);
    };
    let limit: u32 = query
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    match solid_pod_rs_git::api::git_log(&repo, limit).await {
        Ok(entries) => HttpResponse::Ok()
            .content_type("application/json")
            .body(serde_json::to_string(&entries).unwrap_or_default()),
        Err(e) => git_op_err(&e),
    }
}

#[cfg(feature = "git")]
async fn handle_git_diff(
    path: web::Path<String>,
    req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<std::collections::HashMap<String, String>>,
) -> HttpResponse {
    let pubkey = path.into_inner();
    if let Err(refusal) = require_pod_owner(&req, &pubkey).await {
        return refusal;
    }
    let Some(repo) = pod_repo_path(&state, &pubkey) else {
        return git_json_err("Git not available (no FS backend)", 501);
    };
    let file_path = query.get("path").map(String::as_str);
    let staged = query
        .get("staged")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    match solid_pod_rs_git::api::git_diff(&repo, file_path, staged).await {
        Ok(diff) => HttpResponse::Ok().content_type("text/plain").body(diff),
        Err(e) => git_op_err(&e),
    }
}

#[cfg(feature = "git")]
async fn handle_git_stage(
    path: web::Path<String>,
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Bytes,
) -> HttpResponse {
    let pubkey = path.into_inner();
    if let Err(refusal) = require_pod_owner_with_body(&req, &pubkey, Some(&body)).await {
        return refusal;
    }
    let Some(repo) = pod_repo_path(&state, &pubkey) else {
        return git_json_err("Git not available (no FS backend)", 501);
    };
    let parsed: GitStageBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return git_json_err(&format!("bad request: {e}"), 400),
    };
    let paths = parsed.paths.unwrap_or_default();
    let all = parsed.all.unwrap_or(false);
    match solid_pod_rs_git::api::git_add(&repo, &paths, all).await {
        Ok(()) => HttpResponse::Ok()
            .content_type("application/json")
            .body(r#"{"ok":true}"#),
        Err(e) => git_op_err(&e),
    }
}

#[cfg(feature = "git")]
async fn handle_git_unstage(
    path: web::Path<String>,
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Bytes,
) -> HttpResponse {
    let pubkey = path.into_inner();
    if let Err(refusal) = require_pod_owner_with_body(&req, &pubkey, Some(&body)).await {
        return refusal;
    }
    let Some(repo) = pod_repo_path(&state, &pubkey) else {
        return git_json_err("Git not available (no FS backend)", 501);
    };
    let parsed: GitStageBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return git_json_err(&format!("bad request: {e}"), 400),
    };
    let paths = parsed.paths.unwrap_or_default();
    let all = parsed.all.unwrap_or(false);
    match solid_pod_rs_git::api::git_unstage(&repo, &paths, all).await {
        Ok(()) => HttpResponse::Ok()
            .content_type("application/json")
            .body(r#"{"ok":true}"#),
        Err(e) => git_op_err(&e),
    }
}

#[cfg(feature = "git")]
async fn handle_git_commit(
    path: web::Path<String>,
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Bytes,
) -> HttpResponse {
    let pubkey = path.into_inner();
    if let Err(refusal) = require_pod_owner_with_body(&req, &pubkey, Some(&body)).await {
        return refusal;
    }
    let Some(repo) = pod_repo_path(&state, &pubkey) else {
        return git_json_err("Git not available (no FS backend)", 501);
    };
    let parsed: GitCommitBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return git_json_err(&format!("bad request: {e}"), 400),
    };
    let author_name = parsed.author_name.as_deref().unwrap_or("Pod Owner");
    let author_email = parsed
        .author_email
        .as_deref()
        .unwrap_or("pod@dreamlab-ai.com");
    match solid_pod_rs_git::api::git_commit(&repo, &parsed.message, author_name, author_email).await
    {
        Ok(result) => HttpResponse::Ok()
            .content_type("application/json")
            .body(serde_json::to_string(&result).unwrap_or_default()),
        Err(e) => git_op_err(&e),
    }
}

#[cfg(feature = "git")]
async fn handle_git_branches(
    path: web::Path<String>,
    req: HttpRequest,
    state: web::Data<AppState>,
) -> HttpResponse {
    let pubkey = path.into_inner();
    if let Err(refusal) = require_pod_owner(&req, &pubkey).await {
        return refusal;
    }
    let Some(repo) = pod_repo_path(&state, &pubkey) else {
        return git_json_err("Git not available (no FS backend)", 501);
    };
    match solid_pod_rs_git::api::git_branches(&repo).await {
        Ok(info) => HttpResponse::Ok()
            .content_type("application/json")
            .body(serde_json::to_string(&info).unwrap_or_default()),
        Err(e) => git_op_err(&e),
    }
}

#[cfg(feature = "git")]
async fn handle_git_create_branch(
    path: web::Path<String>,
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Bytes,
) -> HttpResponse {
    let pubkey = path.into_inner();
    if let Err(refusal) = require_pod_owner_with_body(&req, &pubkey, Some(&body)).await {
        return refusal;
    }
    let Some(repo) = pod_repo_path(&state, &pubkey) else {
        return git_json_err("Git not available (no FS backend)", 501);
    };
    let parsed: GitBranchBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return git_json_err(&format!("bad request: {e}"), 400),
    };
    match solid_pod_rs_git::api::git_create_branch(&repo, &parsed.name).await {
        Ok(()) => HttpResponse::Ok()
            .content_type("application/json")
            .body(r#"{"ok":true}"#),
        Err(e) => git_op_err(&e),
    }
}

#[cfg(feature = "git")]
async fn handle_git_discard(
    path: web::Path<String>,
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Bytes,
) -> HttpResponse {
    let pubkey = path.into_inner();
    if let Err(refusal) = require_pod_owner_with_body(&req, &pubkey, Some(&body)).await {
        return refusal;
    }
    let Some(repo) = pod_repo_path(&state, &pubkey) else {
        return git_json_err("Git not available (no FS backend)", 501);
    };
    let parsed: GitStageBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return git_json_err(&format!("bad request: {e}"), 400),
    };
    let paths = parsed.paths.unwrap_or_default();
    match solid_pod_rs_git::api::git_discard(&repo, &paths).await {
        Ok(()) => HttpResponse::Ok()
            .content_type("application/json")
            .body(r#"{"ok":true}"#),
        Err(e) => git_op_err(&e),
    }
}

// ---------------------------------------------------------------------------
// OPTIONS preflight for /_git/{pubkey}/{tail:.*} — alpha.15
// ---------------------------------------------------------------------------

/// Handles CORS preflight (OPTIONS) requests for the `/_git/` REST API
/// namespace. Returns 204 with full CORS headers, respecting the
/// `allowed_origins` allowlist from `AppState`.
async fn handle_git_panel_options(req: HttpRequest, state: web::Data<AppState>) -> HttpResponse {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let mut rsp = HttpResponse::NoContent().finish();
    add_cors_headers(rsp.headers_mut(), origin.as_deref(), &state.allowed_origins);
    rsp
}

// ---------------------------------------------------------------------------
// POST /_admin/provision/{pubkey} — alpha.15
// ---------------------------------------------------------------------------

/// PSK-gated endpoint that provisions a pod for a given Nostr pubkey. Used by
/// the forum auth-worker to create native pods on behalf of users when the
/// "native pods" admin panel action is triggered.
///
/// On-disk layout (must match the `/pods/{pk}/` URL namespace the LDP
/// handlers serve, and the `podUrl` this endpoint returns):
/// * pod container: `data_root/pods/{pk}/`
/// * owner WAC ACL (sibling, the location the resolver reads):
///   `data_root/pods/{pk}.acl` (plus a courtesy inner `pods/{pk}/.acl`)
/// * ownership: `data_root/.server/pod-owners/{pk}/admin`, the record
///   `POST /.pods` also writes, written first; `account delete {pk}` reads it
///
/// A key whose account was deleted (a tombstone under
/// `data_root/.server/deleted-pods/`) is refused with 409.
///
/// Protection: `X-Pod-Admin-Key` header must match `state.admin_key`.
/// When `state.admin_key` is `None` the endpoint always returns 403.
async fn handle_admin_provision(
    req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
) -> HttpResponse {
    // --- PSK check -------------------------------------------------------
    let expected = match &state.admin_key {
        Some(k) => k.clone(),
        None => {
            return HttpResponse::Forbidden().json(serde_json::json!({
                "error": "admin key not configured on this server"
            }));
        }
    };
    let provided = req
        .headers()
        .get("x-pod-admin-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // Constant-time comparison so the provisioning PSK cannot be
    // recovered via a response-timing side-channel. `ct_eq` returns a
    // `subtle::Choice`; differing lengths short-circuit to a `false`
    // choice without leaking the length via early return.
    use subtle::ConstantTimeEq;
    let key_match = provided.as_bytes().ct_eq(expected.as_bytes());
    if !bool::from(key_match) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "invalid admin key"}));
    }

    // --- Pubkey validation -----------------------------------------------
    let pubkey = path.into_inner();
    if pubkey.len() != 64
        || !pubkey
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "pubkey must be 64 lowercase hex characters"}));
    }

    // --- Locate FS root --------------------------------------------------
    let data_root = match &state.data_root {
        Some(r) => r.clone(),
        None => {
            return HttpResponse::InternalServerError().json(serde_json::json!({
                "error": "server has no fs-backend storage configured"
            }));
        }
    };

    // --- BUG 1: pod must live in the `/pods/{pk}/` URL namespace ----------
    // The LDP handlers (`handle_get`/`handle_put`) use `req.uri().path()`
    // verbatim as the storage key, and the FS backend maps that key under
    // `data_root` (stripping the leading '/'). A pod served at
    // `/pods/{pk}/…` therefore lives on disk at `data_root/pods/{pk}/…`, and
    // the `podUrl` this endpoint returns is `{base}/pods/{pk}/`. Provisioning
    // previously wrote the pod to `data_root/{pk}` (bare, no `pods/` segment),
    // so the freshly-provisioned pod was invisible to its own advertised URL:
    // every authenticated write to `/pods/{pk}/…` 403'd because no resource
    // (and, per BUG 2, no resolvable ACL) existed under that key. Provision
    // into `data_root/pods/{pk}` so the on-disk layout matches the contract
    // the response returns. `create_dir_all` creates the `pods/` parent too.
    let pods_root = data_root.join("pods");
    let pod_dir = pods_root.join(&pubkey);

    // --- Deleted-name tombstone ------------------------------------------
    // `account delete <pk>` removes this pod and reserves the key, as it does
    // a named pod; the admin route honours that like registration does, so a
    // deleted account is not silently re-created. Unreadable tombstone state
    // counts as reserved.
    if cli::pod_name_is_tombstoned(&data_root, &pubkey) {
        return HttpResponse::Conflict().json(serde_json::json!({
            "error": "This pod name belonged to a deleted pod and is reserved"
        }));
    }

    // --- Record ownership (idempotent) -----------------------------------
    // Before anything of the pod exists, and in the same record `POST /.pods`
    // writes, so `account delete` finds this pod by the key.
    if let Err(e) = cli::record_pod_owner(&data_root, &pubkey, cli::PodKind::AdminProvisioned).await
    {
        tracing::error!(pubkey = %pubkey, error = %e, "/_admin/provision: recording the pod owner failed");
        return HttpResponse::InternalServerError()
            .json(serde_json::json!({"error": "failed to record the pod owner"}));
    }

    // --- Create directory (idempotent) -----------------------------------
    if let Err(e) = tokio::fs::create_dir_all(&pod_dir).await {
        tracing::error!(pubkey = %pubkey, error = %e, "/_admin/provision: create_dir_all failed");
        return HttpResponse::InternalServerError()
            .json(serde_json::json!({"error": format!("failed to create pod directory: {e}")}));
    }

    // --- Write owner-only WAC ACL ----------------------------------------
    // Grant the pod owner (`did:nostr:{pubkey}`) full Read/Write/Control over
    // the pod container and its whole subtree. Use the CONCRETE container
    // path `/pods/{pk}/` rather than a relative `<./>`: the WAC evaluator
    // normalises `./` to `/` (the server root), which — while incidentally
    // scoped by the resolver's walk-up — is semantically an over-grant. The
    // absolute path matches both `acl:accessTo` (container + direct children)
    // and `acl:default` (deep descendants) precisely, and mirrors the ACL
    // convention every other authz path/test in this crate uses.
    let acl_content = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
         <#owner> a acl:Authorization ;\n\
             acl:agent <did:nostr:{pubkey}> ;\n\
             acl:accessTo </pods/{pubkey}/> ;\n\
             acl:default </pods/{pubkey}/> ;\n\
             acl:mode acl:Read, acl:Write, acl:Control .\n"
    );

    // --- BUG 2: write the ACL where the resolver actually reads it --------
    // `wac::resolver::find_effective_acl` walks a resource path up to the
    // root probing SIBLING sidecars: for container `/pods/{pk}/` it reads
    // `/pods/{pk}.acl` (trailing slash trimmed, then `.acl` appended), and
    // any descendant `/pods/{pk}/…` reaches the same sibling as the walk
    // climbs. It NEVER reads an inner `/pods/{pk}/.acl`. Provisioning
    // previously wrote ONLY that inner copy, so the owner grant was never
    // resolved and authenticated writes 403'd. Write the authoritative ACL
    // to the sibling location the resolver reads: `data_root/pods/{pk}.acl`.
    // SP-PAR-290: under `--acl-layout inner` the matching form is the inner
    // file only; `sidecar` (the default) and `both` write what this endpoint
    // has always written.
    let inner_only = state.acl_layout == wac::AclLayout::Inner;
    let sibling_acl_path = pods_root.join(format!("{pubkey}.acl"));
    if !inner_only && !sibling_acl_path.exists() {
        if let Err(e) = tokio::fs::write(&sibling_acl_path, acl_content.as_bytes()).await {
            tracing::error!(pubkey = %pubkey, error = %e, "/_admin/provision: write sibling .acl failed");
            return HttpResponse::InternalServerError()
                .json(serde_json::json!({"error": format!("failed to write .acl: {e}")}));
        }
    }

    // Courtesy inner copy at `{pod_dir}/.acl`. This server's walk-up resolver
    // never reads it (it probes the sibling `{container}.acl`), but the
    // node-solid-server (NSS) convention stores a container's ACL INSIDE the
    // container as `<container>/.acl`; writing both keeps interop with tooling
    // that expects the inner convention. Harmless here — the sibling above is
    // authoritative — so a failure to write it is non-fatal.
    let inner_acl_path = pod_dir.join(".acl");
    if !inner_acl_path.exists() {
        if let Err(e) = tokio::fs::write(&inner_acl_path, acl_content.as_bytes()).await {
            if inner_only {
                tracing::error!(pubkey = %pubkey, error = %e, "/_admin/provision: write inner .acl failed");
                return HttpResponse::InternalServerError()
                    .json(serde_json::json!({"error": format!("failed to write .acl: {e}")}));
            }
            tracing::warn!(pubkey = %pubkey, error = %e, "/_admin/provision: write inner .acl failed (non-fatal; sibling ACL governs)");
        }
    }

    // --- Git init (feature-gated) ----------------------------------------
    #[cfg(feature = "git")]
    {
        // Only init if .git does not yet exist (idempotent).
        if !pod_dir.join(".git").exists() {
            let init_out = crate::hardened_git::hardened_git_async()
                .args(["init", "-b", "main", pod_dir.to_str().unwrap_or(".")])
                .output()
                .await;

            match init_out {
                Ok(out) if out.status.success() => {}
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    tracing::warn!(pubkey = %pubkey, stderr = %stderr, "git init returned non-zero");
                }
                Err(e) => {
                    tracing::warn!(pubkey = %pubkey, error = %e, "git init failed (git not in PATH?)");
                }
            }

            // Configure receive.denyCurrentBranch=updateInstead so the forum
            // client can push directly into the working tree.
            let cfg_out = crate::hardened_git::hardened_git_async()
                .args([
                    "-C",
                    pod_dir.to_str().unwrap_or("."),
                    "config",
                    "receive.denyCurrentBranch",
                    "updateInstead",
                ])
                .output()
                .await;

            if let Err(e) = cfg_out {
                tracing::warn!(pubkey = %pubkey, error = %e, "git config receive.denyCurrentBranch failed");
            }
        }
    }

    // --- Build response --------------------------------------------------
    let base_url = state.nodeinfo.base_url.trim_end_matches('/');
    HttpResponse::Ok().json(serde_json::json!({
        "podUrl": format!("{base_url}/pods/{pubkey}/"),
        "ok": true,
    }))
}

// ---------------------------------------------------------------------------
// /.well-known/apps  (JSS #464 Phase 2 — public app discovery)
// ---------------------------------------------------------------------------

async fn handle_well_known_apps(state: web::Data<AppState>) -> HttpResponse {
    let Some(ref data_root) = state.data_root else {
        return HttpResponse::Ok()
            .content_type("application/json")
            .json(serde_json::json!({"apps": [], "count": 0}));
    };

    let server_url = state.nodeinfo.base_url.clone();

    // Collect pod directories (up to 1000).
    let mut read_dir = match tokio::fs::read_dir(data_root).await {
        Ok(rd) => rd,
        Err(_) => {
            return HttpResponse::Ok()
                .content_type("application/json")
                .json(serde_json::json!({"apps": [], "serverUrl": server_url, "count": 0}));
        }
    };

    let mut apps: Vec<serde_json::Value> = Vec::new();
    let mut scanned = 0usize;

    while scanned < 1000 {
        let entry = match read_dir.next_entry().await {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(_) => break,
        };

        let file_type = match entry.file_type().await {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if !file_type.is_dir() {
            continue;
        }

        scanned += 1;

        // The directory listing is public discovery, so each manifest is
        // subject to the same anonymous WAC read check as an ordinary GET of
        // that resource; manifests that are not publicly readable are omitted.
        let Some(pod_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let resource = format!("/{pod_name}/apps/manifest.json");
        if enforce_read_ctx(&state, &resource, None, None)
            .await
            .is_err()
        {
            continue;
        }

        let manifest_path = entry.path().join("apps").join("manifest.json");
        let contents = match tokio::fs::read(&manifest_path).await {
            Ok(c) => c,
            Err(_) => continue,
        };

        let mut manifest: serde_json::Value = match serde_json::from_slice(&contents) {
            Ok(v) => v,
            Err(_) => continue,
        };

        // Inject podOwner from the directory name (pubkey).
        if let Some(pod_name) = entry.file_name().to_str() {
            if manifest.get("podOwner").is_none() {
                manifest["podOwner"] = serde_json::Value::String(pod_name.to_string());
            }
        }

        apps.push(manifest);
    }

    let count = apps.len();
    HttpResponse::Ok()
        .content_type("application/json")
        .json(serde_json::json!({
            "apps": apps,
            "serverUrl": server_url,
            "count": count,
        }))
}

// ---------------------------------------------------------------------------
// Git HTTP backend handler (JSS #466/#469/#471, feature = "git")
// ---------------------------------------------------------------------------

/// Returns `true` if `path` is a git smart-HTTP protocol request.
///
/// Mirrors JSS `src/handlers/git.js` `isGitRequest`:
/// ```text
/// return urlPath.includes('/info/refs') ||
///   urlPath.includes('/git-upload-pack') ||
///   urlPath.includes('/git-receive-pack');
/// ```
#[allow(dead_code)]
fn is_git_request(path: &str) -> bool {
    path.contains("/info/refs")
        || path.contains("/git-upload-pack")
        || path.contains("/git-receive-pack")
}

/// Returns `true` if `path` targets `.git/` internals directly — always
/// blocked (security, matches JSS lines 52-68).
#[allow(dead_code)]
fn is_dot_git_path(path: &str) -> bool {
    path.contains("/.git/") || path.ends_with("/.git")
}

#[cfg(feature = "git")]
async fn handle_git(
    req: HttpRequest,
    body: web::Bytes,
    state: web::Data<AppState>,
) -> HttpResponse {
    use solid_pod_rs_git::auth::{BasicNostrExtractor, GitAuthRefusal};
    use solid_pod_rs_git::service::GitRequest;

    let path = req.uri().path().to_string();

    // Locate the pod's FS root: the first path segment after "/" is the
    // pod name (username/pubkey). The FS root is data_root/{pod_name}/.
    let pod_name = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    let Some(ref data_root) = state.data_root else {
        return HttpResponse::NotImplemented().json(serde_json::json!({
            "error": "git requires fs-backend storage",
            "reason": "data_root_not_configured"
        }));
    };
    let repo_root = data_root.join(&pod_name);
    if !repo_root.exists() {
        return HttpResponse::NotFound().json(serde_json::json!({"error": "pod not found"}));
    }

    let query = req.uri().query().unwrap_or("").to_string();
    let host_url = Some(scheme::request_origin(&req));
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();

    let git_req = GitRequest {
        method: req.method().as_str().to_string(),
        path,
        query,
        headers,
        body,
        host_url,
    };

    // Push is not served: `git-receive-pack` and its `info/refs` discovery
    // are refused for every caller, before any credential is read. The path
    // never worked (the service had no auth provider, so every push was
    // refused), and making it work would have needed per-path WAC on every
    // pushed file; the owner chose to delete it instead (ER-28).
    if git_req.is_write() {
        let mut builder = HttpResponse::Forbidden();
        for (k, v) in solid_pod_rs_git::service::GIT_CORS_HEADERS {
            builder.insert_header((k, v));
        }
        return builder.json(serde_json::json!({
            "error": "git push is not served by this server",
            "reason": "push_not_served"
        }));
    }

    // WAC gate (mirrors JSS `server.js` checkAccess before git, ~498-530).
    // Git requests were previously handed straight to the CGI with no
    // authorisation: a private pod's history was anonymously clonable and
    // pushes were anonymous (R5 "No WAC" finding / ADR-059 D6). Resolve the
    // caller's `did:nostr` from the git `Basic nostr:`/`Nostr` NIP-98
    // credential — an absent or invalid credential resolves to anonymous,
    // and WAC then decides, fail-closed. Enforce Read for clone/fetch
    // against the pod-root container ACL; push was refused above.
    // `enforce_read` grants public pods to anonymous callers and replies 401
    // on a private pod so the git client knows to retry with credentials.
    // The replay guard is the one the pod routes and the forge use; a git `*`
    // token serves the requests of one git operation from one address, and a
    // full replay-guard partition is 429 (SP-NIP98-REPLAY-FILL).
    let agent = match BasicNostrExtractor::new()
        .with_replay_guard(NIP98_GUARD.clone())
        .authorise_from(&git_req, scheme::nip98_origin(&req))
    {
        Ok(pk) => Some(format!("did:nostr:{pk}")),
        Err(GitAuthRefusal::RateLimited { scope, retry_after }) => {
            let throttled = Nip98Throttled {
                scope,
                retry_after_secs: retry_after.as_secs().max(1),
            };
            let mut resp = actix_web::ResponseError::error_response(&throttled);
            for (k, v) in solid_pod_rs_git::service::GIT_CORS_HEADERS {
                if let (Ok(name), Ok(value)) = (
                    actix_web::http::header::HeaderName::from_bytes(k.as_bytes()),
                    actix_web::http::header::HeaderValue::from_str(v),
                ) {
                    resp.headers_mut().insert(name, value);
                }
            }
            return resp;
        }
        Err(_) => None,
    };
    let wac_path = format!("/{pod_name}/");
    let origin = req_origin(&req);
    // Only the denial matters on this path; discard the read gate's
    // cache-audience classification (ADR-2002), which is a response concern
    // the git transport does not have.
    let wac = enforce_read_ctx(&state, &wac_path, agent.as_deref(), origin)
        .await
        .map(|_audience| ());
    if let Err(e) = wac {
        // JSS #548: the WAC gate's 401/402/403 must carry the git CORS
        // headers, or browser-based git clients see a generic CORS/network
        // error instead of the status and `WWW-Authenticate` challenge.
        let mut resp = e.error_response();
        for (k, v) in solid_pod_rs_git::service::GIT_CORS_HEADERS {
            if let (Ok(name), Ok(value)) = (
                actix_web::http::header::HeaderName::from_bytes(k.as_bytes()),
                actix_web::http::header::HeaderValue::from_str(v),
            ) {
                resp.headers_mut().insert(name, value);
            }
        }
        return resp;
    }

    // Git exports the entire reachable history, including resources which may
    // have had narrower ACLs in an earlier commit. A current root Read grant
    // cannot authorise that export. Only the cryptographically bound pod owner
    // may use this custody/recovery surface; delegated reads use LDP instead.
    if agent.as_deref() != Some(format!("did:nostr:{pod_name}").as_str()) {
        let mut response = HttpResponse::Forbidden();
        for (k, v) in solid_pod_rs_git::service::GIT_CORS_HEADERS {
            response.insert_header((k, v));
        }
        return response.json(serde_json::json!({
            "error": "whole-history export requires the pod owner",
            "reason": "history_export_owner_required"
        }));
    }
    // The service extracts the pod slug from git_req.path exactly once.
    let service = solid_pod_rs_git::service::GitHttpService::new(data_root.clone());
    match service.handle(git_req).await {
        Ok(git_resp) => {
            let mut builder = HttpResponse::build(
                actix_web::http::StatusCode::from_u16(git_resp.status)
                    .unwrap_or(actix_web::http::StatusCode::INTERNAL_SERVER_ERROR),
            );
            for (k, v) in &git_resp.headers {
                builder.insert_header((k.as_str(), v.as_str()));
            }
            builder.body(git_resp.body)
        }
        Err(e) => {
            let status = e.status_code();
            let mut builder = HttpResponse::build(
                actix_web::http::StatusCode::from_u16(status)
                    .unwrap_or(actix_web::http::StatusCode::INTERNAL_SERVER_ERROR),
            );
            for (k, v) in solid_pod_rs_git::service::GIT_CORS_HEADERS {
                builder.insert_header((k, v));
            }
            // The detail (backend stderr, absolute paths) goes to the log
            // only; the client gets a fixed message per error class.
            tracing::warn!(status, error = %e, "git request failed");
            builder.json(serde_json::json!({"error": e.public_message()}))
        }
    }
}

// ---------------------------------------------------------------------------
// Git forge (JSS `forge` plugin port) — mounted behind `feature = "forge"`.
// ---------------------------------------------------------------------------

/// Derive the forge plugin data directory from the pod storage root. The
/// forge keeps its repos/spine/hosted/marks under a `.forge` sibling dir
/// so it never mixes with pod containers. Returns `None` when no
/// filesystem `data_root` is configured (in-memory/cloud storage).
#[cfg(feature = "forge")]
fn forge_plugin_dir(state: &AppState) -> Option<PathBuf> {
    state.data_root.as_ref().map(|r| r.join(".forge"))
}

/// Reqwest-backed [`LoopbackFetch`](solid_pod_rs_forge::LoopbackFetch) for
/// verifying/re-fetching pod-hosted forge bodies.
///
/// The forge's own-area guard keeps every URL on the request origin, but
/// without a configured public base URL that origin is the request's `Host`
/// header, which the caller chooses. So the fetch goes through the shared
/// SSRF check like any other outbound request: a URL on `own_origin` (the
/// operator's configured public origin) may reach loopback or private
/// space, where the server itself may live; any other URL is judged by
/// [`SsrfPolicy::from_env`](solid_pod_rs::security::ssrf::SsrfPolicy::from_env).
/// The connection is pinned to the approved addresses and redirects are
/// never followed.
#[cfg(feature = "forge")]
struct ServerLoopback {
    own_origin: Option<String>,
}

#[cfg(feature = "forge")]
#[async_trait::async_trait]
impl solid_pod_rs_forge::LoopbackFetch for ServerLoopback {
    async fn get(
        &self,
        url: &str,
        max_bytes: usize,
        timeout_secs: u64,
    ) -> solid_pod_rs_forge::bodies::FetchResult {
        use solid_pod_rs::security::ssrf::{pinned_client_builder, SsrfPolicy};
        use solid_pod_rs_forge::bodies::FetchResult;
        let target = match url::Url::parse(url) {
            Ok(u) => u,
            Err(e) => return FetchResult::Error(format!("invalid URL: {e}")),
        };
        let on_own_origin = self.own_origin.as_deref().is_some_and(|own| {
            scheme::normalise_origin(&target.origin().ascii_serialization()).as_deref()
                == scheme::normalise_origin(own).as_deref()
        });
        let policy = if on_own_origin {
            // The operator named this origin: the server's own address may be
            // loopback or private. Metadata and reserved space stay refused.
            SsrfPolicy::new()
                .with_allow_loopback(true)
                .with_allow_private(true)
        } else {
            SsrfPolicy::from_env()
        };
        let approved = match policy.approve(&target).await {
            Ok(t) => t,
            Err(e) => return FetchResult::Error(format!("refused by SSRF policy: {e}")),
        };
        let client = match pinned_client_builder(&approved)
            .timeout(Duration::from_secs(timeout_secs.max(1)))
            .build()
        {
            Ok(c) => c,
            Err(e) => return FetchResult::Error(e.to_string()),
        };
        let resp = match client.get(approved.url().as_str()).send().await {
            Ok(r) => r,
            Err(e) => return FetchResult::Error(e.to_string()),
        };
        let code = resp.status().as_u16();
        if code == 404 || code == 410 {
            return FetchResult::Removed;
        }
        if !resp.status().is_success() {
            return FetchResult::Error(format!("status {code}"));
        }
        if resp
            .content_length()
            .is_some_and(|length| length > max_bytes as u64)
        {
            return FetchResult::TooLarge;
        }
        let mut stream = resp.bytes_stream();
        let mut body = Vec::with_capacity(max_bytes.min(16 * 1024));
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(chunk) if body.len().saturating_add(chunk.len()) <= max_bytes => {
                    body.extend_from_slice(&chunk);
                }
                Ok(_) => return FetchResult::TooLarge,
                Err(error) => return FetchResult::Error(error.to_string()),
            }
        }
        FetchResult::Body(body)
    }
}

/// A comma-separated environment list, trimmed, empties dropped.
#[cfg(feature = "forge")]
fn env_list(name: &str) -> Vec<String> {
    std::env::var(name)
        .ok()
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The forge configuration: the `FORGE_CONFIG` JSON file (if any) under the
/// `FORGE_*` environment overrides. Everything is optional; with nothing set
/// the defaults hold (testnet chain, mainnet refused, no announce relays,
/// no private repos).
#[cfg(feature = "forge")]
fn forge_config() -> solid_pod_rs_forge::ForgeConfig {
    use serde_json::{json, Map, Value};
    let mut o = Map::new();
    let flag = |n: &str| {
        std::env::var(n)
            .ok()
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
    };
    if let Some(b) = flag("FORGE_PRIVATE_REPOS") {
        o.insert("privateRepos".into(), json!(b));
    }
    if let Some(b) = flag("FORGE_ALLOW_MAINNET") {
        o.insert("allowMainnet".into(), json!(b));
    }
    if let Some(b) = flag("FORGE_OPEN_EDIT") {
        o.insert("openEdit".into(), json!(b));
    }
    if let Some(b) = flag("FORGE_ANCHORING_UI") {
        o.insert("anchoringUi".into(), json!(b));
    }
    if let Some(b) = flag("FORGE_SPARSE_MARKS") {
        o.insert("sparseMarks".into(), json!(b));
    }
    if let Ok(c) = std::env::var("FORGE_CHAIN") {
        if !c.trim().is_empty() {
            o.insert("chain".into(), Value::String(c.trim().to_string()));
        }
    }
    if let Ok(u) = std::env::var("FORGE_BASE_URL") {
        if !u.trim().is_empty() {
            o.insert("baseUrl".into(), Value::String(u.trim().to_string()));
        }
    }
    let relays = env_list("FORGE_ANNOUNCE_RELAYS");
    if !relays.is_empty() {
        o.insert("announceRelays".into(), json!(relays));
    }
    solid_pod_rs_forge::ForgeConfig::from_env(Value::Object(o))
}

/// The mirror configuration from `FORGE_MIRROR_RELAYS` (comma-separated
/// `ws(s)://` URLs), `FORGE_MIRROR_FOLLOW` (comma-separated
/// `<64-hex pubkey>/<repo>`) and `FORGE_MIRROR_MIN_INTERVAL_MS`. `None` (the
/// mirror stays off) unless at least one relay and one valid entry survive.
#[cfg(feature = "forge-mirror")]
fn mirror_config() -> Option<solid_pod_rs_forge::mirror::MirrorConfig> {
    use serde_json::json;
    let relays = env_list("FORGE_MIRROR_RELAYS");
    let follow: Vec<serde_json::Value> = env_list("FORGE_MIRROR_FOLLOW")
        .iter()
        .filter_map(|e| e.split_once('/'))
        .map(|(pk, name)| json!({"pubkey": pk.trim(), "name": name.trim()}))
        .collect();
    let mut cfg = json!({"relays": relays, "follow": follow});
    if let Some(ms) = std::env::var("FORGE_MIRROR_MIN_INTERVAL_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        cfg["minIntervalMs"] = json!(ms);
    }
    solid_pod_rs_forge::mirror::parse_mirror_config(&cfg)
}

/// A forge service plus the running mirror (kept alive with it).
#[cfg(feature = "forge")]
struct ForgeRuntime {
    service: Arc<solid_pod_rs_forge::ForgeService>,
    /// The mirror's relay sessions; taken (once) by [`stop_forge`].
    #[cfg(feature = "forge-mirror")]
    mirror: std::sync::Mutex<Option<solid_pod_rs_forge::mirror::MirrorHandle>>,
}

/// The process-wide forge runtimes, one per forge data directory.
#[cfg(feature = "forge")]
fn forge_registry(
) -> &'static std::sync::Mutex<std::collections::HashMap<PathBuf, Arc<ForgeRuntime>>> {
    static REGISTRY: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<PathBuf, Arc<ForgeRuntime>>>,
    > = std::sync::OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

/// Start the mirror's relay sessions for `plugin_dir`.
#[cfg(feature = "forge-mirror")]
fn spawn_mirror(
    plugin_dir: &Path,
    mcfg: solid_pod_rs_forge::mirror::MirrorConfig,
) -> solid_pod_rs_forge::mirror::MirrorHandle {
    use solid_pod_rs_forge::mirror::{GitCli, Mirror, MirrorStore};
    let git = Arc::new(GitCli::new(plugin_dir.join("repos")));
    // ADR-2010: a loopback or private-network relay is admitted only when
    // the operator lists it. The allowance covers the relay sockets alone;
    // clone URLs from remote announcements keep the default SSRF policy.
    let relays = Arc::new(solid_pod_rs_forge::operator_relays::OperatorRelays::new(
        &mcfg.relays,
    ));
    let engine =
        Arc::new(Mirror::new(mcfg, MirrorStore::new(plugin_dir), git).with_relay_ssrf(relays));
    tracing::info!("forge: mirror on kind-30618 started");
    engine.start()
}

/// One long-lived forge service per forge data directory. It owns state that
/// must outlive a request (the per-repository locks, the mirror's relay
/// sessions and its inbox), so it is built once and shared.
///
/// `own_origin` is the operator's configured public origin, if any; the
/// forge's pod-body fetches may reach it even on a private address.
#[cfg(feature = "forge")]
fn forge_service(
    plugin_dir: PathBuf,
    own_origin: Option<String>,
) -> Result<Arc<solid_pod_rs_forge::ForgeService>, solid_pod_rs_forge::ForgeError> {
    let mut reg = forge_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(rt) = reg.get(&plugin_dir) {
        return Ok(Arc::clone(&rt.service));
    }
    let cfg = forge_config();
    #[cfg(feature = "forge-announce")]
    let relay_policy: Arc<dyn solid_pod_rs_forge::publish::SsrfCheck> = Arc::new(
        solid_pod_rs_forge::publish::OperatorRelays::new(&cfg.announce_relays),
    );
    let loopback: Arc<dyn solid_pod_rs_forge::LoopbackFetch> =
        Arc::new(ServerLoopback { own_origin });
    // One NIP-98 replay guard for the pod routes, the forge and git.
    let svc = solid_pod_rs_forge::ForgeService::new(cfg, plugin_dir.clone())?
        .with_loopback(loopback)
        .with_nip98_guard(NIP98_GUARD.clone());
    #[cfg(feature = "forge-announce")]
    let svc = svc.with_announce_ssrf(relay_policy);
    let service = Arc::new(svc);
    #[cfg(feature = "forge-mirror")]
    let mirror = mirror_config().map(|mcfg| spawn_mirror(&plugin_dir, mcfg));
    reg.insert(
        plugin_dir,
        Arc::new(ForgeRuntime {
            service: Arc::clone(&service),
            #[cfg(feature = "forge-mirror")]
            mirror: std::sync::Mutex::new(mirror),
        }),
    );
    Ok(service)
}

/// Start the forge (and, with `forge-mirror`, its relay sessions) at boot
/// rather than on the first request, so a mirror follows its repositories
/// from the moment the server is up. `Ok` without a filesystem data root,
/// where there is nothing to start.
///
/// # Errors
///
/// The forge could not be built (an invalid configuration, an unwritable
/// data directory, an unusable token key). The caller should refuse to boot:
/// left running, every `/forge` request would answer 500 (SP-PAR-293).
#[cfg(feature = "forge")]
pub fn start_forge(state: &AppState) -> Result<(), solid_pod_rs_forge::ForgeError> {
    if let Some(dir) = forge_plugin_dir(state) {
        forge_service(dir, state.public_origin())?;
        tracing::info!("forge: started");
    }
    Ok(())
}

/// Close the forge's long-lived background work at shutdown: ask each mirror
/// relay session to close and wait for it, instead of cutting it mid-await
/// when the runtime drops (SP-PAR-292). Safe to call more than once, and a
/// no-op for a forge that never started or runs no mirror.
#[cfg(feature = "forge")]
pub async fn stop_forge(state: &AppState) {
    if let Some(dir) = forge_plugin_dir(state) {
        stop_forge_dir(&dir).await;
    }
}

#[cfg(feature = "forge")]
async fn stop_forge_dir(dir: &Path) {
    #[cfg(feature = "forge-mirror")]
    {
        let runtime = forge_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(dir)
            .cloned();
        let handle = runtime.and_then(|rt| {
            rt.mirror
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        });
        if let Some(handle) = handle {
            handle.stop().await;
            tracing::info!("forge: mirror stopped");
        }
    }
    #[cfg(not(feature = "forge-mirror"))]
    let _ = dir;
}

/// Single actix handler for every `/forge/*` path. Translates actix →
/// `ForgeRequest`, resolves the caller identity, and dispatches to the
/// forge service. WAC/namespace authorization is enforced inside the
/// service (namespace-write guard) and, for git push, by the git CGI's
/// own auth provider (wired in the tokens phase).
#[cfg(feature = "forge")]
async fn handle_forge(
    req: HttpRequest,
    body: web::Bytes,
    state: web::Data<AppState>,
) -> HttpResponse {
    use solid_pod_rs_forge::ForgeRequest;

    let Some(plugin_dir) = forge_plugin_dir(&state) else {
        return HttpResponse::NotImplemented().json(serde_json::json!({
            "error": "forge requires fs-backend storage",
            "reason": "data_root_not_configured"
        }));
    };

    // Building the service migrates legacy mirror stores, which blocks; it
    // normally happened at boot (`start_forge`), and this path reaches it
    // only if that failed. Run it on the blocking pool, never on a worker.
    let own_origin = state.public_origin();
    let service = match web::block(move || forge_service(plugin_dir, own_origin)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return HttpResponse::InternalServerError()
                .json(serde_json::json!({"error": e.to_string()}));
        }
        Err(e) => {
            return HttpResponse::InternalServerError()
                .json(serde_json::json!({"error": e.to_string()}));
        }
    };

    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let host_url = Some(scheme::request_origin(&req));
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();

    let forge_req = ForgeRequest {
        method: req.method().as_str().to_string(),
        path,
        query,
        headers,
        raw_body: body,
        host_url,
    };

    // Identity resolution: the forge's own resolver handles the forge push
    // token (`Bearer f1.…`) and NIP-98 (`Nostr …`). An unresolved caller
    // is Anonymous and the service's guards decide, fail-closed. (A pod
    // session, when present, would be injected as a `Pod` agent instead.)
    // A verified NIP-98 event whose replay-guard partition is full is 429.
    let agent = match service.resolve_agent_from(&forge_req, scheme::nip98_origin(&req)) {
        Ok(agent) => agent,
        Err(e) => {
            return match nip98_admission(Err(e)) {
                Err(throttled) => actix_web::ResponseError::error_response(&throttled),
                Ok(_) => HttpResponse::Unauthorized()
                    .insert_header((header::WWW_AUTHENTICATE, "Nostr"))
                    .finish(),
            }
        }
    };

    // Kept for the optional Jev rerank (SP-08-S1-01); unused otherwise.
    #[cfg(feature = "jev")]
    let jev_ctx = (
        forge_req.method.clone(),
        forge_req.path.clone(),
        forge_req.query.clone(),
    );

    match service.handle(forge_req, agent).await {
        Ok(resp) => {
            let mut builder = HttpResponse::build(
                StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            );
            for (k, v) in &resp.headers {
                // A reranked body has a different length; drop the stale one.
                #[cfg(feature = "jev")]
                if k.eq_ignore_ascii_case("content-length") {
                    continue;
                }
                builder.insert_header((k.as_str(), v.as_str()));
            }
            // SP-08-S1-01 (forge): the forge has already applied its own
            // authorisation to `resp`; only that output is ever reranked, and
            // any fallback serves the forge's bytes untouched.
            #[cfg(feature = "jev")]
            if jev::enabled_in_process_env() {
                let rt = jev::JevRuntime::from_process_env();
                if let Some(body) = jev::rerank_forge_listing(
                    &rt,
                    &jev_ctx.0,
                    &jev_ctx.1,
                    &jev_ctx.2,
                    resp.status,
                    &resp.body,
                )
                .await
                {
                    return builder.body(body);
                }
            }
            builder.body(resp.body)
        }
        Err(e) => {
            let status = e.status_code();
            HttpResponse::build(
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            )
            .json(serde_json::json!({"error": e.to_string()}))
        }
    }
}

// ---------------------------------------------------------------------------
// Public app builder
// ---------------------------------------------------------------------------

/// Build the complete actix `App` for the Solid Pod server. Both the
/// binary (`main.rs`) and the workspace integration tests call this.
///
/// The returned `App` is fully-configured: route table, normaliser,
/// path-traversal guard, dotfile allowlist, body cap, CORS middleware
/// (when available), rate-limit middleware (when available), and WAC
/// enforcement.
pub fn build_app(
    state: AppState,
) -> App<
    impl actix_web::dev::ServiceFactory<
        ServiceRequest,
        Config = (),
        Response = ServiceResponse<EitherBody<EitherBody<BoxBody>>>,
        Error = ActixError,
        InitError = (),
    >,
> {
    // Start the NIP-98 replay guard now, so its start (before which events
    // are refused for one window, so a restart grants no extra use of a
    // captured event) is when the server was built, not its first request.
    std::sync::LazyLock::force(&NIP98_GUARD);
    let body_cap = state.body_cap;
    let dotfiles = state.dotfiles.clone();
    let allowed_origins = Arc::new(state.allowed_origins.clone());
    let allowed_hosts = state.allowed_hosts.clone();

    let mut app = App::new()
        .app_data(web::Data::new(state.clone()))
        .app_data(web::PayloadConfig::new(body_cap))
        .wrap(CorsHeaders { allowed_origins })
        // `MergeOnly` collapses duplicate slashes (//a → /a) without
        // stripping the trailing slash, which is the container/resource
        // discriminator in LDP.
        .wrap(NormalizePath::new(TrailingSlash::MergeOnly))
        .wrap(PathTraversalGuard)
        .wrap(
            DotfileGuard::new(dotfiles)
                .with_host_policy(HostPolicy {
                    allowed: allowed_hosts,
                    trust_proxy: state.trust_proxy,
                })
                .with_notifications_route(state.notifications.is_some()),
        )
        // Sprint 11 (row 158): the outermost layer, so it observes every
        // response, including one a guard above short-circuited and an error
        // an inner layer returned. In actix the LAST `wrap()` is the
        // outermost (AW1-07: it was wrapped first, which made it the
        // innermost, next to the routes).
        .wrap(ErrorLoggingMiddleware);

    // CORS / rate-limit: middleware is driven by the library types from
    // S7-A. We register pass-through headers when the env-driven policy
    // permits. The middleware is a no-op today beyond emitting the
    // policy's `response_headers` on every response; full preflight
    // handling lives in the sibling S7-A work.
    app = app
        .route("/.well-known/solid", web::get().to(handle_well_known_solid))
        .route(
            "/.well-known/webfinger",
            web::get().to(handle_well_known_webfinger),
        )
        .route(
            "/.well-known/nodeinfo",
            web::get().to(handle_well_known_nodeinfo),
        )
        .route(
            "/.well-known/nodeinfo/2.1",
            web::get().to(handle_well_known_nodeinfo_2_1),
        );

    #[cfg(feature = "did-nostr")]
    {
        app = app.route(
            "/.well-known/did/nostr/{pubkey}.json",
            web::get().to(handle_well_known_did_nostr),
        );
    }

    // JSS v0.0.190 Phase 1 port (issue #437), parity row 197.
    // Pod-resident NIP-05 endpoint. `handle_well_known_nip05` is
    // implemented and routed (bodies landed in 0.4.0-alpha.11; no
    // `todo!()`). Feature `nip05-endpoint` (default-off).
    #[cfg(feature = "nip05-endpoint")]
    {
        app = app.route(
            "/.well-known/nostr.json",
            web::get().to(handle_well_known_nip05),
        );
    }

    // JSS v0.0.190 Phase 1 port (issue #437), parity row 198. JSON-LD
    // time-chain pod export. Native-only (`export-jsonld`, default-off);
    // owner-WAC-gated inside the handler. Registered before the LDP
    // catch-all so `/api/exports/all` is never treated as a pod resource.
    #[cfg(feature = "export-jsonld")]
    {
        app = app.route("/api/exports/all", web::get().to(handle_export_all));
    }

    // `solid-0.1` notifications (SP-PAR-279): mounted only when enabled, and
    // `Updates-Via` is advertised under exactly the same condition.
    if state.notifications.is_some() {
        app = app.route(
            "/.notifications",
            web::get().to(notifications_ws::handle_notifications),
        );
    }

    // Embedded Nostr relay (off unless `--nostr`). Exactly two paths are the
    // relay's, registered ahead of the pod handlers: whole segments, never a
    // prefix, so `/relayx` and `/relay/other` stay ordinary WAC-governed pod
    // paths.
    if let Some(mount) = &state.nostr {
        let info = format!("{}/info", mount.path());
        app = app
            .route(mount.path(), web::get().to(nostr_mount::handle_relay))
            .route(
                mount.path(),
                web::method(actix_web::http::Method::OPTIONS)
                    .to(nostr_mount::handle_relay_preflight),
            )
            .route(&info, web::get().to(nostr_mount::handle_relay_info))
            .route(
                &info,
                web::method(actix_web::http::Method::OPTIONS)
                    .to(nostr_mount::handle_relay_preflight),
            );
    }

    // ActivityPub federation (SP-PAR-281; off unless `--ap-federation`). Exact
    // paths, registered ahead of the pod handlers: `POST /inbox` (the actor's
    // `sharedInbox`), the actor's own inbox and outbox, and the two
    // collections. A pod resource stored at one of these paths is shadowed
    // while federation is mounted; `/inbox/` (the Solid inbox container) is a
    // different path and stays under WAC.
    #[cfg(feature = "activitypub")]
    if state.ap_federation.is_some() {
        app = app
            .route("/inbox", web::post().to(activitypub::handle_inbox_post))
            .route(
                "/profile/card.jsonld/inbox",
                web::post().to(activitypub::handle_inbox_post),
            )
            .route(
                "/profile/card.jsonld/outbox",
                web::post().to(activitypub::handle_outbox_post),
            )
            .route(
                "/profile/card.jsonld/outbox",
                web::get().to(activitypub::handle_outbox_get),
            )
            .route(
                "/profile/card.jsonld/followers",
                web::get().to(activitypub::handle_followers),
            )
            .route(
                "/profile/card.jsonld/following",
                web::get().to(activitypub::handle_following),
            );
    }

    // WebRTC signalling (SP-PAR-282; off unless `--webrtc`): exactly one path.
    if let Some(mount) = &state.webrtc {
        app = app.route(mount.path(), web::get().to(webrtc_mount::handle_webrtc));
    }

    // remoteStorage (SP-PAR-283; off unless `--remotestorage`). The token
    // routes and `/storage/<user>/...` only; the owner-gated minting route is
    // registered here, ahead of the pod handlers, so it is never a pod path.
    if let Some(rs) = &state.remotestorage {
        let base = format!("/storage/{}", rs.user());
        let pattern = format!("{base}{{tail:(/.*)?}}");
        app = app
            .route(
                "/remotestorage/tokens",
                web::post().to(remotestorage::handle_mint),
            )
            .route(
                "/remotestorage/tokens",
                web::delete().to(remotestorage::handle_revoke),
            )
            .service(
                web::resource(pattern)
                    .route(
                        web::method(actix_web::http::Method::OPTIONS)
                            .to(remotestorage::handle_options),
                    )
                    .route(web::get().to(remotestorage::handle_storage))
                    .route(web::head().to(remotestorage::handle_storage))
                    .route(web::put().to(remotestorage::handle_storage))
                    .route(web::delete().to(remotestorage::handle_storage)),
            );
    }

    // App discovery endpoint (JSS #464 Phase 2 — public, no auth required).
    app = app.route("/.well-known/apps", web::get().to(handle_well_known_apps));

    // Payment endpoint (JSS parity: GET /pay/.info).
    app = app.route("/pay/.info", web::get().to(handle_pay_info));

    // Phase 0 payment routing (master-plan §"Phase 0"): wire the orphaned
    // order-book / AMM / Web-Ledger logic. Registered with the SAME gating
    // as `/pay/.info` above — always-on, no payments feature flag — so the
    // whole `/pay/*` surface is consistent.
    app = app.configure(handlers::pay::register);

    // WAC-gated CORS proxy endpoint.
    app = app.route("/proxy", web::get().to(handle_proxy));

    // MCP (Model Context Protocol) endpoint — opt-in tool surface for
    // agents (JSS #490). Registered before the LDP catch-all so `/mcp` is
    // never treated as a pod resource. OFF unless `--mcp` / `JSS_MCP`.
    if state.mcp_enabled {
        app = app.route("/mcp", web::post().to(mcp::handle_mcp)).route(
            "/mcp",
            web::method(actix_web::http::Method::OPTIONS).to(mcp::handle_mcp_options),
        );
    }

    // Admin provisioning endpoint (alpha.15). Must be before the LDP
    // catch-all so `_admin` is never treated as a pod name.
    app = app.route(
        "/_admin/provision/{pubkey}",
        web::post().to(handle_admin_provision),
    );

    // Pod management API (JSS parity: /api/accounts/*)
    app = app
        .route("/.pods", web::post().to(handle_create_pod))
        .route("/api/accounts/new", web::post().to(handle_create_account))
        .route("/pods/check/{name}", web::get().to(handle_pod_check))
        .route("/login/password", web::post().to(handle_login_password))
        .route(
            "/account/password/reset",
            web::post().to(handle_password_reset_request),
        )
        .route(
            "/account/password/change",
            web::post().to(handle_password_change),
        );

    // Git forge routes (JSS `forge` plugin port). Registered BEFORE the
    // pod-git smart-HTTP catch-all so `/forge/<o>/<n>.git/info/refs` is
    // handled by the forge (which forwards to its own CGI service) rather
    // than the pod-git handler. Gated by `feature = "forge"`.
    #[cfg(feature = "forge")]
    {
        app = app
            .route("/forge", web::route().to(handle_forge))
            .route("/forge/{tail:.*}", web::route().to(handle_forge));
    }

    // Git smart-HTTP protocol routes (JSS #466/#469/#471).
    // Must be registered before the LDP catch-all. Direct .git/ access is
    // always blocked (security). Smart-HTTP paths are served by
    // GitHttpService when the `git` feature is enabled; otherwise 501.
    app = app
        .route(
            // Block direct .git/ access (JSS: "BLOCK: Direct access to .git contents")
            "/{tail:.*}/.git",
            web::route().to(|| async {
                HttpResponse::Forbidden()
                    .json(serde_json::json!({"error": "direct .git access is forbidden"}))
            }),
        )
        .route(
            "/{tail:.*}/.git/{rest:.*}",
            web::route().to(|| async {
                HttpResponse::Forbidden()
                    .json(serde_json::json!({"error": "direct .git access is forbidden"}))
            }),
        );

    // OPTIONS preflight for /_git panel REST API (alpha.15). Registered
    // unconditionally (before the feature block) so browsers get a valid
    // CORS response regardless of whether the git feature is compiled in.
    app = app.route(
        "/pods/{pk}/_git/{tail:.*}",
        web::method(actix_web::http::Method::OPTIONS).to(handle_git_panel_options),
    );

    #[cfg(feature = "git")]
    {
        // Git smart-HTTP: info/refs discovery + upload-pack (clone/fetch).
        // `git-receive-pack` stays routed here only so `handle_git` refuses
        // it: unrouted, the POST would fall through to the LDP catch-all and
        // create a resource named `git-receive-pack`. Push is not served
        // (estate register ER-28, owner decision 2026-10-18); agentbox serves
        // pod git push through its own owner-only route.
        app = app
            .route("/{tail:.*}/info/refs", web::get().to(handle_git))
            .route("/{tail:.*}/git-upload-pack", web::post().to(handle_git))
            .route("/{tail:.*}/git-receive-pack", web::post().to(handle_git));

        // Git control panel REST API. Routes registered before the LDP
        // catch-all so `_git` segments are never treated as LDP resources.
        app = app
            .route(
                "/pods/{pubkey}/_git/status",
                web::get().to(handle_git_status),
            )
            .route("/pods/{pubkey}/_git/log", web::get().to(handle_git_log))
            .route("/pods/{pubkey}/_git/diff", web::get().to(handle_git_diff))
            .route(
                "/pods/{pubkey}/_git/stage",
                web::post().to(handle_git_stage),
            )
            .route(
                "/pods/{pubkey}/_git/unstage",
                web::post().to(handle_git_unstage),
            )
            .route(
                "/pods/{pubkey}/_git/commit",
                web::post().to(handle_git_commit),
            )
            .route(
                "/pods/{pubkey}/_git/branches",
                web::get().to(handle_git_branches),
            )
            .route(
                "/pods/{pubkey}/_git/branch",
                web::post().to(handle_git_create_branch),
            )
            .route(
                "/pods/{pubkey}/_git/discard",
                web::post().to(handle_git_discard),
            );

        // Provenance `_prov` API (ADR-059 Phase 5, master-plan §2.4):
        // resolve a git-mark commit SHA, and the explicit (payment-gated)
        // git-mark → Bitcoin-anchor upgrade. Registered before the LDP
        // catch-all so `_prov` segments are never treated as pod resources.
        // The `.prov.ttl` sidecar GET is served by the ordinary LDP read path
        // (it is a stored resource).
        app = app.configure(handlers::prov::register);
    }
    #[cfg(not(feature = "git"))]
    {
        // Without the git feature: return 501 for git protocol paths so
        // callers get a clear "not compiled in" signal rather than falling
        // through to LDP.
        let git_501 = || async {
            HttpResponse::NotImplemented()
                .json(serde_json::json!({"error": "git feature not enabled in this build"}))
        };
        app = app
            .route("/{tail:.*}/info/refs", web::get().to(git_501))
            .route("/{tail:.*}/git-upload-pack", web::post().to(git_501))
            .route("/{tail:.*}/git-receive-pack", web::post().to(git_501));
    }

    // Container POST and PUT (trailing slash) must register before the
    // catch-all so the trailing-slash variant wins.
    app.route("/{tail:.*}/", web::post().to(handle_post))
        .route("/{tail:.*}/", web::put().to(handle_put))
        .route("/{tail:.*}", web::get().to(handle_get))
        .route("/{tail:.*}", web::head().to(handle_get))
        .route("/{tail:.*}", web::put().to(handle_put))
        .route("/{tail:.*}", web::patch().to(handle_patch))
        .route("/{tail:.*}", web::delete().to(handle_delete))
        .route(
            "/{tail:.*}",
            web::method(actix_web::http::Method::from_bytes(b"COPY").unwrap()).to(handle_copy),
        )
        .route(
            "/{tail:.*}",
            web::method(actix_web::http::Method::OPTIONS).to(handle_options),
        )
}

// ---------------------------------------------------------------------------
// Tests — sat-gating loop closure (PaymentCondition wired to real ledger)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod pod_name_tests {
    use super::*;

    /// SP-REMOTESTORAGE-RESIDUALS: a custom `--nostr-path` or `--webrtc-path`
    /// is reserved while mounted, as the defaults are always.
    #[test]
    fn a_custom_mount_path_is_a_reserved_pod_name() {
        let storage: Arc<dyn Storage> =
            Arc::new(solid_pod_rs::storage::memory::MemoryBackend::new());
        let mut st = AppState::new(storage);
        assert!(pod_name_allowed(&st, "myrelay"));
        assert!(pod_name_allowed(&st, "signal"));
        st.nostr = Some(nostr_mount::NostrMount::new("/myrelay", 10).unwrap());
        st.webrtc = Some(webrtc_mount::WebRtcMount::new("/Signal/ws").unwrap());
        assert!(!pod_name_allowed(&st, "myrelay"));
        assert!(!pod_name_allowed(&st, "MyRelay"));
        assert!(!pod_name_allowed(&st, "signal"));
        assert!(pod_name_allowed(&st, "alice"));
        assert!(!pod_name_allowed(&st, "relay"), "a default stays reserved");
    }
}

#[cfg(test)]
mod payment_gating_tests {
    use super::*;

    /// The pinned proxy client must carry no environment proxy matcher
    /// (`Debug` shows `proxies` otherwise), or the pinned address would not be
    /// the one connected to (review A4).
    #[test]
    fn the_pinned_proxy_client_uses_no_proxy() {
        let url = url::Url::parse("https://example.org/").unwrap();
        let target = solid_pod_rs::security::SsrfPolicy::new()
            .check_resolved(&url, &["8.8.8.8".parse().unwrap()])
            .unwrap();
        let client = build_pinned_proxy_client(&target).unwrap();
        assert!(!format!("{client:?}").contains("proxies"), "{client:?}");
    }
    use solid_pod_rs::payments::WebLedger;
    use solid_pod_rs::storage::memory::MemoryBackend;

    /// The paying principal's DID, spelt once so the ACL fixtures below
    /// cannot drift from [`PRINCIPAL`]. Teller's `accountOf` only accepts a
    /// `did:nostr:<64 hex>` account, so every ledger-seeding fixture uses one.
    macro_rules! principal {
        () => {
            "did:nostr:4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"
        };
    }

    const PRINCIPAL: &str = principal!();

    /// A second, valid `did:nostr:<64 hex>` account that is not `PRINCIPAL`.
    const OTHER_PRINCIPAL: &str =
        "did:nostr:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// Turtle ACL granting `PRINCIPAL` Write on `/premium/inbox`
    /// only when a `PaymentCondition` of 100 sats is satisfied.
    const PAID_WRITE_ACL: &str = concat!(
        r#"
@prefix acl: <http://www.w3.org/ns/auth/acl#> .

<#paid-write> a acl:Authorization ;
    acl:agent <"#,
        principal!(),
        r#"> ;
    acl:accessTo </premium/inbox> ;
    acl:mode acl:Write ;
    acl:condition [
        a acl:PaymentCondition ;
        acl:costSats 100
    ] .
"#
    );

    async fn seed_ledger(storage: &dyn Storage, did: &str, sats: u64) {
        let mut ledger = WebLedger::new("Test Pod Credits");
        if sats > 0 {
            ledger
                .credit_by_outpoint(did, "satoshi", &"ab".repeat(32), 0, sats)
                .unwrap();
        }
        let body = serde_json::to_vec(&ledger).unwrap();
        storage
            .put(WEBLEDGER_PATH, Bytes::from(body), "application/json")
            .await
            .unwrap();
    }

    async fn seed_acl(storage: &dyn Storage) {
        storage
            .put(
                "/premium/inbox.acl",
                Bytes::from(PAID_WRITE_ACL),
                "text/turtle",
            )
            .await
            .unwrap();
    }

    /// The resolver reads the principal's balance from the seeded ledger.
    #[actix_web::test]
    async fn resolve_balance_reads_ledger_entry() {
        let storage = MemoryBackend::new();
        seed_ledger(&storage, PRINCIPAL, 250).await;
        assert_eq!(
            resolve_balance_sats(&storage, Some(PRINCIPAL)).await,
            Some(250)
        );
    }

    #[actix_web::test]
    async fn wac_balance_uses_authoritative_state_after_a_stale_mirror() {
        use solid_pod_rs::payments::PaymentStore;
        let storage = MemoryBackend::new();
        seed_ledger(&storage, PRINCIPAL, 250).await;
        let ledger = WebLedger::new("empty canonical balance");
        handlers::pay::StoragePaymentStore::new(&storage)
            .write_ledger(&ledger)
            .await
            .unwrap();
        seed_ledger(&storage, PRINCIPAL, 250).await;
        assert_eq!(
            resolve_balance_sats(&storage, Some(PRINCIPAL)).await,
            Some(0)
        );
    }

    /// No ledger entry → authenticated principal resolves to zero balance.
    #[actix_web::test]
    async fn resolve_balance_zero_when_no_entry() {
        let storage = MemoryBackend::new();
        seed_ledger(&storage, OTHER_PRINCIPAL, 500).await;
        assert_eq!(
            resolve_balance_sats(&storage, Some(PRINCIPAL)).await,
            Some(0)
        );
    }

    /// Regression guard for the fixtures themselves: every account the
    /// ledger is seeded with must be one teller's `accountOf` accepts
    /// (`did:nostr:<64 hex>`), and every ACL fixture that names the paying
    /// principal must name exactly `PRINCIPAL`. A short `did:nostr:bob`
    /// seed or an ACL left on `did:nostr:alice` panics or silently denies.
    #[test]
    fn fixtures_use_teller_accounts_and_grant_the_principal() {
        use solid_pod_rs::payments::account_of;
        for did in [PRINCIPAL, OTHER_PRINCIPAL] {
            assert_eq!(account_of(did).unwrap(), did, "{did} must be canonical");
        }
        assert_ne!(PRINCIPAL, OTHER_PRINCIPAL);
        assert!(account_of("did:nostr:bob").is_err());
        let agent = format!("acl:agent <{PRINCIPAL}>");
        for (name, acl) in [
            ("PAID_WRITE_ACL", PAID_WRITE_ACL),
            ("WRITE_NOT_CONTROL_ACL", WRITE_NOT_CONTROL_ACL),
        ] {
            assert!(acl.contains(&agent), "{name} must grant PRINCIPAL");
        }
        assert!(!WRITE_NOT_CONTROL_ACL.contains("did:nostr:alice"));
    }

    /// A pay-per-read resource is debited once by a plain read, but refused
    /// (and never debited) by the uncharged check glob GET runs per child.
    #[actix_web::test]
    async fn uncharged_read_skips_pay_per_read_resource() {
        let storage = Arc::new(MemoryBackend::new());
        let acl = format!(
            "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
             <#paid> a acl:Authorization ; acl:agent <{PRINCIPAL}> ;\n\
               acl:accessTo </premium/doc> ; acl:mode acl:Read ;\n\
               acl:condition [ a acl:PaymentCondition ; acl:costSats 100 ] .\n"
        );
        storage
            .put("/premium/doc.acl", Bytes::from(acl), "text/turtle")
            .await
            .unwrap();
        seed_ledger(storage.as_ref(), PRINCIPAL, 500).await;
        let state = AppState::new(storage.clone());

        let skipped =
            enforce_read_inner(&state, "/premium/doc", Some(PRINCIPAL), None, false).await;
        assert!(skipped.is_err(), "glob must not serve a pay-per-read child");
        assert_eq!(
            resolve_balance_sats(&*storage, Some(PRINCIPAL)).await,
            Some(500)
        );

        enforce_read_ctx(&state, "/premium/doc", Some(PRINCIPAL), None)
            .await
            .expect("a direct read pays and is served");
        assert_eq!(
            resolve_balance_sats(&*storage, Some(PRINCIPAL)).await,
            Some(400)
        );
    }

    /// Anonymous (no principal) → `None`, so a PaymentCondition fails closed.
    #[actix_web::test]
    async fn resolve_balance_none_when_anonymous() {
        let storage = MemoryBackend::new();
        seed_ledger(&storage, PRINCIPAL, 1_000).await;
        assert_eq!(resolve_balance_sats(&storage, None).await, None);
    }

    /// End-to-end: a sat-priced resource is DENIED below balance.
    #[actix_web::test]
    async fn paid_write_denied_below_balance() {
        let storage = Arc::new(MemoryBackend::new());
        seed_acl(storage.as_ref()).await;
        seed_ledger(storage.as_ref(), PRINCIPAL, 50).await; // < 100 cost
        let state = AppState::new(storage);

        let result =
            enforce_write(&state, "/premium/inbox", AccessMode::Write, Some(PRINCIPAL)).await;
        assert!(
            result.is_err(),
            "balance 50 < cost 100 must be denied — sat-gating loop closed"
        );
    }

    /// End-to-end: a sat-priced resource is ALLOWED at the balance threshold.
    #[actix_web::test]
    async fn paid_write_allowed_at_balance() {
        let storage = Arc::new(MemoryBackend::new());
        seed_acl(storage.as_ref()).await;
        seed_ledger(storage.as_ref(), PRINCIPAL, 100).await; // == 100 cost
        let state = AppState::new(storage);

        let result =
            enforce_write(&state, "/premium/inbox", AccessMode::Write, Some(PRINCIPAL)).await;
        assert!(
            result.is_ok(),
            "balance 100 >= cost 100 must be granted — sat-gating loop closed"
        );
    }

    /// End-to-end: a sat-priced resource is ALLOWED above the threshold.
    #[actix_web::test]
    async fn paid_write_allowed_above_balance() {
        let storage = Arc::new(MemoryBackend::new());
        seed_acl(storage.as_ref()).await;
        seed_ledger(storage.as_ref(), PRINCIPAL, 5_000).await;
        let state = AppState::new(storage);

        let result =
            enforce_write(&state, "/premium/inbox", AccessMode::Write, Some(PRINCIPAL)).await;
        assert!(result.is_ok(), "balance 5000 >= cost 100 must be granted");
    }

    /// Regression guard: before this fix `payment_balance_sats` was
    /// hardcoded `None`, so even an over-funded principal was denied.
    /// An anonymous caller (no principal) must still be denied.
    #[actix_web::test]
    async fn paid_write_anonymous_denied() {
        let storage = Arc::new(MemoryBackend::new());
        seed_acl(storage.as_ref()).await;
        seed_ledger(storage.as_ref(), PRINCIPAL, 5_000).await;
        let state = AppState::new(storage);

        let result = enforce_write(&state, "/premium/inbox", AccessMode::Write, None).await;
        assert!(
            result.is_err(),
            "anonymous caller has no ledger principal — PaymentCondition fails closed"
        );
    }

    // -----------------------------------------------------------------
    // R-04: sat-gating is a DEBIT, not just a balance check. A granted
    // payment-gated request must consume the matched rule's cost from the
    // caller's Web Ledger exactly once.
    // -----------------------------------------------------------------

    async fn read_balance(storage: &dyn Storage, did: &str) -> u64 {
        use solid_pod_rs::payments::PaymentStore;
        let ledger = handlers::pay::StoragePaymentStore::new(storage)
            .read_ledger()
            .await
            .unwrap();
        ledger.get_balance(did)
    }

    /// A granted paid WRITE debits the cost from the ledger.
    #[actix_web::test]
    async fn paid_write_debits_ledger() {
        let storage = Arc::new(MemoryBackend::new());
        seed_acl(storage.as_ref()).await;
        seed_ledger(storage.as_ref(), PRINCIPAL, 250).await; // cost 100
        let state = AppState::new(storage.clone());

        let result =
            enforce_write(&state, "/premium/inbox", AccessMode::Write, Some(PRINCIPAL)).await;
        assert!(result.is_ok(), "balance 250 >= cost 100 must be granted");
        assert_eq!(
            read_balance(storage.as_ref(), PRINCIPAL).await,
            150,
            "250 - 100 cost: the grant must debit exactly the matched rule's cost"
        );
    }

    /// A second granted paid WRITE debits again (no free re-read of the
    /// same resource once the balance is consumed).
    #[actix_web::test]
    async fn paid_write_debits_each_grant() {
        let storage = Arc::new(MemoryBackend::new());
        seed_acl(storage.as_ref()).await;
        seed_ledger(storage.as_ref(), PRINCIPAL, 250).await;
        // Simulate a pod already migrated by a `/pay/*` write: the mirror
        // must no longer be an authoritative debit destination.
        use solid_pod_rs::payments::PaymentStore;
        let store = handlers::pay::StoragePaymentStore::new(storage.as_ref());
        let ledger = store.read_ledger().await.unwrap();
        store.write_ledger(&ledger).await.unwrap();
        let state = AppState::new(storage.clone());

        enforce_write(&state, "/premium/inbox", AccessMode::Write, Some(PRINCIPAL))
            .await
            .unwrap();
        enforce_write(&state, "/premium/inbox", AccessMode::Write, Some(PRINCIPAL))
            .await
            .unwrap();
        assert_eq!(
            read_balance(storage.as_ref(), PRINCIPAL).await,
            50,
            "250 - 2*100: each granted request debits, no unmetered re-use"
        );

        // Third request: 50 < 100 — gate denies, balance unchanged.
        let third =
            enforce_write(&state, "/premium/inbox", AccessMode::Write, Some(PRINCIPAL)).await;
        assert!(third.is_err(), "balance 50 < cost 100 must now be denied");
        assert_eq!(
            read_balance(storage.as_ref(), PRINCIPAL).await,
            50,
            "a denied request must not debit"
        );
    }

    /// A granted paid READ debits the cost from the ledger.
    #[actix_web::test]
    async fn paid_read_debits_ledger() {
        const PAID_READ_ACL: &str = r#"
@prefix acl: <http://www.w3.org/ns/auth/acl#> .

<#paid-read> a acl:Authorization ;
    acl:agent <did:nostr:4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa> ;
    acl:accessTo </premium/feed> ;
    acl:mode acl:Read ;
    acl:condition [
        a acl:PaymentCondition ;
        acl:costSats 30
    ] .
"#;
        let storage = Arc::new(MemoryBackend::new());
        storage
            .put(
                "/premium/feed.acl",
                Bytes::from(PAID_READ_ACL),
                "text/turtle",
            )
            .await
            .unwrap();
        seed_ledger(storage.as_ref(), PRINCIPAL, 100).await;
        let state = AppState::new(storage.clone());

        let result = enforce_read(&state, "/premium/feed", Some(PRINCIPAL)).await;
        assert!(result.is_ok(), "balance 100 >= cost 30 must be granted");
        assert_eq!(
            read_balance(storage.as_ref(), PRINCIPAL).await,
            70,
            "100 - 30 cost: a granted paid read must debit"
        );
    }

    /// A granted FREE read (no PaymentCondition) leaves the ledger
    /// untouched.
    #[actix_web::test]
    async fn free_read_does_not_debit() {
        let storage = Arc::new(MemoryBackend::new());
        seed_private_read_acl(storage.as_ref()).await; // no PaymentCondition
        seed_ledger(storage.as_ref(), PRINCIPAL, 100).await;
        let state = AppState::new(storage.clone());

        enforce_read(&state, "/private/secret", Some(PRINCIPAL))
            .await
            .unwrap();
        assert_eq!(
            read_balance(storage.as_ref(), PRINCIPAL).await,
            100,
            "a grant with no PaymentCondition must not debit"
        );
    }

    // -----------------------------------------------------------------
    // P0-1: WAC read enforcement (enforce_read)
    // -----------------------------------------------------------------

    /// ACL granting `alice` Read on `/private/` but NO public/`bob` read.
    const ALICE_ONLY_READ_ACL: &str = r#"
@prefix acl: <http://www.w3.org/ns/auth/acl#> .

<#alice> a acl:Authorization ;
    acl:agent <did:nostr:4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa> ;
    acl:accessTo </private/secret> ;
    acl:default </private/> ;
    acl:mode acl:Read, acl:Write, acl:Control .
"#;

    async fn seed_private_read_acl(storage: &dyn Storage) {
        // The resolver walks up from `/private/secret` and probes the
        // container sidecar at `/private.acl` (it trims the trailing
        // slash before appending `.acl`). The grant inherits down via
        // `acl:default </private/>`.
        storage
            .put(
                "/private.acl",
                Bytes::from(ALICE_ONLY_READ_ACL),
                "text/turtle",
            )
            .await
            .unwrap();
    }

    /// Before the P0-1 fix `handle_get` served `storage.get()` verbatim
    /// with no read-authz, so any resource was world-readable. The owner
    /// must be granted Read…
    #[actix_web::test]
    async fn enforce_read_grants_owner() {
        let storage = Arc::new(MemoryBackend::new());
        seed_private_read_acl(storage.as_ref()).await;
        let state = AppState::new(storage);
        let result = enforce_read(&state, "/private/secret", Some(PRINCIPAL)).await;
        assert!(result.is_ok(), "owner alice must be granted Read");
    }

    /// …and an unrelated authenticated principal must be DENIED Read on a
    /// private resource (no world-readable leak).
    #[actix_web::test]
    async fn enforce_read_denies_other_principal() {
        let storage = Arc::new(MemoryBackend::new());
        seed_private_read_acl(storage.as_ref()).await;
        let state = AppState::new(storage);
        let result = enforce_read(&state, "/private/secret", Some("did:nostr:bob")).await;
        assert!(
            result.is_err(),
            "bob has no Read grant — private resource must not be world-readable"
        );
    }

    /// An anonymous reader is also denied (deny-by-default; no ACL grants
    /// public/foaf:Agent Read).
    #[actix_web::test]
    async fn enforce_read_denies_anonymous() {
        let storage = Arc::new(MemoryBackend::new());
        seed_private_read_acl(storage.as_ref()).await;
        let state = AppState::new(storage);
        let result = enforce_read(&state, "/private/secret", None).await;
        assert!(result.is_err(), "anonymous Read must be denied");
    }

    // -----------------------------------------------------------------
    // P0-2: `.acl` write requires acl:Control on the protected resource
    // -----------------------------------------------------------------

    /// ACL granting `writer` Write (but NOT Control) on `/shared/`, and
    /// the owner (`PRINCIPAL`) full Control. A Write-only principal must
    /// not be able to rewrite the ACL (privilege escalation).
    const WRITE_NOT_CONTROL_ACL: &str = concat!(
        r#"
@prefix acl: <http://www.w3.org/ns/auth/acl#> .

<#owner> a acl:Authorization ;
    acl:agent <"#,
        principal!(),
        r#"> ;
    acl:accessTo </shared/doc> ;
    acl:default </shared/> ;
    acl:mode acl:Read, acl:Write, acl:Control .

<#writer> a acl:Authorization ;
    acl:agent <did:nostr:writer> ;
    acl:accessTo </shared/doc> ;
    acl:default </shared/> ;
    acl:mode acl:Read, acl:Write .
"#
    );

    async fn seed_shared_acl(storage: &dyn Storage) {
        // P0-2 resolves the protected resource `/shared/` and the
        // resolver probes its sidecar at `/shared.acl` (trailing slash
        // trimmed before `.acl`). Seed there so the Control evaluation
        // finds the grant.
        storage
            .put(
                "/shared.acl",
                Bytes::from(WRITE_NOT_CONTROL_ACL),
                "text/turtle",
            )
            .await
            .unwrap();
    }

    /// A principal with Write but NOT Control on a container is denied PUT
    /// on its `.acl` — the check is elevated to acl:Control on the
    /// protected resource, closing the privilege-escalation path.
    #[actix_web::test]
    async fn acl_put_denied_for_writer_without_control() {
        let storage = Arc::new(MemoryBackend::new());
        seed_shared_acl(storage.as_ref()).await;
        let state = AppState::new(storage);
        // The request path is the `.acl` sidecar; before the fix this was
        // checked as Write on the sidecar (granted). Now it requires
        // Control on `/shared/`.
        let result = enforce_write(
            &state,
            "/shared/.acl",
            AccessMode::Write,
            Some("did:nostr:writer"),
        )
        .await;
        assert!(
            result.is_err(),
            "writer lacks Control — must not be able to PUT /shared/.acl"
        );
    }

    /// The Control holder (owner) is still allowed to PUT the `.acl`.
    #[actix_web::test]
    async fn acl_put_allowed_for_control_holder() {
        let storage = Arc::new(MemoryBackend::new());
        seed_shared_acl(storage.as_ref()).await;
        let state = AppState::new(storage);
        let result =
            enforce_write(&state, "/shared/.acl", AccessMode::Write, Some(PRINCIPAL)).await;
        assert!(
            result.is_ok(),
            "the owner holds Control — must be allowed to PUT /shared/.acl"
        );
    }

    /// The same elevation applies to `.meta` sidecars.
    #[actix_web::test]
    async fn meta_put_denied_for_writer_without_control() {
        let storage = Arc::new(MemoryBackend::new());
        seed_shared_acl(storage.as_ref()).await;
        let state = AppState::new(storage);
        let result = enforce_write(
            &state,
            "/shared/doc.meta",
            AccessMode::Write,
            Some("did:nostr:writer"),
        )
        .await;
        assert!(
            result.is_err(),
            "writer lacks Control — must not be able to PUT a .meta sidecar"
        );
    }

    /// Trail secrets are Control-gated; their sidecars map to Control on the
    /// trail file; the public `blocktrails.json` and ordinary paths are not.
    #[test]
    fn canonical_pod_path_vectors() {
        let ok = [
            ("a/b", "/a/b"),
            ("", "/"),
            ("/", "/"),
            ("//a//b/", "/a/b/"),
            ("/%2ewell-known/x", "/.well-known/x"),
            ("/a%2fb", "/a/b"),
            ("/a%2520b", "/a%20b"),
        ];
        for (raw, want) in ok {
            assert_eq!(canonical_pod_path(raw).as_deref(), Some(want), "{raw}");
        }
        for bad in [
            "/a/./b",
            "/a/..",
            "../a",
            "/a\\b",
            "/a%00b",
            "/a%ffb",
            "/%2e%2e/x",
        ] {
            assert_eq!(canonical_pod_path(bad), None, "{bad}");
        }
    }

    #[test]
    fn guarded_acl_target_vectors() {
        use AccessMode::{Control, Read, Write};
        let c = |p: &str, m| guarded_acl_target(p, m);
        assert_eq!(
            c("/.well-known/token/x.json", Read),
            ("/.well-known/token/x.json".into(), Control)
        );
        assert_eq!(
            c("/.well-known/gitmark/p.json", Write),
            ("/.well-known/gitmark/p.json".into(), Control)
        );
        assert_eq!(c("/.well-known/%74oken/x.json", Read).1, Control);
        assert_eq!(
            c("/.well-known/token/x.json.acl", Read),
            ("/.well-known/token/x.json".into(), Control)
        );
        assert_eq!(
            c("/.well-known/gitmark/p/blocktrails.json", Read),
            ("/.well-known/gitmark/p/blocktrails.json".into(), Read)
        );
        assert_eq!(
            c("/.well-known/webledgers/webledgers.json", Write),
            ("/.well-known/webledgers/webledgers.json".into(), Control)
        );
        assert_eq!(c("/.well-known/%57ebledgers/state.json", Read).1, Control);
        assert_eq!(c("/.well-known/webledgersx/y", Read).1, Read);
        assert_eq!(c("/pub/x", Read), ("/pub/x".into(), Read));
    }

    /// Unit cover for the suffix-stripping helper.
    #[test]
    fn protected_resource_for_acl_strips_suffixes() {
        assert_eq!(
            protected_resource_for_acl("/victim/.acl").as_deref(),
            Some("/victim/")
        );
        assert_eq!(
            protected_resource_for_acl("/a/b.acl").as_deref(),
            Some("/a/b")
        );
        assert_eq!(protected_resource_for_acl("/.acl").as_deref(), Some("/"));
        assert_eq!(
            protected_resource_for_acl("/a/b.meta").as_deref(),
            Some("/a/b")
        );
        assert_eq!(protected_resource_for_acl("/a/b").as_deref(), None);
    }
}

#[cfg(all(test, feature = "forge-mirror"))]
mod forge_env_tests {
    use super::*;

    /// One test owns the `FORGE_MIRROR_*` variables, so there is no race.
    #[test]
    fn mirror_config_comes_from_the_environment() {
        let pk = "ab".repeat(32);
        std::env::remove_var("FORGE_MIRROR_RELAYS");
        std::env::remove_var("FORGE_MIRROR_FOLLOW");
        assert!(mirror_config().is_none(), "nothing configured: mirror off");

        std::env::set_var(
            "FORGE_MIRROR_RELAYS",
            "ws://127.0.0.1:7777, wss://r.example , nope",
        );
        assert!(mirror_config().is_none(), "relays alone follow nothing");

        std::env::set_var(
            "FORGE_MIRROR_FOLLOW",
            format!("{pk}/agent, bad/entry, {pk}/../x"),
        );
        std::env::set_var("FORGE_MIRROR_MIN_INTERVAL_MS", "1000");
        let cfg = mirror_config().expect("one relay and one valid entry");
        assert_eq!(cfg.relays, ["ws://127.0.0.1:7777", "wss://r.example"]);
        assert_eq!(cfg.follow.len(), 1);
        assert_eq!(cfg.follow[0].name, "agent");
        assert_eq!(cfg.min_interval_ms, 1000);

        std::env::remove_var("FORGE_MIRROR_RELAYS");
        std::env::remove_var("FORGE_MIRROR_FOLLOW");
        std::env::remove_var("FORGE_MIRROR_MIN_INTERVAL_MS");
    }

    /// A forge that cannot be built fails boot instead of being logged
    /// (SP-PAR-293): here the data root is a file, so `.forge` cannot exist.
    #[test]
    fn a_forge_that_cannot_be_built_fails_start_forge() {
        let td = tempfile::tempdir().unwrap();
        let file = td.path().join("not-a-directory");
        std::fs::write(&file, b"x").unwrap();
        let mut state =
            AppState::new(Arc::new(solid_pod_rs::storage::memory::MemoryBackend::new()));
        state.data_root = Some(file);
        assert!(start_forge(&state).is_err());

        // No data root: nothing to start, not an error.
        state.data_root = None;
        assert!(start_forge(&state).is_ok());

        // A buildable forge starts.
        let ok = tempfile::tempdir().unwrap();
        state.data_root = Some(ok.path().to_path_buf());
        assert!(start_forge(&state).is_ok());
    }

    /// `stop_forge` closes the mirror's relay sessions and waits for them
    /// (SP-PAR-292); a second call is a no-op.
    #[actix_web::test]
    async fn stop_forge_closes_the_mirror_sessions() {
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().join(".forge");
        forge_service(dir.clone(), None).unwrap();
        let pk = "ab".repeat(32);
        let mcfg = solid_pod_rs_forge::mirror::parse_mirror_config(&serde_json::json!({
            "relays": ["ws://127.0.0.1:9"],
            "follow": [{"pubkey": pk, "name": "agent"}],
        }))
        .expect("valid mirror config");
        let rt = forge_registry()
            .lock()
            .unwrap()
            .get(&dir)
            .cloned()
            .expect("runtime registered");
        *rt.mirror.lock().unwrap() = Some(spawn_mirror(&dir, mcfg));

        let stopped =
            tokio::time::timeout(std::time::Duration::from_secs(10), stop_forge_dir(&dir)).await;
        assert!(
            stopped.is_ok(),
            "stop_forge must not hang on a live session"
        );
        assert!(rt.mirror.lock().unwrap().is_none(), "handle was consumed");
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), stop_forge_dir(&dir))
                .await
                .is_ok()
        );
    }

    #[test]
    fn the_forge_service_is_built_once_per_data_directory() {
        let td = tempfile::tempdir().unwrap();
        let a = forge_service(td.path().join(".forge"), None).unwrap();
        let b = forge_service(td.path().join(".forge"), None).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        let other = tempfile::tempdir().unwrap();
        let c = forge_service(other.path().join(".forge"), None).unwrap();
        assert!(!Arc::ptr_eq(&a, &c));
    }
}

#[cfg(all(test, feature = "forge"))]
mod forge_loopback_tests {
    use super::*;

    /// The forge's pod-body fetch derives its URL from the request origin,
    /// which is the `Host` header unless a public base URL is configured. It
    /// must not reach an address the SSRF policy refuses unless the URL is
    /// on the operator's configured origin, and it never follows a redirect.
    #[actix_web::test]
    async fn the_forge_body_fetch_is_ssrf_checked_pinned_and_redirect_free() {
        use solid_pod_rs_forge::bodies::FetchResult;
        use solid_pod_rs_forge::LoopbackFetch;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/alice/public/forge/alice--demo/b.jsonld"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/alice/public/forge/alice--demo/r.jsonld"))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "location",
                format!("{}/alice/public/forge/alice--demo/b.jsonld", server.uri()),
            ))
            .mount(&server)
            .await;
        let body = format!("{}/alice/public/forge/alice--demo/b.jsonld", server.uri());
        let redirect = format!("{}/alice/public/forge/alice--demo/r.jsonld", server.uri());

        // A Host-derived origin (no configured public base URL) on loopback:
        // refused before any connection.
        let untrusted = ServerLoopback { own_origin: None };
        match untrusted.get(&body, 1024, 5).await {
            FetchResult::Error(e) => assert!(e.contains("SSRF"), "{e}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        // Another origin than the configured one gets the same treatment.
        let elsewhere = ServerLoopback {
            own_origin: Some("https://pod.example".into()),
        };
        assert!(matches!(
            elsewhere.get(&body, 1024, 5).await,
            FetchResult::Error(_)
        ));
        assert!(server.received_requests().await.unwrap().is_empty());

        // The operator's own configured origin is admitted, even on loopback.
        let own = ServerLoopback {
            own_origin: Some(server.uri()),
        };
        match own.get(&body, 1024, 5).await {
            FetchResult::Body(b) => assert_eq!(b, b"{}"),
            other => panic!("expected the body, got {other:?}"),
        }
        // A redirect is reported, not followed.
        match own.get(&redirect, 1024, 5).await {
            FetchResult::Error(e) => assert!(e.contains("302"), "{e}"),
            other => panic!("expected the 302 to be reported, got {other:?}"),
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }
}

#[cfg(test)]
mod proxy_target_tests {
    use super::validate_proxy_target;

    /// Every hop of the proxy goes through the shared SSRF check: embedded,
    /// alternative and translated spellings of internal addresses are
    /// refused, as are non-http(s) schemes.
    #[actix_web::test]
    async fn internal_targets_in_any_spelling_are_refused() {
        for target in [
            "http://127.0.0.1/",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
            "http://[64:ff9b:1::808:808]/",
            "http://[2001::1]/",
            "http://100.64.0.1/",
            "http://metadata.google.internal/",
            "http://localhost:3000/",
            "ftp://8.8.8.8/",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_proxy_target(target).await.is_err(),
                "{target} must be refused"
            );
        }
    }

    /// A public IPv6 literal is judged as written and pinned (it was
    /// refused before because its bracketed host failed the lookup).
    #[actix_web::test]
    async fn a_public_ipv6_literal_is_admitted_and_pinned() {
        let t = validate_proxy_target("https://[2001:4860:4860::8888]/x")
            .await
            .unwrap_or_else(|_| panic!("public IPv6 literal refused"));
        assert_eq!(t.addr(), "[2001:4860:4860::8888]:443".parse().unwrap());
    }
}

#[cfg(test)]
mod proxy_origin_tests {
    use super::same_origin;

    #[test]
    fn same_scheme_host_port_keeps_credential() {
        assert!(same_origin(
            "https://a.example/x",
            "https://a.example/y?z=1"
        ));
        assert!(same_origin(
            "https://a.example/x",
            "https://a.example:443/y"
        ));
    }

    #[test]
    fn cross_origin_hops_drop_credential() {
        let o = "https://a.example/x";
        assert!(!same_origin(o, "https://b.example/x"), "host change");
        assert!(
            !same_origin(o, "http://a.example/x"),
            "https->http downgrade"
        );
        assert!(!same_origin(o, "https://a.example:8443/x"), "port change");
        assert!(!same_origin(o, "not a url"));
    }
}

/// Write-lock behaviour (SP-PAR-275 review): a lock another process holds past
/// the wait is `Busy`/`503` on every path, and the in-process mutex is not held
/// while waiting for that process.
#[cfg(all(test, unix))]
mod lock_tests {
    use super::*;
    use solid_pod_rs::storage::fs::FsBackend;
    use std::sync::Arc;
    use std::time::Duration;

    async fn two_handles() -> (tempfile::TempDir, Arc<FsBackend>, FsBackend) {
        let dir = tempfile::tempdir().unwrap();
        let ours = Arc::new(FsBackend::new(dir.path()).await.unwrap());
        let other = FsBackend::new(dir.path()).await.unwrap();
        (dir, ours, other)
    }

    #[actix_web::test]
    async fn a_lock_held_elsewhere_past_the_wait_is_busy_on_both_paths() {
        let (_d, ours, other) = two_handles().await;
        let _held = other
            .lock_exclusive("/note", Duration::from_secs(1))
            .await
            .unwrap();
        let direct = lock_resource_pod_wait(&*ours, "/note", Duration::from_millis(100)).await;
        assert!(
            matches!(direct, Err(LockError::Busy(_))),
            "{:?}",
            direct.err()
        );
        // `/note` is free in storage, so minting picks it and then waits for
        // the lock: that timeout is 503 like every other path, not 409.
        let minted = mint_and_lock_target_wait(&*ours, "/note", Duration::from_millis(100)).await;
        let err = minted.err().expect("the lock is held");
        assert!(matches!(err, LockError::Busy(_)), "{err:?}");
        let rsp = ActixError::from(err).error_response();
        assert_eq!(rsp.status().as_u16(), 503);
        assert!(rsp.headers().contains_key(header::RETRY_AFTER));
    }

    #[actix_web::test]
    async fn running_out_of_names_is_still_409() {
        let e: ActixError = LockError::Pod(PodError::Conflict("no free name for /x".into())).into();
        assert_eq!(e.error_response().status().as_u16(), 409);
    }

    #[actix_web::test]
    async fn the_in_process_mutex_is_free_while_waiting_for_another_process() {
        let (_d, ours, other) = two_handles().await;
        let held = other
            .lock_exclusive("/slow", Duration::from_secs(1))
            .await
            .unwrap();
        let waiter = {
            let ours = ours.clone();
            tokio::spawn(async move {
                lock_resource_pod_wait(&*ours, "/slow", Duration::from_secs(5))
                    .await
                    .is_ok()
            })
        };
        tokio::time::sleep(Duration::from_millis(150)).await;
        // A different task on the same in-process stripe must get the mutex
        // while the waiter waits on the other process, not queue behind it.
        let stripe = &RESOURCE_WRITE_LOCKS[resource_stripe("/slow")];
        let got = tokio::time::timeout(Duration::from_millis(500), stripe.lock()).await;
        assert!(
            got.is_ok(),
            "the waiter holds the in-process mutex while it waits"
        );
        drop(got);
        drop(held);
        assert!(waiter.await.unwrap(), "the waiter proceeds once released");
    }

    #[actix_web::test]
    async fn the_payment_ledger_read_modify_write_takes_the_cross_process_lock() {
        use crate::handlers::pay::StoragePaymentStore;
        let (_d, ours, other) = two_handles().await;
        // Another process holds the payment-state lock (a second handle on
        // the same data root stands in for it).
        let held = other
            .lock_exclusive(PAYMENT_STATE_LOCK_KEY, Duration::from_secs(1))
            .await
            .unwrap()
            .expect("the filesystem backend locks");
        let store = StoragePaymentStore::new(&*ours);
        let charge = store.charge_access("did:nostr:probe", 1);
        tokio::pin!(charge);
        // The in-process lock is free, yet the charge must wait for the other
        // process: it does not read or write the ledger until released.
        assert!(
            tokio::time::timeout(Duration::from_millis(300), &mut charge)
                .await
                .is_err(),
            "the charge ran while another process held the payment state"
        );
        assert!(
            !ours
                .exists("/.well-known/webledgers/state.json")
                .await
                .unwrap(),
            "nothing was read-modify-written under the other process's lock"
        );
        drop(held);
        // Released: the charge proceeds (an unfunded account is an error, but
        // it ran, which is the point).
        let done = tokio::time::timeout(Duration::from_secs(3), &mut charge).await;
        assert!(done.is_ok(), "the charge never proceeded after the release");
        // And a state lock never queues behind a resource lock in one task.
        let _r = lock_resource_pod_wait(&*ours, "/anything", Duration::from_secs(1))
            .await
            .unwrap();
        let _p = lock_payment_state(&*ours).await.unwrap();
    }

    /// SP-LEDGER-LOCK-TIMEOUT-403: a payment-state lock another process holds
    /// past the wait is a retryable `503`, not the WAC denial `403`.
    #[actix_web::test]
    async fn a_payment_lock_timeout_is_503_with_retry_after_not_a_denial() {
        use crate::handlers::pay::StoragePaymentStore;
        let (_d, ours, other) = two_handles().await;
        let _held = other
            .lock_exclusive(PAYMENT_STATE_LOCK_KEY, Duration::from_secs(1))
            .await
            .unwrap()
            .expect("the filesystem backend locks");
        let did = format!("did:nostr:{}", "a".repeat(64));
        let err = StoragePaymentStore::new(&*ours)
            .charge_access_wait(&did, 1, Duration::from_millis(100))
            .await
            .expect_err("the lock is held elsewhere");
        let rsp = charge_failure(err, None, Some(&did), "/paid").error_response();
        assert_eq!(rsp.status().as_u16(), 503);
        assert!(rsp.headers().contains_key(header::RETRY_AFTER));
    }

    /// A ledger that cannot be read is a server failure (`500`), not the
    /// caller's denial; only a ledger refusal is `403`.
    #[actix_web::test]
    async fn a_broken_ledger_is_500_and_a_refused_debit_is_still_403() {
        use solid_pod_rs::payments::PaymentError;
        let did = format!("did:nostr:{}", "a".repeat(64));
        let broken = crate::handlers::pay::ChargeError::Ledger(PaymentError::Store(
            "malformed payment state: /srv/data".into(),
        ));
        let rsp = charge_failure(broken, None, Some(&did), "/paid").error_response();
        assert_eq!(rsp.status().as_u16(), 500);
        let refused =
            crate::handlers::pay::ChargeError::Ledger(PaymentError::InsufficientBalance {
                balance: 0,
                cost: 1,
            });
        let rsp = charge_failure(refused, None, Some(&did), "/paid").error_response();
        assert_eq!(rsp.status().as_u16(), 403);
    }

    /// A mint whose candidate names are each taken under their lock in turn
    /// gives up at one overall deadline, not one wait per attempt.
    #[actix_web::test]
    async fn minting_a_name_waits_at_most_one_deadline_in_total() {
        let (_d, ours, other) = two_handles().await;
        let other = Arc::new(other);
        let names = ["/note", "/note-1", "/note-2"];
        let mut held = Vec::new();
        for n in names {
            held.push(
                other
                    .lock_exclusive(n, Duration::from_secs(1))
                    .await
                    .unwrap(),
            );
        }
        // The other process takes each name and releases its lock, one every
        // 250 ms: without one deadline the mint follows it for 750 ms.
        let releaser = {
            let other = other.clone();
            tokio::spawn(async move {
                for (n, guard) in names.iter().zip(held) {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    other
                        .put(n, Bytes::from_static(b"x"), "text/plain")
                        .await
                        .unwrap();
                    drop(guard);
                }
            })
        };
        let started = std::time::Instant::now();
        let minted = mint_and_lock_target_wait(&*ours, "/note", Duration::from_millis(400)).await;
        let took = started.elapsed();
        releaser.await.unwrap();
        assert!(
            matches!(minted, Err(LockError::Busy(_))),
            "minted {:?} after {took:?}",
            minted.as_ref().ok().map(|(n, _)| n)
        );
        assert!(took < Duration::from_millis(650), "waited {took:?}");
    }
}
