//! # solid-pod-rs-forge
//!
//! A clean-room Rust reimplementation of the JavaScriptSolidServer
//! `forge` plugin — a zero-build, server-rendered Git forge (a
//! Gogs/Gitea slice) composed almost entirely from primitives
//! [`solid-pod-rs`](solid_pod_rs) already ships: git smart-HTTP
//! ([`solid_pod_rs_git`]), write-as-commit provenance and Bitcoin
//! anchoring ([`solid_pod_rs::provenance`], [`solid_pod_rs::mrc20`]),
//! NIP-98 auth ([`solid_pod_rs::auth::nip98`]), `did:nostr` identity
//! ([`solid_pod_rs::did_nostr_types`]), and WAC gating (enforced by the
//! embedding server before [`ForgeService::handle`] is reached).
//!
//! ## IP posture
//!
//! Everything here is derived from the forge plugin's *published
//! behaviour* and expressed as fresh Rust on solid-pod-rs's own
//! primitives. JSS is cited by function/section name only — no upstream
//! JavaScript is transcribed. This mirrors how `solid_pod_rs::bitcoin_tx`
//! and [`solid_pod_rs::auth::nip98`] cite JSS while carrying an
//! independent implementation.
//!
//! ## Architecture rule — "words in pods, metadata in the forge"
//!
//! Issue/PR/comment *bodies* live in the author's own pod (WAC-governed,
//! author-owned); the forge keeps only a **spine index** of pointers.
//! Bodies are re-fetched at read time, bounded. Podless `did:nostr`
//! agents store bodies in forge-hosted storage instead.
//!
//! ## Native-only
//!
//! The forge shells to `git`/`git-http-backend`, touches the
//! filesystem, and runs a loopback HTTP client. It is never part of a
//! `core`/wasm build and adds zero dependencies to the core crate.
//!
//! ## Entry point
//!
//! The crate is framework-agnostic: [`ForgeService::handle`] consumes a
//! [`ForgeRequest`] and produces a [`ForgeResponse`]; the embedding
//! server (actix/axum/hyper) translates its native types at the edge and
//! WAC-gates the forge scope *before* dispatch — exactly as the server's
//! `handle_git` gates before invoking [`solid_pod_rs_git::GitHttpService`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

pub mod api;
pub mod api_issues;
pub mod auth;
pub mod bodies;
pub mod compare;
pub mod config;
pub mod config_file;
pub mod diff;
pub mod error;
pub mod forks;
pub mod gitmark;
pub mod gitrun;
pub mod guard;
pub mod hosted;
pub mod hosted_edit;
pub mod html;
pub mod labels;
pub mod locks;
pub mod markdown;
#[cfg(feature = "anchoring")]
pub mod marks_ui;
pub mod merge;
pub mod migrate;
#[cfg(feature = "mirror")]
pub mod mirror;
mod mirror_record;
#[cfg(feature = "announce")]
pub mod nip34;
#[cfg(any(feature = "announce", feature = "mirror"))]
pub mod operator_relays;
pub mod ownership;
pub mod preview;
mod prgit;
mod privacy;
#[cfg(feature = "announce")]
pub mod publish;
pub mod pulls;
pub mod releases;
pub mod repo;
pub mod request;
pub mod router;
pub mod search;
mod sizecap;
pub mod spine;
pub mod token;
#[cfg(feature = "anchoring")]
pub mod trail;
pub mod web_edit;
pub mod xlogin;

/// Internal response header a handler sets to mark a page that loads the
/// vendored login widget, so [`ForgeService::handle`] gives it the widget
/// Content-Security-Policy. It never reaches the client.
pub const WIDGET_PAGE_HEADER: &str = "x-forge-csp";

/// The file a mirrored served repository carries once publication into it
/// is allowed: the mirror's preparation found no trace of the pre-isolation
/// layout (no `refs/mirror`, no `hideRefs` of them, no alternates) and, for
/// a store with mirror history from before this release, no object that no
/// branch or tag reaches. It does **not** certify that every object is
/// reachable for a store first followed after this release: that store is
/// the owner's, and is not scanned. A repository that has a mirror record
/// (readable or not) but no marker has not been cleared. Until it is
/// migrated, every reader of its refs or content refuses it (503): pages,
/// raw, archive, the JSON API, smart and dumb HTTP, pulls, compare and merge,
/// including a compare that names it as the head. Repository listings leave
/// it out rather than fail as a whole.
///
/// Defined outside the `mirror` feature so the reader gate holds on a
/// plugin directory that was mirrored once and is now served without it.
///
/// ```
/// assert_eq!(solid_pod_rs_forge::PUBLICATION_MARKER, "mirror-publication-v1");
/// ```
pub const PUBLICATION_MARKER: &str = "mirror-publication-v1";

#[cfg(test)]
mod migrate_tests;
#[cfg(test)]
mod readfeat_tests;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use solid_pod_rs_git::service::{GitHttpService, GitRequest};

pub use bodies::{HostedReader, LoopbackFetch};
pub use config::ForgeConfig;
pub use error::ForgeError;
pub use hosted::HostedStore;
pub use ownership::ForgeAgent;
pub use request::{esc, ForgeRequest, ForgeResponse};
pub use router::{parse_route, Route};
pub use spine::{FsSpineStore, SpineStore};
pub use token::TokenError;

/// Convenience import surface.
pub mod prelude {
    pub use crate::config::ForgeConfig;
    pub use crate::error::ForgeError;
    pub use crate::ownership::ForgeAgent;
    pub use crate::request::{ForgeRequest, ForgeResponse};
    pub use crate::ForgeService;
}

/// `(owner, name, suffix)` when `rel` is exactly
/// `/<owner>/<name>[.git]<suffix>` for one of the router's git suffixes,
/// with `owner` and `name` (`.git` stripped once) valid single segments
/// ([`ownership::valid_name_segment`]: no `/`, `%`, or leading `.`).
fn smart_http_path(rel: &str) -> Option<(&str, &str, &'static str)> {
    let suffix = router::GIT_SUFFIXES
        .iter()
        .copied()
        .find(|s| rel.ends_with(s))?;
    let head = rel.strip_suffix(suffix)?.strip_prefix('/')?;
    let (owner, name) = head.split_once('/')?;
    let name = name.strip_suffix(".git").unwrap_or(name);
    (ownership::valid_name_segment(owner) && ownership::valid_name_segment(name))
        .then_some((owner, name, suffix))
}

/// The 503 every reader returns for an unmigrated mirror.
fn unpublished_mirror_error(owner: &str, repo: &str) -> ForgeError {
    ForgeError::Busy(format!(
        "'{owner}/{repo}' is a mirror awaiting migration to publication isolation"
    ))
}

/// Current wall-clock time in Unix seconds.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Load the persisted forge instance HMAC key, or generate + persist a
/// fresh one (`0600`). The key is 32 bytes of OS randomness (two v4
/// UUIDs, each 122 bits of entropy from the platform RNG). Persisting it
/// keeps minted tokens valid across restarts.
fn load_or_create_token_key(plugin_dir: &Path) -> Result<[u8; 32], ForgeError> {
    use std::io::Write;
    let path = plugin_dir.join(".forge-token-key");
    let read_key = |path: &Path| -> Option<[u8; 32]> {
        let bytes = std::fs::read(path).ok()?;
        <[u8; 32]>::try_from(bytes.as_slice()).ok()
    };
    // The key is written to a private temp file, fsynced, and only then
    // published under its final name with a no-clobber `hard_link`, so a
    // reader sees either no file or the whole key, and two creators cannot
    // both win: the loser reads the winner's key. A wrong-length file can only
    // be a legacy torn write; it is removed (after a second look, to narrow
    // the window against a concurrent repair) and creation is retried.
    for _ in 0..8 {
        if let Some(key) = read_key(&path) {
            return Ok(key);
        }
        if path.exists() {
            if read_key(&path).is_none() {
                let _ = std::fs::remove_file(&path);
            }
            continue;
        }
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        let tmp = plugin_dir.join(format!(".forge-token-key.{}.tmp", uuid::Uuid::new_v4()));
        // Mode 0600 in the call that creates the file, so the key is never on
        // disk with a umask-derived mode.
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let written = opts.open(&tmp).and_then(|mut f| {
            f.write_all(&key)?;
            f.sync_all()
        });
        let linked = written.and_then(|()| std::fs::hard_link(&tmp, &path));
        let _ = std::fs::remove_file(&tmp);
        match linked {
            Ok(()) => return Ok(key),
            // Another creator published first: read its key on the next pass.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(ForgeError::Io(std::io::Error::other(
        "could not create the forge token key",
    )))
}

/// The forge service. One instance is built at server startup and shared
/// (`Arc`) across requests. All durable state lives under `plugin_dir`.
#[derive(Clone)]
pub struct ForgeService {
    cfg: ForgeConfig,
    plugin_dir: PathBuf,
    repo_root: PathBuf,
    git: Arc<GitHttpService>,
    spine: Arc<dyn SpineStore>,
    /// Loopback GET for verifying/re-fetching pod-hosted bodies. `None`
    /// until the server injects its reqwest-backed client; without it,
    /// pod-hosted issue writes are refused (fail-closed).
    loopback: Option<Arc<dyn LoopbackFetch>>,
    /// Forge-hosted body store for podless `did:nostr` agents (always
    /// available — it is local `0600` storage under the plugin dir).
    hosted: Arc<HostedStore>,
    /// Forge instance HMAC key for push tokens (persisted `0600`).
    token_key: Arc<[u8; 32]>,
    /// Single-use guard for NIP-98 event ids, partitioned per signing key,
    /// client address and client network. Built from the environment unless
    /// the embedding server shares its own ([`Self::with_nip98_guard`]).
    nip98_guard: solid_pod_rs::auth::replay_guard::Nip98ReplayGuard,
    /// NIP-34 identity, opted-in relays and publish policies.
    #[cfg(feature = "announce")]
    announcer: Arc<nip34::Announcer>,
    /// Forge-held Blocktrails trails (feature `anchoring`).
    #[cfg(feature = "anchoring")]
    trails: Arc<trail::TrailStore>,
    /// Fork, compare and pull-request runtime (merge hook, labels, git gate).
    pr: pulls::PrExt,
    /// Per-repo serialisation locks for spine writes (JSS `serializeOn`).
    locks: Arc<locks::ForgeLocks>,
    /// The boot migration did not run to completion (its runtime could not
    /// be built, its thread panicked, a store could not be gated by a
    /// journal, or the stores could not all be listed or their configs
    /// read): every store under a 64-hex owner is refused, marked or not, and
    /// every fork.
    migration_incomplete: bool,
}

impl std::fmt::Debug for ForgeService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForgeService")
            .field("prefix", &self.cfg.normalized_prefix())
            .field("plugin_dir", &self.plugin_dir)
            .finish()
    }
}

impl ForgeService {
    /// Build a forge rooted at `plugin_dir`. Creates the on-disk layout
    /// (`repos/`, `issues/`, `pulls/`, `hosted/`, `marks/`) if absent.
    /// The git CGI service is rooted at `plugin_dir/repos`.
    ///
    /// Then, before returning, it migrates every served store left in the
    /// pre-release mirror layout (see [`migrate`]): each is rebuilt from its
    /// approved refs in a private staging store, verified, swapped in, and
    /// the old store kept under `plugin_dir/mirror-recovery/`. This blocks,
    /// once per legacy store, on purpose: no reader may reach a legacy store
    /// first. It runs on its own thread and runtime, so it is safe to call
    /// from synchronous code and from inside any `tokio` or actix runtime.
    /// A store that cannot be migrated, or that detection cannot examine, is
    /// logged and stays refused (503) behind its journal; it does not fail
    /// `new`. If the migration pass itself cannot run to completion, every
    /// store under a 64-hex owner, marked or not, is refused for the life of this
    /// service instead.
    ///
    /// # Errors
    ///
    /// An invalid chain configuration, or an I/O error creating the layout
    /// or the token key.
    pub fn new(cfg: ForgeConfig, plugin_dir: impl Into<PathBuf>) -> Result<Self, ForgeError> {
        // The chain guard runs first, before any other work (JSS `activate`).
        cfg.validate_chain()?;
        let plugin_dir = plugin_dir.into();
        let repo_root = plugin_dir.join("repos");
        for sub in ["repos", "issues", "pulls", "hosted", "marks"] {
            std::fs::create_dir_all(plugin_dir.join(sub))?;
        }
        // Rebuild every served store left in the pre-release mirror layout
        // before anything can read it (SP-GIT-02 Commit B). Synchronous, on
        // its own thread; a store that fails stays gated and never fails
        // `new`.
        let migration_incomplete = !migrate::run_at_boot(&plugin_dir);
        if migration_incomplete {
            tracing::error!(
                "forge: boot migration incomplete; every mirror-class repository is refused (503) until a restart migrates it"
            );
        }
        let git = Arc::new(GitHttpService::new(repo_root.clone()));
        let spine: Arc<dyn SpineStore> = Arc::new(FsSpineStore::new(plugin_dir.clone()));
        let hosted = Arc::new(HostedStore::new(plugin_dir.clone()));
        let token_key = Arc::new(load_or_create_token_key(&plugin_dir)?);
        // JSS `activate`: the open web-edit relaxation is warned about, loudly, once.
        if cfg.open_edit {
            tracing::warn!(
                "forge: config.open_edit is ON: anyone can edit repos via the web-edit endpoint \
                 (no owner signature required). DEMO ONLY; never enable on a real forge."
            );
        }
        #[cfg(feature = "announce")]
        let announcer = Arc::new(nip34::Announcer::new(&cfg, &plugin_dir)?);
        #[cfg(feature = "anchoring")]
        let trails = Arc::new(trail::TrailStore::new(&cfg, &plugin_dir)?);
        Ok(Self {
            cfg,
            plugin_dir,
            repo_root,
            git,
            spine,
            loopback: None,
            hosted,
            token_key,
            nip98_guard: solid_pod_rs::auth::replay_guard::Nip98ReplayGuard::from_env(),
            #[cfg(feature = "announce")]
            announcer,
            #[cfg(feature = "anchoring")]
            trails,
            pr: pulls::PrExt::default(),
            locks: Arc::new(locks::ForgeLocks::default()),
            migration_incomplete,
        })
    }

    /// The per-repository spine locks. Hold an issue lock across the
    /// load-modify-save of `issues/<owner>/<repo>.json` and a pull lock across
    /// the same for the pulls index and merges; when both are needed take the
    /// issue lock first. See [`locks`].
    #[must_use]
    pub fn locks(&self) -> &locks::ForgeLocks {
        &self.locks
    }

    /// The service configuration.
    #[must_use]
    pub fn config(&self) -> &ForgeConfig {
        &self.cfg
    }

    /// Inject the loopback fetcher (the server's reqwest client) used to
    /// verify and re-fetch pod-hosted bodies.
    #[must_use]
    pub fn with_loopback(mut self, lb: Arc<dyn LoopbackFetch>) -> Self {
        self.loopback = Some(lb);
        self
    }

    /// Override the spine store (tests inject an in-memory store).
    #[must_use]
    pub fn with_spine(mut self, spine: Arc<dyn SpineStore>) -> Self {
        self.spine = spine;
        self
    }

    /// The forge instance HMAC key (for token minting/verification).
    #[must_use]
    pub fn token_key(&self) -> &[u8; 32] {
        &self.token_key
    }

    /// Share the embedding server's NIP-98 replay guard, so a NIP-98 event is
    /// single-use across the server's routes and the forge and one memory
    /// bound covers both.
    #[must_use]
    pub fn with_nip98_guard(
        mut self,
        guard: solid_pod_rs::auth::replay_guard::Nip98ReplayGuard,
    ) -> Self {
        self.nip98_guard = guard;
        self
    }

    /// The NIP-98 replay guard in use.
    #[must_use]
    pub fn nip98_guard(&self) -> &solid_pod_rs::auth::replay_guard::Nip98ReplayGuard {
        &self.nip98_guard
    }

    /// Resolve the caller identity from `req`'s `Authorization` header
    /// (forge token or NIP-98). The server may instead pass a
    /// [`ForgeAgent::Pod`] directly to [`Self::handle`] when it has a pod
    /// session; this helper is for the token/NIP-98 schemes.
    ///
    /// Knows no client address, so the replay guard counts every such caller
    /// as one shared client, capped at
    /// [`Nip98GuardConfig::max_unaddressed`](solid_pod_rs::auth::replay_guard::Nip98GuardConfig::max_unaddressed)
    /// (10,000 live ids by default, the capacity of the store this replaced:
    /// anyone at about 82 future-dated events a second refuses every such
    /// caller, never evicting anyone's id), and a full partition resolves to
    /// [`ForgeAgent::Anonymous`]. Call [`Self::resolve_agent_from`] with the
    /// client's address instead.
    #[deprecated(
        since = "0.5.0-alpha.29",
        note = "knows no client address: every caller shares one 10,000-id replay partition, so \
                about 82 future-dated NIP-98 events a second from anyone refuse every caller \
                (as with the alpha.28 store); use resolve_agent_from with the client's address"
    )]
    pub async fn resolve_agent(&self, req: &ForgeRequest) -> ForgeAgent {
        self.resolve_agent_from(req, solid_pod_rs::auth::replay_guard::ClientOrigin::Unknown)
            .unwrap_or(ForgeAgent::Anonymous)
    }

    /// [`Self::resolve_agent`] with the client address the embedding server
    /// trusts for the request (the socket peer, or the last forwarded entry
    /// behind a configured trusted proxy).
    ///
    /// # Errors
    ///
    /// [`solid_pod_rs::auth::replay_store::ReplayError::RateLimited`] when a
    /// NIP-98 event verified but its partition of the replay guard (key,
    /// address or network) is full: answer `429` with `Retry-After`.
    pub fn resolve_agent_from(
        &self,
        req: &ForgeRequest,
        client: impl Into<solid_pod_rs::auth::replay_guard::ClientOrigin>,
    ) -> Result<ForgeAgent, solid_pod_rs::auth::replay_store::ReplayError> {
        let client = client.into();
        // The URL a NIP-98 event is checked against comes from the configured
        // origin when there is one, never from a forged `host_url`.
        let pinned = self.pinned_host_url(req.host_url.as_deref());
        if pinned.as_deref() != req.host_url.as_deref() {
            let mut r = req.clone();
            r.host_url = pinned;
            return auth::resolve_agent_guarded(
                &r,
                self.token_key.as_ref(),
                &self.nip98_guard,
                client,
                now_secs(),
            );
        }
        auth::resolve_agent_guarded(
            req,
            self.token_key.as_ref(),
            &self.nip98_guard,
            client,
            now_secs(),
        )
    }

    /// The request origin the forge trusts: the origin of the configured
    /// `base_url` (scheme and authority, no path) when set, otherwise the
    /// embedder-supplied `host_url` unchanged (security review M1).
    fn pinned_host_url(&self, host_url: Option<&str>) -> Option<String> {
        match self.cfg.base_url.as_deref() {
            Some(b) => {
                let b = b.trim_end_matches('/');
                let end = b
                    .find("://")
                    .map(|i| i + 3)
                    .and_then(|s| b[s..].find('/').map(|j| s + j))
                    .unwrap_or(b.len());
                Some(b[..end].to_string())
            }
            None => host_url.map(str::to_string),
        }
    }

    /// The configured, normalised URL prefix (`/forge`).
    #[must_use]
    pub fn prefix(&self) -> String {
        self.cfg.normalized_prefix()
    }

    /// The plugin data directory.
    #[must_use]
    pub fn plugin_dir(&self) -> &Path {
        &self.plugin_dir
    }

    /// Single entry point. The embedding server maps its native request
    /// to a [`ForgeRequest`], WAC-gates the scope, and calls this.
    pub async fn handle(
        &self,
        mut req: ForgeRequest,
        agent: ForgeAgent,
    ) -> Result<ForgeResponse, ForgeError> {
        req.host_url = self.pinned_host_url(req.host_url.as_deref());
        // CORS preflight.
        if req.method.eq_ignore_ascii_case("OPTIONS") {
            return Ok(ForgeResponse {
                status: 204,
                headers: vec![
                    ("access-control-allow-origin".into(), "*".into()),
                    (
                        "access-control-allow-methods".into(),
                        "GET, POST, PUT, PATCH, DELETE, OPTIONS".into(),
                    ),
                    (
                        "access-control-allow-headers".into(),
                        "Content-Type, Authorization".into(),
                    ),
                ],
                body: bytes::Bytes::new(),
            });
        }

        let prefix = self.cfg.normalized_prefix();
        let Some(rel) = router::strip_prefix(&prefix, &req.path) else {
            return Ok(ForgeResponse::error(404, "not under forge prefix"));
        };
        // Percent-forms of . / \ NUL never name a real object (JSS dispatcher).
        if let Err(e) = guard::percent_guard(&rel) {
            return Ok(self.finish_page(e.to_response()));
        }
        let route = parse_route(&rel);
        if self.cfg.private_repos {
            if let Some(denied) = self.private_gate(&rel, &route, &agent) {
                return Ok(self.finish_page(denied));
            }
        }

        #[cfg(feature = "anchoring")]
        let scope = route
            .repo_page_scope()
            .map(|(o, r)| (o.to_string(), r.to_string()));
        let result = self.dispatch(route, &req, &agent).await;
        #[cfg(feature = "anchoring")]
        let result = match (scope, result) {
            (Some((o, r)), Ok(resp)) => Ok(self.decorate_repo_page(&o, &r, resp).await),
            (_, other) => other,
        };
        Ok(self.finish_page(result.unwrap_or_else(|e| e.to_response())))
    }

    /// Attach the page `Content-Security-Policy` and `nosniff` to HTML
    /// responses (JSS `sendHtml`).
    fn finish_page(&self, mut resp: ForgeResponse) -> ForgeResponse {
        let is_html = resp
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.starts_with("text/html"));
        if is_html {
            // Only a page that loads the vendored widget keeps the weaker
            // widget policy; every other page gets a strict nonce policy.
            // The marker is an internal header only a handler can set; page
            // content (which an attacker can influence) never selects the
            // weaker policy. It is stripped before the response leaves.
            let widget = resp
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(WIDGET_PAGE_HEADER) && v == "widget");
            resp.headers
                .retain(|(k, _)| !k.eq_ignore_ascii_case(WIDGET_PAGE_HEADER));
            let csp = if widget {
                xlogin::build_csp(&self.cfg.csp_connect)
            } else {
                let nonce = uuid::Uuid::new_v4().simple().to_string();
                xlogin::build_strict_csp(&self.cfg.csp_connect, &nonce)
            };
            resp.headers.push(("content-security-policy".into(), csp));
            if !resp
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("x-content-type-options"))
            {
                resp.headers
                    .push(("x-content-type-options".into(), "nosniff".into()));
            }
        }
        resp
    }

    /// Route → handler. Handlers return `Result` and errors are mapped to
    /// responses by the caller.
    async fn dispatch(
        &self,
        route: Route,
        req: &ForgeRequest,
        _agent: &ForgeAgent,
    ) -> Result<ForgeResponse, ForgeError> {
        match route {
            Route::Index => self.h_index_filtered(req, _agent).await,
            Route::OwnerIndex { owner } => self.h_owner(&owner).await,
            Route::GitSmart { rel_path } => self.h_git_smart(req, _agent, &rel_path).await,
            Route::RepoOverview { owner, repo } => self.h_overview(&owner, &repo).await,
            Route::Tree {
                owner,
                repo,
                rev,
                path,
            } => self.h_tree(&owner, &repo, &rev, &path).await,
            Route::Blob {
                owner,
                repo,
                rev,
                path,
            } => self.h_blob(&owner, &repo, &rev, &path).await,
            Route::Raw {
                owner,
                repo,
                rev,
                path,
            } => self.h_raw(&owner, &repo, &rev, &path).await,
            Route::Commits { owner, repo, rev } => self.h_commits(req, &owner, &repo, &rev).await,
            Route::Commit { owner, repo, sha } => self.h_commit(&owner, &repo, &sha).await,
            Route::Branches { owner, repo } => self.h_branches(&owner, &repo).await,
            Route::Tags { owner, repo } => self.h_tags(&owner, &repo).await,
            Route::BlocktrailsJson { owner, repo } => self.h_blocktrails_json(&owner, &repo).await,
            #[cfg(feature = "anchoring")]
            Route::ApiMarks { owner, repo, tail } => {
                self.h_api_marks(req, _agent, &owner, &repo, &tail).await
            }
            #[cfg(feature = "anchoring")]
            Route::Marks { owner, repo } => self.h_marks_page(req, &owner, &repo).await,
            #[cfg(not(feature = "anchoring"))]
            Route::ApiMarks { .. } | Route::Marks { .. } => Err(ForgeError::Unsupported(
                "anchoring is not compiled into this build".into(),
            )),
            Route::ApiMirror { owner, repo } => Ok(self.h_api_mirror(&owner, &repo)),
            Route::ApiNostr { owner, repo } => self.h_api_nostr(req, &owner, &repo).await,
            Route::ApiAnnounce { owner, repo } => {
                self.h_api_announce(req, _agent, &owner, &repo).await
            }
            Route::Issues { owner, repo } => {
                if req.method.eq_ignore_ascii_case("POST") {
                    self.h_issue_create(req, _agent, &owner, &repo).await
                } else {
                    self.h_issues_list(req, &owner, &repo).await
                }
            }
            Route::IssueNew { owner, repo } => self.h_issue_new_form(&owner, &repo).await,
            Route::IssueDetail { owner, repo, num } => {
                if req.method.eq_ignore_ascii_case("POST") {
                    self.h_issue_comment(req, _agent, &owner, &repo, num).await
                } else {
                    self.h_issue_detail(&owner, &repo, num).await
                }
            }
            Route::ApiReposList => self.h_api_repo_list(req, _agent, None).await,
            Route::ApiToken => self.h_api_token(req, _agent).await,
            Route::ApiHosted { hex, id } => self.h_api_hosted(req, _agent, &hex, &id).await,
            Route::ApiFork { owner, repo } => self.h_api_fork(req, _agent, &owner, &repo).await,
            Route::ApiCompare { owner, repo, spec } => {
                self.h_api_compare(_agent, &owner, &repo, &spec).await
            }
            Route::ApiPulls { owner, repo, tail } => {
                self.h_api_pulls(req, _agent, &owner, &repo, &tail).await
            }
            Route::Compare { owner, repo, spec } => {
                self.h_compare_page(_agent, &owner, &repo, &spec).await
            }
            Route::Pulls { owner, repo, tail } => {
                self.h_pulls_page(req, _agent, &owner, &repo, &tail).await
            }
            // Read features (readfeat): JSON API, search, releases, xlogin.
            Route::Xlogin => Ok(xlogin::xlogin_response(&req.method)),
            Route::ApiOwnerRepos { owner } => self.h_api_repo_list(req, _agent, Some(&owner)).await,
            Route::ApiRepo { owner, repo } => self.h_api_repo(req, _agent, &owner, &repo).await,
            Route::ApiRepoAction {
                owner,
                repo,
                action,
                tail,
            } => {
                self.h_api_repo_action(req, _agent, &owner, &repo, &action, &tail)
                    .await
            }
            Route::RepoSearch { owner, repo } => self.h_search_page(req, &owner, &repo).await,
            Route::RepoReleases { owner, repo } => self.h_releases_page(&owner, &repo).await,
            Route::RepoArchive { owner, repo, spec } => self.h_archive(&owner, &repo, &spec).await,
            Route::ApiEdit { owner, repo } => Ok(self.h_api_edit(req, _agent, &owner, &repo).await),
            Route::ApiPreview { owner, repo } => {
                Ok(self.h_api_preview(req, _agent, &owner, &repo).await)
            }
            // The remaining routes are implemented in later phases.
            _ => Err(ForgeError::NotFound("not implemented".into())),
        }
    }

    /// The key of a repository in the process-wide [`prgit::pull_locks`] and
    /// [`prgit::fetch_locks`]. It holds this forge's own directory, so two
    /// forges in one process never wait for each other's `owner/name`.
    pub(crate) fn lock_key(&self, owner: &str, name: &str) -> PathBuf {
        self.repo_root.join(owner).join(name)
    }

    /// Resolve `<owner>/<repo>` to its bare git-dir, 404ing when the repo
    /// does not exist and 503ing when it is an unmigrated mirror (see
    /// [`Self::unpublished_mirror`]). Validates both segments against
    /// traversal.
    async fn resolve_repo(&self, owner: &str, repo: &str) -> Result<PathBuf, ForgeError> {
        let dir = repo::repo_git_dir(&self.repo_root, owner, repo)?;
        if !tokio::fs::metadata(&dir)
            .await
            .map(|m| m.is_dir())
            .unwrap_or(false)
        {
            return Err(ForgeError::NotFound(format!("repo {owner}/{repo}")));
        }
        if self.unpublished_mirror(owner, repo, &dir).await {
            return Err(unpublished_mirror_error(owner, repo));
        }
        Ok(dir)
    }

    /// Marker gate (defence in depth): a served repository with a mirror
    /// record but no [`PUBLICATION_MARKER`] predates candidate isolation
    /// and may hold commits the mirror never approved. A repository with
    /// anything at its migration journal path ([`migrate::journal_path`]),
    /// in any state, `published` included, is refused first, marked or not.
    /// If the boot migration did not complete, every repository under a
    /// 64-hex owner is refused, marked or not, and so is every fork (any
    /// repository whose config names a `forge.parent` or cannot be read). Then one `lstat` for a marked
    /// mirror (the marker must be a regular file) and two for any other
    /// repository. The record path is
    /// `mirror::MirrorStore`'s layout, checked without the `mirror` feature
    /// so a plugin directory that was mirrored once stays gated. `owner` and
    /// `repo` are already validated path segments (`repo::repo_git_dir`).
    /// A record path that cannot be checked (any error but "not found")
    /// keeps the gate closed.
    async fn unpublished_mirror(&self, owner: &str, repo: &str, dir: &Path) -> bool {
        // Decision 21: a migration journal in any state (`published`
        // included, until `finish` removes it), or any entry there, gates the
        // store, marked or not, record or not. This is what keeps a lost-record legacy store
        // whose migration failed from being served.
        if migrate::journal_gates(&self.plugin_dir, owner, repo).await {
            return true;
        }
        // The boot migration did not complete: every store under a 64-hex
        // owner is refused, marked or not (a marked, flagged store may be one
        // detection wanted rebuilt).
        if self.migration_incomplete && mirror_record::is_hex64(owner) {
            return true;
        }
        // Nor every fork (B2): forks live under any owner, and one the pass
        // could not check may still hold a legacy mirror's held objects. A
        // config that cannot be read may be a fork's, and a `forge.parent`
        // that does not parse is a fork of unknown lineage.
        if self.migration_incomplete {
            let dir = dir.to_path_buf();
            let fork_or_unknown = tokio::task::spawn_blocking(move || {
                !matches!(
                    forks::read_lineage_checked(&dir),
                    Ok(forks::StoredLineage::None)
                )
            })
            .await
            .unwrap_or(true);
            if fork_or_unknown {
                return true;
            }
        }
        // The marker is a regular file at the store root, not a symlink: the
        // same test detection applies.
        let marked = tokio::fs::symlink_metadata(dir.join(PUBLICATION_MARKER))
            .await
            .is_ok_and(|m| m.is_file());
        if marked {
            return false;
        }
        self.has_mirror_record(owner, repo).await.unwrap_or(true)
    }

    /// Whether `<owner>/<repo>` has a mirror record, marked or not. The path
    /// is `mirror::MirrorStore`'s layout, checked without the `mirror`
    /// feature. `owner` and `repo` must already be validated path segments.
    ///
    /// Fails closed: only "not found" means no record. Any other error
    /// (permissions, I/O, a parent that is not a directory) is returned, and
    /// every caller treats it as "may be a mirror" (Codex round 3).
    ///
    /// # Errors
    ///
    /// The `stat` error, when it is anything but "not found".
    pub(crate) async fn has_mirror_record(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<bool, ForgeError> {
        let record = self
            .plugin_dir
            .join("mirror")
            .join(owner)
            .join(format!("{repo}.json"));
        // `symlink_metadata`: a dangling symlink is an entry, so a record.
        match tokio::fs::symlink_metadata(&record).await {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => {
                tracing::warn!(owner = %owner, repo = %repo, error = %e, "forge: mirror record unreadable; treated as a mirror");
                Err(ForgeError::Busy(format!(
                    "'{owner}/{repo}' cannot be checked for a mirror record"
                )))
            }
        }
    }

    /// Refuse (409) any forge write into a mirror's served store: a foreign
    /// compare or pull request head fetched into it, a merge, a web edit, a
    /// fork onto its name. Only the mirror's publication writes there, and
    /// only approved history (Codex High 1); anything else would put objects
    /// in served that are readable by SHA and never passed a verdict.
    pub(crate) async fn refuse_mirror_write(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<(), ForgeError> {
        if self.has_mirror_record(owner, repo).await? {
            return Err(ForgeError::Conflict(format!(
                "'{owner}/{repo}' is a mirror: only its publication writes to it"
            )));
        }
        Ok(())
    }

    /// The bare git-dir of `<owner>/<repo>` for a reader that does not enter
    /// through [`Self::resolve_repo`] (smart-HTTP, a listing's summary, the
    /// pull request and compare internals, the head of a cross-repository
    /// compare): validated like it, and refused (503) when the repository
    /// exists and is an unmigrated mirror (see [`Self::unpublished_mirror`]).
    /// A missing repository is not an error here; the caller's git fails.
    pub(crate) async fn gated_git_dir(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<PathBuf, ForgeError> {
        let dir = repo::repo_git_dir(&self.repo_root, owner, repo)?;
        let present = tokio::fs::metadata(&dir).await.is_ok_and(|m| m.is_dir());
        if present && self.unpublished_mirror(owner, repo, &dir).await {
            return Err(unpublished_mirror_error(owner, repo));
        }
        Ok(dir)
    }

    // ---- Tier 1: index + git smart-HTTP ---------------------------------

    async fn h_owner(&self, owner: &str) -> Result<ForgeResponse, ForgeError> {
        let repos = repo::list_owner(&self.repo_root, owner).await;
        if repos.is_empty() {
            return Err(ForgeError::NotFound(format!("owner {owner}")));
        }
        let page = html::owner_page(&self.prefix(), owner, &repos);
        let pairs: Vec<(String, String)> = repos
            .iter()
            .map(|r| (owner.to_string(), r.clone()))
            .collect();
        Ok(ForgeResponse::html(
            200,
            self.decorate_listing(&page, &pairs),
        ))
    }

    /// Forward a git smart-HTTP request to the reused CGI service. The
    /// server has already WAC-gated the scope; auth for the CGI itself is
    /// the pod's existing `Basic nostr:`/NIP-98 path inside the git crate.
    async fn h_git_smart(
        &self,
        req: &ForgeRequest,
        agent: &ForgeAgent,
        rel_path: &str,
    ) -> Result<ForgeResponse, ForgeError> {
        // One path shape only: `/<owner>/<name>[.git]/<suffix>`, both
        // segments valid names. Anything else (deeper nesting, a dot-led or
        // encoded segment) is 404 before the CGI runs, and the CGI is always
        // handed `/<owner>/<name>.git/<suffix>`, the very directory the
        // gates below check (it opens `repos/<owner>/<name>` for a
        // suffix-less path otherwise).
        let Some((owner, name, suffix)) = smart_http_path(rel_path) else {
            return Err(ForgeError::NotFound("not a repository path".into()));
        };
        let git_req = GitRequest {
            method: req.method.clone(),
            path: format!("/{owner}/{name}.git{suffix}"),
            query: req.query.clone(),
            headers: req.headers.clone(),
            body: req.raw_body.clone(),
            host_url: req.host_url.clone(),
        };
        // Namespace push guard: a push (receive-pack) may only target the
        // caller's own namespace. Pushing into another owner's namespace
        // is `403` (JSS forge namespace guard). Reads are unaffected here;
        // the server's WAC gate governs private-repo read access.
        if git_req.is_write() {
            if !agent.can_write_namespace(owner) {
                return Err(ForgeError::Forbidden(format!(
                    "cannot push into namespace '{owner}'"
                )));
            }
            // The migration tombstone: while any journal exists, in any
            // state, nothing but the migration writes the store.
            if migrate::journal_exists(&self.plugin_dir, owner, name) {
                return Err(ForgeError::Busy(format!(
                    "'{owner}/{name}' is being migrated"
                )));
            }
            // A mirrored repository is written by the mirror alone: a push
            // could race its ref updates and would be overwritten by the next
            // state anyway.
            #[cfg(feature = "mirror")]
            {
                // A record that exists but cannot be read is still a mirror's.
                if !matches!(
                    mirror::MirrorStore::new(&self.plugin_dir).load(owner, name),
                    mirror::StoredRecord::Missing
                ) {
                    return Err(ForgeError::Forbidden(format!(
                        "'{owner}/{name}' is a mirror and read-only"
                    )));
                }
            }
        }
        // Marker gate, after the write guard above: smart-HTTP bypasses
        // `resolve_repo`, so an unmigrated mirror is refused here too. Any
        // refusal stops the request here. The CGI exports every bare
        // repository under `repos/`, so a name the forge does not accept as a
        // repository is 404, never the CGI's to serve (decision 22). A
        // missing repository is still the CGI's.
        match self.gated_git_dir(owner, name).await {
            Ok(_) | Err(ForgeError::NotFound(_)) => {}
            Err(ForgeError::PathTraversal(_)) => {
                return Err(ForgeError::NotFound(format!("repo {owner}/{name}")));
            }
            Err(e) => return Err(e),
        }
        // A completed push to a default branch advances an anchored trail
        // (JSS `recordTip` on receive-pack exit). The CGI response is fully
        // buffered, so by the time `handle` returns the refs are updated.
        #[cfg(feature = "anchoring")]
        let pushed = git_req.method.eq_ignore_ascii_case("POST")
            && rel_path
                .trim_end_matches('/')
                .ends_with("/git-receive-pack");
        let resp = self.git.handle(git_req).await?;
        #[cfg(feature = "anchoring")]
        if pushed && resp.status < 300 {
            let mut parts = rel_path.trim_start_matches('/').split('/');
            if let (Some(owner), Some(name)) = (parts.next(), parts.next()) {
                let name = name.strip_suffix(".git").unwrap_or(name);
                self.record_pushed_tip(owner, name).await;
            }
        }
        Ok(ForgeResponse {
            status: resp.status,
            headers: resp.headers,
            body: resp.body,
        })
    }

    // ---- Tier 1: browse -------------------------------------------------

    async fn h_overview(&self, owner: &str, repo: &str) -> Result<ForgeResponse, ForgeError> {
        let dir = self.resolve_repo(owner, repo).await?;
        let prefix = self.prefix();
        // Description, search box and open-issue badge under the header.
        let open = spine::issues::load_issue_index(self.spine.as_ref(), owner, repo)
            .await
            .map(|i| i.count(spine::issues::IssueState::Open))
            .unwrap_or(0);
        let description = api::repo_description(&dir).await;
        let extras = html::repo_extras(&prefix, owner, repo, &description, open);
        if !repo::browse::has_commits(&dir).await {
            let page = html::repo_overview_page(&prefix, owner, repo, "main", &[], None);
            let page = self.decorate_overview(page, owner, repo).await;
            return Ok(ForgeResponse::html(
                200,
                html::inject_after_header(&page, &extras),
            ));
        }
        let branch = repo::browse::default_branch(&dir).await;
        let entries = repo::browse::list_tree(&dir, &branch, "").await?;
        // README detection (case-insensitive common names).
        let readme = self.find_readme(&dir, &branch, &entries).await;
        let page =
            html::repo_overview_page(&prefix, owner, repo, &branch, &entries, readme.as_deref());
        let page = self.decorate_overview(page, owner, repo).await;
        Ok(ForgeResponse::html(
            200,
            html::inject_after_header(&page, &extras),
        ))
    }

    /// Read a bounded, textual README from the root tree if one exists.
    async fn find_readme(
        &self,
        dir: &Path,
        rev: &str,
        entries: &[repo::browse::TreeEntry],
    ) -> Option<String> {
        let candidate = entries.iter().find(|e| {
            e.kind == repo::browse::EntryKind::File && {
                let n = e.name.to_ascii_lowercase();
                n == "readme" || n == "readme.md" || n == "readme.txt"
            }
        })?;
        let bytes =
            repo::browse::read_blob(dir, rev, &candidate.name, self.cfg.max_body_bytes as u64)
                .await
                .ok()?;
        if request::looks_textual(&bytes) {
            Some(String::from_utf8_lossy(&bytes).into_owned())
        } else {
            None
        }
    }

    async fn h_tree(
        &self,
        owner: &str,
        repo: &str,
        rev: &str,
        path: &str,
    ) -> Result<ForgeResponse, ForgeError> {
        let dir = self.resolve_repo(owner, repo).await?;
        let entries = repo::browse::list_tree(&dir, rev, path).await?;
        Ok(ForgeResponse::html(
            200,
            html::tree_page(&self.prefix(), owner, repo, rev, path, &entries),
        ))
    }

    async fn h_blob(
        &self,
        owner: &str,
        repo: &str,
        rev: &str,
        path: &str,
    ) -> Result<ForgeResponse, ForgeError> {
        let dir = self.resolve_repo(owner, repo).await?;
        // Cap the in-browser render; oversized/binary blobs get a download
        // link instead of buffering into the page.
        const BLOB_VIEW_MAX: u64 = 1024 * 1024;
        let content = match repo::browse::read_blob(&dir, rev, path, BLOB_VIEW_MAX).await {
            Ok(bytes) => {
                if request::looks_textual(&bytes) {
                    Some(String::from_utf8_lossy(&bytes).into_owned())
                } else {
                    None
                }
            }
            // Too large to inline — offer the raw download.
            Err(ForgeError::BadRequest(_)) => None,
            Err(e) => return Err(e),
        };
        Ok(ForgeResponse::html(
            200,
            html::blob_page(&self.prefix(), owner, repo, rev, path, content.as_deref()),
        ))
    }

    async fn h_raw(
        &self,
        owner: &str,
        repo: &str,
        rev: &str,
        path: &str,
    ) -> Result<ForgeResponse, ForgeError> {
        let dir = self.resolve_repo(owner, repo).await?;
        // Generous cap for raw downloads; still bounded to avoid OOM.
        const RAW_MAX: u64 = 25 * 1024 * 1024;
        let bytes = repo::browse::read_blob(&dir, rev, path, RAW_MAX).await?;
        let is_text = request::looks_textual(&bytes);
        let filename = path.rsplit('/').next().unwrap_or("download");
        Ok(ForgeResponse::raw_bytes(
            bytes::Bytes::from(bytes),
            is_text,
            filename,
        ))
    }

    async fn h_commits(
        &self,
        req: &ForgeRequest,
        owner: &str,
        repo: &str,
        rev: &str,
    ) -> Result<ForgeResponse, ForgeError> {
        let dir = self.resolve_repo(owner, repo).await?;
        let page: u32 = req
            .query_param("page")
            .and_then(|p| p.parse().ok())
            .unwrap_or(1)
            .max(1);
        let (commits, has_next) = repo::browse::commit_log(&dir, rev, page, 50).await?;
        Ok(ForgeResponse::html(
            200,
            html::commits_page(&self.prefix(), owner, repo, rev, &commits, page, has_next),
        ))
    }

    async fn h_commit(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
    ) -> Result<ForgeResponse, ForgeError> {
        let dir = self.resolve_repo(owner, repo).await?;
        let meta = solid_pod_rs_git::api::resolve_commit(&dir, sha).await?;
        let patch = repo::browse::commit_patch(&dir, &meta.hash).await?;
        Ok(ForgeResponse::html(
            200,
            html::commit_page(&self.prefix(), owner, repo, &meta, &patch),
        ))
    }

    async fn h_branches(&self, owner: &str, repo: &str) -> Result<ForgeResponse, ForgeError> {
        let dir = self.resolve_repo(owner, repo).await?;
        let info = solid_pod_rs_git::api::git_branches(&dir).await?;
        Ok(ForgeResponse::html(
            200,
            html::refs_page(
                &self.prefix(),
                owner,
                repo,
                "Branches",
                Some(&info.current),
                &info.local,
                "commits",
            ),
        ))
    }

    /// `api/repos/<owner>/<repo>/mirror`: the mirror record, or 404 when the
    /// repository is not a mirror. Served without a repo-exists check: a
    /// followed repository has a record before it has a bare repository
    /// (no clone URL yet, a failing remote), and the record is the diagnosis
    /// the operator needs. Without the `mirror` feature there are no records.
    #[cfg(feature = "mirror")]
    fn h_api_mirror(&self, owner: &str, repo: &str) -> ForgeResponse {
        match mirror::MirrorStore::new(&self.plugin_dir).load(owner, repo) {
            mirror::StoredRecord::Valid(rec) => ForgeResponse::json(
                200,
                &serde_json::to_value(&rec).unwrap_or(serde_json::Value::Null),
            ),
            mirror::StoredRecord::Missing => {
                ForgeResponse::json(404, &serde_json::json!({"error": "not a mirror"}))
            }
            // Still a mirror: refused like every other reader of it.
            mirror::StoredRecord::Unreadable(_) => ForgeResponse::json(
                503,
                &serde_json::json!({"error": "the mirror record cannot be read"}),
            ),
        }
    }

    /// Without the `announce` feature there is no NIP-34 emission (501).
    #[cfg(not(feature = "announce"))]
    #[allow(clippy::unused_self, clippy::unused_async)]
    async fn h_api_nostr(
        &self,
        _req: &ForgeRequest,
        _owner: &str,
        _repo: &str,
    ) -> Result<ForgeResponse, ForgeError> {
        Err(ForgeError::Unsupported(
            "NIP-34 emission needs the `announce` feature".into(),
        ))
    }

    /// Without the `announce` feature there is no NIP-34 emission (501).
    #[cfg(not(feature = "announce"))]
    #[allow(clippy::unused_self, clippy::unused_async)]
    async fn h_api_announce(
        &self,
        _req: &ForgeRequest,
        _agent: &ForgeAgent,
        _owner: &str,
        _repo: &str,
    ) -> Result<ForgeResponse, ForgeError> {
        Err(ForgeError::Unsupported(
            "NIP-34 emission needs the `announce` feature".into(),
        ))
    }

    /// Without the `mirror` feature no repository is a mirror.
    #[cfg(not(feature = "mirror"))]
    #[allow(clippy::unused_self)]
    fn h_api_mirror(&self, _owner: &str, _repo: &str) -> ForgeResponse {
        ForgeResponse::json(404, &serde_json::json!({"error": "not a mirror"}))
    }

    /// `blocktrails.json` for a repo-held git-mark trail: the committed
    /// document itself, re-serialised so only JSON goes out, with the
    /// wide-open CORS the hosted verifier needs. A repository without a trail
    /// answers 404 in the same shape and with the same CORS, so a browser
    /// client can tell "no trail" from "blocked".
    async fn h_blocktrails_json(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<ForgeResponse, ForgeError> {
        // A forge-held trail wins; its pending marks ride additively.
        #[cfg(feature = "anchoring")]
        if let Some(doc) = self.forge_blocktrails_json(owner, repo)? {
            let mut resp = ForgeResponse::with_type(
                200,
                "application/json; charset=utf-8",
                bytes::Bytes::from(doc),
            );
            resp.headers
                .push(("access-control-allow-origin".into(), "*".into()));
            resp.headers
                .push(("x-content-type-options".into(), "nosniff".into()));
            return Ok(resp);
        }
        let dir = self.resolve_repo(owner, repo).await?;
        let branch = repo::browse::default_branch(&dir).await;
        let (status, body) = match gitmark::read_repo_trail(&dir, &branch).await {
            Some(trail) => (200, trail.document_json()),
            None => (
                404,
                serde_json::json!({"error": "anchoring is not enabled for this repository"})
                    .to_string(),
            ),
        };
        let mut resp = ForgeResponse::with_type(
            status,
            "application/json; charset=utf-8",
            bytes::Bytes::from(body),
        );
        resp.headers
            .push(("access-control-allow-origin".into(), "*".into()));
        resp.headers
            .push(("x-content-type-options".into(), "nosniff".into()));
        Ok(resp)
    }

    async fn h_tags(&self, owner: &str, repo: &str) -> Result<ForgeResponse, ForgeError> {
        let dir = self.resolve_repo(owner, repo).await?;
        let tags = repo::browse::list_tags(&dir).await?;
        let page = html::refs_page(&self.prefix(), owner, repo, "Tags", None, &tags, "tree");
        Ok(ForgeResponse::html(
            200,
            html::inject_after_header(&page, &html::releases_link(&self.prefix(), owner, repo)),
        ))
    }

    // ---- Tier 2: issues + spine ----------------------------------------

    async fn h_issues_list(
        &self,
        req: &ForgeRequest,
        owner: &str,
        repo: &str,
    ) -> Result<ForgeResponse, ForgeError> {
        self.resolve_repo(owner, repo).await?;
        let idx = spine::issues::load_issue_index(self.spine.as_ref(), owner, repo).await?;
        let filter = match req.query_param("state").as_deref() {
            Some("closed") => spine::issues::IssueState::Closed,
            _ => spine::issues::IssueState::Open,
        };
        let label = req
            .query_param("label")
            .map(|l| request::percent_decode(&l))
            .filter(|l| !l.is_empty());
        let mut issues = idx.by_state(filter);
        if let Some(l) = &label {
            issues.retain(|i| i.labels.iter().any(|x| x == l));
        }
        let defs = labels::effective_labels(&idx);
        Ok(ForgeResponse::html(
            200,
            html::issues_list_page(
                &self.prefix(),
                owner,
                repo,
                filter,
                idx.count(spine::issues::IssueState::Open),
                idx.count(spine::issues::IssueState::Closed),
                &issues,
                &defs,
            ),
        ))
    }

    async fn h_issue_new_form(&self, owner: &str, repo: &str) -> Result<ForgeResponse, ForgeError> {
        self.resolve_repo(owner, repo).await?;
        Ok(ForgeResponse::html(
            200,
            html::issue_new_page(&self.prefix(), owner, repo),
        ))
    }

    async fn h_issue_detail(
        &self,
        owner: &str,
        repo: &str,
        num: u64,
    ) -> Result<ForgeResponse, ForgeError> {
        self.resolve_repo(owner, repo).await?;
        let idx = spine::issues::load_issue_index(self.spine.as_ref(), owner, repo).await?;
        let entry = idx
            .issues
            .get(&num)
            .ok_or_else(|| ForgeError::NotFound(format!("issue #{num}")))?;
        let truncated = entry.thread.len() > self.cfg.thread_cap;
        let hosted: Arc<dyn HostedReader> = self.hosted.clone();
        let threads = bodies::render_thread(
            &entry.thread,
            self.loopback.clone(),
            Some(hosted),
            &self.cfg,
        )
        .await;
        Ok(ForgeResponse::html(
            200,
            html::issue_detail_page(
                &self.prefix(),
                owner,
                repo,
                entry,
                &threads,
                truncated,
                &labels::effective_labels(&idx),
            ),
        ))
    }

    /// Parse `{title?, resourceUrl?, body?}` from a JSON or form-encoded
    /// body. `resourceUrl` is the pod-hosted pointer (pod agents); `body`
    /// is the inline content (podless `did:nostr` agents).
    fn parse_issue_body(req: &ForgeRequest) -> (Option<String>, Option<String>, Option<String>) {
        let ct = req.header("content-type").unwrap_or("");
        let raw = String::from_utf8_lossy(&req.raw_body);
        let field_json = |v: &serde_json::Value, k: &str| {
            v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string())
        };
        if ct.contains("application/json") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                return (
                    field_json(&v, "title"),
                    field_json(&v, "resourceUrl"),
                    field_json(&v, "body"),
                );
            }
        }
        let pairs = request::parse_form(&raw);
        let field = |k: &str| pairs.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.clone());
        (field("title"), field("resourceUrl"), field("body"))
    }

    /// Build a verified [`ThreadPointer`] for `agent`'s contribution:
    /// - **Pod agent** → validate + loopback-verify the pod `resource_url`.
    /// - **Nostr agent** → store `body` inline in forge-hosted storage.
    /// - **Anonymous** → `401`.
    async fn make_pointer(
        &self,
        req: &ForgeRequest,
        agent: &ForgeAgent,
        owner: &str,
        repo: &str,
        resource_url: Option<&str>,
        body: Option<&str>,
    ) -> Result<spine::issues::ThreadPointer, ForgeError> {
        match agent {
            ForgeAgent::Anonymous => {
                Err(ForgeError::Unauthorised("authentication required".into()))
            }
            ForgeAgent::Nostr { pubkey_hex } => {
                // Podless: the body is submitted inline and hosted 0600.
                let body = body
                    .map(str::trim)
                    .filter(|b| !b.is_empty())
                    .ok_or_else(|| ForgeError::BadRequest("body required".into()))?;
                let doc = hosted_edit::hosted_doc(
                    "ForgeComment",
                    owner,
                    repo,
                    None,
                    None,
                    body,
                    &agent.author_id(),
                    now_secs(),
                );
                let rref = self.hosted.write_doc(pubkey_hex, &doc).await?;
                Ok(spine::issues::ThreadPointer {
                    author: agent.author_id(),
                    resource_url: rref,
                    at: now_secs(),
                    hosted: true,
                })
            }
            ForgeAgent::Pod { .. } => {
                let url = resource_url
                    .ok_or_else(|| ForgeError::BadRequest("resourceUrl required".into()))?;
                self.verify_pod_pointer(req, agent, owner, repo, url).await
            }
        }
    }

    /// Verify a pod-hosted body pointer: the URL must be in the caller's
    /// own forge area (SSRF guard) and unauthenticated-readable. Returns
    /// the validated `ThreadPointer` on success.
    async fn verify_pod_pointer(
        &self,
        req: &ForgeRequest,
        agent: &ForgeAgent,
        repo_owner: &str,
        repo: &str,
        resource_url: &str,
    ) -> Result<spine::issues::ThreadPointer, ForgeError> {
        let caller = agent
            .owner()
            .ok_or_else(|| ForgeError::Unauthorised("authentication required".into()))?;
        let host = req
            .host_url
            .as_deref()
            .ok_or_else(|| ForgeError::BadRequest("missing host".into()))?;
        // SSRF + own-area guard.
        bodies::own_area_ok(resource_url, host, caller, repo_owner, repo)?;
        // Confirm public readability with a single loopback GET.
        let lb = self
            .loopback
            .as_ref()
            .ok_or_else(|| ForgeError::Unsupported("pod body verification unavailable".into()))?;
        match lb
            .get(
                resource_url,
                self.cfg.max_body_bytes,
                self.cfg.fetch_timeout_secs,
            )
            .await
        {
            bodies::FetchResult::Body(_) => Ok(spine::issues::ThreadPointer {
                author: agent.author_id(),
                resource_url: resource_url.to_string(),
                at: now_secs(),
                hosted: false,
            }),
            bodies::FetchResult::Removed => Err(ForgeError::BadRequest(
                "pod body is not publicly readable".into(),
            )),
            bodies::FetchResult::TooLarge => {
                Err(ForgeError::BadRequest("pod body too large".into()))
            }
            bodies::FetchResult::Error(e) => {
                Err(ForgeError::Backend(format!("pod body fetch failed: {e}")))
            }
        }
    }

    async fn h_issue_create(
        &self,
        req: &ForgeRequest,
        agent: &ForgeAgent,
        owner: &str,
        repo: &str,
    ) -> Result<ForgeResponse, ForgeError> {
        self.resolve_repo(owner, repo).await?;
        let (title, resource_url, body) = Self::parse_issue_body(req);
        let title = title
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| ForgeError::BadRequest("title required".into()))?;

        // Pod agents supply a pod pointer; podless nostr agents supply an
        // inline body stored in forge-hosted storage.
        let pointer = self
            .make_pointer(
                req,
                agent,
                owner,
                repo,
                resource_url.as_deref(),
                body.as_deref(),
            )
            .await?;

        let _guard = self.locks.issues.lock(owner, repo).await;
        let mut idx = spine::issues::load_issue_index(self.spine.as_ref(), owner, repo).await?;
        let entry = spine::issues::IssueEntry {
            number: 0,
            title,
            state: spine::issues::IssueState::Open,
            author: agent.author_id(),
            created_at: now_secs(),
            thread: vec![pointer],
            labels: Vec::new(),
        };
        let num = idx.allocate(entry);
        spine::issues::save_issue_index(self.spine.as_ref(), owner, repo, &idx).await?;

        let location = format!("{}/{}/{}/issues/{}", self.prefix(), owner, repo, num);
        Ok(ForgeResponse::redirect(303, &location))
    }

    async fn h_issue_comment(
        &self,
        req: &ForgeRequest,
        agent: &ForgeAgent,
        owner: &str,
        repo: &str,
        num: u64,
    ) -> Result<ForgeResponse, ForgeError> {
        self.resolve_repo(owner, repo).await?;
        let (_title, resource_url, body) = Self::parse_issue_body(req);
        let pointer = self
            .make_pointer(
                req,
                agent,
                owner,
                repo,
                resource_url.as_deref(),
                body.as_deref(),
            )
            .await?;

        let _guard = self.locks.issues.lock(owner, repo).await;
        let mut idx = spine::issues::load_issue_index(self.spine.as_ref(), owner, repo).await?;
        let entry = idx
            .issues
            .get_mut(&num)
            .ok_or_else(|| ForgeError::NotFound(format!("issue #{num}")))?;
        entry.thread.push(pointer);
        spine::issues::save_issue_index(self.spine.as_ref(), owner, repo, &idx).await?;

        let location = format!("{}/{}/{}/issues/{}", self.prefix(), owner, repo, num);
        Ok(ForgeResponse::redirect(303, &location))
    }

    // ---- Tier 2.5: tokens + hosted storage -----------------------------

    /// `POST /api/token` — mint a forge push token for the (already
    /// authenticated) caller. The server resolves the caller via NIP-98 /
    /// pod session before calling `handle`; an anonymous caller is `401`.
    async fn h_api_token(
        &self,
        req: &ForgeRequest,
        agent: &ForgeAgent,
    ) -> Result<ForgeResponse, ForgeError> {
        if !req.method.eq_ignore_ascii_case("POST") {
            return Err(ForgeError::NotFound("token requires POST".into()));
        }
        let iat = now_secs();
        let ttl = self.cfg.token_ttl_secs;
        let token = token::mint(self.token_key.as_ref(), agent, iat, ttl).ok_or_else(|| {
            ForgeError::Unauthorised("authentication required to mint a token".into())
        })?;
        let v = serde_json::json!({
            "token": token,
            "tokenType": "Bearer",
            "expiresIn": ttl,
            "exp": iat + ttl,
            "agent": agent.author_id(),
        });
        Ok(ForgeResponse::json(200, &v))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn the_token_key_is_created_0600_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::tempdir().unwrap();
        let key = load_or_create_token_key(td.path()).unwrap();
        let path = td.path().join(".forge-token-key");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
        // A second load returns the same key and leaves the file alone.
        assert_eq!(load_or_create_token_key(td.path()).unwrap(), key);
        assert_eq!(std::fs::read(&path).unwrap(), key);
        // A torn (wrong-length) file is replaced, still 0600.
        std::fs::write(&path, b"short").unwrap();
        let fresh = load_or_create_token_key(td.path()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), fresh);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    use super::*;
    use bytes::Bytes;
    use tempfile::TempDir;

    /// Two forges in one process may hold the same `owner/name`; a fetch into
    /// one does not make the other answer `503`.
    #[tokio::test]
    async fn forges_do_not_share_repository_locks() {
        let wait = std::time::Duration::from_millis(50);
        let (_a, ours) = service();
        let (_b, theirs) = service();
        let locks = prgit::fetch_locks();
        let held = locks.lock(ours.lock_key("casey", "demo")).await;
        let same = locks.lock_within(ours.lock_key("casey", "demo"), wait);
        let busy = same.await.unwrap_err();
        assert_eq!(busy.status_code(), 503);
        assert!(
            !busy.to_string().contains("casey"),
            "names the repository: {busy}"
        );
        let other = locks.lock_within(theirs.lock_key("casey", "demo"), wait);
        assert!(other.await.is_ok(), "waited for another forge's lock");
        drop(held);
    }

    /// Many threads racing to create the key all end up with the same one,
    /// and the published file is exactly that key (never torn).
    #[test]
    fn concurrent_token_key_creation_yields_one_key() {
        for _ in 0..20 {
            let td = tempfile::tempdir().unwrap();
            let dir = td.path().to_path_buf();
            let barrier = Arc::new(std::sync::Barrier::new(16));
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    let dir = dir.clone();
                    let barrier = barrier.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        load_or_create_token_key(&dir).unwrap()
                    })
                })
                .collect();
            let keys: Vec<[u8; 32]> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert!(
                keys.windows(2).all(|w| w[0] == w[1]),
                "threads saw different keys"
            );
            assert_eq!(
                std::fs::read(dir.join(".forge-token-key")).unwrap(),
                keys[0]
            );
            let stray: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .filter(|n| n != ".forge-token-key")
                .collect();
            assert!(stray.is_empty(), "temp files left behind: {stray:?}");
        }
    }

    fn req(method: &str, path: &str) -> ForgeRequest {
        ForgeRequest {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            headers: vec![],
            raw_body: Bytes::new(),
            host_url: Some("https://pod.example".into()),
        }
    }

    /// M4: a page that loads the widget keeps the widget policy; any other
    /// HTML page gets the strict nonce policy with a fresh nonce.
    #[test]
    fn widget_pages_keep_the_widget_csp_and_others_get_a_nonce() {
        let (_td, svc) = service();
        let csp = |r: &ForgeResponse| {
            r.headers
                .iter()
                .find(|(k, _)| k == "content-security-policy")
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let plain = svc.finish_page(ForgeResponse::html(200, "<p>hi</p>".to_string()));
        let widget = svc.finish_page(
            ForgeResponse::html(200, "<p>w</p>".to_string())
                .with_header(WIDGET_PAGE_HEADER, "widget"),
        );
        // Text that merely mentions the widget (injected markup, a file
        // named xlogin.js) must not select the weak policy.
        let mention = svc.finish_page(ForgeResponse::html(
            200,
            "<p>&lt;script src=\"/forge/xlogin.js\"&gt;</p>".to_string(),
        ));
        assert!(csp(&mention).contains("script-src 'self' 'nonce-"));
        assert!(widget.headers.iter().all(|(k, _)| k != WIDGET_PAGE_HEADER));
        assert!(csp(&plain).contains("script-src 'self' 'nonce-"));
        assert!(!csp(&plain).contains("unsafe-inline' 'self'"));
        assert!(csp(&widget).contains("script-src 'unsafe-inline' 'self' https://esm.sh"));
        let again = svc.finish_page(ForgeResponse::html(200, "<p>hi</p>".to_string()));
        assert_ne!(csp(&plain), csp(&again), "the nonce is fresh per response");
    }

    /// M1: with `base_url` configured, a forged `host_url` cannot make an
    /// event signed for the attacker's host satisfy the NIP-98 URL match.
    #[tokio::test]
    #[allow(deprecated)] // exercises the no-address entry point
    async fn nip98_url_comes_from_base_url_not_a_forged_host() {
        use solid_pod_rs::auth::nip98;
        const SK: &str = "5555555555555555555555555555555555555555555555555555555555555555";
        let td = TempDir::new().unwrap();
        let cfg = ForgeConfig {
            base_url: Some("https://pod.example/".into()),
            ..ForgeConfig::default()
        };
        let svc = ForgeService::new(cfg, td.path()).unwrap();
        let signed_for = |url: &str, t: u64| {
            let tok = nip98::mint(url, "GET", SK, t).unwrap();
            let mut r = req("GET", "/forge/x");
            r.headers = vec![("authorization".into(), format!("Nostr {tok}"))];
            r.host_url = Some("https://evil.example".into());
            r
        };
        let now = now_secs();
        let replayed = signed_for("https://evil.example/forge/x", now);
        assert_eq!(svc.resolve_agent(&replayed).await, ForgeAgent::Anonymous);
        let honest = signed_for("https://pod.example/forge/x", now + 1);
        assert!(matches!(
            svc.resolve_agent(&honest).await,
            ForgeAgent::Nostr { .. }
        ));
    }

    fn service() -> (TempDir, ForgeService) {
        let td = TempDir::new().unwrap();
        let svc = ForgeService::new(ForgeConfig::default(), td.path()).unwrap();
        (td, svc)
    }

    #[tokio::test]
    async fn new_creates_layout() {
        let (td, _svc) = service();
        for sub in ["repos", "issues", "pulls", "hosted", "marks"] {
            assert!(td.path().join(sub).is_dir(), "{sub} dir must exist");
        }
    }

    #[tokio::test]
    async fn index_renders_empty() {
        let (_td, svc) = service();
        let r = svc
            .handle(req("GET", "/forge"), ForgeAgent::Anonymous)
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let body = String::from_utf8(r.body.to_vec()).unwrap();
        assert!(body.contains("No repositories yet"));
    }

    #[tokio::test]
    async fn index_lists_pushed_repo() {
        let (td, svc) = service();
        tokio::fs::create_dir_all(td.path().join("repos/alice/demo.git"))
            .await
            .unwrap();
        let r = svc
            .handle(req("GET", "/forge"), ForgeAgent::Anonymous)
            .await
            .unwrap();
        let body = String::from_utf8(r.body.to_vec()).unwrap();
        assert!(body.contains("/forge/alice/demo"));

        // Owner page too.
        let r2 = svc
            .handle(req("GET", "/forge/alice"), ForgeAgent::Anonymous)
            .await
            .unwrap();
        assert_eq!(r2.status, 200);
    }

    #[tokio::test]
    async fn unknown_owner_is_404() {
        let (_td, svc) = service();
        let r = svc
            .handle(req("GET", "/forge/ghost"), ForgeAgent::Anonymous)
            .await
            .unwrap();
        assert_eq!(r.status, 404);
    }

    #[tokio::test]
    async fn options_preflight() {
        let (_td, svc) = service();
        let r = svc
            .handle(req("OPTIONS", "/forge/x"), ForgeAgent::Anonymous)
            .await
            .unwrap();
        assert_eq!(r.status, 204);
        assert!(r
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-methods")));
    }

    #[tokio::test]
    async fn outside_prefix_is_404() {
        let (_td, svc) = service();
        let r = svc
            .handle(req("GET", "/other/thing"), ForgeAgent::Anonymous)
            .await
            .unwrap();
        assert_eq!(r.status, 404);
    }

    #[tokio::test]
    async fn unimplemented_route_is_404_for_now() {
        let (_td, svc) = service();
        let r = svc
            .handle(
                req("GET", "/forge/alice/repo/issues"),
                ForgeAgent::Anonymous,
            )
            .await
            .unwrap();
        // Issues is implemented in Phase 2; before that it is a 404. Once
        // Phase 2 lands, an anonymous GET on a missing repo still 404s.
        assert_eq!(r.status, 404);
    }

    // ---- Phase 1 browse integration (needs the `git` binary) -----------

    fn git_available() -> bool {
        std::process::Command::new("git")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn run_git(dir: &std::path::Path, args: &[&str]) {
        let ok = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "git {args:?} failed in {}", dir.display());
    }

    /// Create `repos/<owner>/<name>.git` as a bare repo containing a
    /// README, a `src/lib.rs`, and a `v1.0` tag, via a working clone.
    fn seed_repo(td: &TempDir, owner: &str, name: &str) {
        let work = td.path().join(format!("work-{owner}-{name}"));
        std::fs::create_dir_all(&work).unwrap();
        run_git(&work, &["init", "-b", "main"]);
        std::fs::write(work.join("README.md"), "# Demo\nhello forge\n").unwrap();
        std::fs::create_dir_all(work.join("src")).unwrap();
        std::fs::write(work.join("src/lib.rs"), "pub fn f() -> u8 { 42 }\n").unwrap();
        run_git(&work, &["add", "-A"]);
        run_git(
            &work,
            &[
                "-c",
                "user.email=t@e.st",
                "-c",
                "user.name=Tester",
                "commit",
                "-m",
                "initial commit",
            ],
        );
        run_git(&work, &["tag", "v1.0"]);
        let bare = td
            .path()
            .join("repos")
            .join(owner)
            .join(format!("{name}.git"));
        std::fs::create_dir_all(bare.parent().unwrap()).unwrap();
        run_git(
            td.path(),
            &[
                "clone",
                "--bare",
                work.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
        );
    }

    async fn body(svc: &ForgeService, path: &str) -> (u16, String) {
        let r = svc
            .handle(req("GET", path), ForgeAgent::Anonymous)
            .await
            .unwrap();
        (r.status, String::from_utf8_lossy(&r.body).into_owned())
    }

    #[tokio::test]
    async fn overview_lists_tree_and_readme() {
        if !git_available() {
            return;
        }
        let (td, svc) = service();
        seed_repo(&td, "alice", "demo");
        let (status, html) = body(&svc, "/forge/alice/demo").await;
        assert_eq!(status, 200);
        assert!(html.contains("alice/demo"));
        // Root tree entries.
        assert!(html.contains("README.md"));
        assert!(html.contains("src"));
        // README rendered.
        assert!(html.contains("hello forge"));
    }

    #[tokio::test]
    async fn blocktrails_json_serves_a_repo_held_trail_with_cors() {
        if !git_available() {
            return;
        }
        let (td, svc) = service();
        seed_repo(&td, "casey", "agent");
        seed_repo(&td, "casey", "demo");
        let header = |r: &ForgeResponse, k: &str| {
            r.headers
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
        };

        // No trail file: 404, still CORS-readable, same JSON shape.
        let none = svc
            .handle(
                req("GET", "/forge/casey/demo/blocktrails.json"),
                ForgeAgent::Anonymous,
            )
            .await
            .unwrap();
        assert_eq!(none.status, 404);
        assert_eq!(
            header(&none, "access-control-allow-origin").as_deref(),
            Some("*")
        );
        assert!(String::from_utf8_lossy(&none.body).contains("anchoring is not enabled"));

        // Commit the trail the way the git-mark CLI writes it, push it, serve it.
        let (c0, c1) = ("1".repeat(40), "2".repeat(40));
        let doc = serde_json::json!({
            "@type": "Blocktrail", "version": "0.0.3", "profile": "gitmark",
            "pubkeyBase": "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
            "chain": "txbt4", "states": [c0, c1],
            "txo": [
                format!("txo:txbt4:{}:0?amount=9700&commit={c0}", "ab".repeat(32)),
                format!("txo:txbt4:{}:0?amount=9400&commit={c1}", "cd".repeat(32)),
            ],
        });
        let work = td.path().join("work-casey-agent");
        std::fs::write(work.join("blocktrails.json"), doc.to_string()).unwrap();
        run_git(&work, &["add", "-A"]);
        run_git(
            &work,
            &[
                "-c",
                "user.email=t@e.st",
                "-c",
                "user.name=Tester",
                "commit",
                "-m",
                "trail",
            ],
        );
        let bare = td.path().join("repos").join("casey").join("agent.git");
        run_git(&work, &["push", bare.to_str().unwrap(), "main"]);

        let held = svc
            .handle(
                req("GET", "/forge/casey/agent/blocktrails.json"),
                ForgeAgent::Anonymous,
            )
            .await
            .unwrap();
        assert_eq!(held.status, 200);
        assert_eq!(
            header(&held, "access-control-allow-origin").as_deref(),
            Some("*")
        );
        assert_eq!(
            header(&held, "x-content-type-options").as_deref(),
            Some("nosniff")
        );
        let served: serde_json::Value = serde_json::from_slice(&held.body).unwrap();
        assert_eq!(served["profile"], "gitmark");
        assert_eq!(served["states"], serde_json::json!([c0, c1]));
        assert_eq!(served["pubkeyBase"], doc["pubkeyBase"]);
    }

    #[tokio::test]
    async fn api_mirror_is_404_for_a_repo_that_is_not_a_mirror() {
        let (_td, svc) = service();
        let r = svc
            .handle(
                req(
                    "GET",
                    &format!("/forge/api/repos/{}/agent/mirror", "ab".repeat(32)),
                ),
                ForgeAgent::Anonymous,
            )
            .await
            .unwrap();
        assert_eq!(r.status, 404);
        assert!(String::from_utf8_lossy(&r.body).contains("not a mirror"));
    }

    /// A followed repository has a record before it has a bare repository
    /// (JSS plugins bd55eda): the diagnosis is served ahead of the
    /// repo-exists guard.
    #[cfg(feature = "mirror")]
    #[tokio::test]
    async fn api_mirror_serves_the_record_before_the_repo_exists() {
        let (td, svc) = service();
        let pubkey = "ab".repeat(32);
        let dir = td.path().join("mirror").join(&pubkey);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("agent.json"),
            serde_json::json!({
                "pubkey": pubkey, "name": "agent", "clone": null, "events": 1,
                "lastSeen": null, "lastEvent": null, "lastFetchAt": null,
                "lastFetch": null, "announceAt": null, "clones": []
            })
            .to_string(),
        )
        .unwrap();
        assert!(!td
            .path()
            .join("repos")
            .join(&pubkey)
            .join("agent.git")
            .exists());
        let r = svc
            .handle(
                req("GET", &format!("/forge/api/repos/{pubkey}/agent/mirror")),
                ForgeAgent::Anonymous,
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["name"], "agent");
        assert_eq!(v["events"], 1);
    }

    #[tokio::test]
    async fn tree_blob_raw_roundtrip() {
        if !git_available() {
            return;
        }
        let (td, svc) = service();
        seed_repo(&td, "alice", "demo");

        // Subdirectory listing.
        let (s1, tree) = body(&svc, "/forge/alice/demo/tree/main/src").await;
        assert_eq!(s1, 200);
        assert!(tree.contains("lib.rs"));

        // Blob view renders textual content (escaped).
        let (s2, blob) = body(&svc, "/forge/alice/demo/blob/main/src/lib.rs").await;
        assert_eq!(s2, 200);
        assert!(blob.contains("pub fn f"));

        // Raw serves text/plain with nosniff.
        let r = svc
            .handle(
                req("GET", "/forge/alice/demo/raw/main/src/lib.rs"),
                ForgeAgent::Anonymous,
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let ct = r
            .headers
            .iter()
            .find(|(k, _)| k == "content-type")
            .map(|(_, v)| v.clone())
            .unwrap();
        assert!(ct.starts_with("text/plain"));
        assert_eq!(
            String::from_utf8_lossy(&r.body),
            "pub fn f() -> u8 { 42 }\n"
        );
    }

    #[tokio::test]
    async fn commits_branches_tags_commit_view() {
        if !git_available() {
            return;
        }
        let (td, svc) = service();
        seed_repo(&td, "alice", "demo");

        let (s1, commits) = body(&svc, "/forge/alice/demo/commits/main").await;
        assert_eq!(s1, 200);
        assert!(commits.contains("initial commit"));

        let (s2, branches) = body(&svc, "/forge/alice/demo/branches").await;
        assert_eq!(s2, 200);
        assert!(branches.contains("main"));
        assert!(branches.contains("default"));

        let (s3, tags) = body(&svc, "/forge/alice/demo/tags").await;
        assert_eq!(s3, 200);
        assert!(tags.contains("v1.0"));

        // Resolve the HEAD sha, then view that commit.
        let dir = td.path().join("repos/alice/demo.git");
        let out = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&dir)
            .output()
            .unwrap();
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let (s4, commit) = body(&svc, &format!("/forge/alice/demo/commit/{sha}")).await;
        assert_eq!(s4, 200);
        assert!(commit.contains("initial commit"));
        assert!(commit.contains("README.md"));
    }

    #[tokio::test]
    async fn browse_rejects_bad_ref_and_missing_repo() {
        if !git_available() {
            return;
        }
        let (td, svc) = service();
        seed_repo(&td, "alice", "demo");

        // Missing repo → 404.
        let (s1, _) = body(&svc, "/forge/alice/ghost").await;
        assert_eq!(s1, 404);

        // Flag-injection ref → 400.
        let (s2, _) = body(&svc, "/forge/alice/demo/tree/--upload-pack/x").await;
        assert_eq!(s2, 400);

        // Unknown path in a valid ref → 404.
        let (s3, _) = body(&svc, "/forge/alice/demo/blob/main/nope.txt").await;
        assert_eq!(s3, 404);
    }

    #[tokio::test]
    async fn empty_repo_overview_renders() {
        if !git_available() {
            return;
        }
        let (td, svc) = service();
        // A bare repo with no commits.
        let bare = td.path().join("repos/bob/empty.git");
        std::fs::create_dir_all(&bare).unwrap();
        run_git(
            td.path(),
            &["init", "--bare", "-b", "main", bare.to_str().unwrap()],
        );
        let (status, html) = body(&svc, "/forge/bob/empty").await;
        assert_eq!(status, 200);
        assert!(html.contains("empty"));
    }

    // ---- Phase 2 issues + spine ----------------------------------------

    use std::collections::HashMap;
    use std::sync::Mutex;

    struct MockLb {
        present: Mutex<HashMap<String, Vec<u8>>>,
    }
    impl MockLb {
        fn new() -> Self {
            Self {
                present: Mutex::new(HashMap::new()),
            }
        }
        fn put(&self, url: &str, body: &[u8]) {
            self.present
                .lock()
                .unwrap()
                .insert(url.into(), body.to_vec());
        }
        fn remove(&self, url: &str) {
            self.present.lock().unwrap().remove(url);
        }
    }
    #[async_trait::async_trait]
    impl bodies::LoopbackFetch for MockLb {
        async fn get(&self, url: &str, _max: usize, _to: u64) -> bodies::FetchResult {
            match self.present.lock().unwrap().get(url) {
                Some(b) => bodies::FetchResult::Body(b.clone()),
                None => bodies::FetchResult::Removed,
            }
        }
    }

    fn pod_agent(user: &str) -> ForgeAgent {
        ForgeAgent::Pod {
            webid: format!("https://pod.example/{user}/profile/card#me"),
            username: user.to_string(),
        }
    }

    fn post_form(path: &str, form: &str) -> ForgeRequest {
        ForgeRequest {
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            headers: vec![(
                "content-type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            raw_body: Bytes::from(form.to_string()),
            host_url: Some("https://pod.example".into()),
        }
    }

    /// Build a git-seeded service with a mock loopback injected.
    fn issues_service() -> (TempDir, ForgeService, Arc<MockLb>) {
        let td = TempDir::new().unwrap();
        let mock = Arc::new(MockLb::new());
        let svc = ForgeService::new(ForgeConfig::default(), td.path())
            .unwrap()
            .with_loopback(mock.clone() as Arc<dyn bodies::LoopbackFetch>);
        (td, svc, mock)
    }

    #[tokio::test]
    async fn issue_create_list_detail_and_deletion() {
        if !git_available() {
            return;
        }
        let (td, svc, mock) = issues_service();
        seed_repo(&td, "alice", "demo");

        let url = "https://pod.example/alice/public/forge/alice--demo/issue-1.jsonld";
        mock.put(url, b"the issue body text");

        // Create.
        let r = svc
            .handle(
                post_form(
                    "/forge/alice/demo/issues",
                    &format!(
                        "title=First+bug&resourceUrl={}",
                        url.replace(':', "%3A").replace('/', "%2F")
                    ),
                ),
                pod_agent("alice"),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 303);
        let loc = r
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(loc, "/forge/alice/demo/issues/1");

        // List shows it.
        let (s, list) = body(&svc, "/forge/alice/demo/issues").await;
        assert_eq!(s, 200);
        assert!(list.contains("First bug"));
        assert!(list.contains("1 open"));

        // Detail re-fetches the body.
        let (s2, detail) = body(&svc, "/forge/alice/demo/issues/1").await;
        assert_eq!(s2, 200);
        assert!(detail.contains("the issue body text"));

        // Author deletes the pod body → detail shows the removed notice.
        mock.remove(url);
        let (_s3, detail2) = body(&svc, "/forge/alice/demo/issues/1").await;
        assert!(detail2.contains("content removed by its author"));
    }

    #[tokio::test]
    async fn issue_create_rejects_foreign_area_and_ssrf() {
        if !git_available() {
            return;
        }
        let (td, svc, mock) = issues_service();
        seed_repo(&td, "alice", "demo");
        mock.put(
            "https://pod.example/bob/public/forge/alice--demo/x.jsonld",
            b"body",
        );

        // alice pointing at bob's pod area → 403 (own-area guard).
        let bad = "https://pod.example/bob/public/forge/alice--demo/x.jsonld";
        let r = svc
            .handle(
                post_form(
                    "/forge/alice/demo/issues",
                    &format!(
                        "title=x&resourceUrl={}",
                        bad.replace(':', "%3A").replace('/', "%2F")
                    ),
                ),
                pod_agent("alice"),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 403);

        // A cross-origin SSRF target → rejected before any fetch.
        let ssrf = "http://169.254.169.254/alice/public/forge/alice--demo/x.jsonld";
        let r2 = svc
            .handle(
                post_form(
                    "/forge/alice/demo/issues",
                    &format!(
                        "title=x&resourceUrl={}",
                        ssrf.replace(':', "%3A").replace('/', "%2F")
                    ),
                ),
                pod_agent("alice"),
            )
            .await
            .unwrap();
        assert!(r2.status == 403 || r2.status == 400);
    }

    #[tokio::test]
    async fn comment_appends_to_thread() {
        if !git_available() {
            return;
        }
        let (td, svc, mock) = issues_service();
        seed_repo(&td, "alice", "demo");

        let open = "https://pod.example/alice/public/forge/alice--demo/i1.jsonld";
        mock.put(open, b"opening");
        svc.handle(
            post_form(
                "/forge/alice/demo/issues",
                &format!(
                    "title=t&resourceUrl={}",
                    open.replace(':', "%3A").replace('/', "%2F")
                ),
            ),
            pod_agent("alice"),
        )
        .await
        .unwrap();

        // bob comments — his body lives in HIS pod, namespaced by the repo.
        let c = "https://pod.example/bob/public/forge/alice--demo/c1.jsonld";
        mock.put(c, b"a helpful comment");
        let r = svc
            .handle(
                post_form(
                    "/forge/alice/demo/issues/1",
                    &format!("resourceUrl={}", c.replace(':', "%3A").replace('/', "%2F")),
                ),
                pod_agent("bob"),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 303);

        let (_s, detail) = body(&svc, "/forge/alice/demo/issues/1").await;
        assert!(detail.contains("opening"));
        assert!(detail.contains("a helpful comment"));
        assert!(detail.contains("commented"));
    }

    #[tokio::test]
    async fn issue_create_without_loopback_fails_closed() {
        if !git_available() {
            return;
        }
        // No loopback injected → pod-body verification unavailable (501).
        let (td, svc) = service();
        seed_repo(&td, "alice", "demo");
        let url = "https://pod.example/alice/public/forge/alice--demo/x.jsonld";
        let r = svc
            .handle(
                post_form(
                    "/forge/alice/demo/issues",
                    &format!(
                        "title=x&resourceUrl={}",
                        url.replace(':', "%3A").replace('/', "%2F")
                    ),
                ),
                pod_agent("alice"),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 501);
    }

    // ---- Phase 3 tokens + hosted + namespace guard ---------------------

    fn hex64() -> String {
        "d".repeat(64)
    }

    fn nostr_agent(hex: &str) -> ForgeAgent {
        ForgeAgent::Nostr {
            pubkey_hex: hex.to_string(),
        }
    }

    fn post_json(path: &str, json: &str) -> ForgeRequest {
        ForgeRequest {
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            headers: vec![("content-type".into(), "application/json".into())],
            raw_body: Bytes::from(json.to_string()),
            host_url: Some("https://pod.example".into()),
        }
    }

    #[tokio::test]
    #[allow(deprecated)] // exercises the no-address entry point
    async fn token_mint_then_resolves() {
        let (_td, svc) = service();
        // Mint a token for a NIP-98-authenticated nostr caller.
        let agent = nostr_agent(&hex64());
        let r = svc
            .handle(post_form("/forge/api/token", ""), agent.clone())
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        let token = v["token"].as_str().unwrap().to_string();
        assert!(token.starts_with("f1."));

        // Present the token on a later request → same identity resolves.
        let follow = ForgeRequest {
            method: "GET".into(),
            path: "/forge/x".into(),
            query: String::new(),
            headers: vec![("authorization".into(), format!("Bearer {token}"))],
            raw_body: Bytes::new(),
            host_url: Some("https://pod.example".into()),
        };
        assert_eq!(svc.resolve_agent(&follow).await, agent);
    }

    #[tokio::test]
    async fn token_mint_anonymous_is_401() {
        let (_td, svc) = service();
        let r = svc
            .handle(post_form("/forge/api/token", ""), ForgeAgent::Anonymous)
            .await
            .unwrap();
        assert_eq!(r.status, 401);
    }

    #[tokio::test]
    async fn podless_nostr_issue_uses_hosted_store() {
        if !git_available() {
            return;
        }
        let (td, svc) = service();
        let hex = hex64();
        seed_repo(&td, &hex, "proj");

        // No pod: submit the body inline; the forge hosts it.
        let r = svc
            .handle(
                post_json(
                    &format!("/forge/{hex}/proj/issues"),
                    "{\"title\":\"podless bug\",\"body\":\"no pod here\"}",
                ),
                nostr_agent(&hex),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 303, "podless issue create should redirect");

        // Detail re-fetches from the hosted store (no loopback needed).
        let (s, detail) = body(&svc, &format!("/forge/{hex}/proj/issues/1")).await;
        assert_eq!(s, 200);
        assert!(detail.contains("no pod here"));
        assert!(detail.contains("podless bug"));
    }

    #[tokio::test]
    async fn hosted_api_get_and_owner_only_delete() {
        let (td, svc) = service();
        let hex = hex64();
        // Write a hosted body directly through a store on the same dir.
        let store = HostedStore::new(td.path());
        let rref = store.write(&hex, b"{\"body\":\"hi\"}").await.unwrap();
        let (h, u) = HostedStore::parse_ref(&rref).unwrap();

        // Public GET.
        let (s, got) = body(&svc, &format!("/forge/api/hosted/{h}/{u}")).await;
        assert_eq!(s, 200);
        assert!(got.contains("hi"));

        // A non-owner DELETE is 403.
        let del_other = ForgeRequest {
            method: "DELETE".into(),
            path: format!("/forge/api/hosted/{h}/{u}"),
            query: String::new(),
            headers: vec![],
            raw_body: Bytes::new(),
            host_url: Some("https://pod.example".into()),
        };
        let r1 = svc
            .handle(del_other.clone(), nostr_agent(&"e".repeat(64)))
            .await
            .unwrap();
        assert_eq!(r1.status, 403);

        // The owner DELETE succeeds (200 {"deleted":true}, as JSS), then the body is gone (404).
        let r2 = svc.handle(del_other, nostr_agent(&hex)).await.unwrap();
        assert_eq!(r2.status, 200);
        let (s2, _) = body(&svc, &format!("/forge/api/hosted/{h}/{u}")).await;
        assert_eq!(s2, 404);
    }

    #[tokio::test]
    async fn namespace_push_guard_blocks_foreign_push() {
        let (_td, svc) = service();
        // A receive-pack (push) into alice's namespace by bob → 403,
        // before the CGI is ever invoked.
        let push = ForgeRequest {
            method: "POST".into(),
            path: "/forge/alice/demo.git/git-receive-pack".into(),
            query: String::new(),
            headers: vec![],
            raw_body: Bytes::new(),
            host_url: Some("https://pod.example".into()),
        };
        let r = svc
            .handle(push.clone(), nostr_agent(&hex64()))
            .await
            .unwrap();
        assert_eq!(r.status, 403);

        // Anonymous push is also blocked.
        let r_anon = svc.handle(push, ForgeAgent::Anonymous).await.unwrap();
        assert_eq!(r_anon.status, 403);
    }

    #[tokio::test]
    async fn namespace_push_guard_allows_own_push() {
        // A push into the caller's OWN namespace passes the guard (it then
        // reaches the CGI, which is absent here → a non-403 backend error).
        let (_td, svc) = service();
        let hex = hex64();
        let push = ForgeRequest {
            method: "POST".into(),
            path: format!("/forge/{hex}/demo.git/git-receive-pack"),
            query: String::new(),
            headers: vec![],
            raw_body: Bytes::new(),
            host_url: Some("https://pod.example".into()),
        };
        let r = svc.handle(push, nostr_agent(&hex)).await.unwrap();
        assert_ne!(r.status, 403, "own-namespace push must pass the guard");
    }

    #[cfg(feature = "mirror")]
    #[tokio::test]
    async fn a_mirrored_repository_refuses_even_its_owners_push() {
        let (td, svc) = service();
        let hex = hex64();
        let dir = td.path().join("mirror").join(&hex);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.json"),
            serde_json::json!({
                "pubkey": hex, "name": "demo", "clone": null, "events": 1,
                "lastSeen": null, "lastEvent": null, "lastFetchAt": null,
                "lastFetch": null, "announceAt": null, "clones": []
            })
            .to_string(),
        )
        .unwrap();
        let push = ForgeRequest {
            method: "POST".into(),
            path: format!("/forge/{hex}/demo.git/git-receive-pack"),
            query: String::new(),
            headers: vec![],
            raw_body: Bytes::new(),
            host_url: Some("https://pod.example".into()),
        };
        let r = svc.handle(push, nostr_agent(&hex)).await.unwrap();
        assert_eq!(r.status, 403);
        assert!(String::from_utf8_lossy(&r.body).contains("read-only"));
    }

    /// Round 6 item 1: a namespace that cannot name a mirror record (not a
    /// 64-hex key) has no record, so the owner's push passes the mirror
    /// guard and the record API answers "not a mirror".
    #[cfg(feature = "mirror")]
    #[tokio::test]
    async fn a_namespace_that_cannot_hold_a_record_is_not_a_mirror() {
        let (_td, svc) = service();
        let push = ForgeRequest {
            method: "POST".into(),
            path: "/forge/alice/demo.git/git-receive-pack".into(),
            query: String::new(),
            headers: vec![],
            raw_body: Bytes::new(),
            host_url: Some("https://pod.example".into()),
        };
        let r = svc.handle(push, pod_agent("alice")).await.unwrap();
        assert_ne!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
        let api = ForgeRequest {
            method: "GET".into(),
            path: "/forge/api/repos/alice/demo/mirror".into(),
            query: String::new(),
            headers: vec![],
            raw_body: Bytes::new(),
            host_url: Some("https://pod.example".into()),
        };
        let r = svc.handle(api, ForgeAgent::Anonymous).await.unwrap();
        assert_eq!(r.status, 404, "{}", String::from_utf8_lossy(&r.body));
    }

    /// Round 6 item 1: a record that exists but does not parse still makes
    /// the repository a mirror, so the owner's push is refused.
    #[cfg(feature = "mirror")]
    #[tokio::test]
    async fn an_unreadable_mirror_record_still_refuses_the_owners_push() {
        let (td, svc) = service();
        let hex = hex64();
        let dir = td.path().join("mirror").join(&hex);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("demo.json"), b"{\"pubkey\": \"trunc").unwrap();
        let push = ForgeRequest {
            method: "POST".into(),
            path: format!("/forge/{hex}/demo.git/git-receive-pack"),
            query: String::new(),
            headers: vec![],
            raw_body: Bytes::new(),
            host_url: Some("https://pod.example".into()),
        };
        let r = svc.handle(push, nostr_agent(&hex)).await.unwrap();
        assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
        assert!(String::from_utf8_lossy(&r.body).contains("read-only"));
    }
}
