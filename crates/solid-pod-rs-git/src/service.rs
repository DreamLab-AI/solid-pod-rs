//! Binder-agnostic Git HTTP service — spawns the system
//! `git http-backend` CGI and shuttles stdin/stdout between it and
//! the HTTP layer.
//!
//! Mirrors JSS `src/handlers/git.js` lines 95-268 (`handleGit`) end
//! to end, with the export restrictions noted below. The key design choices:
//!
//! * `GIT_PROJECT_ROOT = repo_root`, `PATH_INFO = request path`. The
//!   CGI walks `GIT_PROJECT_ROOT + PATH_INFO` internally.
//! * `GIT_HTTP_EXPORT_ALL` set (empty value, just defined) so all
//!   repos under the root are read-exportable.
//! * `GIT_HTTP_RECEIVE_PACK=true` so push is enabled (JSS line 157).
//! * Unlike JSS line 158, `GIT_CONFIG_PARAMETERS` refuses unadvertised
//!   object requests, so hidden mirror refs cannot be fetched by tip hash.
//!   This is not a general read-isolation boundary within an object store.
//! * For non-bare repos we set `GIT_DIR` to the `.git` child (JSS
//!   lines 168-170).
//! * We parse CGI headers from stdout, separate them from body on
//!   `\r\n\r\n` (fall back to `\n\n`), and convert the first `Status:`
//!   header into the HTTP response status.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::{sleep, Duration};

use crate::auth::{AuthError, GitAuth};
use crate::config::{apply_write_config, find_git_dir};
use crate::error::GitError;
use crate::guard::{extract_repo_slug, path_safe};
use crate::push_guard::{check_push, refusal_response, repo_lock, PushPathGuard};

/// Path to the CGI binary shipped with git. Configurable via
/// `GIT_HTTP_BACKEND_PATH` env var at service-startup time (the
/// default matches Debian/Ubuntu).
pub const DEFAULT_GIT_HTTP_BACKEND: &str = "/usr/lib/git-core/git-http-backend";
const CGI_STDOUT_CAP: usize = 256 * 1024 * 1024;
const CGI_STDERR_CAP: usize = 64 * 1024;
const CGI_EXECUTION_TIMEOUT: Duration = Duration::from_secs(120);

async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    cap: usize,
) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::with_capacity(cap.min(64 * 1024));
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Ok(output);
        }
        if output.len().saturating_add(read) > cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                "CGI stdout exceeded configured cap",
            ));
        }
        output.extend_from_slice(&chunk[..read]);
    }
}

async fn read_diagnostics_bounded<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    cap: usize,
) -> Vec<u8> {
    let mut output = Vec::with_capacity(cap.min(8 * 1024));
    let mut chunk = [0u8; 4096];
    loop {
        let Ok(read) = reader.read(&mut chunk).await else {
            return output;
        };
        if read == 0 {
            return output;
        }
        let remaining = cap.saturating_sub(output.len());
        output.extend_from_slice(&chunk[..read.min(remaining)]);
        // Continue draining after the diagnostic cap so the child cannot
        // block on a full stderr pipe.
    }
}

/// Opaque HTTP request shape consumed by the service.
///
/// The crate stays intentionally binder-agnostic — callers (axum,
/// actix-web, hyper raw, …) translate their native request type into
/// this struct before calling `handle`.
#[derive(Debug, Clone)]
pub struct GitRequest {
    /// e.g. `"GET"`, `"POST"`, `"OPTIONS"`.
    pub method: String,
    /// The URL path (`"/alice/repo/info/refs"`), already
    /// percent-decoded.
    pub path: String,
    /// The raw query string without the leading `?`.
    pub query: String,
    /// All request headers as `(name, value)` tuples. Name is
    /// compared case-insensitively by the service.
    pub headers: Vec<(String, String)>,
    /// Request body (empty for GETs).
    pub body: Bytes,
    /// Scheme + host (`"https://pod.example.com"`) — used only to
    /// reconstruct the URL that NIP-98 verification checks. If None,
    /// we fall back to `http://localhost`.
    pub host_url: Option<String>,
}

impl GitRequest {
    /// Reconstruct the canonical URL that a NIP-98 `u` tag is
    /// expected to point at.
    pub fn auth_url(&self) -> String {
        let base = self
            .host_url
            .clone()
            .unwrap_or_else(|| "http://localhost".to_string());
        if self.query.is_empty() {
            format!("{base}{}", self.path)
        } else {
            format!("{base}{}?{}", self.path, self.query)
        }
    }

    /// `true` if this request requires a successful auth check (push).
    ///
    /// Classified by the parsed trailing path segments and the decoded
    /// `service` query values, never by substring: a repository named
    /// `git-receive-pack-notes` is not a push. Fail-closed on the query: any
    /// `service` value equal to `git-receive-pack` marks the request a write,
    /// whichever copy the backend would honour.
    #[must_use]
    pub fn is_write(&self) -> bool {
        let segs = self.path_segments();
        segs.last() == Some(&"git-receive-pack")
            || (ends_with_info_refs(&segs)
                && self.service_values().any(|v| v == "git-receive-pack"))
    }

    /// `true` if this request fetches repository data (clone/fetch/ls).
    ///
    /// Smart-HTTP read traffic is the `git-upload-pack` service plus the
    /// `info/refs` capability advertisement that precedes it, and the
    /// dumb-HTTP `HEAD` and object/pack paths under `objects/`. These
    /// previously bypassed every auth check while `GIT_HTTP_EXPORT_ALL`
    /// exported each repo verbatim, so a private pod's git history was
    /// world-clonable (P1-3). The service now gates reads through the same
    /// auth provider as writes. Classified by path segments, not substrings;
    /// a write is never a read.
    #[must_use]
    pub fn is_read(&self) -> bool {
        if self.is_write() {
            return false;
        }
        let segs = self.path_segments();
        segs.last() == Some(&"git-upload-pack")
            || segs.last() == Some(&"HEAD")
            || ends_with_info_refs(&segs)
            || segs.iter().rev().skip(1).any(|s| *s == "objects")
    }

    /// `true` only for the two request shapes that may create a missing
    /// repository: the `info/refs?service=git-receive-pack` advertisement
    /// (GET) and the `git-receive-pack` POST. A read never qualifies.
    fn may_initialise_repo(&self) -> bool {
        let segs = self.path_segments();
        let m = self.method.as_str();
        self.is_write()
            && ((m.eq_ignore_ascii_case("GET") && ends_with_info_refs(&segs))
                || (m.eq_ignore_ascii_case("POST") && segs.last() == Some(&"git-receive-pack")))
    }

    /// Non-empty segments of the URL path (query already split off).
    fn path_segments(&self) -> Vec<&str> {
        let path = self.path.split(['?', '#']).next().unwrap_or("");
        path.split('/').filter(|s| !s.is_empty()).collect()
    }

    /// Every percent-decoded `service` value in the query string.
    fn service_values(&self) -> impl Iterator<Item = String> + '_ {
        form_urlencoded::parse(self.query.as_bytes())
            .filter(|(k, _)| k == "service")
            .map(|(_, v)| v.into_owned())
    }
}

/// `true` when the segments end in `info`, `refs`.
fn ends_with_info_refs(segs: &[&str]) -> bool {
    segs.len() >= 2 && segs[segs.len() - 2] == "info" && segs[segs.len() - 1] == "refs"
}

/// CGI response to return to the HTTP layer.
#[derive(Debug, Clone)]
pub struct GitResponse {
    /// HTTP status (derived from the CGI `Status:` header, or 200 by
    /// default).
    pub status: u16,
    /// All response headers emitted by the CGI plus CORS headers.
    pub headers: Vec<(String, String)>,
    /// Body bytes — already includes the CGI body payload.
    pub body: Bytes,
}

impl GitResponse {
    /// Build a simple error response (no CGI invocation).
    #[must_use]
    pub fn error(status: u16, msg: impl Into<String>) -> Self {
        let msg = msg.into();
        let body = Bytes::from(serde_json::json!({ "error": msg }).to_string());
        let mut headers: Vec<(String, String)> =
            vec![("content-type".into(), "application/json".into())];
        headers.extend(git_cors_header_pairs());
        Self {
            status,
            headers,
            body,
        }
    }
}

/// CORS headers for git responses. Single source of truth — used by the
/// OPTIONS preflight and http-backend success path here, by
/// [`GitResponse::error`], and by the server's WAC-gate 401/402/403
/// early-returns (JSS #548). Without these, browser-based git clients see
/// a generic CORS/network error instead of the actual status and
/// `WWW-Authenticate` challenge.
pub const GIT_CORS_HEADERS: [(&str, &str); 3] = [
    ("Access-Control-Allow-Origin", "*"),
    ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
    (
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, Git-Protocol",
    ),
];

/// [`GIT_CORS_HEADERS`] as owned pairs, ready to extend a header `Vec`.
#[must_use]
pub fn git_cors_header_pairs() -> Vec<(String, String)> {
    GIT_CORS_HEADERS
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

/// The Git HTTP service.
#[derive(Clone)]
pub struct GitHttpService {
    repo_root: PathBuf,
    auth: Option<Arc<dyn GitAuth>>,
    backend_path: PathBuf,
    push_guard: Option<PushPathGuard>,
}

impl std::fmt::Debug for GitHttpService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHttpService")
            .field("repo_root", &self.repo_root)
            .field("auth", &self.auth.is_some())
            .field("backend_path", &self.backend_path)
            .field("push_guard", &self.push_guard.is_some())
            .finish()
    }
}

impl GitHttpService {
    /// Build a service rooted at `repo_root`. All repos served must
    /// live under this directory.
    #[must_use]
    pub fn new(repo_root: PathBuf) -> Self {
        let backend = std::env::var("GIT_HTTP_BACKEND_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(DEFAULT_GIT_HTTP_BACKEND));
        Self {
            repo_root,
            auth: None,
            backend_path: backend,
            push_guard: None,
        }
    }

    /// Install a pre-receive path guard (see [`crate::push_guard`]).
    ///
    /// `guard` receives each path a push would add, change or delete, as a
    /// repository-relative path with a leading `/`, and returns `true` to
    /// refuse it. With a guard installed every `git-receive-pack` request is
    /// inspected before the CGI runs and the **whole push** is refused if any
    /// path is refused, is a symlink or submodule entry, or the push exceeds the
    /// documented size bounds. Without one, pushes are not inspected: use this
    /// whenever the repository working tree is served or interpreted by
    /// anything other than git.
    #[must_use]
    pub fn with_push_guard(mut self, guard: PushPathGuard) -> Self {
        self.push_guard = Some(guard);
        self
    }

    /// Override the default CGI binary path.
    #[must_use]
    pub fn with_backend_path(mut self, path: PathBuf) -> Self {
        self.backend_path = path;
        self
    }

    /// Plug in an authoriser. Without one, writes and reads configured
    /// to require authentication fail closed with an unauthorised error.
    /// The caller remains responsible for whole-repository read authority.
    #[must_use]
    pub fn with_auth<A: GitAuth + 'static>(mut self, auth: A) -> Self {
        self.auth = Some(Arc::new(auth));
        self
    }

    /// Same as [`Self::with_auth`] but takes a pre-boxed Arc.
    #[must_use]
    pub fn with_auth_arc(mut self, auth: Arc<dyn GitAuth>) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Handle an incoming Git HTTP request.
    pub async fn handle(&self, req: GitRequest) -> Result<GitResponse, GitError> {
        // CORS preflight — JSS lines 97-102.
        if req.method.eq_ignore_ascii_case("OPTIONS") {
            return Ok(GitResponse {
                status: 200,
                headers: git_cors_header_pairs(),
                body: Bytes::new(),
            });
        }

        // 1. Parse + guard the repo path.
        let slug = extract_repo_slug(&req.path);
        let repo_abs = if slug == "." {
            self.repo_root.canonicalize()?
        } else {
            path_safe(&self.repo_root, &slug)?
        };

        // 2. Auth for writes (JSS: the route-level `preValidation`
        //    hook on `/git-receive-pack` calls `handleAuth`; we fold
        //    that into a single check here). P1-3: reads (clone/fetch)
        //    are gated through the SAME provider when one is configured,
        //    closing the world-readable git hole. When no provider is
        //    plugged in the service stays anonymous (the documented
        //    no-auth setup), matching JSS's behaviour with no
        //    `handleAuth` pre-hook.
        //
        //    Auth runs BEFORE the git-dir resolution so an unauthenticated /
        //    unauthorised push can never trigger the on-demand auto-init below
        //    (defense-in-depth; the server's WAC gate also denies it first).
        let mut remote_user = String::new();
        let needs_auth = req.is_write() || (req.is_read() && self.auth.is_some());
        if needs_auth {
            let auth = self
                .auth
                .as_ref()
                .ok_or_else(|| GitError::Unauthorised("no auth provider configured".into()))?;
            // The service is given no client address; `GitAuth::authorise`
            // is the trait's only entry point (deprecated for that reason).
            #[allow(deprecated)]
            let outcome = auth.authorise(&req).await;
            match outcome {
                Ok(id) => remote_user = id,
                Err(AuthError::Missing) => {
                    return Err(GitError::Unauthorised("missing Authorization".into()));
                }
                Err(e) => return Err(GitError::Auth(e)),
            }
        }

        // 3. Resolve the git dir. A missing `.git` on a WRITE triggers
        //    on-demand auto-init (JSS `git.js` `tryAutoInitRepo`, #466/#469/
        //    #472): the first push to a not-yet-initialised pod repo
        //    initialises it (`git init -b main` + `receive.denyCurrentBranch
        //    updateInstead`) and then proceeds, REPLACING the previous
        //    "404 NotARepository on first push" behaviour. Reads to a missing
        //    repo still 404 — there is nothing to clone. This is the single
        //    canonical write path; there is no parallel branch.
        let git_dir = match find_git_dir(&repo_abs)? {
            Some(g) => g,
            None if req.may_initialise_repo() => {
                crate::init::GitAutoInit::new()
                    .init_repo_at(&repo_abs)
                    .await
                    .map_err(|e| GitError::BackendFailed {
                        exit_code: None,
                        stderr: format!("auto-init {}: {e}", repo_abs.display()),
                    })?;
                // Re-resolve after init; the `.git` dir must now exist.
                find_git_dir(&repo_abs)?.ok_or_else(|| GitError::NotARepository(slug.clone()))?
            }
            None => {
                return Err(GitError::NotARepository(slug));
            }
        };

        // 4. Apply the receive-pack config mutators on writes. Errors
        //    are best-effort (JSS swallows them too).
        if req.is_write() {
            let _ = apply_write_config(&git_dir, &repo_abs).await;
        }

        // 5. Pre-receive path guard. The per-repository lock is held across the
        //    check and the CGI run so `HEAD` cannot move in between.
        let mut _push_lock = None;
        if let Some(guard) = self.push_guard.as_ref().filter(|_| {
            req.is_write()
                && req.method.eq_ignore_ascii_case("POST")
                && req.path.ends_with("/git-receive-pack")
        }) {
            _push_lock = Some(repo_lock(&git_dir.git_dir).lock_owned().await);
            if let Err(reason) = check_push(&git_dir.git_dir, &req.body, guard).await {
                return refusal_response(&req.body, &reason)
                    .map_err(|r| GitError::PushRefused(r.0));
            }
        }

        // 6. Spawn the CGI and shuttle request/response bytes.
        spawn_cgi(
            &self.backend_path,
            &self.repo_root,
            &git_dir,
            &remote_user,
            req,
        )
        .await
    }
}

/// Core CGI driver — shared by all routes.
async fn spawn_cgi(
    backend: &Path,
    repo_root: &Path,
    git_dir: &crate::config::GitDir,
    remote_user: &str,
    req: GitRequest,
) -> Result<GitResponse, GitError> {
    // Assemble CGI env. We deliberately start from an empty env and
    // only inherit PATH (to locate git subcommands the backend itself
    // shells out to) — this matches the spirit of JSS which spreads
    // `process.env` but we narrow it for defence-in-depth.
    let mut env: HashMap<String, String> = HashMap::new();
    if let Ok(path) = std::env::var("PATH") {
        env.insert("PATH".into(), path);
    }

    env.insert(
        "GIT_PROJECT_ROOT".into(),
        repo_root
            .canonicalize()
            .unwrap_or_else(|_| repo_root.to_path_buf())
            .to_string_lossy()
            .into_owned(),
    );
    env.insert("GIT_HTTP_EXPORT_ALL".into(), String::new());
    env.insert("GIT_HTTP_RECEIVE_PACK".into(), "true".into());
    // `core.symlinks=false` (command-line precedence, so repo config cannot
    // undo it): a pushed mode-120000 tree entry is checked out into the pod
    // working tree as a plain file, never a symlink the storage layer could
    // follow to a path the WAC guard does not name.
    // Mirror and forge adapters hide internal refs. Do not let either this
    // service or repository-local config enable direct fetches of their
    // objects by hash. A shared object store still requires whole-repository
    // read authority; these flags do not make it a quarantine boundary.
    env.insert(
        "GIT_CONFIG_PARAMETERS".into(),
        concat!(
            "'uploadpack.allowTipSHA1InWant=false' ",
            "'uploadpack.allowReachableSHA1InWant=false' ",
            "'uploadpack.allowAnySHA1InWant=false' ",
            "'core.symlinks=false'"
        )
        .into(),
    );
    env.insert("PATH_INFO".into(), req.path.clone());
    env.insert("REQUEST_METHOD".into(), req.method.to_uppercase());
    env.insert("QUERY_STRING".into(), req.query.clone());
    env.insert("REMOTE_USER".into(), remote_user.to_string());

    for (k, v) in &req.headers {
        let kl = k.to_lowercase();
        if kl == "content-type" {
            env.insert("CONTENT_TYPE".into(), v.clone());
        } else if kl == "content-length" {
            env.insert("CONTENT_LENGTH".into(), v.clone());
        }
    }
    env.entry("CONTENT_LENGTH".into())
        .or_insert_with(|| req.body.len().to_string());
    env.entry("CONTENT_TYPE".into()).or_default();

    if git_dir.is_regular {
        env.insert(
            "GIT_DIR".into(),
            git_dir.git_dir.to_string_lossy().into_owned(),
        );
    }

    let mut cmd = Command::new(backend);
    cmd.env_clear()
        .envs(&env)
        // Applied last so request-derived variables cannot weaken them.
        .envs(crate::hardened::hardened_cgi_env())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(GitError::BackendNotAvailable(format!(
                "spawn {}: {}",
                backend.display(),
                e
            )));
        }
        Err(e) => return Err(GitError::Io(e)),
    };

    // Write body → stdin.
    if let Some(mut stdin) = child.stdin.take() {
        if !req.body.is_empty() {
            stdin.write_all(&req.body).await?;
        }
        drop(stdin); // close stdin so git-http-backend can exit.
    }

    // Collect stdout + stderr concurrently.
    let mut stdout = child.stdout.take().expect("stdout piped");
    let mut stderr = child.stderr.take().expect("stderr piped");

    let mut stdout_task =
        tokio::spawn(async move { read_bounded(&mut stdout, CGI_STDOUT_CAP).await });
    let stderr_task =
        tokio::spawn(async move { read_diagnostics_bounded(&mut stderr, CGI_STDERR_CAP).await });
    let deadline = sleep(CGI_EXECUTION_TIMEOUT);
    tokio::pin!(deadline);
    let mut early_stdout = None;
    let status = tokio::select! {
        result = &mut stdout_task => {
            match result {
                Ok(Ok(bytes)) => early_stdout = Some(bytes),
                Ok(Err(error)) => {
                    let _ = child.kill().await;
                    return Err(GitError::MalformedCgi(error.to_string()));
                }
                Err(error) => {
                    let _ = child.kill().await;
                    return Err(GitError::MalformedCgi(format!("stdout task: {error}")));
                }
            }
            tokio::select! {
                status = child.wait() => status?,
                _ = &mut deadline => {
                    let _ = child.kill().await;
                    return Err(GitError::BackendFailed {
                        exit_code: None,
                        stderr: "git HTTP backend execution timed out".into(),
                    });
                }
            }
        }
        status = child.wait() => status?,
        _ = &mut deadline => {
            let _ = child.kill().await;
            return Err(GitError::BackendFailed {
                exit_code: None,
                stderr: "git HTTP backend execution timed out".into(),
            });
        }
    };
    let stdout_bytes = match early_stdout {
        Some(bytes) => bytes,
        None => stdout_task
            .await
            .map_err(|e| GitError::MalformedCgi(format!("stdout task: {e}")))??,
    };
    let stderr_bytes = stderr_task.await.unwrap_or_default();

    if !status.success() && stdout_bytes.is_empty() {
        return Err(GitError::BackendFailed {
            exit_code: status.code(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        });
    }

    parse_cgi_output(&stdout_bytes)
}

/// Split CGI headers from body and translate into a `GitResponse`.
fn parse_cgi_output(stdout: &[u8]) -> Result<GitResponse, GitError> {
    // Find the CGI header/body separator.
    let (sep_idx, sep_len) = {
        if let Some(i) = find_subsequence(stdout, b"\r\n\r\n") {
            (i, 4)
        } else if let Some(i) = find_subsequence(stdout, b"\n\n") {
            (i, 2)
        } else {
            return Err(GitError::MalformedCgi("no header/body separator".into()));
        }
    };

    let header_section = std::str::from_utf8(&stdout[..sep_idx])
        .map_err(|e| GitError::MalformedCgi(format!("utf-8 in headers: {e}")))?;
    let body = Bytes::copy_from_slice(&stdout[sep_idx + sep_len..]);

    let mut status: u16 = 200;
    let mut headers: Vec<(String, String)> = Vec::new();

    for line in header_section.split(['\n', '\r']) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(colon) = line.find(':') else {
            continue;
        };
        let key = line[..colon].trim().to_string();
        let value = line[colon + 1..].trim().to_string();
        if key.eq_ignore_ascii_case("status") {
            status = value
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(200);
        } else {
            headers.push((key, value));
        }
    }

    // CORS headers (JSS lines 218-220, single source of truth per #548).
    headers.extend(git_cors_header_pairs());

    Ok(GitResponse {
        status,
        headers,
        body,
    })
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthError, GitAuth};
    use tempfile::TempDir;

    /// Permissive auth used only to exercise the write path in unit tests —
    /// the real server gates writes through WAC before `handle` is reached.
    #[derive(Debug)]
    struct AllowAll;

    #[async_trait::async_trait]
    impl GitAuth for AllowAll {
        async fn authorise(&self, _req: &GitRequest) -> Result<String, AuthError> {
            Ok("tester".to_string())
        }
    }

    fn git_available() -> bool {
        std::process::Command::new("git")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn receive_pack_req(repo: &str) -> GitRequest {
        GitRequest {
            method: "POST".into(),
            path: format!("/{repo}/git-receive-pack"),
            query: String::new(),
            headers: vec![(
                "content-type".into(),
                "application/x-git-receive-pack-request".into(),
            )],
            body: Bytes::new(),
            host_url: Some("https://pod.example.com".into()),
        }
    }

    /// First push to a not-yet-initialised repo must auto-init it instead of
    /// 404ing at the `find_git_dir` gate (REPLACES the old 404 NotARepository
    /// behaviour; JSS `tryAutoInitRepo` #466/#469/#472). We assert the `.git`
    /// dir is created and the result is never `NotARepository`.
    #[tokio::test]
    async fn first_push_to_missing_repo_auto_inits_not_404() {
        if !git_available() {
            return;
        }
        let root = TempDir::new().unwrap();
        // The pod container dir exists (the server creates it on provision) but
        // there is no `.git` yet — the find_git_dir gate would previously 404.
        std::fs::create_dir_all(root.path().join("myrepo")).unwrap();

        let service = GitHttpService::new(root.path().to_path_buf()).with_auth(AllowAll);
        let result = service.handle(receive_pack_req("myrepo")).await;

        // Auto-init must have run: the `.git` directory now exists.
        assert!(
            root.path().join("myrepo").join(".git").is_dir(),
            "first push must auto-init the repo (.git dir must exist)"
        );

        // The find_git_dir gate must NOT have produced a 404 NotARepository.
        // The request proceeds to the CGI (which, given an empty body, may
        // succeed or fail — either way it is past the gate, never 404-at-gate).
        match result {
            Ok(resp) => assert_ne!(
                resp.status, 404,
                "post-auto-init response must not be a 404 gate denial"
            ),
            Err(GitError::NotARepository(_)) => {
                panic!("auto-init failed: still NotARepository after init")
            }
            // A CGI/backend error (e.g. the empty receive-pack body) is
            // acceptable — it proves we got past the gate into the CGI.
            Err(_) => {}
        }
    }

    /// Reads to a missing repo still 404 — there is nothing to clone, and a
    /// read must never trigger repo creation.
    #[tokio::test]
    async fn read_of_missing_repo_still_404s_and_does_not_init() {
        if !git_available() {
            return;
        }
        let root = TempDir::new().unwrap();
        std::fs::create_dir_all(root.path().join("myrepo")).unwrap();

        // Anonymous read (no auth provider) — is_read with no auth configured
        // does not require auth, so it reaches the git-dir gate.
        let service = GitHttpService::new(root.path().to_path_buf());
        let req = GitRequest {
            method: "GET".into(),
            path: "/myrepo/info/refs".into(),
            query: "service=git-upload-pack".into(),
            headers: vec![],
            body: Bytes::new(),
            host_url: None,
        };
        let result = service.handle(req).await;

        assert!(
            matches!(result, Err(GitError::NotARepository(_))),
            "read of a missing repo must 404 (NotARepository)"
        );
        assert!(
            !root.path().join("myrepo").join(".git").exists(),
            "a read must never auto-init the repo"
        );
    }

    #[test]
    fn parse_cgi_basic() {
        let raw = b"Content-Type: application/x-git-upload-pack-advertisement\r\nStatus: 200 OK\r\n\r\nPKFILE-BODY";
        let r = parse_cgi_output(raw).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, Bytes::from_static(b"PKFILE-BODY"));
        assert!(r
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type")));
    }

    #[test]
    fn parse_cgi_lf_only_separator() {
        let raw = b"Content-Type: text/plain\n\nHELLO";
        let r = parse_cgi_output(raw).unwrap();
        assert_eq!(r.body, Bytes::from_static(b"HELLO"));
    }

    #[test]
    fn parse_cgi_status_override() {
        let raw = b"Status: 403 Forbidden\r\n\r\nNO";
        let r = parse_cgi_output(raw).unwrap();
        assert_eq!(r.status, 403);
    }

    #[test]
    fn parse_cgi_no_separator_fails() {
        let raw = b"Content-Type: text/plain\r\nonly-headers";
        assert!(parse_cgi_output(raw).is_err());
    }

    #[test]
    fn git_request_is_write_detects_receive_pack_path() {
        let req = GitRequest {
            method: "POST".into(),
            path: "/repo/git-receive-pack".into(),
            query: String::new(),
            headers: vec![],
            body: Bytes::new(),
            host_url: None,
        };
        assert!(req.is_write());
    }

    #[test]
    fn git_request_is_write_detects_receive_pack_query() {
        let req = GitRequest {
            method: "GET".into(),
            path: "/repo/info/refs".into(),
            query: "service=git-receive-pack".into(),
            headers: vec![],
            body: Bytes::new(),
            host_url: None,
        };
        assert!(req.is_write());
    }

    #[test]
    fn git_request_is_write_false_for_read() {
        let req = GitRequest {
            method: "GET".into(),
            path: "/repo/info/refs".into(),
            query: "service=git-upload-pack".into(),
            headers: vec![],
            body: Bytes::new(),
            host_url: None,
        };
        assert!(!req.is_write());
    }

    #[test]
    fn git_request_is_read_detects_upload_pack_and_info_refs() {
        // info/refs advertisement for a clone.
        let advert = GitRequest {
            method: "GET".into(),
            path: "/repo/info/refs".into(),
            query: "service=git-upload-pack".into(),
            headers: vec![],
            body: Bytes::new(),
            host_url: None,
        };
        assert!(advert.is_read());
        assert!(!advert.is_write());

        // The upload-pack POST itself.
        let pack = GitRequest {
            method: "POST".into(),
            path: "/repo/git-upload-pack".into(),
            query: String::new(),
            headers: vec![],
            body: Bytes::new(),
            host_url: None,
        };
        assert!(pack.is_read());

        // Dumb-HTTP object fetch.
        let object = GitRequest {
            method: "GET".into(),
            path: "/repo/objects/info/packs".into(),
            query: String::new(),
            headers: vec![],
            body: Bytes::new(),
            host_url: None,
        };
        assert!(object.is_read());
    }

    #[test]
    fn git_request_is_read_false_for_write() {
        // A receive-pack advertisement is a write, never a read.
        let req = GitRequest {
            method: "GET".into(),
            path: "/repo/info/refs".into(),
            query: "service=git-receive-pack".into(),
            headers: vec![],
            body: Bytes::new(),
            host_url: None,
        };
        assert!(req.is_write());
        assert!(!req.is_read());
    }

    #[test]
    fn git_request_auth_url_without_query() {
        let req = GitRequest {
            method: "GET".into(),
            path: "/repo/info/refs".into(),
            query: String::new(),
            headers: vec![],
            body: Bytes::new(),
            host_url: Some("https://pod.example.com".into()),
        };
        assert_eq!(req.auth_url(), "https://pod.example.com/repo/info/refs");
    }

    #[test]
    fn git_request_auth_url_with_query() {
        let req = GitRequest {
            method: "GET".into(),
            path: "/repo/info/refs".into(),
            query: "service=git-upload-pack".into(),
            headers: vec![],
            body: Bytes::new(),
            host_url: Some("https://pod.example.com".into()),
        };
        assert_eq!(
            req.auth_url(),
            "https://pod.example.com/repo/info/refs?service=git-upload-pack"
        );
    }

    #[test]
    fn git_response_error_helper() {
        let r = GitResponse::error(404, "not found");
        assert_eq!(r.status, 404);
        assert!(!r.body.is_empty());
    }

    fn classify_req(method: &str, path: &str, query: &str) -> GitRequest {
        GitRequest {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            headers: vec![],
            body: Bytes::new(),
            host_url: None,
        }
    }

    #[test]
    fn error_body_is_valid_json_for_quotes_and_backslashes() {
        let msg = "bad \"quote\" and back\\slash\nnewline";
        let r = GitResponse::error(400, msg);
        let v: serde_json::Value = serde_json::from_slice(&r.body).expect("body is valid JSON");
        assert_eq!(v["error"], msg);
    }

    #[test]
    fn repo_named_like_a_service_is_not_misclassified() {
        // A repository directory whose name merely contains a service name.
        let r = classify_req("GET", "/git-receive-pack-notes/info/refs", "");
        assert!(!r.is_write(), "repo name must not make a read a write");
        assert!(r.is_read());
        let r = classify_req(
            "GET",
            "/git-receive-pack-notes/info/refs",
            "service=git-upload-pack",
        );
        assert!(!r.is_write());
        assert!(r.is_read());
        let r = classify_req("GET", "/git-upload-pack-x/HEAD", "");
        assert!(!r.is_write());
        assert!(r.is_read());
        // A query value that merely contains the service name.
        let r = classify_req("GET", "/repo/info/refs", "service=git-receive-pack-not");
        assert!(!r.is_write());
        let r = classify_req("GET", "/repo/info/refs", "x=service%3Dgit-receive-pack");
        assert!(!r.is_write());
        // An unrelated path under a repo named like a service is neither.
        let r = classify_req("GET", "/git-upload-pack-notes/readme", "");
        assert!(!r.is_write());
        assert!(!r.is_read());
        // `objects` as a repo-name fragment is not the objects directory.
        let r = classify_req("GET", "/my/objects-store/readme", "");
        assert!(!r.is_read());
    }

    #[test]
    fn genuine_services_are_still_classified() {
        assert!(classify_req("POST", "/a/b/git-receive-pack", "").is_write());
        assert!(classify_req("GET", "/a/info/refs", "service=git-receive-pack").is_write());
        assert!(classify_req("GET", "/a/info/refs", "x=1&service=git-receive-pack").is_write());
        assert!(classify_req("GET", "/a/info/refs", "service=git%2Dreceive%2Dpack").is_write());
        assert!(classify_req("POST", "/a/git-upload-pack", "").is_read());
        assert!(classify_req("GET", "/a/info/refs", "").is_read());
        assert!(classify_req("GET", "/a/HEAD", "").is_read());
        assert!(classify_req("GET", "/a/objects/pack/pack-1.idx", "").is_read());
        assert!(classify_req("GET", "/a/objects/info/packs", "").is_read());
    }

    #[tokio::test]
    async fn a_get_for_a_service_named_repo_never_initialises_it() {
        let td = tempfile::tempdir().unwrap();
        let svc = GitHttpService::new(td.path().to_path_buf());
        let r = classify_req("GET", "/git-receive-pack-notes/info/refs", "");
        let res = svc.handle(r).await;
        assert!(matches!(res, Err(GitError::NotARepository(_))), "{res:?}");
        assert!(
            !td.path().join("git-receive-pack-notes").exists(),
            "a read must not create the repository"
        );
    }

    #[tokio::test]
    async fn bounded_reader_rejects_output_above_cap() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let write = tokio::spawn(async move {
            writer.write_all(&[7u8; 33]).await.unwrap();
        });
        let result = read_bounded(&mut reader, 32).await;
        write.await.unwrap();
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::FileTooLarge);
    }
}
