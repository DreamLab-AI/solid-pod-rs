//! Pre-receive path policy for `git push` to a pod repository.
//!
//! The pod repo is checked out by `receive.denyCurrentBranch=updateInstead`, so
//! a pushed path is written into the pod working tree. This module hands the
//! git service a classifier built from the **same** rules REST and MCP use
//! ([`guarded_acl_target`], [`canonical_pod_path`], the trail-store state
//! predicates and the [`DotfileAllowlist`]) so the two cannot drift.
//!
//! Policy: a push is refused if it touches any path that has a component
//! starting with `.` (this covers `.acl`, `.meta`, `.account`, `.well-known`,
//! `.git` and `.solid-pod-tmp-*`, whatever the dotfile allowlist says), a
//! storage sidecar (`*.acl`, `*.meta`, `*.meta.json`), the server-managed
//! `/.well-known/{token,gitmark,prov,webledgers}/` state, or any path that
//! cannot be canonicalised. Case variants are judged in lower case as well.
//! Nobody, including a principal with `acl:Control` on the pod root, may change
//! these through git: ACLs have a lock-out guard and validation on the REST
//! path that a raw push would skip, so they are edited over REST/MCP only.

use std::path::Path;
use std::sync::Arc;

use actix_web::{web, HttpResponse};
use solid_pod_rs::{security::DotfileAllowlist, wac::AccessMode};
use solid_pod_rs_git::{GitHttpService, PushPathAuthoriser};

use crate::{
    canonical_pod_path, enforce_read_inner, enforce_write_inner, guarded_acl_target, AppState,
};

fn forbidden_one(dotfiles: &DotfileAllowlist, path: &str) -> bool {
    let Some(canon) = canonical_pod_path(path) else {
        return true;
    };
    canon
        .split('/')
        .any(|s| s.starts_with('.') || s.contains(".solid-pod-tmp-"))
        || !dotfiles.is_allowed(Path::new(&canon))
        || guarded_acl_target(&canon, AccessMode::Write) != (canon.clone(), AccessMode::Write)
}

/// `true` when a push must not change `rel`, a repository-relative path with a
/// leading `/`.
pub(crate) fn push_path_forbidden(dotfiles: &DotfileAllowlist, rel: &str) -> bool {
    forbidden_one(dotfiles, rel) || forbidden_one(dotfiles, &rel.to_lowercase())
}

/// The git service for a pod repository, with the push path guard installed
/// and, for a write, the per-path WAC `authoriser`.
pub(crate) fn pod_git_service(
    repo_root: std::path::PathBuf,
    dotfiles: Arc<DotfileAllowlist>,
    authoriser: Option<PushPathAuthoriser>,
) -> GitHttpService {
    let service = GitHttpService::new(repo_root)
        .with_push_guard(Arc::new(move |rel| push_path_forbidden(&dotfiles, rel)));
    match authoriser {
        Some(a) => service.with_push_authoriser(a),
        None => service,
    }
}

/// The per-push authoriser: every changed path `/a/b` must grant the caller
/// `acl:Write` on the pod resource `/{pod}/a/b` (and on its lower-cased
/// spelling, so a case-insensitive filesystem cannot reach a stricter ACL
/// through a different spelling). A deleted path needs Write too. Payment
/// conditions are never debited here: a rule that would charge refuses the
/// push (one push is not billed once per path). Any error refuses the push.
pub(crate) fn push_authoriser(
    state: web::Data<AppState>,
    pod: String,
    agent: Option<String>,
    origin: Option<String>,
) -> PushPathAuthoriser {
    Arc::new(move |paths: Vec<String>| {
        let state = state.clone();
        let pod = pod.clone();
        let agent = agent.clone();
        let origin = origin.clone();
        Box::pin(async move {
            for rel in paths {
                let Some(canon) = canonical_pod_path(&format!("/{pod}{rel}")) else {
                    return Err(format!("path cannot be authorised: {rel}"));
                };
                let lower = canon.to_lowercase();
                let spellings: &[&str] = if lower == canon {
                    &[&canon]
                } else {
                    &[&canon, &lower]
                };
                for target in spellings {
                    if enforce_write_inner(
                        &state,
                        target,
                        AccessMode::Write,
                        agent.as_deref(),
                        origin.as_deref(),
                        false,
                    )
                    .await
                    .is_err()
                    {
                        return Err(format!("write access denied: {rel}"));
                    }
                }
            }
            Ok(())
        })
    })
}

/// Most pod entries (resources and containers) one clone/fetch check
/// enumerates. A pod with more is refused rather than clonable unchecked.
pub(crate) const MAX_CLONE_ENTRIES: usize = 10_000;
/// Deepest container nesting the clone check descends.
const MAX_CLONE_DEPTH: usize = 32;
/// Wall-clock budget for the clone check.
const CLONE_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

fn refuse_clone(reason: &str) -> HttpResponse {
    HttpResponse::Forbidden().json(serde_json::json!({
        "error": "git read refused",
        "reason": reason,
    }))
}

/// Clone/fetch gate beyond the pod-root Read check. Git cannot hand out a
/// partial history, so the caller must have `acl:Read` on **every** resource
/// under the pod (the working tree is what the history was pushed from).
/// This includes every resource that carries its own ACL sidecar, and every
/// resource whose inherited ACL would not let the caller read it over REST.
///
/// The pod's storage is walked with [`Storage::list`](solid_pod_rs::storage::Storage::list);
/// `.acl`/`.meta` sidecars are not read themselves but check the resource they
/// govern (a container when a directory of that name is listed). Fails closed:
/// a listing error, a timeout, more than [`MAX_CLONE_ENTRIES`] entries, a
/// path that cannot be canonicalised, or a payment-conditioned rule all
/// refuse the request. The first denial is returned as-is (401 for an
/// anonymous caller so the client retries with credentials, 403 otherwise).
/// History that was deleted from the working tree is not covered.
pub(crate) async fn check_clone_access(
    state: &AppState,
    pod: &str,
    agent: Option<&str>,
    origin: Option<&str>,
) -> Result<(), HttpResponse> {
    match tokio::time::timeout(CLONE_CHECK_TIMEOUT, walk_pod(state, pod, agent, origin)).await {
        Ok(r) => r,
        Err(_) => Err(refuse_clone("pod is too large to check for clone")),
    }
}

async fn walk_pod(
    state: &AppState,
    pod: &str,
    agent: Option<&str>,
    origin: Option<&str>,
) -> Result<(), HttpResponse> {
    let mut seen = 0usize;
    let mut queue: Vec<(String, usize)> = vec![(format!("/{pod}/"), 0)];
    while let Some((container, depth)) = queue.pop() {
        if depth > MAX_CLONE_DEPTH {
            return Err(refuse_clone("pod is nested too deeply to check for clone"));
        }
        let Ok(names) = state.storage.list(&container).await else {
            return Err(refuse_clone("pod contents cannot be enumerated"));
        };
        let dirs: std::collections::HashSet<&str> =
            names.iter().filter_map(|n| n.strip_suffix('/')).collect();
        let mut targets: Vec<String> = Vec::new();
        for name in &names {
            let (bare, is_dir) = match name.strip_suffix('/') {
                Some(b) => (b, true),
                None => (name.as_str(), false),
            };
            if bare.is_empty() || bare.contains('/') {
                return Err(refuse_clone("pod contents cannot be enumerated"));
            }
            if is_dir {
                if bare == ".git" {
                    continue;
                }
                let child = format!("{container}{bare}/");
                targets.push(child.clone());
                queue.push((child, depth + 1));
                continue;
            }
            // A sidecar checks the resource it governs; a bare `.acl`/`.meta`
            // governs the container itself (already checked via its parent).
            let governed = [".acl", ".meta"]
                .iter()
                .find_map(|suffix| bare.strip_suffix(suffix));
            match governed {
                Some("") => {}
                Some(stem) if dirs.contains(stem) => {} // checked as a container
                Some(stem) => targets.push(format!("{container}{stem}")),
                None => targets.push(format!("{container}{bare}")),
            }
        }
        for target in targets {
            seen += 1;
            if seen > MAX_CLONE_ENTRIES {
                return Err(refuse_clone("pod has too many entries to check for clone"));
            }
            let Some(canon) = canonical_pod_path(&target) else {
                return Err(refuse_clone("pod contents cannot be enumerated"));
            };
            // `charge == false`: a payment-conditioned rule refuses instead of
            // debiting once per resource.
            if let Err(e) = enforce_read_inner(state, &canon, agent, origin, false).await {
                return Err(e.error_response());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forbidden(rel: &str) -> bool {
        push_path_forbidden(&DotfileAllowlist::with_defaults(), rel)
    }

    #[test]
    fn guarded_classes_match_the_rest_and_mcp_rules() {
        for bad in [
            "/.well-known/token/x.json",
            "/.well-known/token/x/intent.json",
            "/.well-known/gitmark/p/blocktrails.json",
            "/.well-known/gitmark/p.json",
            "/.well-known/prov/epoch.json",
            "/.well-known/webledgers/webledgers.json",
            "/.well-known/webledgers/state.json",
            "/.WELL-KNOWN/Webledgers/x",
            "/.well-known/%74oken/x",
            "/%2ewell-known/webledgers/x",
            "/a/.acl",
            "/.acl",
            "/a/.meta",
            "/a/foo.acl",
            "/a/FOO.ACL",
            "/a/foo.meta",
            "/a/foo.meta.json",
            "/a/.account/x",
            "/.git/config",
            "/a/.git/hooks/pre-commit",
            "/a/.x.solid-pod-tmp-1",
            "/a/b.solid-pod-tmp-1",
            "/a/../b",
            "/a/./b",
            "/a\\b",
            "/a/%2e%2e/b",
            "/a/%00",
            "/.hidden",
            // Not rooted at a pod root: still a dot component.
            "/pod/.well-known/token/x",
        ] {
            assert!(forbidden(bad), "{bad} must be refused");
        }
    }

    #[test]
    fn ordinary_paths_are_allowed() {
        for ok in [
            "/index.html",
            "/docs/a.txt",
            "/well-known/token/x",
            "/tokens/x.json",
            "/a/b.ttl",
            "/a/metadata.json",
            "/a/acl.txt",
        ] {
            assert!(!forbidden(ok), "{ok} must be allowed");
        }
    }

    #[test]
    fn a_wider_dotfile_allowlist_does_not_open_the_state_or_sidecars() {
        let wide = DotfileAllowlist::new(vec![
            ".well-known".into(),
            ".acl".into(),
            ".meta".into(),
            ".git".into(),
        ]);
        for bad in [
            "/.well-known/token/x",
            "/a/.acl",
            "/a/.meta",
            "/.git/config",
        ] {
            assert!(push_path_forbidden(&wide, bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_push_through_the_pod_service_is_checked_with_the_shared_classifier() {
        use std::process::Command;
        let exec = Command::new("git").arg("--exec-path").output().unwrap();
        let backend = std::path::PathBuf::from(String::from_utf8_lossy(&exec.stdout).trim())
            .join("git-http-backend");
        assert!(backend.exists());
        let git = |dir: &Path, args: &[&str]| {
            let o = Command::new("git")
                .args(args)
                .current_dir(dir)
                .output()
                .unwrap();
            assert!(o.status.success(), "{args:?}");
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        let push = |files: &[(&str, &str)]| {
            let c = tempfile::tempdir().unwrap();
            git(c.path(), &["init", "-q", "-b", "main"]);
            git(c.path(), &["config", "user.email", "t@e.com"]);
            git(c.path(), &["config", "user.name", "T"]);
            for (p, b) in files {
                let f = c.path().join(p);
                std::fs::create_dir_all(f.parent().unwrap()).unwrap();
                std::fs::write(f, b).unwrap();
            }
            git(c.path(), &["add", "-A"]);
            git(c.path(), &["commit", "-qm", "c"]);
            let new = git(c.path(), &["rev-parse", "HEAD"]);
            let pack = Command::new("git")
                .args(["pack-objects", "--stdout", "-q", "--revs"])
                .current_dir(c.path())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut pack = pack;
            std::io::Write::write_all(
                &mut pack.stdin.take().unwrap(),
                format!("{new}\n").as_bytes(),
            )
            .unwrap();
            let pack = pack.wait_with_output().unwrap().stdout;
            let line = format!("{} {new} refs/heads/main\0 report-status\n", "0".repeat(40));
            let mut body = format!("{:04x}{line}0000", line.len() + 4).into_bytes();
            body.extend(pack);
            body
        };

        #[derive(Debug)]
        struct Allow;
        #[async_trait::async_trait]
        impl solid_pod_rs_git::GitAuth for Allow {
            async fn authorise(
                &self,
                _: &solid_pod_rs_git::GitRequest,
            ) -> Result<String, solid_pod_rs_git::AuthError> {
                Ok("t".into())
            }
        }

        let run = |body: Vec<u8>| {
            let backend = backend.clone();
            async move {
                let td = tempfile::tempdir().unwrap();
                std::fs::create_dir(td.path().join("pod")).unwrap();
                let svc = pod_git_service(
                    td.path().to_path_buf(),
                    Arc::new(DotfileAllowlist::with_defaults()),
                    None,
                )
                .with_backend_path(backend.clone())
                .with_auth(Allow);
                let r = svc
                    .handle(solid_pod_rs_git::GitRequest {
                        method: "POST".into(),
                        path: "/pod/git-receive-pack".into(),
                        query: String::new(),
                        headers: vec![(
                            "content-type".into(),
                            "application/x-git-receive-pack-request".into(),
                        )],
                        body: bytes::Bytes::from(body),
                        host_url: None,
                    })
                    .await
                    .unwrap();
                (String::from_utf8_lossy(&r.body).into_owned(), td)
            }
        };

        // The path the lead's probe used: the Web Ledger.
        let (report, td) = run(push(&[(".well-known/webledgers/webledgers.json", "{}")])).await;
        assert!(report.contains("push refused"), "{report}");
        assert!(!td.path().join("pod/.well-known").exists());
        let (report, td) = run(push(&[("docs/a.txt", "a")])).await;
        assert!(report.contains("ok refs/heads/main"), "{report}");
        assert!(td.path().join("pod/docs/a.txt").exists());
    }
}
