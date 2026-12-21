//! Hardened `git` subprocess constructors.
//!
//! Pod repositories live in user-writable data trees, so a repository's own
//! `.git/config` and `.git/hooks` are attacker-influenced. Every production
//! `git` spawn in the workspace goes through [`hardened_git`] (std) or
//! [`hardened_git_async`] (tokio) so that:
//!
//! * repo-local hooks never run (`core.hooksPath=/dev/null`),
//! * `core.fsmonitor` cannot name a program (`core.fsmonitor=false`),
//! * `core.sshCommand` and `commit.gpgSign` cannot spawn helpers,
//! * system and global config are ignored (`GIT_CONFIG_NOSYSTEM=1`,
//!   `GIT_CONFIG_GLOBAL=/dev/null`),
//! * git never blocks on a credential prompt (`GIT_TERMINAL_PROMPT=0`),
//! * the network is pinned ([`NETWORK_CONFIG`], [`NETWORK_ENV`],
//!   [`NETWORK_ENV_REMOVED`]): HTTP redirects are never followed, no proxy is
//!   taken from the environment, no credential helper or askpass program
//!   runs, and no transport is allowed (`GIT_ALLOW_PROTOCOL` empty) unless the
//!   caller names the ones it needs with [`hardened_git_transport`].
//!
//! # Example
//!
//! ```
//! let mut cmd = solid_pod_rs_git::hardened_git();
//! cmd.arg("--version");
//! # let _ = cmd;
//! // A fetch that may use HTTPS and nothing else:
//! let mut fetch = solid_pod_rs_git::hardened_git_transport("https");
//! fetch.args(["fetch", "--", "https://example.org/x.git"]);
//! # let _ = fetch;
//! ```

use std::process::Command;

/// `-c key=value` overrides applied before any caller arguments.
pub const HARDENED_CONFIG: [(&str, &str); 4] = [
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("core.sshCommand", "false"),
    ("commit.gpgSign", "false"),
];

/// Extra overrides that stop git starting its detached auto-maintenance
/// (`git gc --auto`, `git maintenance`) after a command. Maintenance writes
/// into the repository after the command has returned, which races with a
/// caller that removes or replaces the directory straight afterwards. Kept
/// apart from [`HARDENED_CONFIG`], which the fixed `receive-pack` command line
/// mirrors exactly.
pub const NO_AUTO_MAINTENANCE: [(&str, &str); 2] =
    [("maintenance.auto", "false"), ("gc.auto", "0")];

/// Environment variables applied to every hardened invocation.
pub const HARDENED_ENV: [(&str, &str); 3] = [
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_TERMINAL_PROMPT", "0"),
];

/// `-c` overrides that pin how git uses the network, applied by every
/// launcher here:
///
/// * `http.followRedirects=false`: a redirect is never followed, to the same
///   host or another (git has no same-host-only setting), so an approved URL
///   cannot hand the fetch to a host nobody approved;
/// * `http.proxy=` (empty): libcurl uses no proxy, and git reads no
///   `http_proxy`, `https_proxy` or `all_proxy` from the environment. A proxy
///   resolves and connects itself, so the address a caller approved and pinned
///   would not be the one used. A caller that is configured with a proxy adds
///   its own `-c http.proxy=<url>` after these (the last value wins);
/// * `credential.helper=` (empty): clears every credential helper configured
///   before it, so no helper program runs and no stored credential is sent.
pub const NETWORK_CONFIG: [(&str, &str); 3] = [
    ("http.followRedirects", "false"),
    ("http.proxy", ""),
    ("credential.helper", ""),
];

/// Environment applied by every launcher here: `GIT_ALLOW_PROTOCOL` empty, so
/// git refuses every transport (`file`, `http`, `https`, `ssh`, `ext`, …).
/// [`hardened_git_transport`] replaces it with the caller's list.
pub const NETWORK_ENV: [(&str, &str); 1] = [("GIT_ALLOW_PROTOCOL", "")];

/// Environment variables removed by every launcher here: proxies (belt and
/// braces with `http.proxy=`), askpass and ssh programs, and configuration
/// injected through the environment (which could re-enable any of the above).
pub const NETWORK_ENV_REMOVED: [&str; 16] = [
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
    "GIT_PROXY_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CURL_VERBOSE",
];

/// Build a `git` [`std::process::Command`] with hooks, fsmonitor, ssh/gpg
/// helpers and ambient config disabled and the network pinned (see the
/// module documentation): no transport is allowed, so this is for commands
/// that touch only the local repository. Append the subcommand and arguments
/// as usual. For a clone, fetch or push use [`hardened_git_transport`].
#[must_use]
pub fn hardened_git() -> Command {
    let mut cmd = Command::new("git");
    for (k, v) in HARDENED_CONFIG
        .iter()
        .chain(NO_AUTO_MAINTENANCE.iter())
        .chain(NETWORK_CONFIG.iter())
    {
        cmd.arg("-c").arg(format!("{k}={v}"));
    }
    for k in NETWORK_ENV_REMOVED {
        cmd.env_remove(k);
    }
    for (k, v) in HARDENED_ENV.iter().chain(NETWORK_ENV.iter()) {
        cmd.env(k, v);
    }
    cmd
}

/// [`hardened_git`] allowing exactly the transports in `protocols`, a
/// colon-separated list as `GIT_ALLOW_PROTOCOL` takes it (for example
/// `"file"` or `"http:https"`). Everything else [`hardened_git`] pins still
/// holds: no redirects, no proxy from the environment, no credential helper.
#[must_use]
pub fn hardened_git_transport(protocols: &str) -> Command {
    let mut cmd = hardened_git();
    cmd.env("GIT_ALLOW_PROTOCOL", protocols);
    cmd
}

/// Tokio flavour of [`hardened_git`].
#[must_use]
pub fn hardened_git_async() -> tokio::process::Command {
    tokio::process::Command::from(hardened_git())
}

/// Tokio flavour of [`hardened_git_transport`].
#[must_use]
pub fn hardened_git_transport_async(protocols: &str) -> tokio::process::Command {
    tokio::process::Command::from(hardened_git_transport(protocols))
}

/// Environment entries that harden an externally-spawned git program (the
/// `git-http-backend` CGI) whose environment is built by hand. Uses git's
/// `GIT_CONFIG_COUNT` mechanism because the CGI cannot take `-c` flags.
///
/// The CGI serves the repository and makes no outbound connection, so it gets
/// [`NETWORK_ENV`] (no transport) as well.
#[must_use]
pub fn hardened_cgi_env() -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = HARDENED_ENV
        .iter()
        .chain(NETWORK_ENV.iter())
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    env.push(("GIT_CONFIG_COUNT".into(), HARDENED_CONFIG.len().to_string()));
    for (i, (k, v)) in HARDENED_CONFIG.iter().enumerate() {
        env.push((format!("GIT_CONFIG_KEY_{i}"), (*k).to_string()));
        env.push((format!("GIT_CONFIG_VALUE_{i}"), (*v).to_string()));
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    fn git_ok(dir: &std::path::Path, args: &[&str]) -> bool {
        hardened_git()
            .args(args)
            .current_dir(dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[test]
    fn repo_local_hooks_do_not_fire() {
        let td = tempfile::TempDir::new().unwrap();
        let repo = td.path();
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        assert!(git_ok(repo, &["init", "-q", "-b", "main"]));
        let marker = repo.join("HOOK_FIRED");
        for name in ["pre-commit", "post-checkout", "post-commit"] {
            let hook = repo.join(".git/hooks").join(name);
            std::fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        std::fs::write(repo.join("f.txt"), "x").unwrap();
        assert!(git_ok(repo, &["add", "f.txt"]));
        assert!(git_ok(
            repo,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-q",
                "-m",
                "m"
            ]
        ));
        assert!(git_ok(repo, &["checkout", "-q", "-b", "other"]));
        assert!(!marker.exists(), "a repo-local hook fired");

        // Control: the plain constructor does fire the hook (proves the hook
        // is genuinely executable, so the assertion above is meaningful).
        let ok = Command::new("git")
            .args(["checkout", "-q", "main"])
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap()
            .success();
        assert!(ok);
        #[cfg(unix)]
        assert!(marker.exists(), "control: plain git should fire the hook");
    }

    #[test]
    fn repo_local_fsmonitor_is_neutralised() {
        let td = tempfile::TempDir::new().unwrap();
        let repo = td.path();
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        assert!(git_ok(repo, &["init", "-q"]));
        let marker = repo.join("FSMON_FIRED");
        let script = repo.join("fsmon.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(Command::new("git")
            .args(["config", "--local", "core.fsmonitor"])
            .arg(script.display().to_string())
            .current_dir(repo)
            .status()
            .unwrap()
            .success());
        assert!(git_ok(repo, &["status"]));
        assert!(!marker.exists(), "repo-local fsmonitor fired");
    }

    #[test]
    fn git_never_starts_detached_auto_maintenance() {
        let cmd = hardened_git();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for want in ["maintenance.auto=false", "gc.auto=0"] {
            assert!(
                args.iter().any(|a| a == want),
                "{want} missing from {args:?}"
            );
        }
    }

    fn env_of(cmd: &Command, key: &str) -> Option<Option<String>> {
        cmd.get_envs()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
    }

    /// Every launcher pins redirects, proxies and credential helpers, removes
    /// the proxy and askpass variables, and allows no transport by default.
    #[test]
    fn launchers_pin_the_network() {
        for (cmd, allow) in [
            (hardened_git(), ""),
            (hardened_git_transport("http:https"), "http:https"),
            (
                hardened_git_transport_async("file")
                    .as_std()
                    .clone_for_test(),
                "file",
            ),
            (hardened_git_async().as_std().clone_for_test(), ""),
        ] {
            let args: Vec<String> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            for want in [
                "http.followRedirects=false",
                "http.proxy=",
                "credential.helper=",
            ] {
                assert!(args.iter().any(|a| a == want), "{want} missing: {args:?}");
            }
            assert_eq!(env_of(&cmd, "GIT_ALLOW_PROTOCOL"), Some(Some(allow.into())));
            for gone in NETWORK_ENV_REMOVED {
                assert_eq!(env_of(&cmd, gone), Some(None), "{gone} not removed");
            }
        }
    }

    /// `GIT_ALLOW_PROTOCOL` empty refuses even a local clone; naming `file`
    /// allows it.
    #[test]
    fn no_transport_unless_named() {
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let td = tempfile::TempDir::new().unwrap();
        let src = td.path().join("src.git");
        assert!(git_ok(
            td.path(),
            &["init", "--bare", "-q", src.to_str().unwrap()]
        ));
        let refused = hardened_git()
            .args(["clone", "--bare", "-q", "--"])
            .arg(&src)
            .arg(td.path().join("a.git"))
            .output()
            .unwrap();
        assert!(!refused.status.success());
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("not allowed"),
            "{}",
            String::from_utf8_lossy(&refused.stderr)
        );
        let allowed = hardened_git_transport("file")
            .args(["clone", "--bare", "-q", "--"])
            .arg(&src)
            .arg(td.path().join("b.git"))
            .output()
            .unwrap();
        assert!(
            allowed.status.success(),
            "{}",
            String::from_utf8_lossy(&allowed.stderr)
        );
    }

    /// An `http_proxy` in the server's environment does not reach git.
    #[test]
    fn an_environment_proxy_is_not_passed_to_git() {
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let out = hardened_git()
            .args(["config", "--get", "http.proxy"])
            .output()
            .unwrap();
        // `http.proxy` is set, and set empty.
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "");
        let cmd = hardened_git();
        assert_eq!(env_of(&cmd, "https_proxy"), Some(None));
    }

    #[test]
    fn cgi_env_forbids_every_transport() {
        assert!(hardened_cgi_env()
            .iter()
            .any(|(k, v)| k == "GIT_ALLOW_PROTOCOL" && v.is_empty()));
    }

    /// Test-only: rebuild a std `Command` with the same program, arguments
    /// and environment changes (std `Command` is not `Clone`).
    trait CloneForTest {
        fn clone_for_test(&self) -> Command;
    }

    impl CloneForTest for Command {
        fn clone_for_test(&self) -> Command {
            let mut c = Command::new(self.get_program());
            c.args(self.get_args());
            for (k, v) in self.get_envs() {
                match v {
                    Some(v) => {
                        c.env(k, v);
                    }
                    None => {
                        c.env_remove(k);
                    }
                }
            }
            c
        }
    }

    #[test]
    fn cgi_env_has_matching_count() {
        let env = hardened_cgi_env();
        let count: usize = env
            .iter()
            .find(|(k, _)| k == "GIT_CONFIG_COUNT")
            .unwrap()
            .1
            .parse()
            .unwrap();
        assert_eq!(count, HARDENED_CONFIG.len());
        assert!(env
            .iter()
            .any(|(k, v)| k == "GIT_CONFIG_KEY_1" && v == "core.hooksPath"));
    }
}
