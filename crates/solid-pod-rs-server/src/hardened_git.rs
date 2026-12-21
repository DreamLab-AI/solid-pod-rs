//! `git` constructors for the server's own subprocess sites.
//!
//! The pod `git init` sites (`git` feature) use the workspace's one hardened
//! launcher, [`solid_pod_rs_git::hardened_git_async`]: hooks, fsmonitor, ssh
//! and gpg helpers and ambient config off, no HTTP redirects, no proxy from
//! the environment, no credential helper and no transport.
//!
//! The `install` CLI is always built while `solid-pod-rs-git` is an optional
//! dependency, and it must clone over ssh, so it has its own constructor,
//! [`install_git`]. It applies the same settings except two, on purpose:
//! `core.sshCommand` is left alone and `ssh` is an allowed transport, so an
//! operator can install from an ssh URL; and proxies from the environment are
//! honoured, because `install` is a command the operator runs in their own
//! shell, whose environment is the operator's configuration (the server and
//! forge, which act for remote callers, ignore it).

use std::process::Command;

/// Transports `install` may use: an operator's source may be an `https`,
/// `http` or `ssh` URL or a local path, and the destination is the pod's
/// `http(s)` git endpoint. `ext::` and the unauthenticated `git://` are not
/// allowed.
pub(crate) const INSTALL_PROTOCOLS: &str = "http:https:ssh:file";

/// The `-c` overrides [`install_git`] applies before any caller argument.
pub(crate) const INSTALL_CONFIG: [&str; 5] = [
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    "commit.gpgSign=false",
    // The push carries an `Authorization` header (`http.extraHeader`): a
    // redirect must not hand it, or the clone, to another host.
    "http.followRedirects=false",
    // Clears every configured credential helper.
    "credential.helper=",
];

/// A `git` command for the `install` CLI: hooks, fsmonitor, gpg, ambient git
/// config, redirects, credential helpers and askpass programs off, and only
/// [`INSTALL_PROTOCOLS`] allowed.
#[must_use]
pub(crate) fn install_git() -> Command {
    let mut cmd = Command::new("git");
    for kv in INSTALL_CONFIG {
        cmd.arg("-c").arg(kv);
    }
    cmd.env_remove("GIT_ASKPASS")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", INSTALL_PROTOCOLS);
    cmd
}

/// The workspace's hardened launcher, for the pod `git init` sites.
#[cfg(feature = "git")]
#[must_use]
pub(crate) fn hardened_git_async() -> tokio::process::Command {
    solid_pod_rs_git::hardened_git_async()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(cmd: &Command) -> Vec<String> {
        cmd.get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    fn env(cmd: &Command, key: &str) -> Option<Option<String>> {
        cmd.get_envs()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
    }

    #[test]
    fn install_git_pins_redirects_credentials_and_transports() {
        let cmd = install_git();
        let got = args(&cmd);
        for want in INSTALL_CONFIG {
            assert!(got.iter().any(|a| a == want), "{want} missing: {got:?}");
        }
        assert!(
            !got.iter().any(|a| a.starts_with("core.sshCommand")),
            "install must be able to use ssh: {got:?}"
        );
        assert_eq!(
            env(&cmd, "GIT_ALLOW_PROTOCOL"),
            Some(Some("http:https:ssh:file".into()))
        );
        assert_eq!(env(&cmd, "GIT_ASKPASS"), Some(None));
        assert_eq!(
            env(&cmd, "GIT_CONFIG_GLOBAL"),
            Some(Some("/dev/null".into()))
        );
    }

    #[cfg(feature = "git")]
    #[test]
    fn pod_git_init_uses_the_shared_launcher_with_no_transport() {
        let cmd = hardened_git_async();
        let std = cmd.as_std();
        let got = args(std);
        for want in [
            "http.followRedirects=false",
            "http.proxy=",
            "credential.helper=",
            "core.hooksPath=/dev/null",
        ] {
            assert!(got.iter().any(|a| a == want), "{want} missing: {got:?}");
        }
        assert_eq!(env(std, "GIT_ALLOW_PROTOCOL"), Some(Some(String::new())));
    }
}
