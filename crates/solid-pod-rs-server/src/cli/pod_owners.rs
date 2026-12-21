//! The record of which pods an account owns (SP-ACCOUNT-DELETE-MISSES-ADMIN-PODS).
//!
//! Two routes create pods, in two places:
//!
//! | Route | Account | Pod directory |
//! |---|---|---|
//! | `POST /.pods`, `POST /api/accounts/new` | the pod name | `<root>/<name>/` |
//! | `POST /_admin/provision/<pk>` | the Nostr key (64 lower-case hex) | `<root>/pods/<pk>/` |
//!
//! Both write the same record, one empty-ish file per pod under
//! `<root>/.server/pod-owners/<account>/`, named for the route that made it
//! (`named` or `admin`) and holding the pod's directory relative to the root.
//! `account delete` reads that one record to find every pod the account owns.
//! The record is written before anything else of the pod and removed last on
//! delete, so a crash on either side leaves a record that a repeat completes.
//!
//! The record never names a path of its own choosing: the directory is derived
//! from the account and the kind, and a file whose contents disagree, or an
//! entry with any other name, is a damaged record and is refused.
//!
//! `.server` is a dotfile at the storage root, which the dotfile policy refuses
//! over HTTP, the same place the invite store and the deleted-name tombstones
//! live.

use std::path::{Path, PathBuf};

/// How a pod was created, which fixes where it lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PodKind {
    /// Made by `POST /.pods` or `POST /api/accounts/new`: `<root>/<name>/`.
    Named,
    /// Made by `POST /_admin/provision/<pk>`: `<root>/pods/<pk>/`.
    AdminProvisioned,
}

impl PodKind {
    /// Both kinds, in the order `account delete` handles them.
    pub const ALL: [PodKind; 2] = [PodKind::Named, PodKind::AdminProvisioned];

    /// File name of this kind's entry in the record.
    pub fn record_name(self) -> &'static str {
        match self {
            PodKind::Named => "named",
            PodKind::AdminProvisioned => "admin",
        }
    }

    /// The pod's directory relative to the storage root, or `None` when
    /// `account` cannot own a pod of this kind.
    pub fn relative_dir(self, account: &str) -> Option<PathBuf> {
        match self {
            PodKind::Named => crate::valid_pod_name(account).then(|| PathBuf::from(account)),
            PodKind::AdminProvisioned => {
                is_lower_hex64(account).then(|| Path::new("pods").join(account))
            }
        }
    }

    /// The pod's directory under `root`, or `None` when `account` cannot own
    /// a pod of this kind.
    pub fn dir(self, root: &Path, account: &str) -> Option<PathBuf> {
        self.relative_dir(account).map(|rel| root.join(rel))
    }

    fn from_record_name(name: &str) -> Option<PodKind> {
        PodKind::ALL.into_iter().find(|k| k.record_name() == name)
    }
}

/// `true` for exactly 64 lower-case hex digits: the only spelling
/// `/_admin/provision` accepts.
pub(crate) fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// [`solid_pod_rs::security::contained::check_within`] as an `anyhow` error:
/// refuse `path` when a component from `root` down to it is a symbolic link,
/// is not a directory where one is needed, or leaves the root.
pub(crate) fn within(root: &Path, path: &Path) -> anyhow::Result<()> {
    solid_pod_rs::security::contained::check_within(root, path).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Directory holding `account`'s record.
fn record_dir(root: &Path, account: &str) -> PathBuf {
    root.join(".server").join("pod-owners").join(account)
}

/// The record's body for one pod: its directory relative to the root.
fn record_body(kind: PodKind, account: &str) -> Option<String> {
    kind.relative_dir(account)
        .map(|rel| format!("{}\n", rel.to_string_lossy().replace('\\', "/")))
}

/// Record that `account` owns a pod of `kind`. Idempotent: an entry already
/// there is left as it is. Called by both creation routes before they write
/// any part of the pod.
///
/// # Errors
///
/// An account that cannot own a pod of this kind, or an I/O error.
pub async fn record_pod_owner(root: &Path, account: &str, kind: PodKind) -> anyhow::Result<()> {
    let body = record_body(kind, account).ok_or_else(|| {
        anyhow::anyhow!(
            "{account:?} cannot own a pod of kind {}",
            kind.record_name()
        )
    })?;
    let dir = record_dir(root, account);
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| anyhow::anyhow!("create {}: {e}", dir.display()))?;
    let path = dir.join(kind.record_name());
    match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .await
    {
        Ok(mut file) => {
            use tokio::io::AsyncWriteExt;
            file.write_all(body.as_bytes())
                .await
                .map_err(|e| anyhow::anyhow!("write {}: {e}", path.display()))?;
            file.sync_all()
                .await
                .map_err(|e| anyhow::anyhow!("sync {}: {e}", path.display()))?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(anyhow::anyhow!("create {}: {e}", path.display())),
    }
}

/// The kinds of pod `account` is recorded as owning, sorted. An account with
/// no record owns none on record (it may still own pods made before the
/// record existed; `account delete` recognises those separately).
///
/// # Errors
///
/// Fails closed: an unreadable record, an entry with an unknown name, a
/// non-file entry, or an entry whose body is not exactly the directory its
/// kind implies is an error, never "owns nothing".
pub fn recorded_pods(root: &Path, account: &str) -> anyhow::Result<Vec<PodKind>> {
    let dir = record_dir(root, account);
    // Never read a record through a symbolic link below the root.
    within(root, &dir)?;
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => anyhow::bail!("read pod-owner record {}: {e}", dir.display()),
    };
    let mut kinds = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| anyhow::anyhow!("read {}: {e}", dir.display()))?;
        let path = entry.path();
        let damaged = || anyhow::anyhow!("damaged pod-owner record {}", path.display());
        let kind = entry
            .file_name()
            .to_str()
            .and_then(PodKind::from_record_name)
            .ok_or_else(damaged)?;
        let meta = std::fs::symlink_metadata(&path).map_err(|_| damaged())?;
        if !meta.file_type().is_file() {
            return Err(damaged());
        }
        let body = std::fs::read_to_string(&path).map_err(|_| damaged())?;
        if Some(body) != record_body(kind, account) {
            return Err(damaged());
        }
        kinds.push(kind);
    }
    kinds.sort();
    Ok(kinds)
}

/// Remove `account`'s record. The last step of `account delete`.
pub(crate) async fn remove_record(root: &Path, account: &str) -> anyhow::Result<()> {
    let dir = record_dir(root, account);
    within(root, &dir)?;
    match tokio::fs::remove_dir_all(&dir).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow::anyhow!("remove {}: {e}", dir.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_map_accounts_to_fixed_directories() {
        let pk = "ab".repeat(32);
        assert_eq!(
            PodKind::Named.relative_dir("alice"),
            Some(PathBuf::from("alice"))
        );
        assert_eq!(PodKind::AdminProvisioned.relative_dir("alice"), None);
        assert_eq!(
            PodKind::AdminProvisioned.relative_dir(&pk),
            Some(Path::new("pods").join(&pk))
        );
        assert_eq!(
            PodKind::AdminProvisioned.relative_dir(&pk.to_uppercase()),
            None
        );
        for bad in ["", "..", "a/b", ".server", "pods"] {
            assert_eq!(PodKind::Named.relative_dir(bad), None, "{bad:?}");
        }
    }

    #[tokio::test]
    async fn the_record_round_trips_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let pk = "cd".repeat(32);
        assert!(recorded_pods(tmp.path(), &pk).unwrap().is_empty());
        record_pod_owner(tmp.path(), &pk, PodKind::AdminProvisioned)
            .await
            .unwrap();
        record_pod_owner(tmp.path(), &pk, PodKind::Named)
            .await
            .unwrap();
        record_pod_owner(tmp.path(), &pk, PodKind::Named)
            .await
            .unwrap();
        assert_eq!(
            recorded_pods(tmp.path(), &pk).unwrap(),
            vec![PodKind::Named, PodKind::AdminProvisioned]
        );
        assert!(
            record_pod_owner(tmp.path(), "alice", PodKind::AdminProvisioned)
                .await
                .is_err()
        );

        // A body pointing anywhere else is damaged, not followed.
        let entry = record_dir(tmp.path(), &pk).join("named");
        std::fs::write(&entry, "../elsewhere\n").unwrap();
        assert!(recorded_pods(tmp.path(), &pk).is_err());
        std::fs::write(&entry, format!("{pk}\n")).unwrap();
        // An unknown entry is damaged too.
        std::fs::write(record_dir(tmp.path(), &pk).join("other"), "").unwrap();
        assert!(recorded_pods(tmp.path(), &pk).is_err());

        remove_record(tmp.path(), &pk).await.unwrap();
        assert!(recorded_pods(tmp.path(), &pk).unwrap().is_empty());
        remove_record(tmp.path(), &pk).await.unwrap();
    }
}
