//! Operator CLI subcommands — Sprint 11 rows 138, 163, 168.
//!
//! Three thin wrappers over library primitives:
//!
//! | Subcommand                           | JSS ref                | Primitive                          |
//! |--------------------------------------|------------------------|------------------------------------|
//! | `quota reconcile <pod>` / `--all`    | `bin/jss.js quota reconcile` | [`solid_pod_rs::quota::QuotaPolicy::reconcile`] |
//! | `account delete <pod>`               | JSS #292 (`d9e56d8`)   | [`run_account_delete`](crate::cli::run_account_delete) (removes the pod tree under `--root`) |
//! | `invite create -u N [--expires-in]`  | JSS #304 (`6578ab9`)   | [`solid_pod_rs_idp::InviteStore`]  |
//!
//! Every runner is async and takes its inputs explicitly (a directory root,
//! a prompt, a store) so the test harness can drive it with a temporary
//! directory and a scripted prompt.

use clap::{Args, Subcommand};

mod install;
pub use install::{parse_app_spec, run_install, AppSpec, InstallArgs};

mod invite_store;
pub use invite_store::{Consume, FileInviteStore, InviteRow};

// ---------------------------------------------------------------------------
// Public CLI surface
// ---------------------------------------------------------------------------

/// Operator subcommands. The binary entry point in `main.rs` parses
/// this via `#[command(subcommand)]` alongside the existing
/// server-run flags.
#[derive(Debug, Subcommand)]
pub enum OperatorCommand {
    /// Quota operations — currently only `reconcile`.
    #[command(subcommand)]
    Quota(QuotaCommand),

    /// Account lifecycle — currently only `delete`.
    #[command(subcommand)]
    Account(AccountCommand),

    /// Invite-token operations: `create`, `list`, `revoke` (JSS
    /// `bin/jss.js` 457-540). Invites persist in
    /// `<root>/.server/invites.json`.
    Invite {
        /// Data directory holding `.server/invites.json` (JSS `-r, --root`).
        #[arg(
            short = 'r',
            long,
            global = true,
            env = "JSS_STORAGE_ROOT",
            default_value = "./data"
        )]
        root: std::path::PathBuf,
        /// The invite operation.
        #[command(subcommand)]
        cmd: InviteCommand,
    },

    /// Clone Solid apps and push them into a pod over git (JSS `install`).
    Install(InstallArgs),
}

// ---------------------------------------------------------------------------
// `quota` — row 138
// ---------------------------------------------------------------------------

/// `quota` subcommands.
#[derive(Debug, Subcommand)]
pub enum QuotaCommand {
    /// Walk the pod's storage tree, recompute used bytes, rewrite the
    /// `.quota.json` sidecar. Pass `--all` to reconcile every pod
    /// directly under `--root`.
    Reconcile(QuotaReconcileArgs),
}

/// Arguments for `quota reconcile`.
#[derive(Debug, Args, Clone)]
pub struct QuotaReconcileArgs {
    /// Pod directory name under `--root`. Mutually exclusive with
    /// `--all`; clap enforces the requirement at parse time.
    #[arg(required_unless_present = "all")]
    pub pod_id: Option<String>,

    /// Reconcile every immediate subdirectory of `--root`.
    #[arg(long, conflicts_with = "pod_id")]
    pub all: bool,

    /// Filesystem root containing pod directories. Falls back to the
    /// `JSS_STORAGE_ROOT` env var, then `./data`.
    #[arg(long, env = "JSS_STORAGE_ROOT", default_value = "./data")]
    pub root: std::path::PathBuf,

    /// Default quota cap applied when a sidecar is absent or has
    /// `limit_bytes == 0`. Bytes. `0` means "no cap".
    #[arg(long, default_value_t = 0)]
    pub default_limit: u64,
}

// ---------------------------------------------------------------------------
// `account delete` — row 168
// ---------------------------------------------------------------------------

/// `account` subcommands.
#[derive(Debug, Subcommand)]
pub enum AccountCommand {
    /// Delete a pod account: the pod directory under `--root`, with its WebID
    /// profile (`profile/card.jsonld`, or the legacy `profile/card`), ACLs and every
    /// resource in it. Irreversible.
    /// The pod name stays reserved afterwards (registration refuses it) so a
    /// new owner cannot inherit the old WebID's ACL grants; delete its file
    /// under `<root>/.server/deleted-pods/` to release it.
    Delete(AccountDeleteArgs),
}

/// Arguments for `account delete`.
#[derive(Debug, Args, Clone)]
pub struct AccountDeleteArgs {
    /// Name of the pod to delete: the single path segment `POST /.pods` created
    /// under the storage root (`<root>/<name>/profile/card.jsonld` holds its WebID
    /// profile).
    pub user_id: String,

    /// Filesystem storage root the server runs on. Falls back to the
    /// `JSS_STORAGE_ROOT` env var, then `./data`.
    #[arg(long, env = "JSS_STORAGE_ROOT", default_value = "./data")]
    pub root: std::path::PathBuf,

    /// Skip the interactive confirmation prompt.
    #[arg(long)]
    pub yes: bool,
}

// ---------------------------------------------------------------------------
// `invite create` — row 163
// ---------------------------------------------------------------------------

/// `invite` subcommands.
#[derive(Debug, Subcommand)]
pub enum InviteCommand {
    /// Mint an opaque invite token, store it, print the invite URL.
    Create(InviteCreateArgs),

    /// List every stored invite (JSS `invite list`).
    List,

    /// Delete an invite so it can no longer be redeemed (JSS
    /// `invite revoke <code>`). Exits non-zero if the token is unknown.
    Revoke(InviteRevokeArgs),
}

/// Arguments for `invite revoke`.
#[derive(Debug, Args, Clone)]
pub struct InviteRevokeArgs {
    /// The invite token to revoke (case-sensitive). Tokens are base64url, so
    /// about one in 64 begins with `-`; that must not be read as a flag.
    #[arg(allow_hyphen_values = true)]
    pub token: String,
}

/// Arguments for `invite create`.
#[derive(Debug, Args, Clone)]
pub struct InviteCreateArgs {
    /// Maximum redemptions. Omit for unlimited uses.
    #[arg(short = 'u', long = "uses")]
    pub uses: Option<u32>,

    /// Optional expiry, as `30s` / `5m` / `2h` / `7d` / `1w`, or a
    /// bare integer (seconds).
    #[arg(long = "expires-in")]
    pub expires_in: Option<String>,

    /// Base URL used to build the final invite URL. Defaults to an
    /// operator-conventional `https://pod.invalid` so the CLI is
    /// usable in non-interactive pipelines; production deployments
    /// override this with their public origin.
    #[arg(long = "base-url", default_value = "https://pod.invalid")]
    pub base_url: String,
}

// ---------------------------------------------------------------------------
// Runners — pure library surface, unit-testable without a process
// ---------------------------------------------------------------------------

/// Reconcile result — returned by the quota runner so integration
/// tests can assert on post-state rather than parsing stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileOutcome {
    /// Pod dir name.
    pub pod: String,
    /// Recomputed used bytes.
    pub used_bytes: u64,
    /// Effective limit (may be the default-limit fallback).
    pub limit_bytes: u64,
}

/// Run `quota reconcile`. Returns one outcome per reconciled pod.
///
/// Requires the `quota` Cargo feature on `solid-pod-rs` to be active
/// transitively — this function is only compiled when the `quota`
/// feature is on at this crate's level too (see `[features]` in
/// `Cargo.toml`). Without that feature the binary falls back to
/// the lower-case message runner below.
#[cfg(feature = "quota")]
pub async fn run_quota_reconcile(
    args: &QuotaReconcileArgs,
) -> anyhow::Result<Vec<ReconcileOutcome>> {
    use solid_pod_rs::quota::{FsQuotaStore, QuotaPolicy};

    // Resolve the pod set. `--all` iterates immediate subdirs of
    // `--root`; otherwise we use the single positional pod id.
    let pods: Vec<String> = if args.all {
        let mut out = Vec::new();
        let mut rd = match tokio::fs::read_dir(&args.root).await {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                anyhow::bail!("storage root does not exist: {}", args.root.display());
            }
            Err(e) => return Err(e.into()),
        };
        while let Some(entry) = rd.next_entry().await? {
            if entry.file_type().await?.is_dir() {
                if let Some(name) = entry.file_name().to_str() {
                    // Skip hidden dotfiles (`.git`, `.cache`, etc).
                    if !name.starts_with('.') {
                        out.push(name.to_string());
                    }
                }
            }
        }
        out.sort();
        out
    } else {
        vec![args
            .pod_id
            .clone()
            .expect("clap guarantees pod_id or --all")]
    };

    let store = FsQuotaStore::new(args.root.clone(), args.default_limit);
    let mut outcomes = Vec::with_capacity(pods.len());
    for pod in pods {
        let usage = store
            .reconcile(&pod)
            .await
            .map_err(|e| anyhow::anyhow!("reconcile {pod}: {e}"))?;
        outcomes.push(ReconcileOutcome {
            pod,
            used_bytes: usage.used_bytes,
            limit_bytes: usage.limit_bytes,
        });
    }
    Ok(outcomes)
}

/// Fallback runner compiled when the `quota` feature is off at this
/// crate's level. Surfaces the actionable error rather than a cryptic
/// `command not found`.
#[cfg(not(feature = "quota"))]
pub async fn run_quota_reconcile(
    _args: &QuotaReconcileArgs,
) -> anyhow::Result<Vec<ReconcileOutcome>> {
    anyhow::bail!(
        "`quota reconcile` requires the `quota` cargo feature. Rebuild with \
         `--features solid-pod-rs-server/quota`."
    )
}

/// Input reader trait so tests can feed confirmation text without
/// touching real stdin.
pub trait Prompt: Send {
    /// Emit a prompt line and read the user's answer. Returns
    /// `Ok(None)` when stdin is closed (EOF).
    fn ask(&mut self, prompt: &str) -> std::io::Result<Option<String>>;
}

/// Stdin-backed [`Prompt`] used by the real binary.
pub struct StdinPrompt;

impl Prompt for StdinPrompt {
    fn ask(&mut self, prompt: &str) -> std::io::Result<Option<String>> {
        use std::io::{BufRead, Write};
        let stderr = std::io::stderr();
        let mut handle = stderr.lock();
        write!(handle, "{prompt}")?;
        handle.flush()?;
        let stdin = std::io::stdin();
        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => Ok(None),
            Ok(_) => Ok(Some(line.trim_end_matches(['\r', '\n']).to_string())),
            Err(e) => Err(e),
        }
    }
}

/// Where the tombstone that reserves a deleted pod's name lives.
fn tombstone_path(root: &std::path::Path, name: &str) -> std::path::PathBuf {
    root.join(".server")
        .join("deleted-pods")
        .join(name.to_ascii_lowercase())
}

/// Whether `name` belongs to a pod that `account delete` removed, so that
/// registration must refuse it. Operators release a name by deleting its
/// file under `<root>/.server/deleted-pods/`.
///
/// Fails closed: only a clean "not found" frees a name, so a tombstone that
/// cannot be read (permissions, a file where the directory should be, an I/O
/// error) reserves it.
#[must_use]
pub fn pod_name_is_tombstoned(root: &std::path::Path, name: &str) -> bool {
    match std::fs::symlink_metadata(tombstone_path(root, name)) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Resolve the directory of pod `name` under `root`, refusing anything that is
/// not exactly a pod this server created.
///
/// The name must be one `POST /.pods` could have accepted (the server's own
/// `valid_pod_name`: ASCII alphanumerics, `-` and `_`, minus the names the
/// server reserves for itself, which also rules out `..`, dotfiles, separators
/// and Windows drive or stream syntax). The directory must be a real
/// directory (a symlink is refused, never followed) and must hold a WebID
/// profile at `profile/card.jsonld` or the legacy `profile/card`, which keeps `account delete` from wiping
/// anything that merely shares a name with a pod.
fn resolve_pod_dir(root: &std::path::Path, name: &str) -> anyhow::Result<std::path::PathBuf> {
    if !crate::valid_pod_name(name) {
        anyhow::bail!("invalid pod name {name:?}: not a pod name this server can create");
    }
    if !root.is_dir() {
        anyhow::bail!("storage root does not exist: {}", root.display());
    }
    let dir = root.join(name);
    let meta = std::fs::symlink_metadata(&dir)
        .map_err(|_| anyhow::anyhow!("no such pod {name:?} under {}", root.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        anyhow::bail!("{} is not a pod directory", dir.display());
    }
    // A pod made by this server has a card in either layout: `profile/card.jsonld`
    // (current) or `profile/card` (pods created before the JSON-LD layout). A
    // creation that crashed before it wrote the card has the layout record
    // (`.webid-layout`), which only this server writes, and is recognised too.
    let profile = dir.join("profile");
    let record = dir.join(solid_pod_rs::webid::LAYOUT_RECORD_NAME);
    let record_is_file = std::fs::symlink_metadata(&record)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);
    if !profile.join("card.jsonld").is_file() && !profile.join("card").is_file() && !record_is_file
    {
        anyhow::bail!(
            "{} has no profile/card, profile/card.jsonld or layout record: not a pod created by this server",
            dir.display()
        );
    }
    Ok(dir)
}

/// Run `account delete`: remove pod `args.user_id` from the storage root.
///
/// The exact inverse of `POST /.pods`: the pod directory (WebID profile at
/// `profile/card.jsonld`, or the legacy `profile/card`, containers, inner ACLs, quota sidecar and every resource in
/// it) and the root-level siblings the server writes for it
/// (`<name>.acl`, `<name>.meta` and their `.meta.json` sidecars). Returns the
/// removed pod directory. An unknown or non-pod name is an error, so the
/// binary exits non-zero; so is skipping the confirmation without `--yes`.
///
/// The name is **not** freed: a tombstone under `<root>/.server/deleted-pods/`
/// makes registration refuse it, because a new pod of the same name would have
/// the same WebID and so inherit every ACL grant the old pod ever made (in
/// other pods too). Remove the tombstone file to release the name on purpose.
///
/// Stop the server first: deleting a pod it is serving races with its open
/// handles.
pub async fn run_account_delete<P>(
    args: &AccountDeleteArgs,
    prompt: &mut P,
) -> anyhow::Result<std::path::PathBuf>
where
    P: Prompt,
{
    let dir = resolve_pod_dir(&args.root, &args.user_id)?;
    if !args.yes {
        let banner = format!(
            "About to delete pod {user} and everything in it, including its WebID profile.\n\
             Type the pod name to confirm: ",
            user = args.user_id
        );
        let answer = prompt
            .ask(&banner)?
            .ok_or_else(|| anyhow::anyhow!("account delete aborted: stdin closed without --yes"))?;
        if answer.trim() != args.user_id {
            anyhow::bail!(
                "account delete aborted: confirmation {answer:?} did not match {user:?}",
                user = args.user_id
            );
        }
    }
    // Reserve the name first, so a crash part-way never frees it.
    let tombstone = tombstone_path(&args.root, &args.user_id);
    if let Some(parent) = tombstone.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| anyhow::anyhow!("create {}: {e}", parent.display()))?;
    }
    tokio::fs::write(&tombstone, b"deleted\n")
        .await
        .map_err(|e| anyhow::anyhow!("write {}: {e}", tombstone.display()))?;
    tokio::fs::remove_dir_all(&dir)
        .await
        .map_err(|e| anyhow::anyhow!("remove {}: {e}", dir.display()))?;
    for sibling in ["acl", "meta"] {
        let file = args.root.join(format!("{}.{sibling}", args.user_id));
        for path in [
            file.clone(),
            std::path::PathBuf::from(format!("{}.meta.json", file.display())),
        ] {
            if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                tokio::fs::remove_file(&path)
                    .await
                    .map_err(|e| anyhow::anyhow!("remove {}: {e}", path.display()))?;
            }
        }
    }
    Ok(dir)
}

/// Run `invite create`. Returns the minted invite *and* the final
/// invite URL so the binary can print both in one step and tests can
/// assert on the URL's shape.
pub async fn run_invite_create<S>(
    args: &InviteCreateArgs,
    store: &S,
) -> anyhow::Result<(solid_pod_rs_idp::Invite, String)>
where
    S: solid_pod_rs_idp::InviteStore + ?Sized,
{
    let expires_at = match args.expires_in.as_deref() {
        Some(spec) => {
            let dur = solid_pod_rs_idp::parse_invite_duration(spec)
                .map_err(|e| anyhow::anyhow!("--expires-in {spec:?}: {e}"))?;
            let span = solid_pod_rs::timestamp::Duration::try_from(dur)
                .map_err(|e| anyhow::anyhow!("--expires-in {spec:?} out of range: {e}"))?;
            let at = solid_pod_rs::timestamp::now()
                .checked_add(span)
                .ok_or_else(|| anyhow::anyhow!("--expires-in {spec:?} out of range"))?;
            Some(at)
        }
        None => None,
    };
    let token = solid_pod_rs_idp::mint_invite_token();
    let invite = solid_pod_rs_idp::Invite {
        token: token.clone(),
        max_uses: args.uses,
        expires_at,
    };
    store
        .insert(invite.clone())
        .await
        .map_err(|e| anyhow::anyhow!("invite store insert: {e}"))?;
    let base = args.base_url.trim_end_matches('/');
    let url = format!("{base}/invite?token={token}");
    Ok((invite, url))
}

// ---------------------------------------------------------------------------
// Binary-layer glue
// ---------------------------------------------------------------------------

/// Dispatch an [`OperatorCommand`] against real stores. The binary in
/// `main.rs` calls this, tests skip it and drive the `run_*`
/// functions directly.
pub async fn dispatch(cmd: OperatorCommand) -> anyhow::Result<()> {
    match cmd {
        OperatorCommand::Quota(QuotaCommand::Reconcile(args)) => {
            let outcomes = run_quota_reconcile(&args).await?;
            for out in &outcomes {
                println!(
                    "reconciled pod={} used_bytes={} limit_bytes={}",
                    out.pod, out.used_bytes, out.limit_bytes
                );
            }
            if outcomes.is_empty() {
                println!("no pods found under {}", args.root.display());
            }
            Ok(())
        }
        OperatorCommand::Account(AccountCommand::Delete(args)) => {
            let mut prompt = StdinPrompt;
            let dir = run_account_delete(&args, &mut prompt).await?;
            println!("deleted pod {} ({})", args.user_id, dir.display());
            Ok(())
        }
        OperatorCommand::Invite { root, cmd } => run_invite_command(&root, cmd).await,
        OperatorCommand::Install(args) => run_install(&args).await,
    }
}

/// The expiry column of the invite commands: RFC 3339 or `never`.
fn render_expiry(expires_at: Option<solid_pod_rs::timestamp::OffsetDateTime>) -> String {
    expires_at.map_or("never".to_string(), solid_pod_rs::timestamp::to_rfc3339)
}

/// One line of `invite list`: id, uses, creation date, expiry.
fn render_list_row(r: &InviteRow) -> String {
    let cap = r
        .max_uses
        .map_or("unlimited".to_string(), |n| n.to_string());
    format!(
        "{}  {}/{}  {}  {}",
        r.id,
        r.uses,
        cap,
        solid_pod_rs::timestamp::ymd(r.created),
        render_expiry(r.expires_at)
    )
}

/// Run an `invite` subcommand against the file store under `root`.
pub async fn run_invite_command(root: &std::path::Path, cmd: InviteCommand) -> anyhow::Result<()> {
    let store = FileInviteStore::new(root);
    match cmd {
        InviteCommand::List => {
            let rows = store
                .list()
                .await
                .map_err(|e| anyhow::anyhow!("invite store: {e}"))?;
            if rows.is_empty() {
                println!("No invite codes found.");
                return Ok(());
            }
            println!("ID  USES  CREATED  EXPIRES");
            for r in rows {
                println!("{}", render_list_row(&r));
            }
            Ok(())
        }
        InviteCommand::Revoke(args) => {
            let removed = store
                .revoke(&args.token)
                .await
                .map_err(|e| anyhow::anyhow!("invite store: {e}"))?;
            if removed {
                println!("Revoked invite code: {}", args.token);
                Ok(())
            } else {
                anyhow::bail!("Invite code not found: {}", args.token)
            }
        }
        InviteCommand::Create(args) => {
            let (invite, url) = run_invite_create(&args, &store).await?;
            println!("token: {}", invite.token);
            match invite.max_uses {
                Some(n) => println!("max_uses: {n}"),
                None => println!("max_uses: unlimited"),
            }
            println!("expires_at: {}", render_expiry(invite.expires_at));
            println!("url: {url}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod timestamp_pins {
    use super::*;

    /// Build an instant from Unix seconds and nanoseconds.
    fn at(secs: i64, nanos: u32) -> solid_pod_rs::timestamp::OffsetDateTime {
        solid_pod_rs::timestamp::from_unix(secs, nanos).expect("in range")
    }

    #[test]
    fn invite_list_row_literals() {
        let row = InviteRow {
            id: "abcdef012345".into(),
            max_uses: Some(5),
            uses: 2,
            created: at(1_700_000_000, 123_456_000),
            expires_at: Some(at(1_700_003_600, 120_000_000)),
        };
        assert_eq!(
            render_list_row(&row),
            "abcdef012345  2/5  2023-11-14  2023-11-14T23:13:20.120+00:00"
        );
        let open = InviteRow {
            max_uses: None,
            expires_at: None,
            ..row
        };
        assert_eq!(
            render_list_row(&open),
            "abcdef012345  2/unlimited  2023-11-14  never"
        );
    }

    #[test]
    fn invite_expiry_literals() {
        assert_eq!(render_expiry(None), "never");
        assert_eq!(
            render_expiry(Some(at(1_700_000_000, 0))),
            "2023-11-14T22:13:20+00:00"
        );
        assert_eq!(
            render_expiry(Some(at(1_700_000_000, 1))),
            "2023-11-14T22:13:20.000000001+00:00"
        );
    }
}
