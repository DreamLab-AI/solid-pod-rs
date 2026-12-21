//! Operator CLI subcommands — Sprint 11 rows 138, 163, 168.
//!
//! Three thin wrappers over library primitives:
//!
//! | Subcommand                           | JSS ref                | Primitive                          |
//! |--------------------------------------|------------------------|------------------------------------|
//! | `quota reconcile <pod>` / `--all`    | `bin/jss.js quota reconcile` | [`solid_pod_rs::quota::QuotaPolicy::reconcile`] |
//! | `account delete <pod>`               | JSS #292 (`d9e56d8`)   | [`run_account_delete`](crate::cli::run_account_delete) (removes every pod the account owns under `--root`) |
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

mod pod_owners;
pub use pod_owners::{record_pod_owner, recorded_pods, PodKind};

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
    /// Delete a pod account: every pod directory under `--root` the account
    /// owns (the named pod `<root>/<name>/`, and for a Nostr key the pod
    /// `/_admin/provision` made at `<root>/pods/<key>/`), with its WebID
    /// profile, ACLs and every resource in it. Irreversible.
    /// The name stays reserved afterwards (registration and admin
    /// provisioning refuse it) so a new owner cannot inherit the old grants;
    /// delete its file under `<root>/.server/deleted-pods/` to release it.
    Delete(AccountDeleteArgs),
}

/// Arguments for `account delete`.
#[derive(Debug, Args, Clone)]
pub struct AccountDeleteArgs {
    /// The account to delete: a pod name `POST /.pods` accepted
    /// (`<root>/<name>/`), or a Nostr public key in 64 lower-case hex digits,
    /// which also covers the pod `/_admin/provision` made for that key
    /// (`<root>/pods/<key>/`).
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

/// One pod `account delete` will remove, and whether its directory is still
/// there.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DeleteTarget {
    dir: std::path::PathBuf,
    present: bool,
}

/// Why a candidate directory is not a pod this server made.
enum NotAPod {
    /// Nothing is there.
    Absent,
    /// Something is there that `account delete` must never remove.
    Refused(String),
}

/// Whether `dir` is a real directory (a symlink is refused, never followed).
fn real_dir(dir: &std::path::Path) -> Result<(), NotAPod> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(NotAPod::Refused(
            format!("{} is not a pod directory", dir.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(NotAPod::Absent),
        Err(e) => Err(NotAPod::Refused(format!("{}: {e}", dir.display()))),
    }
}

fn is_regular_file(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

/// Recognise a pod made before the pod-owner record existed, from what its
/// creation route always wrote.
///
/// * Named (`POST /.pods`): a WebID profile at `profile/card.jsonld` or the
///   legacy `profile/card`, or the layout record (`.webid-layout`), which only
///   this server writes; a creation that crashed before the card has it.
/// * Admin-provisioned: the owner ACL `/_admin/provision` writes (the sibling
///   `pods/<key>.acl` or the inner `.acl`) granting `did:nostr:<key>`.
fn recognise_unrecorded(
    kind: PodKind,
    dir: &std::path::Path,
    account: &str,
) -> Result<(), NotAPod> {
    real_dir(dir)?;
    let recognised = match kind {
        PodKind::Named => {
            let profile = dir.join("profile");
            is_regular_file(&profile.join("card.jsonld"))
                || is_regular_file(&profile.join("card"))
                || is_regular_file(&dir.join(solid_pod_rs::webid::LAYOUT_RECORD_NAME))
        }
        PodKind::AdminProvisioned => {
            let owner = format!("acl:agent <did:nostr:{account}>");
            let sibling = dir.with_file_name(format!("{account}.acl"));
            [sibling, dir.join(".acl")].iter().any(|acl| {
                is_regular_file(acl)
                    && std::fs::read_to_string(acl).is_ok_and(|text| text.contains(&owner))
            })
        }
    };
    if recognised {
        Ok(())
    } else {
        Err(NotAPod::Refused(match kind {
            PodKind::Named => format!(
                "{} has no profile/card, profile/card.jsonld or layout record: not a pod created by this server",
                dir.display()
            ),
            PodKind::AdminProvisioned => format!(
                "{} has no owner ACL for did:nostr:{account}: not a pod created by this server",
                dir.display()
            ),
        }))
    }
}

/// Find every pod `account` owns under `root`: the one lookup `account delete`
/// uses, whichever route created the pod.
///
/// The pod-owner record (written by `POST /.pods`, `POST /api/accounts/new`
/// and `/_admin/provision` before anything else of the pod) is authoritative:
/// a recorded pod whose directory is missing is still returned, so that its
/// leftovers are cleared. A pod made before the record existed is recognised
/// by what its route always wrote (see `recognise_unrecorded`). Anything else at
/// a candidate location is never removed.
///
/// Returns the targets and, when there are none, the reason to report.
fn find_account_pods(
    root: &std::path::Path,
    account: &str,
) -> anyhow::Result<(Vec<DeleteTarget>, Option<String>)> {
    if !crate::valid_pod_name(account) {
        anyhow::bail!("invalid pod name {account:?}: not a pod name this server can create");
    }
    if !root.is_dir() {
        anyhow::bail!("storage root does not exist: {}", root.display());
    }
    let recorded = recorded_pods(root, account)?;
    let mut targets = Vec::new();
    let mut refusal = None;
    for kind in PodKind::ALL {
        let Some(dir) = kind.dir(root, account) else {
            continue;
        };
        // Refuse outright when a symbolic link sits anywhere between the root
        // and the pod (`<root>/pods` itself, say): `remove_dir_all` would
        // resolve it and delete outside the root. The pod's own place is
        // judged by `real_dir` below.
        pod_owners::within(root, dir.parent().unwrap_or(root))?;
        if recorded.contains(&kind) {
            match real_dir(&dir) {
                Ok(()) => targets.push(DeleteTarget { dir, present: true }),
                Err(NotAPod::Absent) => targets.push(DeleteTarget {
                    dir,
                    present: false,
                }),
                // A recorded pod location holding a symlink or a file is
                // refused outright: nothing is deleted.
                Err(NotAPod::Refused(why)) => anyhow::bail!(why),
            }
            continue;
        }
        match recognise_unrecorded(kind, &dir, account) {
            Ok(()) => targets.push(DeleteTarget { dir, present: true }),
            Err(NotAPod::Absent) => {}
            Err(NotAPod::Refused(why)) => {
                refusal.get_or_insert(why);
            }
        }
    }
    Ok((targets, refusal))
}

/// The files beside a pod directory that its creation route writes:
/// `<dir>.acl`, `<dir>.meta` and their `.meta.json` sidecars.
fn pod_siblings(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for sibling in ["acl", "meta"] {
        let file = std::path::PathBuf::from(format!("{}.{sibling}", dir.display()));
        out.push(std::path::PathBuf::from(format!(
            "{}.meta.json",
            file.display()
        )));
        out.push(file);
    }
    out
}

/// What `account delete` did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountDeleteOutcome {
    /// Pod directories this run removed.
    pub removed: Vec<std::path::PathBuf>,
    /// Pod directories the account owned that were already gone (removed by
    /// hand, or by an earlier delete that stopped part-way); their sidecars
    /// and record were cleared.
    pub already_gone: Vec<std::path::PathBuf>,
}

/// Run `account delete`: remove every pod account `args.user_id` owns from the
/// storage root.
///
/// The exact inverse of the creation routes, for each pod the account owns
/// (see `find_account_pods`): the pod directory (WebID profile, containers,
/// inner ACLs, quota sidecar, git repository and every resource in it) and the
/// siblings the server writes beside it (`<dir>.acl`, `<dir>.meta` and their
/// `.meta.json` sidecars). That is `<root>/<name>/` for a pod `POST /.pods`
/// made and, when the account is a Nostr key, `<root>/pods/<key>/` for the pod
/// `/_admin/provision` made. Nothing else is removed: the IdP account store,
/// invites and other pods are untouched, and so is `<root>/pods/` itself.
///
/// An unknown or non-pod name is an error, so the binary exits non-zero; so is
/// skipping the confirmation without `--yes`. A name whose tombstone exists
/// is a delete that stopped part-way, and a repeat finishes it (clearing
/// whatever sidecars and record are left) instead of failing.
///
/// The name is **not** freed: a tombstone under `<root>/.server/deleted-pods/`
/// makes registration and admin provisioning refuse it, because a new pod of
/// the same name would have the same WebID (or `did:nostr` owner) and so
/// inherit every ACL grant the old pod ever made (in other pods too). Remove
/// the tombstone file to release the name on purpose. The pod-owner record is
/// removed last, so a crash part-way leaves a record a repeat completes.
///
/// Nothing is read, written or removed through a symbolic link below the
/// storage root: when any component between `--root` and a pod, its
/// sidecars, its record or its tombstone is a link (`<root>/pods`,
/// `<root>/.server`, …), the command fails and deletes nothing. A layout that
/// links these elsewhere must point `--root` at the real tree, or use a bind
/// mount.
///
/// Stop the server first: deleting a pod it is serving races with its open
/// handles.
pub async fn run_account_delete<P>(
    args: &AccountDeleteArgs,
    prompt: &mut P,
) -> anyhow::Result<AccountDeleteOutcome>
where
    P: Prompt,
{
    let account = args.user_id.as_str();
    let (targets, refusal) = find_account_pods(&args.root, account)?;
    let resuming = pod_name_is_tombstoned(&args.root, account);
    if targets.is_empty() && !resuming {
        anyhow::bail!(refusal
            .unwrap_or_else(|| format!("no such pod {account:?} under {}", args.root.display())));
    }
    if !args.yes {
        let banner = format!(
            "About to delete every pod of account {account} and everything in them, including the WebID profile.\n\
             Type the account name to confirm: "
        );
        let answer = prompt
            .ask(&banner)?
            .ok_or_else(|| anyhow::anyhow!("account delete aborted: stdin closed without --yes"))?;
        if answer.trim() != account {
            anyhow::bail!(
                "account delete aborted: confirmation {answer:?} did not match {account:?}"
            );
        }
    }
    // Reserve the name first, so a crash part-way never frees it.
    let tombstone = tombstone_path(&args.root, account);
    pod_owners::within(&args.root, &tombstone)?;
    if let Some(parent) = tombstone.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| anyhow::anyhow!("create {}: {e}", parent.display()))?;
    }
    tokio::fs::write(&tombstone, b"deleted\n")
        .await
        .map_err(|e| anyhow::anyhow!("write {}: {e}", tombstone.display()))?;

    // A finished earlier delete left no record and no directory; its
    // sidecars may remain if it stopped part-way.
    let leftovers: Vec<std::path::PathBuf> = if targets.is_empty() {
        PodKind::ALL
            .into_iter()
            .filter_map(|kind| kind.dir(&args.root, account))
            .collect()
    } else {
        Vec::new()
    };

    let mut outcome = AccountDeleteOutcome::default();
    for target in &targets {
        if target.present {
            // Checked again just before the removal (the confirmation prompt
            // may have waited).
            pod_owners::within(&args.root, target.dir.parent().unwrap_or(&args.root))?;
            if let Err(NotAPod::Refused(why)) = real_dir(&target.dir) {
                anyhow::bail!(why);
            }
            match tokio::fs::remove_dir_all(&target.dir).await {
                Ok(()) => outcome.removed.push(target.dir.clone()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    outcome.already_gone.push(target.dir.clone());
                }
                Err(e) => anyhow::bail!("remove {}: {e}", target.dir.display()),
            }
        } else {
            outcome.already_gone.push(target.dir.clone());
        }
    }
    for dir in targets.iter().map(|t| &t.dir).chain(leftovers.iter()) {
        for path in pod_siblings(dir) {
            pod_owners::within(&args.root, &path)?;
            if is_regular_file(&path) {
                tokio::fs::remove_file(&path)
                    .await
                    .map_err(|e| anyhow::anyhow!("remove {}: {e}", path.display()))?;
            }
        }
    }
    pod_owners::remove_record(&args.root, account).await?;
    Ok(outcome)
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
            let chrono_dur = chrono::Duration::from_std(dur)
                .map_err(|e| anyhow::anyhow!("--expires-in {spec:?} out of range: {e}"))?;
            Some(chrono::Utc::now() + chrono_dur)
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
            let outcome = run_account_delete(&args, &mut prompt).await?;
            for dir in &outcome.removed {
                println!("deleted pod {} ({})", args.user_id, dir.display());
            }
            for dir in &outcome.already_gone {
                println!(
                    "pod {} was already gone ({}); its sidecars and record are cleared",
                    args.user_id,
                    dir.display()
                );
            }
            if outcome.removed.is_empty() && outcome.already_gone.is_empty() {
                println!(
                    "account {} was already deleted; leftover sidecars are cleared",
                    args.user_id
                );
            }
            Ok(())
        }
        OperatorCommand::Invite { root, cmd } => run_invite_command(&root, cmd).await,
        OperatorCommand::Install(args) => run_install(&args).await,
    }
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
                let cap = r
                    .max_uses
                    .map_or("unlimited".to_string(), |n| n.to_string());
                let exp = r.expires_at.map_or("never".to_string(), |t| t.to_rfc3339());
                println!(
                    "{}  {}/{}  {}  {}",
                    r.id,
                    r.uses,
                    cap,
                    r.created.format("%Y-%m-%d"),
                    exp
                );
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
            match invite.expires_at {
                Some(t) => println!("expires_at: {}", t.to_rfc3339()),
                None => println!("expires_at: never"),
            }
            println!("url: {url}");
            Ok(())
        }
    }
}
