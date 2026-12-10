//! Pod provisioning — seeded containers, WebID + account scaffolding,
//! admin override, quota enforcement.
//!
//! The provisioning surface is intentionally declarative: callers
//! describe what the pod should look like (containers, ACLs, a WebID
//! profile document) and the module wires them into a `Storage`
//! backend. Admin-mode callers bypass ownership checks.
//!
//! Parity note (rows 14/164/166, JSS #301 + #297): provisioning also
//! drops `settings/prefs.jsonld`, `settings/publicTypeIndex.jsonld` (typed
//! `solid:TypeIndex + solid:ListedDocument`),
//! `settings/privateTypeIndex.jsonld` (typed
//! `solid:TypeIndex + solid:UnlistedDocument`), a JSON-LD public-read ACL
//! carve-out `settings/publicTypeIndex.jsonld.acl` so Solid clients
//! can discover a freshly bootstrapped pod's public profile without
//! fighting the default-private `/settings/.acl`, and a public-read ACL on
//! the `profile/` container so the card can be read for WebID verification.
//!
//! The profile card follows the pod's recorded WebID layout
//! ([`crate::webid::Layout`]): a new pod gets plain JSON-LD at
//! `profile/card.jsonld`; a pod that already has a card keeps its
//! `profile/card` and `…/profile/card#me` WebID.
//!
//! ## Git auto-init (alpha.12, rows 199-200, JSS #466/#469/#471)
//!
//! `GitInitHook` is a wasm32-safe async trait. Callers that want
//! `git init -b main` to run after the pod files are written pass an
//! implementor (e.g. `solid_pod_rs_git::init::GitAutoInit`) to
//! `provision_pod_ext`. The trait itself lives in this crate so the
//! type is stable; the subprocess implementation lives in
//! `solid-pod-rs-git`, which requires `tokio::process` and is never
//! compiled for `wasm32-unknown-unknown`.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::error::PodError;
use crate::ldp::is_container;
use crate::storage::Storage;
use crate::wac::{acl_advertised_key, AclDocument, AclLayout};
use crate::webid::{
    generate_webid_html, generate_webid_jsonld_string, pod_root_url, profile_layout, record_layout,
    webid_url_for, Layout, JSONLD_CARD_PATH, LEGACY_CARD_PATH,
};

/// Seed plan applied to a fresh pod.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProvisionPlan {
    /// Pubkey (hex) that owns the pod.
    pub pubkey: String,
    /// Optional display name for the WebID profile.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Public pod base URL (used to render the WebID).
    pub pod_base: String,
    /// Containers to create (paths must end with `/`).
    #[serde(default)]
    pub containers: Vec<String>,
    /// ACL document to drop at the pod root.
    #[serde(default)]
    pub root_acl: Option<AclDocument>,
    /// Bytes quota. `None` means unlimited (but a real consumer crate
    /// is strongly encouraged to set one).
    #[serde(default)]
    pub quota_bytes: Option<u64>,
    /// **JSS v0.0.190 Phase 1 port (issue #437).**
    ///
    /// When `true`, the multi-user provisioning path generates a BIP-340
    /// Schnorr secp256k1 keypair, NIP-19 bech32 encodes it, writes
    /// `/private/privkey.jsonld` (owner-only WAC), and seeds the WebID
    /// `nostr:pubkey` triple. Mirrors the JSS
    /// `POST /.pods {provisionKeys: true}` body field.
    ///
    /// The provisioning logic is implemented and tested in
    /// `solid_pod_rs_idp::key_provisioning::provision_pod_keys` (no
    /// `todo!()`). This flag is not yet consumed by a `solid-pod-rs-server`
    /// HTTP route — the `POST /.pods {provisionKeys:true}` wiring is a
    /// tracked follow-up — so callers must invoke `provision_pod_keys`
    /// directly for now. Parity row 196.
    #[cfg(feature = "provision-keys")]
    #[serde(default)]
    pub provision_keys: bool,
}

impl ProvisionPlan {
    /// Create a pod-provisioning plan with JSS-compatible defaults.
    ///
    /// This constructor initializes cfg-gated fields inside the crate
    /// that owns them, so downstream crates do not need to mirror this
    /// crate's feature flags when building a plan.
    pub fn new(pubkey: impl Into<String>, pod_base: impl Into<String>) -> Self {
        Self {
            pubkey: pubkey.into(),
            display_name: None,
            pod_base: pod_base.into(),
            containers: Vec::new(),
            root_acl: None,
            quota_bytes: None,
            #[cfg(feature = "provision-keys")]
            provision_keys: false,
        }
    }
}

/// Result of provisioning a pod.
#[derive(Debug, Clone)]
pub struct ProvisionOutcome {
    /// The pod's WebID, for the effective [`Layout`].
    pub webid: String,
    /// The layout in force: recorded for a new pod, [`Layout::Legacy`] for a
    /// pod that already had a card and no record.
    pub layout: Layout,
    pub pod_root: String,
    pub containers_created: Vec<String>,
    pub quota_bytes: Option<u64>,
    /// Storage path of the public type-index resource
    /// (`/settings/publicTypeIndex.jsonld`).
    pub public_type_index: String,
    /// Storage path of the private type-index resource
    /// (`/settings/privateTypeIndex.jsonld`).
    pub private_type_index: String,
    /// Storage path of the ACL carve-out that grants public read on
    /// the public type index (`/settings/publicTypeIndex.jsonld.acl`).
    pub public_type_index_acl: String,
    /// Storage path of the public-read ACL on the `profile/` container. It is
    /// written only for a [`Layout::JsonLd`] pod; for a pre-existing Legacy
    /// pod this is the key it would have had and nothing was written there.
    pub profile_acl: String,
}

// ---------------------------------------------------------------------------
// Type-index bootstrap helpers
// ---------------------------------------------------------------------------

/// Storage path of the public type-index document.
pub const PUBLIC_TYPE_INDEX_PATH: &str = "/settings/publicTypeIndex.jsonld";

/// Storage path of the private type-index document.
pub const PRIVATE_TYPE_INDEX_PATH: &str = "/settings/privateTypeIndex.jsonld";

/// Storage path of the sibling ACL for the public type-index document.
pub const PUBLIC_TYPE_INDEX_ACL_PATH: &str = "/settings/publicTypeIndex.jsonld.acl";

/// Render the JSON-LD body for a type-index document.
///
/// JSS writes the body literally (commit 54e4433, #301) with:
/// - `@context` binding the `solid` namespace,
/// - `@id` as the empty string (relative self-reference),
/// - `@type` listing `solid:TypeIndex` plus either
///   `solid:ListedDocument` (public) or `solid:UnlistedDocument`
///   (private).
fn render_type_index_body(visibility_marker: &str) -> String {
    let body = serde_json::json!({
        "@context": { "solid": "http://www.w3.org/ns/solid/terms#" },
        "@id": "",
        "@type": ["solid:TypeIndex", visibility_marker],
    });
    // Pretty-printed for human-readability on disk; clients parse either way.
    serde_json::to_string_pretty(&body).expect("static type-index JSON always serialises")
}

/// Storage path of the preferences document (JSS `generatePreferences`).
pub const PREFS_PATH: &str = "/settings/prefs.jsonld";

/// Render the JSON-LD preferences document (JSS `generatePreferences`,
/// `src/webid/profile.js:185-200`): it links the two type indexes, so a client
/// that follows `preferencesFile` from the profile finds them.
fn render_prefs_body(pod_root: &str) -> String {
    let body = serde_json::json!({
        "@context": {
            "solid": "http://www.w3.org/ns/solid/terms#",
            "pim": "http://www.w3.org/ns/pim/space#",
            "publicTypeIndex": { "@id": "solid:publicTypeIndex", "@type": "@id" },
            "privateTypeIndex": { "@id": "solid:privateTypeIndex", "@type": "@id" }
        },
        "@id": format!("{pod_root}settings/prefs.jsonld"),
        "publicTypeIndex": format!("{pod_root}settings/publicTypeIndex.jsonld"),
        "privateTypeIndex": format!("{pod_root}settings/privateTypeIndex.jsonld"),
    });
    serde_json::to_string_pretty(&body).expect("static prefs JSON always serialises")
}

/// Render a JSON-LD ACL in JSS's shape (`generateOwnerAcl` /
/// `generatePublicFolderAcl`, `src/wac/parser.js`): an owner authorisation
/// with Read, Write and Control, plus a `foaf:Agent` Read authorisation.
/// `target` is relative to the ACL document's own path. With `default` the
/// grants are also `acl:default` (they cover a container's contents).
fn render_public_read_acl(owner_webid: &str, target: &str, default: bool) -> String {
    let mut owner = serde_json::json!({
        "@id": "#owner",
        "@type": "acl:Authorization",
        "acl:agent": { "@id": owner_webid },
        "acl:accessTo": { "@id": target },
        "acl:mode": [
            { "@id": "acl:Read" },
            { "@id": "acl:Write" },
            { "@id": "acl:Control" }
        ]
    });
    let mut public = serde_json::json!({
        "@id": "#public",
        "@type": "acl:Authorization",
        "acl:agentClass": { "@id": "foaf:Agent" },
        "acl:accessTo": { "@id": target },
        "acl:mode": [ { "@id": "acl:Read" } ]
    });
    if default {
        for node in [&mut owner, &mut public] {
            node["acl:default"] = serde_json::json!({ "@id": target });
        }
    }
    let doc = serde_json::json!({
        "@context": {
            "acl": "http://www.w3.org/ns/auth/acl#",
            "foaf": "http://xmlns.com/foaf/0.1/"
        },
        "@graph": [owner, public]
    });
    serde_json::to_string_pretty(&doc).expect("static ACL JSON always serialises")
}

/// One document of a pod's settings bootstrap, as [`settings_seed`] returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedDocument {
    /// Storage path, relative to the pod root (`/settings/prefs.jsonld`).
    pub path: &'static str,
    /// Document body.
    pub body: String,
    /// Content type to store it with.
    pub content_type: &'static str,
}

/// The documents every JSON-LD pod's profile card links to, in write order:
/// `settings/prefs.jsonld`, both type indexes, and the JSON-LD ACL that makes
/// the public type index publicly readable.
///
/// `pod_root` is the pod's absolute root URL with a trailing `/`;
/// `owner_webid` is the WebID the ACL grants. Exposed so a server that
/// provisions pods under its own URL layout (the `solid-pod-rs-server`
/// `POST /.pods` route) writes exactly what [`provision_pod`] writes.
///
/// # Examples
///
/// ```
/// use solid_pod_rs::provision::settings_seed;
///
/// let docs = settings_seed(
///     "https://pods.example.org/alice/",
///     "https://pods.example.org/alice/profile/card.jsonld#me",
/// );
/// let paths: Vec<_> = docs.iter().map(|d| d.path).collect();
/// assert_eq!(paths, [
///     "/settings/prefs.jsonld",
///     "/settings/publicTypeIndex.jsonld",
///     "/settings/privateTypeIndex.jsonld",
///     "/settings/publicTypeIndex.jsonld.acl",
/// ]);
/// ```
pub fn settings_seed(pod_root: &str, owner_webid: &str) -> Vec<SeedDocument> {
    let ld = "application/ld+json";
    vec![
        SeedDocument {
            path: PREFS_PATH,
            body: render_prefs_body(pod_root),
            content_type: ld,
        },
        SeedDocument {
            path: PUBLIC_TYPE_INDEX_PATH,
            body: render_type_index_body("solid:ListedDocument"),
            content_type: ld,
        },
        SeedDocument {
            path: PRIVATE_TYPE_INDEX_PATH,
            body: render_type_index_body("solid:UnlistedDocument"),
            content_type: ld,
        },
        // `accessTo` is relative to the ACL's own path, as JSS writes it.
        SeedDocument {
            path: PUBLIC_TYPE_INDEX_ACL_PATH,
            body: render_public_read_acl(owner_webid, "./publicTypeIndex.jsonld", false),
            content_type: ld,
        },
    ]
}

/// Write `path` only when nothing is there: provisioning is safe to repeat and
/// never replaces a document the owner (or a Solid app) has since edited.
async fn put_if_absent<S: Storage + ?Sized>(
    storage: &S,
    path: &str,
    body: String,
    content_type: &str,
) -> Result<(), PodError> {
    if storage.exists(path).await? {
        return Ok(());
    }
    storage
        .put(path, Bytes::from(body.into_bytes()), content_type)
        .await?;
    Ok(())
}

/// Seed a pod on the provided storage, with the default
/// ([`AclLayout::Sidecar`]) container-ACL layout.
///
/// See [`provision_pod_with_acl_layout`] for what is written.
pub async fn provision_pod<S: Storage + ?Sized>(
    storage: &S,
    plan: &ProvisionPlan,
) -> Result<ProvisionOutcome, PodError> {
    provision_pod_with_acl_layout(storage, plan, AclLayout::default()).await
}

/// Seed a pod on the provided storage.
///
/// * Decides the pod's WebID [`Layout`] **once** and records it in the
///   server-owned layout record ([`crate::webid::LAYOUT_RECORD_PATH`]) before anything else
///   is written. An existing record is honoured and never rewritten. With no
///   record, a store that already holds `/profile/card` or
///   `/profile/card.jsonld` is a pre-existing pod and stays
///   [`Layout::Legacy`] (WebID `…/profile/card#me`); an empty one is new and
///   gets [`Layout::JsonLd`].
/// * Creates every container in `plan.containers` (idempotent — the
///   function treats `AlreadyExists` as success), plus `/`, `/profile/` and
///   `/settings/`.
/// * Writes `settings/prefs.jsonld`, both type indexes, a JSON-LD ACL that
///   makes the public type index publicly readable, and a public-read ACL on
///   the `profile/` container (so the card can be read for WebID
///   verification). The container ACL is stored at the key `acl_layout`
///   advertises (`/profile.acl`, or `/profile/.acl` for
///   [`AclLayout::Inner`]) and is written **only for a [`Layout::JsonLd`]
///   pod**: a pre-existing Legacy pod's access rules are left alone.
/// * Writes the profile card last: `profile/card.jsonld` (JSON-LD) for a
///   [`Layout::JsonLd`] pod, `profile/card` (HTML) for a [`Layout::Legacy`]
///   one.
/// * Writes a root ACL document if `plan.root_acl` is supplied.
///
/// Every file except the root ACL is written only if absent, so repeating the
/// call repairs a half-provisioned pod without touching anything the owner
/// has edited.
pub async fn provision_pod_with_acl_layout<S: Storage + ?Sized>(
    storage: &S,
    plan: &ProvisionPlan,
    acl_layout: AclLayout,
) -> Result<ProvisionOutcome, PodError> {
    let pod_root = pod_root_url(&plan.pod_base, &plan.pubkey);

    // Decide and record the layout first: a crash after this point leaves a
    // JsonLd pod without a card (repaired by repeating), never a Legacy WebID
    // pointing at nothing.
    let layout = match profile_layout(storage, "").await? {
        Layout::JsonLd => Layout::JsonLd,
        Layout::Legacy => {
            let pre_existing =
                storage.exists(LEGACY_CARD_PATH).await? || storage.exists(JSONLD_CARD_PATH).await?;
            if pre_existing {
                Layout::Legacy
            } else {
                record_layout(storage, "", Layout::JsonLd).await?
            }
        }
    };
    let webid = webid_url_for(&plan.pod_base, &plan.pubkey, layout);

    // Ensure the pod root + default containers exist.
    let mut all_containers: Vec<String> = plan.containers.to_vec();
    all_containers.push("/".into());
    all_containers.push("/profile/".into());
    all_containers.push("/settings/".into());
    // Deduplicate.
    all_containers.sort();
    all_containers.dedup();

    let mut created = Vec::new();
    for c in &all_containers {
        if !is_container(c) {
            return Err(PodError::InvalidPath(format!("not a container: {c}")));
        }
        // Create the `.meta` sidecar — this is the idiomatic way to
        // materialise a bare container without a body.
        let meta_key = format!("{}.meta", c.trim_end_matches('/'));
        match storage
            .put(&meta_key, Bytes::from_static(b"{}"), "application/ld+json")
            .await
        {
            Ok(_) => created.push(c.clone()),
            Err(PodError::AlreadyExists(_)) => {}
            Err(e) => return Err(e),
        }
    }

    // Write root ACL if supplied.
    if let Some(acl) = &plan.root_acl {
        let body = serde_json::to_vec(acl)?;
        storage
            .put("/.acl", Bytes::from(body), "application/ld+json")
            .await?;
    }

    // -------------------------------------------------------------------
    // Settings bootstrap (rows 14/164/166 — JSS #301 + #297): preferences,
    // the two type indexes and the public type index's ACL. The profile
    // links to all of them, so they are written before the card (JSS order).
    // The private index inherits the owner-only default of `/settings/`, so
    // it deliberately has no sibling ACL.
    // -------------------------------------------------------------------
    for doc in settings_seed(&pod_root, &webid) {
        put_if_absent(storage, doc.path, doc.body, doc.content_type).await?;
    }

    // The `profile/` container must be publicly readable so a verifier can
    // fetch the card (JSS `container.js:294`). Only for a pod this call is
    // creating: a pre-existing (Legacy) pod is left alone, because a public
    // `acl:default` here would widen read access that its own ACL tree (or a
    // stricter ancestor) deliberately restricts.
    let profile_acl_key = acl_advertised_key("/profile/", acl_layout);
    if layout == Layout::JsonLd {
        let profile_target = if profile_acl_key == "/profile/.acl" {
            "./"
        } else {
            "./profile/"
        };
        put_if_absent(
            storage,
            &profile_acl_key,
            render_public_read_acl(&webid, profile_target, true),
            "application/ld+json",
        )
        .await?;
    }

    // The card goes last.
    let card = match layout {
        Layout::JsonLd => generate_webid_jsonld_string(
            &plan.pubkey,
            plan.display_name.as_deref(),
            &plan.pod_base,
            None,
        ),
        Layout::Legacy => {
            generate_webid_html(&plan.pubkey, plan.display_name.as_deref(), &plan.pod_base)
        }
    };
    put_if_absent(
        storage,
        layout.card_path(),
        card,
        layout.card_content_type(),
    )
    .await?;

    Ok(ProvisionOutcome {
        webid,
        layout,
        pod_root,
        containers_created: created,
        quota_bytes: plan.quota_bytes,
        public_type_index: PUBLIC_TYPE_INDEX_PATH.to_string(),
        private_type_index: PRIVATE_TYPE_INDEX_PATH.to_string(),
        public_type_index_acl: PUBLIC_TYPE_INDEX_ACL_PATH.to_string(),
        profile_acl: profile_acl_key,
    })
}

// ---------------------------------------------------------------------------
// Git auto-init hook (alpha.12, rows 199-200, JSS #466/#469/#471)
// ---------------------------------------------------------------------------

/// Async hook called once after pod files are written to initialise the pod
/// directory as a git repository.
///
/// The trait is **wasm32-safe** — it carries no subprocess dependency.
/// The concrete implementation (`solid_pod_rs_git::init::GitAutoInit`)
/// spawns `git init -b main` via `tokio::process::Command` and lives in
/// a separate crate that is never compiled for `wasm32-unknown-unknown`.
///
/// Pass an implementor to `provision_pod_ext` to opt in.
/// Feature-gated: only present when the `git-auto-init` Cargo feature
/// is enabled on `solid-pod-rs`.
#[cfg(feature = "git-auto-init")]
#[async_trait::async_trait]
pub trait GitInitHook: Send + Sync {
    /// Called with the absolute filesystem path of the freshly provisioned
    /// pod directory. Errors are **logged and swallowed** — a git-init
    /// failure must not roll back or prevent pod creation.
    async fn try_init_repo(&self, fs_pod_root: &std::path::Path) -> Result<(), PodError>;
}

/// Like [`provision_pod`], but accepts an optional git-init hook that runs
/// after all pod files are written.
///
/// `git_hook` is `Option<(&H, &Path)>` where the `Path` is the absolute
/// filesystem root of the pod directory (e.g.
/// `/var/lib/pods/<pubkey>/`). Required because `provision_pod` writes
/// through an abstract `Storage` and does not itself know the on-disk
/// path. Callers using `fs-backend` construct this path from the same
/// root they passed to `FsBackend::new`.
///
/// When `git_hook` is `None` this is identical to `provision_pod`.
#[cfg(feature = "git-auto-init")]
pub async fn provision_pod_ext<S, H>(
    storage: &S,
    plan: &ProvisionPlan,
    git_hook: Option<(&H, &std::path::Path)>,
) -> Result<ProvisionOutcome, PodError>
where
    S: Storage + ?Sized,
    H: GitInitHook,
{
    let outcome = provision_pod(storage, plan).await?;

    if let Some((hook, fs_pod_root)) = git_hook {
        if let Err(e) = hook.try_init_repo(fs_pod_root).await {
            tracing::warn!(
                target: "solid_pod_rs::provision",
                pubkey = %plan.pubkey,
                path = %fs_pod_root.display(),
                error = %e,
                "git auto-init failed (pod created, git skipped)",
            );
        }
    }

    Ok(outcome)
}

// ---------------------------------------------------------------------------
// Quota enforcement
// ---------------------------------------------------------------------------

/// Tracks per-pod byte usage against a configurable quota.
#[derive(Debug, Clone)]
pub struct QuotaTracker {
    quota_bytes: Option<u64>,
    used_bytes: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl QuotaTracker {
    pub fn new(quota_bytes: Option<u64>) -> Self {
        Self {
            quota_bytes,
            used_bytes: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub fn with_initial_used(quota_bytes: Option<u64>, used: u64) -> Self {
        Self {
            quota_bytes,
            used_bytes: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(used)),
        }
    }

    /// Bytes currently accounted for.
    pub fn used(&self) -> u64 {
        self.used_bytes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Configured quota, if any.
    pub fn quota(&self) -> Option<u64> {
        self.quota_bytes
    }

    /// Reserve `size` bytes. Returns `Err(PodError::PreconditionFailed)`
    /// when the operation would exceed the quota, without mutating the
    /// tracker.
    pub fn reserve(&self, size: u64) -> Result<(), PodError> {
        if let Some(q) = self.quota_bytes {
            let cur = self.used();
            if cur.saturating_add(size) > q {
                return Err(PodError::PreconditionFailed(format!(
                    "quota exceeded: {cur}+{size} > {q}"
                )));
            }
        }
        self.used_bytes
            .fetch_add(size, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// Release `size` bytes previously reserved (e.g. on DELETE).
    pub fn release(&self, size: u64) {
        self.used_bytes
            .fetch_sub(size, std::sync::atomic::Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// Admin override
// ---------------------------------------------------------------------------

/// A verified admin-override marker. The consumer crate constructs this
/// only after validating a shared-secret header against configuration;
/// the marker carries no data beyond its own existence.
#[derive(Debug, Clone, Copy)]
pub struct AdminOverride;

/// Match an admin-secret header value against the configured secret.
/// Both sides are compared with constant-time equality to avoid
/// timing leaks. Returns `Some(AdminOverride)` on match.
pub fn check_admin_override(
    header: Option<&str>,
    configured: Option<&str>,
) -> Option<AdminOverride> {
    let header = header?;
    let configured = configured?;
    if header.len() != configured.len() {
        return None;
    }
    let mut acc = 0u8;
    for (a, b) in header.bytes().zip(configured.bytes()) {
        acc |= a ^ b;
    }
    if acc == 0 {
        Some(AdminOverride)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_tracker_respects_limit() {
        let q = QuotaTracker::new(Some(100));
        q.reserve(40).unwrap();
        q.reserve(40).unwrap();
        let err = q.reserve(40).unwrap_err();
        assert!(matches!(err, PodError::PreconditionFailed(_)));
        assert_eq!(q.used(), 80);
    }

    #[test]
    fn quota_tracker_release_frees_space() {
        let q = QuotaTracker::new(Some(100));
        q.reserve(60).unwrap();
        q.release(30);
        q.reserve(60).unwrap();
        assert_eq!(q.used(), 90);
    }

    #[test]
    fn quota_tracker_none_means_unlimited() {
        let q = QuotaTracker::new(None);
        q.reserve(u64::MAX / 2).unwrap();
        q.reserve(u64::MAX / 2).unwrap();
    }

    #[test]
    fn admin_override_matches_only_exact() {
        let ok = check_admin_override(Some("topsecret"), Some("topsecret"));
        assert!(ok.is_some());
        assert!(check_admin_override(Some("topsecret "), Some("topsecret")).is_none());
        assert!(check_admin_override(None, Some("topsecret")).is_none());
        assert!(check_admin_override(Some("a"), None).is_none());
    }

    // -------------------------------------------------------------------
    // Type-index bootstrap tests (rows 14/164/166).
    // -------------------------------------------------------------------
    #[cfg(feature = "memory-backend")]
    mod type_index_bootstrap {
        use super::*;
        use crate::storage::memory::MemoryBackend;
        use crate::wac::{evaluate_access, AccessMode};
        use serde_json::Value;

        async fn provision_default_pod() -> (MemoryBackend, ProvisionOutcome) {
            let pod = MemoryBackend::new();
            let plan = ProvisionPlan {
                pubkey: "0123".into(),
                display_name: Some("Alice".into()),
                pod_base: "https://pod.example".into(),
                containers: vec!["/media/".into()],
                root_acl: None,
                quota_bytes: Some(10_000),
                #[cfg(feature = "provision-keys")]
                provision_keys: false,
            };
            let outcome = provision_pod(&pod, &plan).await.unwrap();
            (pod, outcome)
        }

        #[tokio::test]
        async fn provision_writes_public_type_index_with_listed_document() {
            let (pod, outcome) = provision_default_pod().await;
            assert_eq!(
                outcome.public_type_index, PUBLIC_TYPE_INDEX_PATH,
                "outcome must surface the public type-index path",
            );

            let (body, meta) = pod.get(PUBLIC_TYPE_INDEX_PATH).await.unwrap();
            assert_eq!(meta.content_type, "application/ld+json");

            let parsed: Value = serde_json::from_slice(&body).expect("valid JSON-LD");
            assert_eq!(parsed["@id"], Value::String(String::new()));
            assert_eq!(
                parsed["@context"]["solid"],
                "http://www.w3.org/ns/solid/terms#"
            );
            let types = parsed["@type"].as_array().expect("@type is array");
            let type_strs: Vec<&str> = types.iter().filter_map(Value::as_str).collect();
            assert!(type_strs.contains(&"solid:TypeIndex"), "{type_strs:?}");
            assert!(
                type_strs.contains(&"solid:ListedDocument"),
                "public type index missing solid:ListedDocument visibility marker: {type_strs:?}",
            );
            assert!(
                !type_strs.contains(&"solid:UnlistedDocument"),
                "public type index must not carry solid:UnlistedDocument",
            );
        }

        #[tokio::test]
        async fn provision_writes_private_type_index_with_unlisted_document() {
            let (pod, outcome) = provision_default_pod().await;
            assert_eq!(outcome.private_type_index, PRIVATE_TYPE_INDEX_PATH);

            let (body, meta) = pod.get(PRIVATE_TYPE_INDEX_PATH).await.unwrap();
            assert_eq!(meta.content_type, "application/ld+json");

            let parsed: Value = serde_json::from_slice(&body).expect("valid JSON-LD");
            assert_eq!(parsed["@id"], Value::String(String::new()));
            let types = parsed["@type"].as_array().expect("@type is array");
            let type_strs: Vec<&str> = types.iter().filter_map(Value::as_str).collect();
            assert!(type_strs.contains(&"solid:TypeIndex"));
            assert!(
                type_strs.contains(&"solid:UnlistedDocument"),
                "private type index missing solid:UnlistedDocument marker: {type_strs:?}",
            );
            assert!(
                !type_strs.contains(&"solid:ListedDocument"),
                "private type index must not carry solid:ListedDocument",
            );
        }

        const OWNER_WEBID: &str = "https://pod.example/pods/0123/profile/card.jsonld#me";

        async fn policy(
            pod: &MemoryBackend,
            path: &str,
            layout: AclLayout,
        ) -> crate::wac::AclDocument {
            match crate::wac::resolve_policy_with_layout(pod, path, None, layout).await {
                crate::wac::PolicyOutcome::Found(doc) => doc,
                other => panic!("no readable policy for {path}: {other:?}"),
            }
        }

        #[tokio::test]
        async fn provision_writes_jsonld_public_read_acl_on_public_type_index() {
            let (pod, outcome) = provision_default_pod().await;
            assert_eq!(outcome.public_type_index_acl, PUBLIC_TYPE_INDEX_ACL_PATH);

            let (body, meta) = pod.get(PUBLIC_TYPE_INDEX_ACL_PATH).await.unwrap();
            assert_eq!(meta.content_type, "application/ld+json");
            let parsed: Value = serde_json::from_slice(&body).expect("JSON-LD ACL");
            assert_eq!(parsed["@context"]["acl"], "http://www.w3.org/ns/auth/acl#");
            let graph = parsed["@graph"].as_array().expect("@graph");
            assert_eq!(graph.len(), 2);
            assert_eq!(graph[0]["acl:agent"]["@id"], OWNER_WEBID);
            assert_eq!(graph[1]["acl:agentClass"]["@id"], "foaf:Agent");
            assert_eq!(graph[0]["acl:accessTo"]["@id"], "./publicTypeIndex.jsonld");
        }

        #[tokio::test]
        async fn type_index_acl_grants_public_read_and_owner_write_through_the_resolver() {
            let (pod, _) = provision_default_pod().await;
            let doc = policy(&pod, PUBLIC_TYPE_INDEX_PATH, AclLayout::Sidecar).await;
            let path = PUBLIC_TYPE_INDEX_PATH;
            assert!(evaluate_access(
                Some(&doc),
                None,
                path,
                AccessMode::Read,
                None
            ));
            assert!(!evaluate_access(
                Some(&doc),
                None,
                path,
                AccessMode::Write,
                None
            ));
            assert!(evaluate_access(
                Some(&doc),
                Some(OWNER_WEBID),
                path,
                AccessMode::Write,
                None
            ));
            assert!(evaluate_access(
                Some(&doc),
                Some(OWNER_WEBID),
                path,
                AccessMode::Control,
                None
            ));
            // The grant is for this one resource, not its siblings.
            assert!(!evaluate_access(
                Some(&doc),
                None,
                "/settings/privateTypeIndex.jsonld",
                AccessMode::Read,
                None
            ));
        }

        #[tokio::test]
        async fn profile_container_acl_makes_the_card_publicly_readable() {
            for (layout, key) in [
                (AclLayout::Sidecar, "/profile.acl"),
                (AclLayout::Inner, "/profile/.acl"),
            ] {
                let pod = MemoryBackend::new();
                let plan = ProvisionPlan::new("0123", "https://pod.example");
                let outcome = provision_pod_with_acl_layout(&pod, &plan, layout)
                    .await
                    .unwrap();
                assert_eq!(outcome.profile_acl, key);
                let doc = policy(&pod, "/profile/card.jsonld", layout).await;
                let card = "/profile/card.jsonld";
                assert!(
                    evaluate_access(Some(&doc), None, card, AccessMode::Read, None),
                    "{layout:?}"
                );
                assert!(
                    !evaluate_access(Some(&doc), None, card, AccessMode::Write, None),
                    "{layout:?}"
                );
                assert!(evaluate_access(
                    Some(&doc),
                    Some(OWNER_WEBID),
                    card,
                    AccessMode::Write,
                    None
                ));
            }
        }

        #[tokio::test]
        async fn provision_writes_prefs_linking_the_type_indexes() {
            let (pod, _) = provision_default_pod().await;
            let (body, meta) = pod.get(PREFS_PATH).await.unwrap();
            assert_eq!(meta.content_type, "application/ld+json");
            let prefs: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                prefs["@id"],
                "https://pod.example/pods/0123/settings/prefs.jsonld"
            );
            assert_eq!(
                prefs["publicTypeIndex"],
                "https://pod.example/pods/0123/settings/publicTypeIndex.jsonld"
            );
            assert_eq!(
                prefs["privateTypeIndex"],
                "https://pod.example/pods/0123/settings/privateTypeIndex.jsonld"
            );
        }

        #[tokio::test]
        async fn private_type_index_has_no_sibling_acl() {
            let (pod, _) = provision_default_pod().await;
            let missing = "/settings/privateTypeIndex.jsonld.acl";
            assert!(
                !pod.exists(missing).await.unwrap(),
                "private type index must not have a sibling ACL; must inherit /settings/.acl",
            );
        }
    }

    #[cfg(feature = "memory-backend")]
    mod webid_layout {
        use super::*;
        use crate::storage::memory::MemoryBackend;
        use crate::webid::{extract_nostr_pubkey, LAYOUT_RECORD_PATH};
        use serde_json::Value;

        fn plan() -> ProvisionPlan {
            ProvisionPlan::new("ab01", "https://pod.example")
        }

        #[tokio::test]
        async fn an_empty_store_gets_a_jsonld_card_and_a_recorded_layout() {
            let pod = MemoryBackend::new();
            let out = provision_pod(&pod, &plan()).await.unwrap();
            assert_eq!(out.layout, Layout::JsonLd);
            assert_eq!(
                out.webid,
                "https://pod.example/pods/ab01/profile/card.jsonld#me"
            );
            let (body, meta) = pod.get(JSONLD_CARD_PATH).await.unwrap();
            assert_eq!(meta.content_type, "application/ld+json");
            let card: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(card["@id"], out.webid);
            assert_eq!(card["owl:sameAs"]["@id"], "did:nostr:ab01");
            assert!(!pod.exists(LEGACY_CARD_PATH).await.unwrap());
            assert_eq!(profile_layout(&pod, "").await.unwrap(), Layout::JsonLd);
            // The links the card makes point at files provisioning wrote.
            for key in ["preferencesFile", "publicTypeIndex", "privateTypeIndex"] {
                let url = card[key].as_str().unwrap();
                let path = url.strip_prefix("https://pod.example/pods/ab01").unwrap();
                assert!(pod.exists(path).await.unwrap(), "{key} -> {path} missing");
            }
            assert!(pod.exists(PREFS_PATH).await.unwrap());
        }

        #[tokio::test]
        async fn a_legacy_store_keeps_its_card_and_reports_card_hash_me() {
            let pod = MemoryBackend::new();
            pod.put(
                LEGACY_CARD_PATH,
                Bytes::from_static(b"<html>mine</html>"),
                "text/html",
            )
            .await
            .unwrap();
            let out = provision_pod(&pod, &plan()).await.unwrap();
            assert_eq!(out.layout, Layout::Legacy);
            assert_eq!(out.webid, "https://pod.example/pods/ab01/profile/card#me");
            let (body, _) = pod.get(LEGACY_CARD_PATH).await.unwrap();
            assert_eq!(
                &body[..],
                b"<html>mine</html>",
                "the existing card is not replaced"
            );
            assert!(!pod.exists(JSONLD_CARD_PATH).await.unwrap());
            assert!(
                !pod.exists(LAYOUT_RECORD_PATH).await.unwrap(),
                "nothing is recorded for Legacy"
            );
        }

        #[tokio::test]
        async fn a_store_with_only_a_jsonld_file_and_no_record_stays_legacy() {
            // File presence never moves a WebID: this is an ordinary document
            // on a pod that predates the record.
            let pod = MemoryBackend::new();
            pod.put(
                JSONLD_CARD_PATH,
                Bytes::from_static(b"{}"),
                "application/ld+json",
            )
            .await
            .unwrap();
            let out = provision_pod(&pod, &plan()).await.unwrap();
            assert_eq!(out.layout, Layout::Legacy);
            assert!(
                pod.exists(LEGACY_CARD_PATH).await.unwrap(),
                "the WebID target is created"
            );
            let (body, _) = pod.get(JSONLD_CARD_PATH).await.unwrap();
            assert_eq!(&body[..], b"{}");
        }

        #[tokio::test]
        async fn the_recorded_layout_survives_puts_and_deletes_of_either_card_file() {
            // A legacy pod that later receives a card.jsonld.
            let legacy = MemoryBackend::new();
            legacy
                .put(
                    LEGACY_CARD_PATH,
                    Bytes::from_static(b"<html/>"),
                    "text/html",
                )
                .await
                .unwrap();
            provision_pod(&legacy, &plan()).await.unwrap();
            legacy
                .put(
                    JSONLD_CARD_PATH,
                    Bytes::from_static(b"{}"),
                    "application/ld+json",
                )
                .await
                .unwrap();
            assert_eq!(profile_layout(&legacy, "").await.unwrap(), Layout::Legacy);
            let again = provision_pod(&legacy, &plan()).await.unwrap();
            assert_eq!(again.layout, Layout::Legacy);
            legacy.delete(LEGACY_CARD_PATH).await.unwrap();
            assert_eq!(profile_layout(&legacy, "").await.unwrap(), Layout::Legacy);

            // A JSON-LD pod whose card.jsonld is deleted, or which gains a card.
            let new = MemoryBackend::new();
            provision_pod(&new, &plan()).await.unwrap();
            new.delete(JSONLD_CARD_PATH).await.unwrap();
            assert_eq!(profile_layout(&new, "").await.unwrap(), Layout::JsonLd);
            new.put(
                LEGACY_CARD_PATH,
                Bytes::from_static(b"<html/>"),
                "text/html",
            )
            .await
            .unwrap();
            assert_eq!(profile_layout(&new, "").await.unwrap(), Layout::JsonLd);
            // Repeating provisioning repairs the missing card, as JsonLd.
            let repaired = provision_pod(&new, &plan()).await.unwrap();
            assert_eq!(repaired.layout, Layout::JsonLd);
            assert!(new.exists(JSONLD_CARD_PATH).await.unwrap());
        }

        #[tokio::test]
        async fn the_record_is_written_once_and_an_unrecognised_value_reads_as_legacy() {
            let pod = MemoryBackend::new();
            assert_eq!(
                record_layout(&pod, "", Layout::JsonLd).await.unwrap(),
                Layout::JsonLd
            );
            // A second request for another layout does not overwrite it.
            assert_eq!(
                record_layout(&pod, "", Layout::Legacy).await.unwrap(),
                Layout::JsonLd
            );
            let junk = MemoryBackend::new();
            junk.put(
                LAYOUT_RECORD_PATH,
                Bytes::from_static(b"\xff\xfe"),
                "text/plain",
            )
            .await
            .unwrap();
            assert_eq!(profile_layout(&junk, "").await.unwrap(), Layout::Legacy);
            assert_eq!(
                record_layout(&junk, "", Layout::JsonLd).await.unwrap(),
                Layout::Legacy
            );
        }

        #[tokio::test]
        async fn a_global_storage_reads_the_record_under_the_pod_prefix() {
            let global = MemoryBackend::new();
            record_layout(&global, "/alice", Layout::JsonLd)
                .await
                .unwrap();
            assert_eq!(
                profile_layout(&global, "/alice").await.unwrap(),
                Layout::JsonLd
            );
            assert_eq!(
                profile_layout(&global, "/bob").await.unwrap(),
                Layout::Legacy
            );
            assert!(global.exists("/alice/.webid-layout").await.unwrap());
        }

        #[tokio::test]
        async fn provisioning_twice_does_not_replace_documents_the_owner_edited() {
            let pod = MemoryBackend::new();
            provision_pod(&pod, &plan()).await.unwrap();
            pod.put(
                JSONLD_CARD_PATH,
                Bytes::from_static(b"{\"edited\":true}"),
                "application/ld+json",
            )
            .await
            .unwrap();
            pod.put(
                PUBLIC_TYPE_INDEX_PATH,
                Bytes::from_static(b"{\"mine\":1}"),
                "application/ld+json",
            )
            .await
            .unwrap();
            provision_pod(&pod, &plan()).await.unwrap();
            assert_eq!(
                &pod.get(JSONLD_CARD_PATH).await.unwrap().0[..],
                b"{\"edited\":true}"
            );
            assert_eq!(
                &pod.get(PUBLIC_TYPE_INDEX_PATH).await.unwrap().0[..],
                b"{\"mine\":1}"
            );
        }

        #[cfg(feature = "fs-backend")]
        #[tokio::test]
        async fn the_record_round_trips_on_the_filesystem_backend() {
            let dir = tempfile::tempdir().unwrap();
            let fs = crate::storage::fs::FsBackend::new(dir.path())
                .await
                .unwrap();
            let out = provision_pod(&fs, &plan()).await.unwrap();
            assert_eq!(out.layout, Layout::JsonLd);
            assert_eq!(profile_layout(&fs, "").await.unwrap(), Layout::JsonLd);
            assert!(dir.path().join(".webid-layout").exists());
        }

        #[tokio::test]
        async fn the_generated_jsonld_card_is_readable_by_the_extractors() {
            let pod = MemoryBackend::new();
            provision_pod(&pod, &plan()).await.unwrap();
            let (body, _) = pod.get(JSONLD_CARD_PATH).await.unwrap();
            assert_eq!(extract_nostr_pubkey(&body).unwrap(), None);
        }
    }
}
