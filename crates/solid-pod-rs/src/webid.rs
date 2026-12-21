//! WebID profile document generation and validation.
//!
//! Two profile shapes exist, named by [`Layout`]:
//!
//! * [`Layout::JsonLd`] — the current JavaScriptSolidServer (JSS) shape: a
//!   plain JSON-LD document stored at `profile/card.jsonld`, WebID
//!   `…/profile/card.jsonld#me` ([`generate_webid_jsonld`]). It links the
//!   owner's `did:nostr` identifier with `owl:sameAs`, which is the link
//!   JSS's `did:nostr` back-link check reads.
//! * [`Layout::Legacy`] — the older shape: an HTML page with an embedded
//!   JSON-LD data island at `profile/card`, WebID `…/profile/card#me`
//!   ([`generate_webid_html`]). Pods created before the JSON-LD layout keep
//!   it for ever, because moving a WebID breaks every ACL, DID document and
//!   Solid app that names it.
//!
//! A pod's layout is decided once, at provision time, and recorded in a
//! server-owned record that no HTTP request can write (see
//! [`LAYOUT_RECORD_PATH`] and `profile_layout`). File presence never decides it.
//!
//! The embedded JSON-LD mirrors JSS `src/webid/profile.js::generateProfileJsonLd`
//! (commits cccd081 #320, 01e12b0 #299): it carries both the legacy
//! `solid:oidcIssuer` predicate and the LWS 1.0 Controlled Identifier
//! `service` array, plus `foaf:isPrimaryTopicOf` / `schema:mainEntityOfPage`
//! self-references.

use serde_json::{json, Map, Value};

/// Largest profile document, in bytes, that [`validate_webid_jsonld`] accepts.
pub const MAX_PROFILE_BYTES: usize = 64 * 1024;

/// Name of the per-pod record that fixes the WebID layout.
///
/// It is a leading-dot name that the dotfile policy refuses
/// **unconditionally** (the operator allow-list cannot re-admit it), so no
/// HTTP request can create, replace or delete it, and listings and exports
/// never show it. Its place is the pod root, beside `.acl`.
pub const LAYOUT_RECORD_NAME: &str = ".webid-layout";

/// Storage path of the layout record in a pod-scoped storage view.
pub const LAYOUT_RECORD_PATH: &str = "/.webid-layout";

/// Storage path of the plain JSON-LD profile card in a pod-scoped view.
pub const JSONLD_CARD_PATH: &str = "/profile/card.jsonld";

/// Storage path of the legacy HTML profile card in a pod-scoped view.
pub const LEGACY_CARD_PATH: &str = "/profile/card";

/// Layout record of a JSON-LD pod whose provisioning is complete. This is also
/// exactly what an operator writes by hand when importing a JSS data tree.
/// A pod with no record is [`Layout::Legacy`], so that layout is never written.
pub const LAYOUT_RECORD_JSONLD: &str = "jsonld\n";

/// Layout record of a JSON-LD pod whose provisioning has started but not
/// finished. [`provision_pod`](crate::provision::provision_pod) writes it
/// before anything else and replaces it with [`LAYOUT_RECORD_JSONLD`] as its
/// last step, so a repeat call can tell "interrupted, finish the job" from
/// "complete, write nothing" (an owner may have deleted documents on purpose).
pub const LAYOUT_RECORD_JSONLD_PROVISIONING: &str = "jsonld\nprovisioning\n";

/// Which profile shape (and therefore which WebID) a pod uses.
///
/// # Examples
///
/// ```
/// use solid_pod_rs::webid::{webid_url_for, Layout};
///
/// assert_eq!(
///     webid_url_for("https://pods.example.org", "ab", Layout::JsonLd),
///     "https://pods.example.org/pods/ab/profile/card.jsonld#me",
/// );
/// assert_eq!(
///     webid_url_for("https://pods.example.org", "ab", Layout::Legacy),
///     "https://pods.example.org/pods/ab/profile/card#me",
/// );
/// // A pod with no recorded layout is Legacy.
/// assert_eq!(Layout::default(), Layout::Legacy);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Layout {
    /// Plain JSON-LD at `profile/card.jsonld` (JSS v0.0.231).
    JsonLd,
    /// HTML with a JSON-LD data island at `profile/card`. The value for any
    /// pod that has no layout record.
    #[default]
    Legacy,
}

impl Layout {
    /// Storage path of the card in a pod-scoped storage view.
    pub fn card_path(self) -> &'static str {
        match self {
            Layout::JsonLd => JSONLD_CARD_PATH,
            Layout::Legacy => LEGACY_CARD_PATH,
        }
    }

    /// Content type the card is stored with.
    pub fn card_content_type(self) -> &'static str {
        match self {
            Layout::JsonLd => "application/ld+json",
            Layout::Legacy => "text/html",
        }
    }

    /// Read a layout record. `None` means the bytes are not a recognised
    /// record; see [`LayoutRecord::parse`] for the exact accepted forms.
    ///
    /// ```
    /// use solid_pod_rs::webid::Layout;
    /// assert_eq!(Layout::from_record(b"jsonld\n"), Some(Layout::JsonLd));
    /// assert_eq!(Layout::from_record(b"JSONLD"), None);
    /// assert_eq!(Layout::from_record(b""), None);
    /// ```
    pub fn from_record(bytes: &[u8]) -> Option<Layout> {
        LayoutRecord::parse(bytes).map(|r| r.layout())
    }
}

/// A parsed layout record: the layout plus whether the provisioning that wrote
/// it finished, and, if it did not, who began it.
///
/// The accepted bodies (one optional trailing `\n` after any of them):
///
/// | Body | Meaning |
/// |---|---|
/// | `jsonld` | JSON-LD pod, provisioning complete (also what an operator writes by hand) |
/// | `jsonld\nprovisioning` | interrupted; begun by a caller that proved no key |
/// | `jsonld\nprovisioning\n<64 lower-case hex>` | interrupted; begun by the holder of that key |
///
/// # Examples
///
/// ```
/// use solid_pod_rs::webid::{Layout, LayoutRecord};
///
/// let done = LayoutRecord::parse(b"jsonld\n").unwrap();
/// assert_eq!(done, LayoutRecord::JsonLd);
/// assert_eq!(done.layout(), Layout::JsonLd);
/// assert!(!done.is_interrupted());
///
/// let anon = LayoutRecord::parse(b"jsonld\nprovisioning\n").unwrap();
/// assert_eq!(anon, LayoutRecord::JsonLdProvisioning { began_by: None });
///
/// let key = "ab".repeat(32);
/// let body = format!("jsonld\nprovisioning\n{key}\n");
/// let keyed = LayoutRecord::parse(body.as_bytes()).unwrap();
/// assert_eq!(keyed.began_by(), Some(key.as_str()));
///
/// // Exact match only: no BOM, no CR, no other text, no empty record, no
/// // upper-case or short key.
/// for bad in [&b""[..], b"json-ld\n", b"jsonld\0", b"\xEF\xBB\xBFjsonld\n", b"jsonld\r\n", b"jsonld\n\n",
///             b"jsonld\nprovisioning\nAB", b"jsonld\nprovisioning\n\n"] {
///     assert_eq!(LayoutRecord::parse(bad), None);
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutRecord {
    /// `jsonld`: a JSON-LD pod, provisioning complete.
    JsonLd,
    /// A JSON-LD pod whose first provisioning was interrupted and may be
    /// resumed, by the same party only.
    JsonLdProvisioning {
        /// The lower-case hex key the beginning request proved control of, or
        /// `None` for an anonymous beginning.
        began_by: Option<String>,
    },
}

impl LayoutRecord {
    /// Parse a record **exactly**; see the type's table. Anything else (empty,
    /// a byte-order mark, a NUL, different spelling or case, `\r\n`,
    /// non-UTF-8, a key that is not 64 lower-case hex digits) is `None`, which
    /// readers must treat as a damaged record and refuse, never as
    /// [`Layout::Legacy`].
    pub fn parse(bytes: &[u8]) -> Option<LayoutRecord> {
        let text = std::str::from_utf8(bytes).ok()?;
        let text = text.strip_suffix('\n').unwrap_or(text);
        if text == "jsonld" {
            return Some(LayoutRecord::JsonLd);
        }
        let rest = text.strip_prefix("jsonld\nprovisioning")?;
        if rest.is_empty() {
            return Some(LayoutRecord::JsonLdProvisioning { began_by: None });
        }
        let key = rest.strip_prefix('\n')?;
        let is_key = key.len() == 64
            && key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        is_key.then(|| LayoutRecord::JsonLdProvisioning {
            began_by: Some(key.to_string()),
        })
    }

    /// The record's bytes, as written.
    pub fn render(&self) -> String {
        match self {
            LayoutRecord::JsonLd => LAYOUT_RECORD_JSONLD.to_string(),
            LayoutRecord::JsonLdProvisioning { began_by: None } => {
                LAYOUT_RECORD_JSONLD_PROVISIONING.to_string()
            }
            LayoutRecord::JsonLdProvisioning {
                began_by: Some(key),
            } => format!("{LAYOUT_RECORD_JSONLD_PROVISIONING}{key}\n"),
        }
    }

    /// The layout the record fixes.
    pub fn layout(&self) -> Layout {
        Layout::JsonLd
    }

    /// `true` when the first provisioning of the pod did not finish.
    pub fn is_interrupted(&self) -> bool {
        matches!(self, LayoutRecord::JsonLdProvisioning { .. })
    }

    /// The key that began an interrupted provisioning, if it proved one.
    pub fn began_by(&self) -> Option<&str> {
        match self {
            LayoutRecord::JsonLdProvisioning { began_by } => began_by.as_deref(),
            LayoutRecord::JsonLd => None,
        }
    }
}

// ─── URL builders ──────────────────────────────────────────────────────────
//
// Tiny pure-string helpers that mirror the URL layout used throughout the
// crate (and in JSS upstream). Exposed because downstream clients
// (nostr-bbs-forum-client, nostr-bbs-pod-worker) were duplicating these
// `format!` lines verbatim and drifting whenever the layout evolved.

/// Root URL of a per-user pod: `{pod_base}/pods/{pubkey}/`.
///
/// `pod_base` is taken verbatim — callers should pass the value of
/// `[pod].base_url` (e.g. `https://pods.example.com`). The pubkey is the
/// hex-encoded BIP-340 x-only key.
pub fn pod_root_url(pod_base: &str, pubkey: &str) -> String {
    format!("{}/pods/{}/", pod_base.trim_end_matches('/'), pubkey)
}

/// Document URL of a legacy WebID profile card:
/// `{pod_base}/pods/{pubkey}/profile/card`.
///
/// Identical to [`webid_document_url`], which stays as the unsuffixed alias
/// that live legacy pods depend on.
pub fn webid_legacy_document_url(pod_base: &str, pubkey: &str) -> String {
    format!(
        "{}/pods/{}/profile/card",
        pod_base.trim_end_matches('/'),
        pubkey
    )
}

/// Legacy WebID URI: `{pod_base}/pods/{pubkey}/profile/card#me`.
pub fn webid_legacy_url(pod_base: &str, pubkey: &str) -> String {
    format!("{}#me", webid_legacy_document_url(pod_base, pubkey))
}

/// Document URL of a JSON-LD WebID profile card:
/// `{pod_base}/pods/{pubkey}/profile/card.jsonld`.
///
/// ```
/// use solid_pod_rs::webid::webid_jsonld_document_url;
/// assert_eq!(
///     webid_jsonld_document_url("https://pods.example.org/", "ab"),
///     "https://pods.example.org/pods/ab/profile/card.jsonld",
/// );
/// ```
pub fn webid_jsonld_document_url(pod_base: &str, pubkey: &str) -> String {
    format!(
        "{}/pods/{}/profile/card.jsonld",
        pod_base.trim_end_matches('/'),
        pubkey
    )
}

/// JSON-LD WebID URI: `{pod_base}/pods/{pubkey}/profile/card.jsonld#me`.
///
/// ```
/// use solid_pod_rs::webid::webid_jsonld_url;
/// assert_eq!(
///     webid_jsonld_url("https://pods.example.org", "ab"),
///     "https://pods.example.org/pods/ab/profile/card.jsonld#me",
/// );
/// ```
pub fn webid_jsonld_url(pod_base: &str, pubkey: &str) -> String {
    format!("{}#me", webid_jsonld_document_url(pod_base, pubkey))
}

/// WebID URI for a pod whose recorded [`Layout`] the caller holds.
pub fn webid_url_for(pod_base: &str, pubkey: &str, layout: Layout) -> String {
    match layout {
        Layout::JsonLd => webid_jsonld_url(pod_base, pubkey),
        Layout::Legacy => webid_legacy_url(pod_base, pubkey),
    }
}

/// Document URL of a user's WebID profile card (legacy layout):
/// `{pod_base}/pods/{pubkey}/profile/card`.
///
/// Not deprecated: this is the alias of [`webid_legacy_document_url`] that
/// existing pods keep calling. New pods use [`webid_jsonld_document_url`] or
/// [`webid_url_for`].
pub fn webid_document_url(pod_base: &str, pubkey: &str) -> String {
    webid_legacy_document_url(pod_base, pubkey)
}

/// WebID URI (the `#me` fragment, legacy layout):
/// `{pod_base}/pods/{pubkey}/profile/card#me`.
///
/// Not deprecated: alias of [`webid_legacy_url`].
pub fn webid_url(pod_base: &str, pubkey: &str) -> String {
    webid_legacy_url(pod_base, pubkey)
}

/// Git clone URL of the per-user pod (matches `pod_root_url`).
/// solid-pod-rs-git enables clone/push at this URL when `git-auto-init`
/// is wired by the operator. CF Workers tier cannot serve git — see
/// nostr-rust-forum ADR-089.
pub fn pod_git_clone_url(pod_base: &str, pubkey: &str) -> String {
    pod_root_url(pod_base, pubkey)
}

/// Render a WebID profile as an HTML document with embedded JSON-LD
/// (legacy layout). Alias of [`generate_webid_html_legacy`].
///
/// Omits `solid:oidcIssuer`. Prefer [`generate_webid_html_with_issuer`]
/// for Solid-OIDC flows. Not deprecated: legacy pods and hand-curated HTML
/// profiles keep using it.
pub fn generate_webid_html(pubkey: &str, name: Option<&str>, pod_base: &str) -> String {
    generate_webid_html_legacy(pubkey, name, pod_base)
}

/// Render a WebID profile with an optional Solid-OIDC issuer
/// advertised via `solid:oidcIssuer` and, when present, an LWS 1.0
/// `service` entry typed `lws:OpenIdProvider` (legacy layout). Alias of
/// [`generate_webid_html_with_issuer_legacy`].
pub fn generate_webid_html_with_issuer(
    pubkey: &str,
    name: Option<&str>,
    pod_base: &str,
    oidc_issuer: Option<&str>,
) -> String {
    generate_webid_html_with_issuer_legacy(pubkey, name, pod_base, oidc_issuer)
}

/// Render the legacy HTML WebID profile (WebID `…/profile/card#me`) without
/// an issuer.
pub fn generate_webid_html_legacy(pubkey: &str, name: Option<&str>, pod_base: &str) -> String {
    generate_webid_html_with_issuer_legacy(pubkey, name, pod_base, None)
}

/// Render the legacy HTML WebID profile with an optional Solid-OIDC issuer.
///
/// The output is byte-for-byte what [`generate_webid_html_with_issuer`] has
/// always produced, including `schema:identifier` and `solid:account`, which
/// live legacy pods and their readers depend on.
pub fn generate_webid_html_with_issuer_legacy(
    pubkey: &str,
    name: Option<&str>,
    pod_base: &str,
    oidc_issuer: Option<&str>,
) -> String {
    let display_name = name.unwrap_or("Solid Pod User");
    let pod_url = format!("{pod_base}/pods/{pubkey}/");
    let webid = format!("{pod_base}/pods/{pubkey}/profile/card#me");
    // Document URL (WebID without fragment) — anchor for relative self
    // references and for the cid:service fragment id.
    let doc_url = webid.split('#').next().unwrap_or(&webid).to_string();

    let key_id = format!("{doc_url}#nostr-key");

    let mut context = json!({
        "foaf": "http://xmlns.com/foaf/0.1/",
        "solid": "http://www.w3.org/ns/solid/terms#",
        "schema": "http://schema.org/",
        "cid": "https://www.w3.org/ns/cid/v1#",
        "lws": "https://www.w3.org/ns/lws#",
        "isPrimaryTopicOf": { "@id": "foaf:isPrimaryTopicOf", "@type": "@id" },
        "mainEntityOfPage": { "@id": "schema:mainEntityOfPage", "@type": "@id" },
        "service": { "@id": "cid:service", "@container": "@set" },
        "serviceEndpoint": { "@id": "cid:serviceEndpoint", "@type": "@id" },
        "controller": { "@id": "cid:controller", "@type": "@id" },
        "verificationMethod": { "@id": "cid:verificationMethod", "@container": "@set" },
        "authentication": { "@id": "cid:authentication", "@container": "@set" },
        "assertionMethod": { "@id": "cid:assertionMethod", "@container": "@set" },
        "publicKeyJwk": "cid:publicKeyJwk",
        "publicKeyMultibase": "cid:publicKeyMultibase",
        "Multikey": "cid:Multikey",
        "JsonWebKey": "cid:JsonWebKey"
    });
    // Keep context shape mutable in case future rows add more terms.
    let _ = context.as_object_mut();

    // CID v1 verificationMethod: Nostr x-only BIP-340 pubkey encoded as hex
    // multibase: `f` (base16-lower multibase) + `eb` (multicodec
    // `bip340-pub`, the 32-byte x-only form) + the 64-char x-only hex.
    //
    // D-2 (ADR-124 §7) — `feb` is the DELIBERATE WebID-side standard and is
    // INTENTIONALLY distinct from the DID-document `fe70102`/`fe70103`
    // (`secp256k1-pub` = `0xe7` over the 33-byte SEC1-compressed point).
    // The two surfaces use two different W3C-registered multicodecs by
    // design:
    //   - DID doc  (did_nostr_types::format_multibase_schnorr): `fe70102`
    //     — secp256k1-pub, 33-byte compressed (02 ‖ X), the create-agent /
    //     did-nostr-CG form from the identifier alone; a controller-published
    //     doc may carry 03 ‖ X for an odd-y key (nostrcg/did-nostr#145).
    //   - WebID CID v1 profile (here): `feb` — bip340-pub, 32-byte x-only,
    //     the Controlled-Identifier-document form.
    // Both round-trip to the same raw x-only pubkey, so I1/I2 hold across
    // both. This is NOT drift to reconcile — aligning `feb`→`fe70102` here
    // would mis-tag an x-only key as a compressed key. Kept in lockstep with
    // the `try_elevate` needle in `auth/nip98.rs` (D-3), which matches this
    // exact `feb<hex>` string. The elevation path runs AFTER NIP-98 Schnorr
    // verification and never gates auth (I3).
    let pubkey_multibase = format!("feb{pubkey}");

    let mut body = json!({
        "@context": context,
        "@id": webid,
        "@type": "foaf:Person",
        "foaf:name": display_name,
        "foaf:isPrimaryTopicOf": "",
        "schema:mainEntityOfPage": "",
        "solid:account": pod_url,
        "solid:privateTypeIndex": format!("{pod_url}settings/privateTypeIndex"),
        "solid:publicTypeIndex": format!("{pod_url}settings/publicTypeIndex"),
        "schema:identifier": format!("did:nostr:{pubkey}"),
        "controller": &webid,
        "verificationMethod": [{
            "@id": &key_id,
            "@type": "Multikey",
            "controller": &webid,
            "publicKeyMultibase": &pubkey_multibase
        }],
        "authentication": [&key_id],
        "assertionMethod": [&key_id]
    });

    if let Some(iss) = oidc_issuer {
        // Legacy Solid-OIDC predicate (kept for existing clients).
        body["solid:oidcIssuer"] = json!({ "@id": iss });
        // LWS 1.0 Controlled Identifier service entry.
        body["service"] = json!([{
            "@id": format!("{doc_url}#oidc"),
            "@type": "lws:OpenIdProvider",
            "serviceEndpoint": iss
        }]);
    }

    let body_json =
        serde_json::to_string_pretty(&body).expect("serde_json::Value always serialises");

    format!(
        r#"<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>{display_name}</title>
  <script type="application/ld+json">
{body_json}
  </script>
</head>
<body>
  <h1>{display_name}</h1>
  <p>WebID: <a href="{webid}">{webid}</a></p>
  <p>Pod: <a href="{pod_url}">{pod_url}</a></p>
</body>
</html>"#
    )
}

/// The JSS `@context` for a profile card (`profile.js:54-108`) plus `owl`,
/// which the `owl:sameAs` back-link needs.
fn jsonld_context() -> Value {
    json!({
        "foaf": "http://xmlns.com/foaf/0.1/",
        "solid": "http://www.w3.org/ns/solid/terms#",
        "schema": "http://schema.org/",
        "pim": "http://www.w3.org/ns/pim/space#",
        "ldp": "http://www.w3.org/ns/ldp#",
        "cid": "https://www.w3.org/ns/cid/v1#",
        "lws": "https://www.w3.org/ns/lws#",
        "owl": "http://www.w3.org/2002/07/owl#",
        "inbox": { "@id": "ldp:inbox", "@type": "@id" },
        "storage": { "@id": "pim:storage", "@type": "@id" },
        "oidcIssuer": { "@id": "solid:oidcIssuer", "@type": "@id" },
        "preferencesFile": { "@id": "pim:preferencesFile", "@type": "@id" },
        "publicTypeIndex": { "@id": "solid:publicTypeIndex", "@type": "@id" },
        "privateTypeIndex": { "@id": "solid:privateTypeIndex", "@type": "@id" },
        "isPrimaryTopicOf": { "@id": "foaf:isPrimaryTopicOf", "@type": "@id" },
        "mainEntityOfPage": { "@id": "schema:mainEntityOfPage", "@type": "@id" },
        "service": { "@id": "cid:service", "@container": "@set" },
        "serviceEndpoint": { "@id": "cid:serviceEndpoint", "@type": "@id" },
        "controller": { "@id": "cid:controller", "@type": "@id" },
        "verificationMethod": { "@id": "cid:verificationMethod", "@container": "@set" },
        "authentication": { "@id": "cid:authentication", "@type": "@id", "@container": "@set" },
        "assertionMethod": { "@id": "cid:assertionMethod", "@type": "@id", "@container": "@set" },
        "publicKeyJwk": { "@id": "cid:publicKeyJwk", "@type": "@json" },
        "publicKeyMultibase": { "@id": "cid:publicKeyMultibase" },
        "Multikey": "cid:Multikey",
        "JsonWebKey": "cid:JsonWebKey"
    })
}

/// Build a plain JSON-LD WebID profile card, the shape current JSS writes at
/// `profile/card.jsonld` (WebID `…/profile/card.jsonld#me`).
///
/// `pod_segment` names the pod in the URLs (`{pod_base}/pods/{pod_segment}/`);
/// it is **never** turned into a key. `proved_key` is the x-only hex key the
/// caller has shown control of (a NIP-98 signature over this request, or the
/// key an embedder owns the pod for). Only `Some` writes the DID link and key
/// material, so a pod name can never flow into a `did:nostr`:
///
/// * `"owl:sameAs": {"@id": "did:nostr:<key>"}`, the link JSS's own `did:nostr`
///   back-link check reads (raw top-level key, no context processing), so JSS
///   accepts these cards; and
/// * the `feb<key>` `Multikey` verification method, with `authentication` and
///   `assertionMethod`, unchanged from the legacy generator (ADR-124 D-2): it
///   is the encoding the NIP-98 elevation path matches. JSS decodes only
///   `fe70102…`, so its key-based route does not fire for this method; the
///   `owl:sameAs` route does.
///
/// With `None` the card carries no DID link and no key material at all.
///
/// Compared with JSS `generateProfileJsonLd` it adds those two; it drops two
/// members the legacy generator wrote, `schema:identifier` (replaced by
/// `owl:sameAs`) and `solid:account` (JSS writes `storage`): a repository-wide
/// search found no reader of either.
///
/// The type-index and preferences links name the `.jsonld` files that
/// [`provision_pod`](crate::provision::provision_pod) creates.
///
/// # Examples
///
/// ```
/// use solid_pod_rs::webid::generate_webid_jsonld;
///
/// let key = "ab".repeat(32);
/// let card = generate_webid_jsonld(
///     &key,
///     Some(&key),
///     Some("Alice"),
///     "https://pods.example.org",
///     Some("https://op.example.org"),
/// );
/// assert_eq!(card["owl:sameAs"]["@id"], format!("did:nostr:{key}"));
/// assert_eq!(card["oidcIssuer"], "https://op.example.org");
///
/// // A pod named `alice` with no proved key asserts no identity at all.
/// let anon = generate_webid_jsonld("alice", None, None, "https://pods.example.org", None);
/// assert_eq!(anon["@id"], "https://pods.example.org/pods/alice/profile/card.jsonld#me");
/// assert!(anon.get("owl:sameAs").is_none());
/// assert!(anon.get("verificationMethod").is_none());
/// ```
pub fn generate_webid_jsonld(
    pod_segment: &str,
    proved_key: Option<&str>,
    name: Option<&str>,
    pod_base: &str,
    oidc_issuer: Option<&str>,
) -> Value {
    let pod_url = pod_root_url(pod_base, pod_segment);
    let webid = webid_jsonld_url(pod_base, pod_segment);
    let doc_url = webid_jsonld_document_url(pod_base, pod_segment);
    let key_id = format!("{doc_url}#nostr-key");

    let mut body = Map::new();
    body.insert("@context".into(), jsonld_context());
    body.insert("@id".into(), json!(&webid));
    body.insert("@type".into(), json!(["foaf:Person", "schema:Person"]));
    body.insert("foaf:name".into(), json!(name.unwrap_or("Solid Pod User")));
    body.insert("isPrimaryTopicOf".into(), json!(""));
    body.insert("mainEntityOfPage".into(), json!(""));
    body.insert("controller".into(), json!(&webid));
    if let Some(key) = proved_key {
        body.insert(
            "owl:sameAs".into(),
            json!({ "@id": format!("did:nostr:{key}") }),
        );
    }
    body.insert("inbox".into(), json!(format!("{pod_url}inbox/")));
    body.insert("storage".into(), json!(&pod_url));
    body.insert(
        "preferencesFile".into(),
        json!(format!("{pod_url}settings/prefs.jsonld")),
    );
    body.insert(
        "publicTypeIndex".into(),
        json!(format!("{pod_url}settings/publicTypeIndex.jsonld")),
    );
    body.insert(
        "privateTypeIndex".into(),
        json!(format!("{pod_url}settings/privateTypeIndex.jsonld")),
    );
    if let Some(iss) = oidc_issuer {
        body.insert("oidcIssuer".into(), json!(iss));
        body.insert(
            "service".into(),
            json!([{
                "@id": format!("{doc_url}#oidc"),
                "@type": "lws:OpenIdProvider",
                "serviceEndpoint": iss
            }]),
        );
    }
    if let Some(key) = proved_key {
        // `feb<hex>` stays the WebID-side encoding; see the rationale in
        // `generate_webid_html_with_issuer_legacy` (ADR-124 D-2).
        body.insert(
            "verificationMethod".into(),
            json!([{
                "@id": &key_id,
                "@type": "Multikey",
                "controller": &webid,
                "publicKeyMultibase": format!("feb{key}")
            }]),
        );
        body.insert("authentication".into(), json!([&key_id]));
        body.insert("assertionMethod".into(), json!([&key_id]));
    }
    Value::Object(body)
}

/// [`generate_webid_jsonld`] serialised the way JSS does (2-space indent, no
/// trailing newline), ready to store at `profile/card.jsonld` with
/// `Content-Type: application/ld+json`.
///
/// ```
/// use solid_pod_rs::webid::generate_webid_jsonld_string;
/// let text = generate_webid_jsonld_string("ab", Some("ab"), None, "https://pods.example.org", None);
/// assert!(text.starts_with("{\n  \""));
/// ```
pub fn generate_webid_jsonld_string(
    pod_segment: &str,
    proved_key: Option<&str>,
    name: Option<&str>,
    pod_base: &str,
    oidc_issuer: Option<&str>,
) -> String {
    serde_json::to_string_pretty(&generate_webid_jsonld(
        pod_segment,
        proved_key,
        name,
        pod_base,
        oidc_issuer,
    ))
    .expect("serde_json::Value always serialises")
}

/// Parse a WebID profile in either shape: a plain JSON-LD document (first
/// non-white-space byte `{`) or an HTML page with a JSON-LD data island.
fn parse_json_ld(data: &[u8]) -> Result<Option<Value>, String> {
    let text =
        std::str::from_utf8(data).map_err(|_| "WebID profile must be valid UTF-8".to_string())?;
    if text.trim_start().starts_with('{') {
        let value: Value =
            serde_json::from_str(text).map_err(|e| format!("WebID JSON-LD parse error: {e}"))?;
        return Ok(Some(value));
    }
    let start = match text.find("application/ld+json") {
        Some(s) => s,
        None => return Ok(None),
    };
    let tag_end = match text[start..].find('>') {
        Some(e) => e,
        None => return Ok(None),
    };
    let json_start = start + tag_end + 1;
    let script_end = match text[json_start..].find("</script>") {
        Some(e) => e,
        None => return Ok(None),
    };
    let json_str = text[json_start..json_start + script_end].trim();
    let value: Value =
        serde_json::from_str(json_str).map_err(|e| format!("WebID JSON-LD parse error: {e}"))?;
    Ok(Some(value))
}

/// Follow-your-nose discovery — extract the Solid-OIDC issuer
/// (`solid:oidcIssuer`, or the bare `oidcIssuer` term of the JSON-LD card)
/// from a WebID profile in either shape (plain JSON-LD or HTML island). Returns `Ok(None)` when the profile does not
/// advertise an issuer.
pub fn extract_oidc_issuer(data: &[u8]) -> Result<Option<String>, String> {
    let value = match parse_json_ld(data)? {
        Some(v) => v,
        None => return Ok(None),
    };
    let issuer = value
        .get("solid:oidcIssuer")
        .or_else(|| value.get("oidcIssuer"))
        .or_else(|| value.get("http://www.w3.org/ns/solid/terms#oidcIssuer"));
    match issuer {
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(Value::Object(m)) => {
            if let Some(Value::String(s)) = m.get("@id") {
                Ok(Some(s.clone()))
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

/// Solid terms IRI of the `oidcIssuer` predicate.
const SOLID_OIDC_ISSUER_IRI: &str = "http://www.w3.org/ns/solid/terms#oidcIssuer";

/// The Solid-OIDC issuers that `webid` itself declares in its profile.
///
/// Unlike [`extract_oidc_issuer`], which reads the first compact-looking key
/// of the JSON, this runs the profile (plain JSON-LD or an HTML island)
/// through a JSON-LD processor and returns the IRI objects of triples whose
/// subject is exactly `webid` and whose predicate is the expanded
/// `http://www.w3.org/ns/solid/terms#oidcIssuer`. A compact key such as
/// `solid:oidcIssuer` counts only if the document's own context binds the
/// prefix to the Solid namespace, and an issuer attached to any other subject
/// is ignored. Relative IRIs resolve against the document URL (the WebID
/// without its fragment). Returns an empty list when nothing is declared, and
/// an error when the profile cannot be read as JSON or an HTML island. A term
/// definition the JSON-LD 1.0 processor cannot read is skipped.
///
/// ```
/// use solid_pod_rs::webid::extract_oidc_issuers_for_webid;
/// let card = br#"{"@context":{"solid":"http://www.w3.org/ns/solid/terms#"},
///   "@id":"https://me.example/card#me","solid:oidcIssuer":{"@id":"https://op.example"}}"#;
/// let issuers = extract_oidc_issuers_for_webid(card, "https://me.example/card#me").unwrap();
/// assert_eq!(issuers, ["https://op.example"]);
/// assert!(extract_oidc_issuers_for_webid(card, "https://other.example/#me").unwrap().is_empty());
/// ```
pub fn extract_oidc_issuers_for_webid(data: &[u8], webid: &str) -> Result<Vec<String>, String> {
    let Some(value) = parse_json_ld(data)? else {
        return Ok(Vec::new());
    };
    let doc_url = webid.split('#').next().unwrap_or(webid);
    let parser = oxjsonld::JsonLdParser::new()
        .with_base_iri(doc_url)
        .map_err(|e| format!("WebID is not a usable base IRI: {e}"))?;
    let body = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
    let mut issuers = Vec::new();
    for item in parser.for_slice(&body) {
        // The processor runs in JSON-LD 1.0 mode, so a 1.1 term definition
        // (the card's own context has `"@type": "@json"` for `publicKeyJwk`)
        // is reported as an error and skipped. Skipping a definition can only
        // lose triples, never make one match the exact subject and expanded
        // predicate below, so it is passed over rather than refusing the card.
        let Ok(q) = item else { continue };
        if q.predicate.as_str() != SOLID_OIDC_ISSUER_IRI {
            continue;
        }
        let oxrdf::Subject::NamedNode(subject) = &q.subject else {
            continue;
        };
        if subject.as_str() != webid {
            continue;
        }
        if let oxrdf::Term::NamedNode(object) = &q.object {
            issuers.push(object.as_str().to_string());
        }
    }
    Ok(issuers)
}

/// Follow-your-nose discovery — extract the bare `nostr:pubkey`
/// triple from a WebID profile (plain JSON-LD or HTML island). Returns `Ok(None)` when the
/// profile does not advertise a Nostr public key.
///
/// JSS v0.0.190 Phase 1 (issue #437): the pod-resident NIP-05 endpoint
/// and the `did-nostr` resolver both look up this predicate to map a
/// WebID to its Nostr identity. Seeded into the profile by
/// `solid_pod_rs_idp::key_provisioning::provision_pod_keys` (parity
/// row 196). Parity row **128** / **197**.
pub fn extract_nostr_pubkey(data: &[u8]) -> Result<Option<String>, String> {
    let value = match parse_json_ld(data)? {
        Some(v) => v,
        None => return Ok(None),
    };
    let raw = value
        .get("nostr:pubkey")
        .or_else(|| value.get("https://nostr.org/ns#pubkey"));
    match raw {
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(Value::Object(m)) => {
            if let Some(Value::String(s)) = m.get("@value").or_else(|| m.get("@id")) {
                Ok(Some(s.clone()))
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

/// LWS 1.0 Controlled Identifier discovery — return the
/// `serviceEndpoint` of the first `service` entry whose `@type` is
/// `lws:OpenIdProvider` (or the fully-expanded IRI). Mirrors the shape
/// of [`extract_oidc_issuer`]; returns `Ok(None)` when absent.
pub fn extract_cid_openid_provider(data: &[u8]) -> Result<Option<String>, String> {
    let value = match parse_json_ld(data)? {
        Some(v) => v,
        None => return Ok(None),
    };
    let service = value
        .get("service")
        .or_else(|| value.get("cid:service"))
        .or_else(|| value.get("https://www.w3.org/ns/cid/v1#service"));
    let arr = match service {
        Some(Value::Array(a)) => a,
        _ => return Ok(None),
    };
    for entry in arr {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let ty = obj.get("@type");
        let matches = match ty {
            Some(Value::String(s)) => {
                s == "lws:OpenIdProvider" || s == "https://www.w3.org/ns/lws#OpenIdProvider"
            }
            Some(Value::Array(ts)) => ts.iter().any(|t| {
                matches!(
                    t.as_str(),
                    Some("lws:OpenIdProvider") | Some("https://www.w3.org/ns/lws#OpenIdProvider")
                )
            }),
            _ => false,
        };
        if !matches {
            continue;
        }
        let endpoint = obj
            .get("serviceEndpoint")
            .or_else(|| obj.get("cid:serviceEndpoint"))
            .or_else(|| obj.get("https://www.w3.org/ns/cid/v1#serviceEndpoint"));
        match endpoint {
            Some(Value::String(s)) => return Ok(Some(s.clone())),
            Some(Value::Object(m)) => {
                if let Some(Value::String(s)) = m.get("@id") {
                    return Ok(Some(s.clone()));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

/// Validate that a byte slice is a well-formed JSON-LD WebID profile: UTF-8,
/// at most [`MAX_PROFILE_BYTES`], and a JSON object.
///
/// ```
/// use solid_pod_rs::webid::{generate_webid_jsonld_string, validate_webid_jsonld};
/// let card = generate_webid_jsonld_string("ab", Some("ab"), None, "https://pods.example.org", None);
/// assert!(validate_webid_jsonld(card.as_bytes()).is_ok());
/// assert!(validate_webid_jsonld(b"[]").is_err());
/// assert!(validate_webid_jsonld(b"not json").is_err());
/// ```
pub fn validate_webid_jsonld(data: &[u8]) -> Result<(), String> {
    if data.len() > MAX_PROFILE_BYTES {
        return Err(format!("WebID profile exceeds {MAX_PROFILE_BYTES} bytes"));
    }
    let text =
        std::str::from_utf8(data).map_err(|_| "WebID profile must be valid UTF-8".to_string())?;
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(_)) => Ok(()),
        Ok(_) => Err("WebID JSON-LD profile must be a JSON object".to_string()),
        Err(e) => Err(format!("WebID JSON-LD parse error: {e}")),
    }
}

/// Validate that a byte slice is a well-formed WebID profile.
pub fn validate_webid_html(data: &[u8]) -> Result<(), String> {
    let text =
        std::str::from_utf8(data).map_err(|_| "WebID profile must be valid UTF-8".to_string())?;
    if !text.contains("application/ld+json") {
        return Err(
            "WebID profile must contain a <script type=\"application/ld+json\"> block".to_string(),
        );
    }
    // parse_json_ld surfaces syntactic errors.
    parse_json_ld(data)?;
    Ok(())
}

// ─── Recorded layout ───────────────────────────────────────────────────────

/// Read a pod's layout record from a storage view: `None` when there is no
/// record (the pod is [`Layout::Legacy`]).
///
/// `pod_prefix` is `""` for a pod-scoped storage view (the record is at
/// `/.webid-layout`) or `"/name"` for a global storage that holds the pod
/// under `/name/`.
///
/// # Errors
///
/// A storage error other than not-found is returned, and so is a record that
/// exists but is not exactly one of the forms [`LayoutRecord::parse`]
/// accepts. A damaged record is never read as Legacy: that would silently
/// move a JSON-LD pod's WebID.
#[cfg(feature = "tokio-runtime")]
pub async fn read_layout_record<S: crate::storage::Storage + ?Sized>(
    storage: &S,
    pod_prefix: &str,
) -> Result<Option<LayoutRecord>, crate::error::PodError> {
    let key = layout_record_key(pod_prefix);
    match storage.get(&key).await {
        Ok((body, _)) => LayoutRecord::parse(&body).map(Some).ok_or_else(|| {
            crate::error::PodError::Backend(format!(
                "damaged WebID layout record at {key}: expected `jsonld`, refusing to guess"
            ))
        }),
        Err(crate::error::PodError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(feature = "tokio-runtime")]
fn layout_record_key(pod_prefix: &str) -> String {
    format!("{}{LAYOUT_RECORD_PATH}", pod_prefix.trim_end_matches('/'))
}

/// Read a pod's recorded [`Layout`] from a storage view.
///
/// Only an **absent** record is [`Layout::Legacy`], for ever: the layout is
/// never inferred from whether `card` or `card.jsonld` exists, so a legacy
/// owner who later PUTs `card.jsonld` keeps their WebID, and deleting
/// `card.jsonld` from a JSON-LD pod does not move it. See
/// [`read_layout_record`] for `pod_prefix`.
///
/// # Errors
///
/// A storage error other than not-found, or a damaged record, is returned
/// rather than read as Legacy: neither may report a JSON-LD pod's WebID as
/// `card#me`. HTTP handlers answer 503.
#[cfg(feature = "tokio-runtime")]
pub async fn profile_layout<S: crate::storage::Storage + ?Sized>(
    storage: &S,
    pod_prefix: &str,
) -> Result<Layout, crate::error::PodError> {
    Ok(read_layout_record(storage, pod_prefix)
        .await?
        .map_or(Layout::Legacy, |r| r.layout()))
}

/// Write the layout record of a pod that has none, in the *interrupted* state,
/// naming who began it (`began_by`: the lower-case hex key the beginning
/// request proved, or `None`). Returns the record now in force: an existing
/// record is returned untouched and never overwritten, so the caller compares
/// [`LayoutRecord::began_by`] with its own proof before it resumes.
///
/// # Errors
///
/// As [`read_layout_record`]: a damaged record is an error. A `began_by` that
/// is not 64 lower-case hex digits is [`PodError::InvalidPath`](crate::error::PodError::InvalidPath).
#[cfg(feature = "tokio-runtime")]
pub async fn begin_layout_record<S: crate::storage::Storage + ?Sized>(
    storage: &S,
    pod_prefix: &str,
    began_by: Option<&str>,
) -> Result<LayoutRecord, crate::error::PodError> {
    if let Some(existing) = read_layout_record(storage, pod_prefix).await? {
        return Ok(existing);
    }
    let record = LayoutRecord::JsonLdProvisioning {
        began_by: began_by.map(str::to_string),
    };
    let body = record.render();
    if LayoutRecord::parse(body.as_bytes()).as_ref() != Some(&record) {
        return Err(crate::error::PodError::InvalidPath(
            "layout record key must be 64 lower-case hex digits".into(),
        ));
    }
    storage
        .put(
            &layout_record_key(pod_prefix),
            bytes::Bytes::from(body.into_bytes()),
            "text/plain",
        )
        .await?;
    Ok(record)
}

/// Mark a pod's provisioning complete: rewrite an interrupted record as
/// [`LAYOUT_RECORD_JSONLD`]. A complete record is left alone; a missing or
/// damaged one is an error (completion without a beginning is a bug).
#[cfg(feature = "tokio-runtime")]
pub async fn complete_layout_record<S: crate::storage::Storage + ?Sized>(
    storage: &S,
    pod_prefix: &str,
) -> Result<(), crate::error::PodError> {
    match read_layout_record(storage, pod_prefix).await? {
        Some(LayoutRecord::JsonLd) => Ok(()),
        Some(LayoutRecord::JsonLdProvisioning { .. }) => {
            storage
                .put(
                    &layout_record_key(pod_prefix),
                    bytes::Bytes::from_static(LAYOUT_RECORD_JSONLD.as_bytes()),
                    "text/plain",
                )
                .await?;
            Ok(())
        }
        None => Err(crate::error::PodError::NotFound(layout_record_key(
            pod_prefix,
        ))),
    }
}

/// Record a complete JSON-LD layout for a pod that has no record. Used by
/// embedders and tests that create a JSON-LD pod without
/// [`provision_pod`](crate::provision::provision_pod). Returns the layout now
/// in force; an existing record is never overwritten.
#[cfg(feature = "tokio-runtime")]
pub async fn record_layout<S: crate::storage::Storage + ?Sized>(
    storage: &S,
    pod_prefix: &str,
    layout: Layout,
) -> Result<Layout, crate::error::PodError> {
    if let Some(existing) = read_layout_record(storage, pod_prefix).await? {
        return Ok(existing.layout());
    }
    if layout == Layout::Legacy {
        return Ok(Layout::Legacy);
    }
    storage
        .put(
            &layout_record_key(pod_prefix),
            bytes::Bytes::from_static(LAYOUT_RECORD_JSONLD.as_bytes()),
            "text/plain",
        )
        .await?;
    Ok(Layout::JsonLd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_ld_body(html: &str) -> serde_json::Value {
        let start = html.find("application/ld+json").expect("ld+json tag");
        let tag_end = html[start..].find('>').expect("script >");
        let body_start = start + tag_end + 1;
        let body_end = html[body_start..].find("</script>").expect("/script");
        let body = html[body_start..body_start + body_end].trim();
        serde_json::from_str(body).expect("body parses")
    }

    #[test]
    fn contains_pubkey() {
        let html = generate_webid_html("abc123", None, "https://pods.example.com");
        assert!(html.contains("abc123"));
        assert!(html.contains("did:nostr:abc123"));
    }

    #[test]
    fn validate_accepts_valid() {
        let html = generate_webid_html("abc", Some("Alice"), "https://pods.example.com");
        assert!(validate_webid_html(html.as_bytes()).is_ok());
    }

    #[test]
    fn validate_rejects_missing_jsonld() {
        let html = "<!DOCTYPE html><html><body>no ld+json</body></html>";
        assert!(validate_webid_html(html.as_bytes()).is_err());
    }

    #[test]
    fn generate_with_issuer_embeds_oidc_triple() {
        let html = generate_webid_html_with_issuer(
            "abc",
            Some("Alice"),
            "https://pods.example.com",
            Some("https://op.example"),
        );
        assert!(html.contains("solid:oidcIssuer"));
        assert!(html.contains("https://op.example"));
    }

    #[test]
    fn extract_oidc_issuer_returns_issuer_id() {
        let html = generate_webid_html_with_issuer(
            "abc",
            Some("Alice"),
            "https://pods.example.com",
            Some("https://op.example"),
        );
        let iss = extract_oidc_issuer(html.as_bytes()).unwrap();
        assert_eq!(iss.as_deref(), Some("https://op.example"));
    }

    #[test]
    fn extract_oidc_issuer_absent_returns_none() {
        let html = generate_webid_html_with_issuer("abc", Some("Alice"), "https://p", None);
        let iss = extract_oidc_issuer(html.as_bytes()).unwrap();
        assert!(iss.is_none());
    }

    // --- Parity rows 154/155/165 ---------------------------------------

    #[test]
    fn emits_cid_service_when_issuer_present() {
        let html = generate_webid_html_with_issuer(
            "abc",
            Some("Alice"),
            "https://pods.example.com",
            Some("https://op.example"),
        );
        // Context namespaces are present.
        assert!(
            html.contains("https://www.w3.org/ns/cid/v1#"),
            "cid namespace missing"
        );
        assert!(
            html.contains("https://www.w3.org/ns/lws#"),
            "lws namespace missing"
        );
        // Service entry with LWS OpenIdProvider type.
        assert!(
            html.contains("lws:OpenIdProvider"),
            "lws:OpenIdProvider type missing"
        );
        // Service @id resolves against document URL (fragment #oidc).
        assert!(
            html.contains("https://pods.example.com/pods/abc/profile/card#oidc"),
            "service @id fragment missing"
        );
    }

    #[test]
    fn omits_cid_service_when_no_issuer() {
        let html = generate_webid_html_with_issuer("abc", Some("Alice"), "https://p", None);
        let body = json_ld_body(&html);
        assert!(
            body.get("service").is_none(),
            "service array must be absent without issuer"
        );
        assert!(
            !html.contains("lws:OpenIdProvider"),
            "OpenIdProvider must not leak when issuer absent"
        );
    }

    #[test]
    fn emits_primary_topic_of_and_main_entity_of_page() {
        let html =
            generate_webid_html_with_issuer("abc", Some("Alice"), "https://pods.example.com", None);
        let body = json_ld_body(&html);
        assert_eq!(
            body.get("foaf:isPrimaryTopicOf").and_then(|v| v.as_str()),
            Some(""),
            "foaf:isPrimaryTopicOf must be empty string (relative self-ref)"
        );
        assert_eq!(
            body.get("schema:mainEntityOfPage").and_then(|v| v.as_str()),
            Some(""),
            "schema:mainEntityOfPage must be empty string (relative self-ref)"
        );
        // Context must declare both predicates.
        let ctx = body.get("@context").expect("@context");
        assert!(ctx.get("isPrimaryTopicOf").is_some());
        assert!(ctx.get("mainEntityOfPage").is_some());
    }

    #[test]
    fn extract_cid_openid_provider_returns_endpoint() {
        let html = generate_webid_html_with_issuer(
            "abc",
            Some("Alice"),
            "https://pods.example.com",
            Some("https://op.example"),
        );
        let endpoint = extract_cid_openid_provider(html.as_bytes()).unwrap();
        assert_eq!(endpoint.as_deref(), Some("https://op.example"));
    }

    #[test]
    fn extract_cid_openid_provider_absent_returns_none() {
        let html = generate_webid_html_with_issuer("abc", Some("Alice"), "https://p", None);
        let endpoint = extract_cid_openid_provider(html.as_bytes()).unwrap();
        assert!(endpoint.is_none());
    }

    #[test]
    fn json_ld_body_is_valid_json() {
        // Regression guard against hand-escaping: whatever issuer/name we
        // feed in, the embedded body must parse with serde_json.
        for issuer in [None, Some("https://op.example/path?q=1&x=2")] {
            let html = generate_webid_html_with_issuer(
                "abc",
                Some(r#"Alice "Quoted" O'Neil"#),
                "https://pods.example.com",
                issuer,
            );
            let start = html
                .find("application/ld+json")
                .expect("ld+json tag present");
            let tag_end = html[start..].find('>').expect("script open >");
            let body_start = start + tag_end + 1;
            let body_end = html[body_start..].find("</script>").expect("script close");
            let body = html[body_start..body_start + body_end].trim();
            serde_json::from_str::<serde_json::Value>(body).unwrap_or_else(|e| {
                panic!("embedded JSON-LD failed to parse: {e}\n----\n{body}\n----")
            });
        }
    }

    // --- JSON-LD layout (JSS v0.0.231 parity) ----------------------------

    /// Port of JSS `checkSameAsLink` (`src/auth/did-nostr.js:513-549`): raw
    /// top-level keys, no `@context` processing, string / `{"@id"}` / array.
    fn jss_check_same_as_link(doc: &Value, pubkey: &str) -> bool {
        let want = format!("did:nostr:{}", pubkey.to_lowercase());
        let matches = |v: &Value| -> bool {
            match v {
                Value::String(s) => s.to_lowercase() == want,
                Value::Object(m) => m
                    .get("@id")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.to_lowercase() == want),
                _ => false,
            }
        };
        [
            "owl:sameAs",
            "sameAs",
            "schema:sameAs",
            "http://www.w3.org/2002/07/owl#sameAs",
        ]
        .iter()
        .filter_map(|k| doc.get(*k))
        .any(|v| match v {
            Value::Array(items) => items.iter().any(matches),
            other => matches(other),
        })
    }

    #[test]
    fn jsonld_card_matches_the_jss_shape() {
        let card = generate_webid_jsonld(
            "ab01",
            Some("ab01"),
            Some("Alice"),
            "https://pods.example.org/",
            Some("https://op.example.org"),
        );
        let webid = "https://pods.example.org/pods/ab01/profile/card.jsonld#me";
        let doc = "https://pods.example.org/pods/ab01/profile/card.jsonld";
        let pod = "https://pods.example.org/pods/ab01/";
        let mut expected = json!({
            "@id": webid,
            "@type": ["foaf:Person", "schema:Person"],
            "foaf:name": "Alice",
            "isPrimaryTopicOf": "",
            "mainEntityOfPage": "",
            "controller": webid,
            "owl:sameAs": { "@id": "did:nostr:ab01" },
            "inbox": format!("{pod}inbox/"),
            "storage": pod,
            "preferencesFile": format!("{pod}settings/prefs.jsonld"),
            "publicTypeIndex": format!("{pod}settings/publicTypeIndex.jsonld"),
            "privateTypeIndex": format!("{pod}settings/privateTypeIndex.jsonld"),
            "oidcIssuer": "https://op.example.org",
            "service": [{
                "@id": format!("{doc}#oidc"),
                "@type": "lws:OpenIdProvider",
                "serviceEndpoint": "https://op.example.org"
            }],
            "verificationMethod": [{
                "@id": format!("{doc}#nostr-key"),
                "@type": "Multikey",
                "controller": webid,
                "publicKeyMultibase": "feb" .to_string() + "ab01"
            }],
            "authentication": [format!("{doc}#nostr-key")],
            "assertionMethod": [format!("{doc}#nostr-key")]
        });
        // Compare the body, then the context separately (JSS's, plus `owl`).
        let ctx = card["@context"].clone();
        expected["@context"] = ctx.clone();
        assert_eq!(card, expected);
        let jss_terms = [
            ("inbox", json!({"@id": "ldp:inbox", "@type": "@id"})),
            ("storage", json!({"@id": "pim:storage", "@type": "@id"})),
            (
                "oidcIssuer",
                json!({"@id": "solid:oidcIssuer", "@type": "@id"}),
            ),
            (
                "authentication",
                json!({"@id": "cid:authentication", "@type": "@id", "@container": "@set"}),
            ),
            (
                "assertionMethod",
                json!({"@id": "cid:assertionMethod", "@type": "@id", "@container": "@set"}),
            ),
            (
                "publicKeyJwk",
                json!({"@id": "cid:publicKeyJwk", "@type": "@json"}),
            ),
            (
                "verificationMethod",
                json!({"@id": "cid:verificationMethod", "@container": "@set"}),
            ),
            (
                "service",
                json!({"@id": "cid:service", "@container": "@set"}),
            ),
            ("Multikey", json!("cid:Multikey")),
        ];
        for (term, def) in jss_terms {
            assert_eq!(ctx[term], def, "context term {term}");
        }
        assert_eq!(ctx["owl"], "http://www.w3.org/2002/07/owl#");
        assert_eq!(ctx["pim"], "http://www.w3.org/ns/pim/space#");
        assert_eq!(ctx["ldp"], "http://www.w3.org/ns/ldp#");
        // Superseded members are gone.
        assert!(card.get("solid:account").is_none());
        assert!(card.get("schema:identifier").is_none());
    }

    #[test]
    fn jsonld_card_without_an_issuer_omits_oidc_members() {
        let card = generate_webid_jsonld("ab", Some("ab"), None, "https://p.example.org", None);
        assert!(card.get("oidcIssuer").is_none());
        assert!(card.get("service").is_none());
        assert_eq!(card["foaf:name"], "Solid Pod User");
    }

    #[test]
    fn jss_back_link_check_accepts_the_jsonld_card_and_rejects_the_legacy_page() {
        let pk = "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let card = generate_webid_jsonld(pk, Some(pk), None, "https://p.example.org", None);
        assert!(jss_check_same_as_link(&card, pk));
        assert!(jss_check_same_as_link(&card, &pk.to_uppercase()));
        assert!(!jss_check_same_as_link(&card, "00"));
        // The legacy island carries schema:identifier only: JSS misses it.
        let html = generate_webid_html(pk, None, "https://p.example.org");
        let island = json_ld_body(&html);
        assert!(!jss_check_same_as_link(&island, pk));
    }

    #[test]
    fn the_nip98_elevation_needle_is_still_in_the_jsonld_card() {
        // `auth/nip98.rs::try_elevate` searches the profile text for
        // `feb<hex>` (ADR-124 D-2/D-3); the plain JSON-LD body must carry it.
        let pk = "ab".repeat(32);
        let text =
            generate_webid_jsonld_string(&pk, Some(&pk), None, "https://p.example.org", None);
        assert!(text.contains(&format!("\"publicKeyMultibase\": \"feb{pk}\"")));
    }

    #[test]
    fn parsers_accept_both_shapes() {
        let issuer = Some("https://op.example.org");
        let jsonld = generate_webid_jsonld_string(
            "ab",
            Some("ab"),
            Some("A"),
            "https://p.example.org",
            issuer,
        );
        let html =
            generate_webid_html_with_issuer("ab", Some("A"), "https://p.example.org", issuer);
        for body in [jsonld.as_bytes(), html.as_bytes()] {
            assert_eq!(
                extract_oidc_issuer(body).unwrap().as_deref(),
                Some("https://op.example.org")
            );
            assert_eq!(
                extract_cid_openid_provider(body).unwrap().as_deref(),
                Some("https://op.example.org")
            );
            assert_eq!(extract_nostr_pubkey(body).unwrap(), None);
        }
        // Leading white space before the `{` is tolerated.
        let padded = format!("\n  {jsonld}");
        assert!(extract_oidc_issuer(padded.as_bytes()).unwrap().is_some());
        // A `nostr:pubkey` triple (key provisioning) is read from the document.
        let mut v: Value = serde_json::from_str(&jsonld).unwrap();
        v["nostr:pubkey"] = json!("cd");
        assert_eq!(
            extract_nostr_pubkey(v.to_string().as_bytes())
                .unwrap()
                .as_deref(),
            Some("cd")
        );
        // Malformed plain JSON-LD is an error, not "absent".
        assert!(extract_oidc_issuer(b"{ nope").is_err());
    }

    #[test]
    fn validate_webid_jsonld_rules() {
        assert!(validate_webid_jsonld(b"{}").is_ok());
        assert!(validate_webid_jsonld(b"[]").is_err());
        assert!(validate_webid_jsonld(b"\xff").is_err());
        assert!(validate_webid_jsonld(b"{").is_err());
        let big = format!("{{\"x\":\"{}\"}}", "a".repeat(MAX_PROFILE_BYTES));
        assert!(validate_webid_jsonld(big.as_bytes()).is_err());
        // The HTML validator is unchanged.
        let html = generate_webid_html("ab", None, "https://p.example.org");
        assert!(validate_webid_html(html.as_bytes()).is_ok());
    }

    #[test]
    fn url_helpers_by_layout() {
        let base = "https://pods.example.org";
        assert_eq!(webid_url(base, "ab"), webid_legacy_url(base, "ab"));
        assert_eq!(
            webid_url(base, "ab"),
            "https://pods.example.org/pods/ab/profile/card#me"
        );
        assert_eq!(
            webid_document_url(base, "ab"),
            "https://pods.example.org/pods/ab/profile/card"
        );
        assert_eq!(
            webid_jsonld_document_url(base, "ab"),
            "https://pods.example.org/pods/ab/profile/card.jsonld"
        );
        assert_eq!(
            webid_url_for(base, "ab", Layout::JsonLd),
            webid_jsonld_url(base, "ab")
        );
        assert_eq!(
            webid_url_for(base, "ab", Layout::Legacy),
            webid_url(base, "ab")
        );
    }

    /// Golden bytes. The fixtures were produced by `origin/main`'s
    /// `generate_webid_html` / `generate_webid_html_with_issuer` (before the
    /// JSON-LD layout existed) for these exact inputs, so neither the old
    /// unsuffixed helpers nor the new `_legacy` ones can drift unnoticed.
    #[test]
    fn the_legacy_generator_output_is_byte_identical_to_main() {
        let pk = "ab".repeat(32);
        let plain = include_str!("../tests/fixtures/webid/legacy-card-plain.html");
        let issuer = include_str!("../tests/fixtures/webid/legacy-card-issuer.html");
        let base = "https://pods.example.org";
        assert_eq!(generate_webid_html(&pk, Some("Alice"), base), plain);
        assert_eq!(generate_webid_html_legacy(&pk, Some("Alice"), base), plain);
        assert_eq!(
            generate_webid_html_with_issuer(&pk, None, base, Some("https://op.example.org")),
            issuer
        );
        assert_eq!(
            generate_webid_html_with_issuer_legacy(&pk, None, base, Some("https://op.example.org")),
            issuer
        );
        assert_eq!(
            webid_url(base, &pk),
            format!("{base}/pods/{pk}/profile/card#me")
        );
        assert_eq!(
            webid_document_url(base, &pk),
            format!("{base}/pods/{pk}/profile/card")
        );
        let body = json_ld_body(plain);
        assert_eq!(body["schema:identifier"], format!("did:nostr:{pk}"));
        assert!(body.get("owl:sameAs").is_none());
    }
}
