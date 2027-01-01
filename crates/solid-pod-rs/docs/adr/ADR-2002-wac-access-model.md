---
id: ADR-2002
title: Ground access control on Web Access Control, not ACP
date: 2026-08-31
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: e093e88
owner: jjohare
review_trigger: a consumer or Solid interop target that requires ACP policy graphs, or a WAC-2.0 spec revision
repo: solid-pod-rs
domain: BASELINE-solid-pod-rs.md
lineage: No dedicated legacy record; distils the implicit access-model substrate that ADR-058 (WAC ACL parser hardening) and ADR-059 D6 (WAC-gate the git routes) both build on and never state as a choice.
---

# ADR-2002 — Ground access control on Web Access Control, not ACP

> Note 2026-11-21 (SP-PATCH-WRITE-REBASE, SP-PAR-276): a fixed-IRI-space design
> for the Write path of PATCH (read the stored body and the patch against a
> placeholder `https://patch-base.invalid/<path>`, write placeholder IRIs back
> as relative references, write JSON-LD back as JSON-LD) was attempted and
> withdrawn; PATCH is back at its previous behaviour (Host-derived base unless
> `public_base_url` is set; Turtle and N-Triples bodies only; `acl_targets_as_paths`
> for ACLs). Security review found four defects. (a) The stored body was read in
> the placeholder space while SPARQL patches are read with no base, so a client
> naming a triple by its real absolute URL matched nothing: an N3 patch got 409,
> but a SPARQL delete that matches nothing is ignored, so "replace value"
> returned 204 keeping the old triple and adding a duplicate, and a SPARQL
> `DELETE DATA` revoking an `acl:agent` returned 204 and left the grant. (b)
> Relativisation used `strip_prefix` on the origin string, so
> `https://patch-base.invalid.other.example/x`, `...invalid@h/x` and
> `...invalid:8443/x` became relative references, and literal datatypes were
> never relativised, leaking the placeholder host into stored data (the JSON-LD
> writer had the same flaw for `@type`). (c) An Append-only caller could append
> an absolute placeholder IRI that the owner's next Write PATCH rewrote into a
> same-pod reference. (d) With no origin configured a Turtle ACL's `<./a/>`
> (which denies) became `</a/>` (which grants) after any PATCH. Requirements a
> future design must meet: origin-equivalence when `public_base_url` is set; a
> loud refusal of an absolute-IRI delete that cannot match; relativisation by
> parsing URLs (origin compared as a whole), including literal datatypes; and a
> base no caller can name. The Write-path rebase onto a request `Host` when
> `public_base_url` is unset (SP-PATCH-WRITE-REBASE) and PATCH of JSON-LD and
> HTML-island bodies (SP-PAR-276) therefore remain open; setting
> `public_base_url` still closes the first for a deployment.

> Note 2026-11-21 (SP-PAR-276, second withdrawal): a later attempt, PATCH of stored JSON-LD and HTML data islands
> against the configured origin, was also withdrawn (commit 6d976fc reverted; PARITY row 276 is `missing` again;
> nothing of its `jsonld_patch.rs` was kept). Review found three defects. (1) The write-back emitted a bare
> top-level array with no `@context` and full-IRI keys, while `extract_oidc_issuer` and `extract_nostr_pubkey`
> (`webid.rs`, about line 207) read a top-level object, so any PATCH to a WebID profile card (stored as HTML with a
> JSON-LD island; SolidOS edits names this way) broke Solid-OIDC login and the Nostr binding; non-IRI keys were
> dropped and `@list` was flattened, all answering 204. (2) JSON-LD ACLs became patchable and a SPARQL
> `DELETE DATA` that matched nothing answered 204, so a revocation could report success and leave the grant. The
> claim that this matched JSS was wrong: JSS answers 409 "Triple to delete not found" for both dialects
> (`src/patch/quads.js`, about line 161 in the reference clone). (3) The island was located by string search, not
> by an HTML parser. Requirements for a future attempt: write-back preserves the stored document's shape
> (`@context`, compaction, a top-level object, `@list`), as JSS does; a delete that removes fewer triples than it
> names answers 409 in both dialects; the island is located with a
> real HTML parser and by the same locator the readers use (`webid.rs` and the conneg reader).

> Note 2026-11-21 (SP-PAR-265, SP-PAR-288): relative `acl:accessTo` / `acl:default`
> targets are read differently by the two ACL syntaxes while no pod origin
> (`public_base_url`) is configured. A JSON-LD ACL is expanded
> (`crates/solid-pod-rs/src/wac/jsonld_acl.rs`), which resolves `./a/` against
> the ACL's own path whatever the configuration; a Turtle ACL is read as written
> and leaves `./a/` unresolved, so it denies. Absolute IRIs deny in both, and
> with a configured origin (`wac::AclBase`) both resolve identically, an origin
> match being required for an absolute IRI. This is not a cross-origin leak
> (a relative reference can only name this pod); it is an inconsistency to close
> by resolving Turtle relative targets the same way or by requiring an origin.

> Note 2026-11-21 (SP-PAR-290, implemented as an opt-in): the container-ACL location is now a setting,
> `--acl-layout sidecar|inner|both`, default `sidecar` (unchanged behaviour); the four requirements above are met
> as follows. (a) `both` reads the sidecar first and falls back to the inner file only when the sidecar is
> absent, so a pod with two differing copies is read as it always was (the sidecar governs). (b) Nothing is honoured
> automatically: the default ignores inner files, and `--acl-layout-report` lists every inner ACL, both-form
> container (and whether they differ) and sidecar-only container for operator review before opting in. (c) The
> refusal to create beneath an ACL or meta document lives in `Storage::put` and `create_container` of the
> filesystem and memory backends (`wac::path_beneath_sidecar`), so HTTP, MCP and provisioning all pass it;
> DELETE beneath stays allowed for repair. (Corrected 2026-11-21: this
> sentence first said a `git push` into a pod working tree needed the git route's Write grant. That was wrong: `handle_git`
> (`solid-pod-rs-server/src/lib.rs`, the `is_write()` refusal before any credential is read) refuses every
> `git-receive-pack` and its `info/refs` discovery with 403 `push_not_served` for every caller, and the only route that
> rewrites working-tree files, `POST /_git/{pubkey}/discard`, requires the pod owner. So no request reaches the
> working tree without the owner, and a pushed `.acl` cannot arise through this server. A deployment that adds its own
> pod-push route writes files without passing `Storage`, so it must require the pod owner, not a Write grant.)
> (d) A directory at an ACL key reads as absent (`resolver::read_acl_key`); a read failure that is not a directory,
> such as a permission error, still denies. Under `inner` and `both`, writing the sidecar form of a container
> additionally requires Control on the container's inner form (`enforce_write_inner`), because that sidecar is, or
> can become, the live ACL. Tests: `crates/solid-pod-rs-server/tests/acl_layout_*.rs`.

> Note 2026-11-21: three open decisions recorded here, none changed by code.
> (1) SP-ACL-REVIEW-02, whether a Web-Ledger fee is for *admission* or for
> *successful service*. Today it is debited at admission
> (`charge_granted_payment`, `crates/solid-pod-rs-server/src/lib.rs`, called from
> `enforce_write_ctx` / `enforce_read_ctx`; `handlers/pay.rs`) before the handler
> runs, so a request that then fails is still charged. Options: keep (simple,
> never serves unpaid), refund on failure (needs an idempotent credit path and a
> hook on every handler exit), or debit after serving (can serve a request
> unpaid, reversing "never serve unpaid"). A product choice.
> Decided by the owner 2026-11-21: the fee is for *admission*. It is debited
> when access is granted, before the handler runs, and is not refunded if the
> request then fails; clients should treat a paid request as spent whatever
> its status. (2)
> SP-APPEND-UNBOUNDED, the deployment policy for `acl:Append`: with no quota
> configured an Append-only agent can grow a resource without bound (only the
> 4 MiB RDF parse cap limits it, indirectly), and the per-resource lock is
> in-process. Options: require a quota when Append grants exist, or add a size
> cap for append-only writers. (3) SP-PAR-290, container ACL location: this server reads a container's ACL
> only at `<container>.acl` (`crates/solid-pod-rs/src/wac/resolver.rs`,
> `acl_sidecar_key`). A pod migrated from the reference JavaScript server's
> layout (`<container>/.acl`) MUST have its container ACLs moved to the sidecar
> location: an inner ACL is not read, so the container inherits its parent's
> access (verified 2026-11-21: with a public root ACL, a private `/docs/.acl`
> leaves `/docs/a.txt` readable). Reading both locations was implemented and
> withdrawn on 2026-11-21. The requirements a future change must meet: (a) pods
> provisioned by v0.5.0-alpha.10 to .22 hold both copies (`/_admin/provision`
> wrote the sidecar and an inner "courtesy" copy) and owners' edits touch only
> the sidecar, so those pods have differing pairs, and "both present and
> different" must not deny them on upgrade. (b) An inner ACL could be created
> without Control in early releases (Append via POST with a Slug before
> v0.5.0-alpha.4, Write via PUT before v0.4.0-alpha.16), so honouring existing
> inner files can grant access nobody with Control chose: a migration needs an
> operator-reviewed list of inner files, not an automatic read. (c) Nothing may
> be creatable beneath an ACL or meta document (`/docs/.acl/x`), including
> through the MCP tool paths; a request-path check in the HTTP middleware alone
> does not cover them. (d) A directory at an ACL key must not read as an error:
> this is a pre-existing lock-out, still OPEN, where an agent with Write on a
> parent can create `/docs.acl/x` (a directory at the sidecar key), after which
> the resolver's read of that key fails and everything under `/docs/` is
> unavailable with no HTTP repair (remove the directory on disk). Whether inner
> ACLs are honoured is an owner decision with risk on both sides.

> Note 2026-11-21 (review of the remoteStorage addition): two policy choices are
> open, none changed by code. (1) Stored HTML on the pod origin over LDP.
> `crates/solid-pod-rs-server/src/lib.rs` `handle_get` serves a container's stored
> `index.html` to a browser (`accept_includes_html`) and stored `text/html` with the
> live-reload script injected (`inject_live_reload`, `--live-reload`), so a writer
> with Write on a container can have script run as the pod origin. LDP responses now
> carry `X-Content-Type-Options: nosniff` (applied app-wide in the `CorsHeaders`
> middleware) but are not sandboxed, because the pod serves websites from storage by
> design; the remoteStorage route, whose writers are third-party apps holding scoped
> tokens, is sandboxed and its active types are forced to download. Options: keep as
> is; sandbox stored HTML on LDP unless a pod opts in (breaks static sites by
> default); serve stored HTML from a separate origin. The mashlib data browser and
> the other bundled pages are generated by the binary, not pod storage, and are
> unaffected. (2) The remoteStorage quota bucket: `pod_name_from_path` takes the first
> path segment, so `/remotestorage/...` is accounted under a pod named `remotestorage`,
> separate from the pod's own quota. Options: keep it a separate bucket (it can be
> limited on its own, and is not limited at all if no quota is configured for that
> name), or account it to the pod whose owner minted the tokens. An owner decision.

> Note 2026-11-21 (decision taken, SP-LDP-HTML-SANDBOX): the owner chose to sandbox
> stored HTML on LDP by default, with an opt-out. Implemented in
> `crates/solid-pod-rs-server/src/lib.rs` (`sandbox_stored`): a stored resource of a
> type that is not on the passive allowlist (`remotestorage::is_passive_type`, replacing
> the deny-list `is_active_type`: multi-valued, missing and unlisted types are sandboxed) is served with
> `Content-Security-Policy: default-src 'none'; sandbox` and is not forced to download,
> so it still renders, runs no script and has an opaque origin. Applied wherever stored
> bytes are sent (plain resource, a container's `index.html`, a negotiated
> representation; GET and HEAD). `--serve-active-content` / `JSS_SERVE_ACTIVE_CONTENT`
> restores the earlier headers and never applies under `/remotestorage/`
> (`remotestorage::harden_ldp` stays unconditional). Pages the binary generates or
> embeds (Mashlib wrapper, forge UI) keep their own headers. Tests:
> `crates/solid-pod-rs-server/tests/ldp_active_content.rs`. Option (1) above is closed;
> option (2), the quota bucket, is still open. (Written 2026-11-21 on branch
> `parity3/2026-11-21`; brought onto `fix/estate-audit-2026-12-20` on 2026-12-21.)

## Context

Solid specifies two mutually-exclusive authorisation systems: Web Access
Control (WAC, `acl:` triples per resource) and Access Control Policy (ACP,
a policy/matcher graph under `acp:`). A pod must pick one; a resource server
cannot half-honour both without ambiguous evaluation. The crate wires its
authorisation decision entirely through a WAC evaluator, extended with the
non-standard "WAC 2.0" client/issuer/payment condition gates.

## Decision

Access control is WAC and only WAC. The evaluator lives in `wac/` and reads
`http://www.w3.org/ns/auth/acl#` documents (`wac/mod.rs:1`, mode mapping at
`wac/mod.rs:167`); local extensions add client, issuer and payment condition
gates (`wac/conditions.rs`, `wac/payment.rs`) as *additional* WAC constraints,
never an ACP policy graph. No `acp:` vocabulary, matcher, or policy resolver
is implemented anywhere in the workspace. Any new access rule is expressed as
a WAC authorisation or a WAC 2.0 condition, not an ACP policy.

## Consequences

- Forecloses ACP: pods authored against ACP-only clients (some CSS
  deployments) are not interoperable here without a new evaluator; that is
  accepted, not a defect.
- The condition extensions are a private dialect — an interop partner must
  understand the WAC 2.0 client/issuer/payment predicates, which are not in the
  ratified WAC spec.
- Keeps one evaluation path, so `enforce_read`/`enforce_write` have a single
  semantics to audit; a second (ACP) path would double the authorisation
  attack surface.
- Locks the crate to WAC's per-resource-ACL inheritance model; pod-wide policy
  changes mean touching ACL documents, not one policy graph.

## Verification

- `wac/mod.rs:1` header declares a Web Access Control evaluator; `wac/mod.rs:167`
  maps `acl:Read`/`acl:Write` modes.
- `grep -rin "ns/solid/acp\|AccessControlPolicy\|acp#" crates/ --include=*.rs`
  returns nothing at `e093e88` — no ACP implementation exists.
- Condition gates present: `wac/conditions.rs`, `wac/client.rs`,
  `wac/issuer.rs`, `wac/payment.rs`.

## Closeout extension — 2026-09-04

Work packages: CP-04/08. Accountable owner: the existing owner above, with storage, identity and release maintainers for consumer acceptance. Historical status axes and verified commits are preserved; no deployment is re-certified.

The WAC choice is retained. Parser rejection, effective ACL resolution and delivery caching are different contracts: prior local probes show malformed child policy can fall through to a permissive ancestor, while the forum edge advertises successful private responses as publicly cacheable.

**Acceptance condition:** Exercise missing versus malformed policy, inheritance, sidecar control, delegation and grant removal on each consumed version. Verify denial through caches and restart. Preserve the deliberate private condition dialect; this review does not assess current external standards conformance.

Dependencies: CP-01 release identity and CP-04 effective authority. Reopen when the governed implementation, adapter, dependency, feature or deployment profile changes. See the [storage review](../../../../../VisionFlow/docs/estate-review/storage-and-authority.md) and [source revalidation](../../../../../VisionFlow/docs/estate-review/evidence/pod-closeout-snapshot.json). Scoped implementation status does not close these cross-service requirements.

## Acceptance progress — 2026-09-05

**Implemented.** Delivery caching is now keyed on the response's *audience*
rather than its media type.

The finding: `cache_control_for` decided the header from `content_type` alone.
RDF variants got `private, no-cache, must-revalidate`; everything else — a
private JPEG, a PDF, an octet-stream in an authenticated container — went out
with **no `Cache-Control` header at all**. Under RFC 9111 §4.2.2 a response
carrying no explicit freshness information may be cached heuristically, and
with no `private` directive a *shared* cache is free to store it and re-serve
it to a different user. A private response was therefore advertised as
publicly cacheable.

`crates/solid-pod-rs/src/ldp.rs` gained `ResponseAudience` (`Public` /
`Private`), `CACHE_CONTROL_PRIVATE = "private, no-store"`, and
`cache_control_for_response(content_type, audience)`. A private response
always yields a value, so a caller emitting `Some(v)` cannot accidentally
leave one unmarked. `private` forbids a shared cache from storing it;
`no-store` forbids any cache from writing it to disk — applied together
because a pod's private resources are exactly the class of data that must not
survive in an intermediary. `cache_control_for` is retained with its
limitation documented in place.

**Implemented at the server layer.** `enforce_read_ctx` now returns the
audience it computed while it already held the resolved ACL: it re-evaluates
the *same* document with `web_id: None` to answer "could an anonymous client
have received this body?". This is pure and adds no I/O. A sidecar read
(elevated to `Control`) is forced `Private` regardless of what the ACL says,
since it discloses the whole authorisation graph; a payment-gated read fails
the anonymous evaluation for want of a balance and so classifies correctly
too. `handle_get` applies the policy on every response branch — index.html
negotiation, the RDF container listing, both mashlib wrappers, the RDF
content-negotiation branch and the verbatim body — and adds
`Vary: Authorization` on private responses so a cache keyed on the request
cannot fuse an authenticated body with the anonymous denial for the same URL.
`set_cache_policy` never overwrites a `Cache-Control` a handler set
deliberately.

The fix is deliberately not "mark everything private": an authenticated read
of a world-readable resource stays `Public`, because an anonymous client would
have received identical bytes. Being conservative there would have been a
caching regression dressed up as a security fix.

**Tests + results.** `crates/solid-pod-rs-server/tests/cache_control_policy.rs`,
10 tests, all passing, driven end-to-end through `build_app` +
`actix_web::test` with NIP-98-authenticated requests against an in-memory pod
seeded with a public and a private tree:

- *the finding* — `private_binary_response_is_not_publicly_cacheable` (the
  exact response that previously carried no header at all) and
  `private_pdf_response_is_not_publicly_cacheable`.
- *RDF strengthened* — `private_rdf_response_is_no_store_not_merely_no_cache`:
  the old RDF policy forbade re-use without revalidation but still permitted
  storage.
- *cache keying* — `private_responses_vary_on_authorization`.
- *no caching regression* — `public_rdf_keeps_the_rdf_policy`,
  `public_binary_is_left_to_ordinary_caching`,
  `an_authenticated_read_of_a_public_resource_stays_public`.
- *containers and sidecars* — `a_private_container_listing_is_not_publicly_cacheable`
  (the listing discloses child names, so it is as sensitive as the bodies),
  `an_acl_sidecar_read_is_always_private`.
- *the policy function* — `the_policy_function_never_leaves_a_private_response_unmarked`
  across seven media types including the empty string.

Full workspace: 1801 passed, 0 failed. Clippy clean.

**Receipts.** `../estate-closeout/2026-09-05/test-run.md`.

**Note on the WAC decision itself.** Unchanged and unaffected: no ACP
implementation was added, and `grep -rin "ns/solid/acp\|AccessControlPolicy\|acp#"
crates/ --include=*.rs` still returns nothing. The missing-versus-malformed
policy half of this ADR's acceptance condition is discharged under
[ADR-2005](ADR-2005-fail-closed-untrusted-parsing.md), whose typed
`PolicyOutcome` this crate's read path now consumes.

**Remaining.** (a) The **forum edge** is where the "private responses
advertised as publicly cacheable" finding was originally observed, and it is
not in this repository — it lives in `nostr-rust-forum`
(`crates/nostr-bbs-pod-worker`), which pins
`solid-pod-rs =0.5.0-alpha.7, features = ["core"]`. `ResponseAudience` and
`cache_control_for_response` are `core`-compilable so that tier can adopt the
same policy, but doing so needs a published version to pin; no version was
bumped here. The edge finding therefore stays open. (b) Verification *through
a real cache* and *across a restart*, as the closeout condition asks, is a
deployed-tier check these in-process tests do not perform. (c) Delegation and
grant-removal scenarios on each consumed version remain a cross-service
(CP-01) requirement. (d) `activation_status` unchanged.

**Governed paths changed.** `crates/solid-pod-rs/src/ldp.rs`,
`crates/solid-pod-rs/src/lib.rs`, `crates/solid-pod-rs-server/src/lib.rs`.
New: `crates/solid-pod-rs-server/tests/cache_control_policy.rs`.
`verified_commit` unchanged.

## 2026-12-20 options note (estate audit wave 2)

Three register rows are owner decisions. Nothing here changes code or a status field above, and no option is recommended; line numbers are at branch `fix/estate-audit-2026-12-20`, `crates/solid-pod-rs-server/src/lib.rs` unless stated. Each is now pinned by a test in `crates/solid-pod-rs-server/tests/owner_decisions_pinned.rs` (names end `_pinned_pending_owner_decision`), so a ruling shows as a test diff.

**SP-PATCH-WRITE-REBASE.** Today `handle_patch` (2403) builds `base_iri` from `scheme::request_origin` (2429); with `public_base_url` unset the Write path re-serialises the whole stored graph against that Host-derived base, so a Write holder without Read, sending an insert-only SPARQL Update with `Host: evil.example`, has every stored relative IRI rebased onto the attacker's origin, comments and prefixes dropped and the type forced to `text/turtle`. The Append-only path does not (see `patch_append_bytes.rs`). Option 1, require a configured base: refuse a Host-derived base on the Write path of PATCH (a branch beside `append_only`, 2490, and the `state.public_origin()` check near 2512), or refuse to start without `public_base_url`. Cost: a library or dev deployment with no origin loses Write-path PATCH (or fails to start); the earlier attempt to fix it in code (c0f4ff2, reverted 003075c, first note above) failed on four defects, so a refusal is the small change and a relative-form write-back is design-sized. A deployment sees a 4xx on PATCH, or a start-up error naming the missing setting; a Stratum node already sets one. Option 2, accept as integrity damage within the writer's grant: no code change; a Write holder can already replace the body by PUT, and setting `public_base_url` closes it per deployment. A deployment sees today's behaviour, documented. Test: `today_write_only_insert_patch_rebases_relative_iris_onto_host_pinned_pending_owner_decision` (flips from 204 and a rebased body to a refusal and an unchanged body under option 1).

**SP-APPEND-UNBOUNDED.** Re-verifies the options already recorded above (note of 2026-11-21, item 2; 92a8d5d). `append_to_stored` (2920) has no size cap of its own; the Append branch of `handle_patch` reserves quota (`reserve_quota_for_size`, about 2550) only if `AppState.quota` (499) is set, which it is not by default. The only bound is indirect: both parses inside `append_to_stored` are capped by `rdf_input::MAX_RDF_INPUT_BYTES` (4 MiB, `crates/solid-pod-rs/src/rdf_input.rs:47`), so a resource past it answers 409 `APPEND_UNSUPPORTED` and cannot be appended to. The resource lock is per process. Option 1, a deployment quota: configuration only (`quota_enforcement.rs` covers the mechanism); a deployment sees the quota refusal at its limit; it does not stop growth in a deployment that sets none. Option 2, a size cap for append-only writers: a check in the Append branch of `handle_patch` against the stored length plus the insert, with a configured limit (new setting, default to be chosen); a deployment sees a refusal below the 4 MiB parse cap. Neither addresses several server processes on one store, which needs a storage-level conditional write. Tests: `today_append_only_agent_grows_a_resource_without_a_cap_pinned_pending_owner_decision` (about 2.4 MB from a 1 KB seed, six 204s; the final append flips under option 2) and `today_append_past_the_parse_cap_is_refused_pinned_pending_owner_decision` (409 at 4 MiB + 1 byte, nothing written).

**SP-ACL-LAYOUT-RESIDUALS** (opt-in `--acl-layout inner|both`, SP-PAR-290). Option 1, accept and document: no code change; operators are told that (a) under `both`, with Control inherited from the root, `/docs.acl` can be written before `/docs/` exists and then governs it (the lock-out guard only requires that the author stays in), (b) under `inner` an agent granted Control only by a plain file's own ACL cannot edit that ACL, and (c) copying sidecar text into the inner location changes what a relative `<./>` means. Option 2, change the layouts: for (a), refuse a container sidecar while its container is absent, in `enforce_write_inner` (1365; the layout branch at about 1388) or `Storage::put`; for (b), stop `enforce_write_inner` treating a plain file's `<file>.acl` as a container sidecar (it demands Control on `<file>/.acl`, which does not exist); for (c), rewrite relative targets when a document is moved between locations, which is design-sized. Cost: behaviour change for pods already on the opt-in layouts; a deployment sees new refusals for (a) and new success for (b). Tests: `today_sidecar_acl_can_be_written_before_its_container_exists_pinned_pending_owner_decision` and `today_control_from_a_files_own_acl_does_not_suffice_under_inner_layouts_pinned_pending_owner_decision`. Finding while pinning: at this branch (b) refuses under `inner` only; under `both` the file's own ACL still grants (201) because the walk for `<file>/.acl` also probes the sidecar form, so the register's "inner/both" is accurate for `inner` alone. (c) is not pinned: it is a property of text moved by hand, not of a request. Existing coverage that stays as is: `acl_layout_security.rs` (P1 to P3) and `acl_layout_today.rs`.

## 2026-12-21 options note (estate audit wave 2)

Further register rows are owner decisions, recorded beside the three above. Nothing here changes a status field above, and no option is chosen; each is pinned by a test whose name ends `_pinned_pending_owner_decision`, so a ruling shows as a test diff.

**SP-WEBID-SCHEME-ONLY (residual: the WebID issuer binding).** The scheme part is fixed (`oidc::extract_webid` requires an absolute `http(s)` URL with a host, e12ac6f), and the binding check reads the profile as RDF (`oidc::check_webid_profile_declares_issuer`, `verify_webid_issuer_binding`, 020aa02), but no verification path calls it: `verify_access_token` accepts a token whose WebID profile names another issuer, so any issuer whose keys a caller trusts can assert any WebID. The server dispatches no OIDC access token today (SP-OIDC-02, ADR-2003), so this reaches embedders of the library only. Option 1, bind by default: `verify_access_token` (or a new default entry point) takes a `WebIdProfileSource`, fetches the profile through the SSRF-guarded fetch and calls the check; cost: an API change for every caller, one profile fetch per token (cacheable per WebID), and a failure mode when the profile host is down. Option 2, keep the binding as the embedder's explicit second step: no code change; `verify_access_token`'s documentation says in its first line that it does not bind the WebID to the issuer and names `verify_webid_issuer_binding`; any route the server later adds for OIDC tokens must call it. Test: `crates/solid-pod-rs/tests/oidc_owner_decision_pinned.rs::today_a_token_whose_webid_profile_does_not_declare_its_issuer_is_accepted_pinned_pending_owner_decision` (flips from accepted to refused under option 1).

**SP-NIP98-REPLAY-FILL (how insertions into the NIP-98 replay store are limited).** Re-verified: the server (`nip98_verify_and_record`, `crates/solid-pod-rs-server/src/lib.rs`) and the forge (`auth::resolve_agent`) record an event id only after `nip98::verify_at` has accepted the whole event (kind 27235, lower-case hex fields, `created_at` within ±60 s, the `u` tag equal to this server's URL for the request, the method, the payload hash when a body is bound, then the BIP-340 signature); tests `nothing_enters_the_replay_store_before_the_event_fully_verifies` in both crates show unsigned, wrong-kind, other-URL, other-method, out-of-window and other-body events leave a fresh store empty. What remains is unarguable arithmetic: any key may sign, so an attacker needs only valid events for this server's URL inside the window. The default store holds 10,000 ids for 122 s, so about 82 such events a second keep it full (`sizing_floor`), after which every new NIP-98 login is refused (fail closed, ADR-2006). Measured on this branch in a release build on one core of a Xeon Gold 6154: signing about 15,000 events a second (the store fills from empty in under a second of one core, and stays full for about 0.5% of a core), the server verifying and recording about 12,700 a second, and the full-store refusal path about 7,100 a second (each refusal rescans the store for expired ids). The store now counts refusals (`Nip98ReplayCache::capacity_refusals`) and logs one `warn` at most every 60 s while full. The git smart-HTTP bridge (`solid-pod-rs-git` `auth.rs`) verifies NIP-98 with no replay store at all, so it is outside this question. Option 1, a per-address insertion limit using the trusted-proxy rule (`scheme::client_ip_with`, last `X-Forwarded-For` entry behind `--trust-proxy`): at most N new ids per address per window before verification results are recorded; cost: a second bounded map, and an attacker with many addresses (or IPv6 /64s) still fills the store, so the limit wants a prefix granularity choice. Option 2, a bounded store with a stated eviction (for example evict the oldest, or the oldest from the busiest address): logins are never refused for capacity, but an evicted id becomes replayable for the rest of its window, which reverses ADR-2006 and must be stated as an accepted replay risk. Option 3, a shorter window: the TTL follows `TIMESTAMP_TOLERANCE` (`MIN_TTL_SECS = 2 × tolerance + 2`), so ±15 s gives a 32 s TTL and raises the fill rate to about 313 a second at the same capacity (or the capacity can grow); cost: clients with clock skew beyond the tolerance are refused, and JSS parity (±60 s) is lost. The options combine (1 with 3 is the usual pairing). Test: `crates/solid-pod-rs/tests/nip98_replay_owner_decision_pinned.rs::today_valid_signed_events_from_fresh_keys_fill_the_replay_store_and_lock_out_logins_pinned_pending_owner_decision` (flips to a successful legitimate login under options 1 and 2; its arithmetic changes under 3).

## 2026-12-21 decision note (estate audit wave 2): SP-NIP98-REPLAY-FILL

**Who decided.** The estate's owner said on 2026-12-21 "keep pushing on, follow your own recommendations and re-engineer around the design toward best utility". The design below is the coordinating agent's recommendation, applied by an engineering agent under that general instruction; the owner did not choose it in their own words and may reverse it. It closes the options note of 2026-12-21 above, whose pinning test (`nip98_replay_owner_decision_pinned.rs`) is replaced by tests of the new behaviour, since the decision is now made. Nothing above is rewritten; no header field changes.

**What the store is for.** Stopping a captured NIP-98 request being replayed while its event still verifies. It is not a rate limiter, and its fullness must not refuse anyone but the party that filled it.

**Design as built** (`crates/solid-pod-rs/src/auth/replay_guard.rs`, `Nip98ReplayGuard`, feature `nip98-replay`):

1. *Partitioned accounting.* Every admitted event id counts against its signing key (default 1,024 live ids), its client address (an IPv4 address or IPv6 /64, 2,048) and its client network (an IPv4 /24 or IPv6 /48, 8,192). Only the key's holder can add ids to a key's partition (a replay of someone else's event is refused before it takes a slot). The address is the one the server trusts under the rule of `dbaf7d1` (`scheme::client_ip`: the socket peer, or with `--trust-proxy` the last `X-Forwarded-For` entry); a forwarded header from an untrusted peer is never read. A full partition refuses only requests that fall in it, as `ReplayError::RateLimited`, which the server, forge and git bridge answer `429` with `Retry-After` (seconds until that partition's oldest id expires). A replay is still unauthenticated (401).
2. *Shorter memory, same window.* An id is kept until its event stops verifying, `created_at + max_age_secs` (`Nip98Window::valid_until`), judged on the verifier's own clock, instead of a fixed 122 s from first sight: about 60 s for an on-time client, at most 120 s for an event dated 60 s ahead. The window itself stays ±60 s by default and is configurable (`SOLID_POD_NIP98_MAX_AGE_SECS`, `SOLID_POD_NIP98_MAX_FUTURE_SECS`, each at most 60). Why not shorter: NIP-98 suggests 60 s; JSS, the forum (`nostr-bbs-core` `TIMESTAMP_TOLERANCE`) and Stratum (`RequestPolicy::DEFAULT_MAX_CLOCK_SKEW`) all accept ±60 s; and the forum's 17-vector corpus (`contracts/nip98/v1`, vendored as `crates/solid-pod-rs/tests/vectors/nip98/`) fixes the age side at exactly 60 s (`age-at-limit` accepts 60 s, `age-expired` refuses 61 s; test `which_windows_pass`). The corpus does not constrain the future side below 60 s, but a shorter future side would refuse clients whose clocks run a little fast that every peer accepts, and gains only a shorter life for future-dated ids, which the partitions already bound; so it stays 60 s, and an operator may shorten it.
3. *Global bound.* At most 65,536 live ids (`SOLID_POD_NIP98_REPLAY_MAX_SIZE`). When reached, expired ids go first; then the guard evicts the live id nearest expiry *within the fullest client network* and never refuses. Exposure: the evicted id could be replayed for the rest of its window (`valid_until − now`, at most 60 s for an on-time event), and only by someone holding a captured copy of that request. Why the partitions make that unreachable for an attacker who is not also rate-limited: reaching the bound needs 65,536 live ids at once, and every address holds at most 2,048 and every network at most 8,192, so it takes at least 32 addresses in at least 8 networks, each at its share and so each already refused `429` for new ids. When it is reached, eviction takes from the network holding the most ids, which during a flood is a flooding network; replaying a flooder's own event authenticates only as the flooder's key, which gains nothing. An honest id is evicted only if the honest client's network holds at least as many live ids as every other network: a flood must be spread over at least `65,536 / h` networks to reach a network with `h` live ids (6,554 networks for `h` = 10). *Where the argument stops:* an attacker with that many real networks (a large botnet, or many IPv6 /48s; a free tunnel-broker /48 counts as one network) can make an honest id replayable for the rest of its window. It cannot lock anyone out by doing so. Evicting the globally oldest id instead would have exposed honest ids to a 32-address flood, because an honest on-time id expires before a flooder's future-dated one; that is why the eviction is chosen per network.
4. *One implementation, three call sites, one instance.* The server builds one guard (`NIP98_GUARD`) and gives it to all three: the pod routes (`nip98_verify_and_record`, `crates/solid-pod-rs-server/src/lib.rs`), the forge (`ForgeService::with_nip98_guard`, called through `auth::resolve_agent_guarded`, `crates/solid-pod-rs-forge/src/auth.rs`), and the git bridge, which had no replay check (`BasicNostrExtractor::with_replay_guard` / `authorise_from`, `crates/solid-pod-rs-git/src/auth.rs`). Git clients reuse one credential across a clone or fetch, so an event signed for method `*` (`MatchPolicy::GitLenient`) may serve up to 32 requests inside its window and only from the address of its first use (`admit_session`); any other event is single-use there too.
5. *Measured* (`crates/solid-pod-rs/tests/nip98_replay_partitions.rs`; rates assume the attacker's best case, ids future-dated by 60 s so each lives 121 s). Before: about 82 valid events a second from any keys at any address refused every NIP-98 login on the server. After: from one address, 17 a second keeps that address's own partition full, and no rate affects any other address; one /24 (four or more addresses) at 68 a second affects only that /24; the global bound needs 542 a second across at least 32 addresses in 8 networks and refuses no one; evicting an honest id needs a flood across at least 65,536/h networks. The tests show, with signed events, an honest key at another address still logging in while fresh keys flood from one address and from many, and, at the shipped sizes, that evictions take only flooding ids. Remaining exposure, shown as a test (`the_remaining_exposure_a_thinly_spread_flood_can_evict_an_honest_id`): an attacker with many real networks can evict an honest id. An operator behind a reverse proxy without `--trust-proxy` puts every client in one address partition; the upgrade note says so.

`Nip98ReplayCache` and the `ReplayStore` seam (ADR-2006) remain, unchanged, for embedders; no in-repo tier uses them now. Register row `SP-NIP98-REPLAY-FILL`: fixed on `fix/estate-audit-2026-12-20`, pending review and merge.

## 2026-12-21 note (estate audit wave 2): independent review of SP-NIP98-REPLAY-FILL, never-evict restored as the default

**Who decided.** The redesign recorded in the decision note above, and this correction of it, are the coordinating agent's recommendation under the owner's general instruction of 2026-12-21. The owner did not choose either in their own words and may reverse them. Nothing above is rewritten; no header field changes.

**The principle this note holds the guard to.** Replay protection must never be worse than the non-evicting store the guard replaced (ADR-2006: "an unexpired entry is never evicted"), for any party that does not share the victim's exact client address. Availability improvements are welcome only within that. Where the two conflict, replay protection wins by default, and the operator may choose otherwise explicitly once such a choice exists.

**What the first independent review (2026-12-21, of `21d40ac` and the three commits after it) found.** Its verdict was "not mergeable as it stands".

1. *HIGH.* Evicting the id nearest expiry in the fullest network took honest on-time ids (about 61 s left) before an attacker's future-dated ids (121 s). With 5 addresses inside the victim's /24 and 32 elsewhere (37 addresses, about 542 events a second), a victim's live id was evicted and replayed (A1). Against a victim behind a large NAT holding 500 ids, 132 IPv6 /48s were enough (A2). The 65,536/h networks bound stated in the note above held only for an attacker with no presence in the victim's network. A replay of a private `GET` hands over the private body.
2. *HIGH.* Behind a reverse proxy without `--trust-proxy`, every client shared one 2,048-id address partition. Honest capacity fell from about 82 to about 34 requests a second, and the lockout cost from 82 to 17 events a second (A4). Nothing warned. Stratum launches the pod that way.
3. *MEDIUM-HIGH.* Callers with no address (`ForgeService::resolve_agent`, `GitAuth::authorise`) shared one uncapped network. One host evicted an honest id (A3), a silent replay regression for embedders.
4. *MEDIUM.* `SOLID_POD_NIP98_REPLAY_MAX_SIZE` silently changed from fail-closed to evict. At 1,000, one address in the victim's /24 got its id replayed (A8).
5. *MEDIUM.* Neighbours sharing a public IPv4 address, a /24 or an IPv6 /48 can lock each other out at 17 to 68 events a second.
6. *MEDIUM.* The IdP marks a registration used on any lookup, so 4,096 (register, one unauthenticated authorize) pairs displace every idle dynamic client.
7. *LOW.* Git session tokens are bound to the event only, with no binding to the operation. If the first use had no address, a later use with none also passes. Real git used 2 to 9 authenticated requests.
8. *LOW.* Network ties broke by address order. The legacy-variable warning is lazy and can repeat. `solid-pod-rs-git` now pulls in `nip98-replay` (`lru`, `tokio-runtime`).

**Statements above that the review showed false, corrected here.**
- "At least 65,536/h networks" to evict an honest id: false whenever the attacker can add ids to the victim's own network, or the victim shares an address with many others.
- "No rate affects any other address": false for neighbours sharing an address or network (finding 5).
- "A flood only displaces itself" (IdP registration): false (finding 6).
- "Refuses no one" at the global bound: true of the withdrawn rule, but it bought availability with replayability.

**What is fixed on `fix/estate-audit-2026-12-20` (see the commit that adds this note).**
- *Never evict, by default and for now the only behaviour.* At the global bound the guard refuses every new id with `429` (`ReplayScope::Global`) and evicts nothing. That is ADR-2006's rule. It refuses keys that already have live ids too, since admitting them would break the memory bound.
- *Hierarchical eviction was not built.* It would evict from the fullest address within the fullest network and refuse the requester when its own network is the fullest. It would close A1 as written. Even so, no eviction order closes A2's shape, where every id at the victim's address is honest and that address is the fullest by every measure. Nor does any order close a variant of A1 that uses many addresses inside the victim's network, each holding fewer ids than the victim's. So, under the principle, never-evict is the default.
- Tests:
  - `crates/solid-pod-rs/tests/nip98_replay_eviction_attacks.rs`: `a1_…`, `a2_…`, `a3_…` and `a8_…`. Each failed on `06666fd` and passes now.
  - `nip98_replay_partitions.rs`: its eviction tests are rewritten to assert refusal and no eviction.
- *No address* (`ClientOrigin::Unknown`, and `admit(…, None)`): counts as one address and one network with the normal caps (429, never eviction), on every entry point, including the unchanged `ForgeService::resolve_agent` and `GitAuth::authorise`. Test: `a3_one_host_with_no_address_cannot_evict_an_unaddressed_id`.
- *Unconfigured proxy.*
  - A loopback or private socket peer with no trusted forwarded address (`ClientOrigin::UnforwardedPeer`, `scheme::nip98_origin`) is not given the address and network partitions. The key partitions and the global bound still apply, so capacity is about 1,074 on-time requests a second, not below the old store's 82.
  - The guard logs once when it sees such a peer. It also logs once when an address partition fills for a loopback or private address.
  - The server warns at start-up when the public base URL is https on a plain-HTTP listener, or the listener is bound to a loopback or private address, and `--trust-proxy` is off (`scheme::proxy_suspected`).
  - Test: `crates/solid-pod-rs/tests/nip98_replay_proxy_capacity.rs`. Before (on `06666fd`, peer 127.0.0.1) the reviewer's table reproduced exactly: 34/s gave its first 429 at 60 s and 234 of 20,400 refused; 40/s, 3,528 of 24,000; 17/s dated +60 s gave its first 429 at 120 s; 18/s gave 560 of 10,800. After, from an unforwarded peer, the same rows and 82/s on time or dated +60 s were refused 0 times.
- *Retired variable.* `SOLID_POD_NIP98_REPLAY_MAX_SIZE` is ignored with a warning, and the bound is now `SOLID_POD_NIP98_REPLAY_MAX_ENTRIES`. `from_env` raises a bound below 8 × the per-network cap, or below the per-address cap, to that floor with a warning. It clamps rather than refusing to start, because the guard is built lazily in three places. Test: `nip98_replay_env_retired.rs`.

**What is NOT fixed (open, parked below).**
- Finding 5: inherent to partitioning, now documented with the numbers.
- Finding 6: the IdP registration "used" rule.
- Finding 7: git session binding.
- Finding 8:
  - the legacy warning can still log more than once, from the server, the forge and the git `PROCESS_GUARD`;
  - the address-ordered tie-break went away with eviction.
- Deprecation of the no-address entry points: not done. They are now capped instead.
- A strict "refuse to start when a proxy is suspected" flag.
- Configurable prefix lengths.

**Open choices, parked for the owner, in the reviewer's terms of who pays.**
1. *Never evict (default now) versus hierarchical eviction (opt-in, not built).*
   - With refusal, first-time and idle users pay in availability while a flood across at least 32 addresses in at least 8 networks (about 542 events a second) holds the bound. It never creates a replay.
   - With eviction, people whose requests were captured (logs, TLS-terminating middleboxes, shared machines) pay in confidentiality. The reviewer judged hierarchical eviction the better trade for a public pod. This note's principle says otherwise for any shape it cannot close (A2).
   - Option: build hierarchical eviction as an explicit operator setting, documented as weakening replay protection for NAT-shared victims.
2. *Partition sizes and prefix lengths.* Today they are 1,024 per key, 2,048 per address (IPv4, IPv6 /64), 8,192 per network (/24, /48) and 65,536 in all; the caps are configurable and the prefixes fixed.
   - Who pays: neighbours on one address lock each other out at 17/s, and a /24 or /48 at 68/s.
   - Larger caps raise those costs and the memory bound. Coarser IPv6 prefixes hurt carriers that number /64s out of shared /48s.
3. *IdP registration bound.*
   - Option: mark a registration used only when a code issued to it is redeemed at the token endpoint (the reviewer's fix), plus per-source rate limiting on `/idp/reg`.
   - Today a displaced client gets `invalid_client` at authorize and must register again. The server binary does not mount the IdP, so only library embedders are exposed.
4. *Git session token binding.*
   - Option: bind a session to the repository and service of its first use, keep the 32-use limit, and refuse reuse when the first use had an address and a later one has none.
   - Who pays today: anyone sharing the first-use address can replay a captured token up to 31 times within its window. Before this branch the git route had no replay check at all.
5. *Stratum.* Before it bumps its pin, Stratum must set `JSS_TRUST_PROXY` in `stratum-pod-launch`'s environment list, and have the gate send `X-Forwarded-For` as the last entry it writes. Exact places and numbers were given in a separate note for Stratum's maintainers. Without them, a bump is no worse than alpha.28 (the unforwarded-peer rule), but members get no per-member partitions.

**Residual risks an operator accepts, even after these fixes** (the reviewer's list, adjusted for never-evict):
- Anyone sharing a client's exact public address can lock that client out at 17/s, and can replay that client's git tokens up to 31 times.
- Anyone in the same /24 or /48 can lock out the whole network at 68/s.
- An attacker holding at least 32 addresses in 8 networks at their caps can refuse new credentials to everyone while the flood lasts. Under the withdrawn rule it could instead make honest ids replayable.
- State is per process: a restart or another replica reopens the replay window.
- Everything depends on the proxy honestly writing the last `X-Forwarded-For` entry when `--trust-proxy` is on.

Register row `SP-NIP98-REPLAY-FILL`: fixed on `fix/estate-audit-2026-12-20` with never-evict, pending review and merge; the parked choices above are open.

> Note 2026-12-21 (second independent review; SP-NIP98-REPLAY-FILL). Who decided: the coordinating agent, under the owner's general instruction of 2026-12-21 ("follow your own recommendations and re-engineer around the design toward best utility"). The owner did not choose this design in their own words and may reverse it.

**What the second independent review found** (an independent review on 21 December 2026, at `8302324`). Replay protection is sound: nothing evicts a live id, the same as the original store for pod and forge routes and better for git. The availability claims were overstated: (1) the private-peer exemption lets one unauthenticated source hold the global bound (about 542 future-dated events a second) behind an unconfigured local proxy and on private networks, and internal hosts could reuse each other's git tokens; (2) the Stratum note told Stratum to forward the gate's own constant peer address with trust on, which recreates the first review's finding 2; (3) a proxy on a public or `100.64.0.0/10` address, and the no-address entry points, kept one 2,048-id partition (17/s, worse than the original 82/s); (4) raising a cap raised the memory bound without limit; (5) an unusable trusted forwarded entry got the exemption; (6) a clock step forward and back reopened a live id; (7) a restart granted one more use; (8) stale statements. It also re-ran the first review's finding 6 (IdP registrations): still open.

**What is fixed on `fix/estate-audit-2026-12-20`** (each test failed at `8302324` and passes now):
- Finding 4, `d04e438`: `max_entries` is never raised; the per-network cap is lowered to `max_entries / 8` and the per-address cap to at most the per-network cap, with warnings; above `MAX_ENTRIES_CEILING` (1,048,576) the server refuses to start; maps are shrunk after a purge that leaves them under a quarter full. Tests `nip98_replay_memory_bound.rs`, `nip98_replay_ceiling.rs`, unit test `a_purge_that_empties_the_guard_releases_map_capacity`.
- Finding 5, `f322231`: with trust on, a present but unusable forwarded entry is `Address(peer)`; the exemption only without any forwarding header. Test `solid-pod-rs-server/tests/nip98_forwarded_fallback.rs`.
- Finding 1 and finding 3's proxies, `857219c`: `--nip98-local-clients`, `--nip98-proxy-peers`, git session tokens bound to the exact peer for an unforwarded peer, the start-up warning for `100.64.0.0/10` listeners. Tests `nip98_replay_session_binding.rs`, `nip98_replay_proxy_peers.rs`, `solid-pod-rs-server/tests/nip98_proxy_warning.rs`.
- Finding 6, `7e711e2`: expiry judged against the latest time seen; an event whose window ended before it is refused (`ReplayError::WindowPassed`). Test `nip98_replay_clock.rs`.
- Finding 7, `11af14e`: for one window after start, events dated more than a second before it are `429` scope `restart`. Test `nip98_replay_restart.rs`.
- The first review's finding 6 (IdP), `e94e7a0`: a registration is used only when a code issued to it is redeemed. Test `provider::tests::registration_flood_does_not_displace_a_client_that_logged_in`.
- Finding 3's embedder paths, `dc5f392`: the unaddressed partition holds 10,000 (the original store's size, non-evicting); `ForgeService::resolve_agent` and `GitAuth::authorise` are deprecated. Test `nip98_replay_unaddressed.rs`.
- Finding 8 and the legacy warning, `71110b6`: retired-variable warnings once per process; the server's stale statements corrected. Test `nip98_replay_legacy_warning_once.rs`.
- Documentation, `4c8d710`: the CHANGELOG upgrade note, the server README and the module documentation now carry the side-by-side availability table, name the two shapes worse than the original store, and replace "one party can no longer lock every user out" with what is true. The Stratum note (the separate note for Stratum's maintainers) is rewritten.

**Correction to the note above.** Its item 5 says Stratum "must" set `JSS_TRUST_PROXY` in `stratum-pod-launch`'s environment and have the gate send `X-Forwarded-For`. That is wrong for Stratum's topology (second review, finding 2): the gate's socket peer is one constant private address, so forwarding it with trust on puts every member in one 2,048-id partition. Stratum must do neither. A bump with no other change is no worse than alpha.28 for availability; Stratum must rewrite its E3b.11a test and expectation (new variable `SOLID_POD_NIP98_REPLAY_MAX_ENTRIES`, expect `429` with scope `global` or `key`) and should name the gate in `JSS_NIP98_PROXY_PEERS`. Detail: the rewritten note for Stratum's maintainers. The note above's "What is fixed" also said `from_env` raises the bound to a floor, the no-address entry points use "the normal caps", and the unconfigured-proxy fix leaves capacity "not below the old store's 82": each is superseded by this note.

**Settings added or changed (defaults).** `SOLID_POD_NIP98_REPLAY_MAX_ENTRIES` (65,536; never raised; ceiling 1,048,576, above which the server refuses to start); `SOLID_POD_NIP98_REPLAY_MAX_PER_NETWORK` (8,192; lowered to `MAX_ENTRIES / 8`); `SOLID_POD_NIP98_REPLAY_MAX_PER_ADDRESS` (2,048; lowered to at most the per-network cap); `SOLID_POD_NIP98_REPLAY_MAX_UNADDRESSED` (new, 10,000); `SOLID_POD_NIP98_REPLAY_REFUSE_BEFORE_START` (new, `true`); `--nip98-proxy-peers` / `JSS_NIP98_PROXY_PEERS` (new, empty); `--nip98-local-clients` / `JSS_NIP98_LOCAL_CLIENTS` (new, off).

**Availability now, against the original store (82/s from one source everywhere).** Directly exposed or behind a correctly trusted proxy: 542/s needing at least 32 addresses in 8 networks (better). Behind an untrusted loopback or private proxy, a named proxy, or on a private network at the defaults: 542/s from one source (better, but one source suffices). **Worse:** a proxy on a public or `100.64.0.0/10` address that is neither trusted nor named, and a trusted proxy writing unusable forwarded entries: 17/s from one source, until the operator sets `--nip98-proxy-peers` or `--trust-proxy` or fixes the proxy; and `--nip98-local-clients` set behind an unnamed private proxy (17/s). No-address library callers: 82/s (the same as the forge's old store; for git, which had no check, a new lockout).

**What is not fixed.** Per-source rate limiting on the IdP's `/idp/reg` (a flood still displaces registrations that have not completed a login); `GitHttpService` has no address-taking entry point (embedders authorise with `authorise_from` first); configurable prefix lengths; a strict refuse-to-start-behind-a-suspected-proxy flag. Not tested: a real reverse proxy (nginx, Caddy), real carrier or Kubernetes numbering, Stratum's e2e suite.

**Residual risks an operator accepts.** Behind an unconfigured local proxy, a named proxy or on a private network at the defaults, one unauthenticated source can refuse every NIP-98 request at about 542 events a second; in the two worse shapes, at 17 a second. Elsewhere 32 addresses in 8 networks do it at 542 a second; neighbours on one address, /24 or /48 lock each other out at 17 or 68 a second, and anyone sharing a client's exact address can replay its git tokens up to 31 times. A captured event dated after a restart instant can be used once more after the restart, and every replica allows one use. After the clock steps back, honest events are refused until it catches up. Everything depends on the proxy honestly writing the last `X-Forwarded-For` entry when `--trust-proxy` is on. Memory: 53 to 75 MiB at the default bound under a flood, about 1.2 GiB at the ceiling.

Register row `SP-NIP98-REPLAY-FILL`: fixed further on `fix/estate-audit-2026-12-20`, pending review and merge; not released (the workspace version is still `0.5.0-alpha.28`).

> Note 2026-12-21 (gate review of the branch; SP-NIP98-REPLAY-FILL). Who decided: the coordinating agent, under the owner's general instruction of 2026-12-21; the owner did not choose these changes in their own words and may reverse them. Nothing above is rewritten; no header field changes.

**What the gate review found** (an independent review on 21 December 2026, at `78a5a73`). Replay protection is sound: no flood, address change, restart beyond the documented edge or clock step made an admitted event usable again, and the earlier review's four merge conditions are met. It named eight smaller findings: (1) refusing every event whose window ended before the latest time seen turned a server clock that ran ahead by D, once corrected, into about D − 60 s of refusal of every NIP-98 request (3,530 s after a one-hour step), each refusal logged at `warn`, with a restart as the only, undocumented, remedy; (2) `--nip98-proxy-peers` accepted `0.0.0.0/0`, `::/0` and `::ffff:0:0/96`, exempting every client from the per-address limits and silencing the start-up proxy warning; (3) 4,096 unauthenticated IdP registrations displace a client that is mid-login (library embedders only); (4) an on-time event used in the last second before a restart can be used once more, which the residual-risk wording omitted, and restart refusals were not logged; (5) git session binding refuses a dual-stack client that changes family, or a second unforwarded proxy replica, mid-operation; (6) the separate note for Stratum overstated which members see a delay after a pod restart; (7) two published files named a private path, and reviewer and worker names appeared in published files; (8) `security-model.md` still said the forge used only the timestamp window.

**What this pass changed.**
- Finding 2, `4e2a3c3`: `PeerPolicy::with_proxy` refuses an IPv4 prefix shorter than /16, an IPv6 prefix shorter than /32 and an IPv4-mapped prefix that maps to a refused IPv4 one (`InvalidProxyPeer::TooBroad`, `MIN_PROXY_PREFIX_V4`, `MIN_PROXY_PREFIX_V6`); the server checks the list before it binds, exits with status 2 naming the entry, and logs one start-up warning listing the named proxies. Tests `nip98_replay_proxy_prefix_bound.rs`, server `nip98_proxy_peers_startup.rs`.
- Finding 1, `f2f2d75` and `3881c3a`: window refusals are counted (`window_refusals`) and logged by the guard at most once a minute with a count, not per request by the server. The guard now purges against the reading it is given and records the window end of every id before forgetting it (at most 64 ranges of whole seconds; joining ranges only adds refused seconds), refusing an event whose window end is recorded. An admitted id is therefore either still held or recorded, whatever the clock does. After a correction honest events are refused for at most 60 + L ≤ 120 s (L the client's clock lag), and again, for at most as long as the clock ran ahead, when the clock reaches those times. The argument is in the `replay_guard` module documentation. Tests `nip98_replay_clock_correction.rs`, `nip98_replay_refusal_logging.rs`, the unit test `forgotten_window_ends_only_grow_and_stay_bounded`; the earlier clock tests and the eviction-attack tests pass unchanged.
- Finding 4, `2221842`: restart refusals are logged at most once a minute with a count; the residual-risk wording now says an event dated after, or within about a second before, the restart can be used once more, and that a client whose clock lags by L is refused for about L − 1 s after each start.
- Finding 7, `d3e49d3`: the two private paths and the reviewer and worker identifiers are removed from published files, including test file and function names.
- Finding 8, `cdf4d0d`: `security-model.md` corrected.
- Finding 6: the separate note for Stratum's maintainers is corrected (outside this repository).

**Not changed in this pass** (residual risks, conditions for release rather than merge): the IdP mid-login displacement (finding 3), git session binding for dual-stack clients and proxy replicas (finding 5), the workspace version bump, and an MSRV 1.89 check. The note above's sentence "After the clock steps back, honest events are refused until it catches up" is superseded by the bound stated here, and its restart sentence by finding 4's wording.

## 2026-12-28 note: external review reconciliation

An external review of 28 December 2026 made four claims about this record's surface. They were checked by reading source at `0cdd357` (the code is the same in `v0.5.0-alpha.30`); nothing was built or run. Nothing here changes code or a status field above, and no fix is decided: each paragraph ends with a suggestion, not a ruling. The full table is in [`../reference/external-review-2026-12-28.md`](../reference/external-review-2026-12-28.md). Paths are under `crates/`.

**`acl:origin` is matched over the whole ACL document (confirmed).** `solid-pod-rs-server` enables `acl-origin` (`solid-pod-rs-server/Cargo.toml:44`). After a rule has granted, `evaluate_access_ctx_inner` calls `origin::check_origin(doc, request_origin)` (`solid-pod-rs/src/wac/evaluator.rs:333-351`), and `check_origin` collects the `acl:origin` values of every authorisation in the document, not of the rule that granted (`solid-pod-rs/src/wac/origin.rs:268-304`; its comment says "This check is ACL-document-wide"). The document may be one inherited from an ancestor container. Three consequences:

- With an `acl:origin` on any one rule, every request for a mode other than Control that carries no `Origin` header is refused (`RejectedNoOrigin`), whichever rule would have granted it. That includes command-line clients and server-to-server calls. Control is exempt (`evaluator.rs:336`), so the owner can still repair the ACL.
- The restriction is not scoped to the rule that carries it.
- A malformed `acl:origin` value is dropped when read (`origin.rs:215-227`, "Malformed entries are silently dropped"). A rule whose only origin values are malformed therefore carries no origin restriction, and if no other rule has one the gate is inactive.

The reading of the WAC specification behind "per rule" is from memory, because this repository does not vendor the text: `acl:origin` is a property of one Authorization, matched together with that Authorization's agent, and the origin check applies only when the request has an `Origin` header. Confirm against the specification before acting. Changing the no-`Origin` behaviour reverses a test that pins it (`f4i_no_origin_header_with_policies_rejected`, `solid-pod-rs/tests/acl_origin_test.rs:134`, on a single-rule document), so it is an owner decision; the document-wide scope is not pinned by that test. Suggestion: evaluate the origin inside the rule loop, skip it when the request has no `Origin`, and refuse a malformed `acl:origin` at write time. Size: two source files and the tests.

**`acl:agentGroup`, `acl:ClientCondition` and `acl:IssuerCondition` do not grant in the server, with one exception (confirmed).** Every enforcement site builds an empty `wac::StaticGroupMembership::default()` and a `RequestContext` with `client_id: None, issuer: None` (`solid-pod-rs-server/src/lib.rs:1685-1686`, `1815-1816`, `1942-1947`, `2071-2072`, `2127-2131`; `solid-pod-rs-server/src/mcp/tools.rs:126`). Group membership is then always false (`solid-pod-rs/src/wac/evaluator.rs:54-60`, `138-144`), the issuer condition is `Denied` (`wac/issuer.rs:57-60`), the client condition has nothing to match (`wac/client.rs:68`), and the evaluator skips the rule (`evaluator.rs:316-321`). The exception: a `ClientCondition` or `IssuerCondition` whose class is `foaf:Agent` is satisfied for every caller, before the context is looked at (`wac/client.rs:61-65`, `wac/issuer.rs:51-55`). Apart from that the terms fail closed. An ACL that uses these terms is accepted on write, because the condition types are registered, so the owner gets no signal that the rule is inert. The library evaluates all three correctly when an embedder supplies a resolver and a context. Suggestion: either refuse such ACLs on write in the server (422) until they are wired, or add a storage-backed group resolver; client and issuer have no source while the server authenticates by NIP-98 (and the development bearer, feature `dev-bearer`, `solid-pod-rs-server/Cargo.toml:137`) only. Size: three to five files, and a design decision on how a group document is fetched.

**JSON Patch on a resource that is not JSON replaces it (confirmed).** In `handle_patch`, the `application/json-patch+json` arm parses the stored body as JSON and, when that fails, starts from `{}`; it then applies the patch and writes the result under the stored content type, answering 204 (`solid-pod-rs-server/src/lib.rs:3084-3118`). A Turtle resource so patched becomes a JSON body stored as `text/turtle`, and its triples are gone. The N3 and SPARQL arms refuse an unreadable target instead (`:3061-3083`). The caller needs Write on the resource and could replace it with `PUT`; the defect is that the loss is silent. Suggestion: answer 415 or 409 unless the stored type is JSON or JSON-LD, and never substitute `{}`. Size: one file and a test. [`../reference/patch-semantics.md`](../reference/patch-semantics.md) said JSON Patch was not supported; it is corrected in the commit that adds this note.

**`POST /_admin/provision/{pubkey}` writes outside the storage backend (partly confirmed).** The handler creates the pod directory and its ACLs with `tokio::fs` (`solid-pod-rs-server/src/lib.rs:6437`, `6476`, `6492`), not through `FsBackend`, which confines every path with `cap-std` (`solid-pod-rs/src/storage/fs.rs:13-14`). The route needs the pre-shared admin key and the name is checked to be 64 lower-case hex characters, so the request cannot name a path outside `pods/`; what is lost is the backend's refusal to follow a symbolic link at `pods/`. The review's other two points here (deleted-pod tombstones ignored, `account delete` not finding these pods) were true and are fixed since `6a24f21` (`lib.rs:6420`, `6429`). That these pods get no git-mark is recorded in ADR-2004. Suggestion: provision through the `Storage` trait. Size: one or two files.

**Governed paths changed.** None. `verified_commit` unchanged.
