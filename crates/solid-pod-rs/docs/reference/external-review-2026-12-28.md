# External review reconciliation — 2026-12-28

An external review dated 28 December 2026 made ten claims about this
workspace. This page records what each claim says, whether the source bears
it out, and where the finding is now recorded. It is a point-in-time record,
not a fix list: nothing here is decided, and no code changed with it.

## Scope and method

- **Commit read:** `0cdd3577c74b795031d07a21dae5a7da6d523b6d` (`main`,
  2026-12-27). The latest tag, `v0.5.0-alpha.30`, is four README-only commits
  behind it, so every confirmed item below is in `0.5.0-alpha.30` as tagged.
  Whether the crates.io release matches the tag was not checked.
- **Method:** reading source and following call chains. **Nothing was built
  or run**; no test was executed, no deployment was probed, and no funds or
  live state were exercised. A verdict of "confirmed" means the code reads as
  the claim says, at the lines given.
- **Identifiers:** the review cites its findings as `SP-xx.yy`. Those
  identifiers are the reviewer's and are not defined in this repository;
  they appear to follow the estate's diagram corpus, which lives outside it
  (see [`../diagrams/README.md`](../diagrams/README.md)). They are quoted
  below only so the claims can be matched to the review.
- **Verdicts:** *confirmed*; *partly* (the part that holds is named);
  *stale* (true once, fixed since, with the fixing commit).
- **Severity** is judged for a pod server reachable from the internet, with
  the condition that sets it.
- **Suggestions** are the verifier's, with a rough size. They are not
  decisions; the owning ADR notes say which need an owner ruling.
- Paths are under `crates/`.

## Result

Ten claims: six confirmed, three partly, one stale.

| # | Claim (reviewer's id) | Verdict | Evidence | Severity | Recorded in |
|---|---|---|---|---|---|
| 1 | Replay caches are in memory only: a restart or a second replica reopens the replay window | partly | `solid-pod-rs/src/auth/replay_guard.rs:224-235`, `669-691`; `solid-pod-rs-server/src/lib.rs:205-213`; `solid-pod-rs/src/oidc/replay.rs:36-40` | low | already recorded: `auth/replay.rs` "Tier persistence limit", ADR-2006, ADR-2002 notes of 2026-12-21 |
| 2 | `FsBackend`'s cross-process lock fails on Linux NFS; trail and epoch locks are per process (SP-10.4) | confirmed | `solid-pod-rs/src/storage/fs.rs:48-53`; `solid-pod-rs-server/src/trail_store.rs:336-351` | low | source comment (NFS); ADR-2008 note of 2026-12-28 (trail locks) |
| 3 | `WebhookChannelManager` has one circuit breaker for all subscribers, cleared only by `reset_circuit` | confirmed, library only | `solid-pod-rs/src/notifications/mod.rs:400-404`, `425-429`, `506-524`, `649-655` | low for the server binary, medium for an embedder | this page |
| 4 | `POST /idp/reg` takes unauthenticated registrations into an unbounded map (SP-18.7) | stale | `solid-pod-rs-idp/src/registration.rs:79`, `282-300`; `solid-pod-rs-idp/src/axum_binder.rs:96` | low | this page only |
| 5 | `acl:origin` is aggregated over the whole ACL document (SP-04.8) | confirmed | `solid-pod-rs/src/wac/origin.rs:268-304`; `solid-pod-rs/src/wac/evaluator.rs:333-351` | medium | ADR-2002 note of 2026-12-28 |
| 6 | `acl:agentGroup`, `ClientCondition` and `IssuerCondition` never grant in the server (SP-04.13, SP-04.15) | confirmed, with one exception (a condition whose class is `foaf:Agent` is satisfied for every caller) | `solid-pod-rs-server/src/lib.rs:1685-1686`, `1815-1816`, `1942-1947`, `2071-2072`, `2127-2131`; `solid-pod-rs-server/src/mcp/tools.rs:126`; `solid-pod-rs/src/wac/client.rs:61-65`; `solid-pod-rs/src/wac/issuer.rs:51-55` | low for security (fails closed), medium for function | ADR-2002 note of 2026-12-28 |
| 7 | Admin-provisioned pods: written outside `cap-std`, ignore tombstones, missed by `account delete`, skipped by `git_mark_write` (SP-06.8, SP-02.14, SP-06.11) | partly | `solid-pod-rs-server/src/lib.rs:6420`, `6429`, `6437`, `6476`, `6492`, `5818-5830` | low | ADR-2002 and ADR-2004 notes of 2026-12-28 |
| 8 | JSON Patch sent to a Turtle resource overwrites it (SP-03.6) | confirmed | `solid-pod-rs-server/src/lib.rs:3084-3118` | medium | ADR-2002 note of 2026-12-28; [`patch-semantics.md`](patch-semantics.md) |
| 9 | Payment surface: `/pay/*` always mounted; local mutable balances; anchor charged before broadcast with no idempotency or refund worker; start-up log says `testnet4` regardless; git-mark recovery can adopt altered state (SP-07.14, SP-07.6, SP-19.3, SP-19.5) | confirmed (last part: mechanism only) | `solid-pod-rs-server/src/lib.rs:7476-7483`; `handlers/pay.rs:1986-2000`; `handlers/prov.rs:529-544`, `706-757`; `main.rs:521-522`; `mempool.rs:1251-1305` | medium where a pay token or an anchor price is configured, low in the shipped binary's default state | ADR-2004, ADR-2007 and ADR-2008 notes of 2026-12-28; ADR-2008 "Not built: D4" (balances) |
| 10 | Pull-request CI does not test `forge`, `tls` or `with-git-binary` (SP-09.10) | partly | `.github/workflows/ci.yml:53-59`, `205`, `225-231`, `277-278` | low | this page |

## Notes on each claim

### 1. Replay stores (partly)

The second-replica half holds and is documented: the guard is "Process-local:
multi-replica deployments share no state"
(`solid-pod-rs-server/src/lib.rs:211-212`).

The restart half is stale for NIP-98. The server, the forge and the git
bridge use `Nip98ReplayGuard`, not the `Nip98ReplayCache` the review cites,
and for one window after start the guard refuses events dated more than a
second before it (`refuse_before_start`, default on; commit `11af14e`, in
`v0.5.0-alpha.29`). The module documentation states what remains: an event
dated within about a second before the restart, or after it, can be used once
more.

The DPoP `jti` cache is process-local, as its module says, and is not kept
across a restart. Only
the IdP library uses it (`solid-pod-rs-idp/src/provider.rs:91`, `111`); the
server binary does not mount the IdP.

No new note was needed.

### 2. Cross-process locks (confirmed)

The NFS limit is stated in the source and fails closed: the first lock on
such a data root errors and the pod does not write. The per-process trail and
epoch locks are recorded in ADR-2008. Suggestion: move those locks onto the
backend's state locks; say in the deployment guide that NFS data roots are
not supported.

### 3. Webhook circuit breaker (confirmed, library only)

`WebhookChannelManager` keeps one `consecutive_failures` counter for the
whole manager. `deliver_one` returns "circuit open" before any network call
once the counter reaches `circuit_threshold` (default 10), so after that no
delivery can succeed and reset it; there is no timer and no half-open probe.
Only `reset_circuit()` clears it. One receiver that keeps failing therefore
stops delivery to every subscriber of that manager until the embedder calls
`reset_circuit()`. The type's comment, "until a successful delivery resets
the counter", describes a state the code cannot leave that way.

`solid-pod-rs-server` does not construct a `WebhookChannelManager`; it serves
the legacy WebSocket channel only. This is a limit of the library for
embedders. Suggestion: one breaker per target, with a cool-down and a single
probe. Size: one file and its tests.

### 4. `/idp/reg` (stale)

Dynamic registrations are bounded at `MAX_REGISTERED_CLIENTS` (4096) since
commit `76a0dce` (in `v0.5.0-alpha.29`); a full store drops lapsed
registrations, then the oldest never-used one, then the least recently used.
The route exists only in the optional `axum-binder` feature of
`solid-pod-rs-idp`, and `solid-pod-rs-server` does not mount it. ADR-2002
(note of 2026-12-21, "What is not fixed") already records that the route has
no per-source rate limit.

### 5. `acl:origin` scope (confirmed)

See ADR-2002, note of 2026-12-28. In short: one `acl:origin` anywhere in the
effective ACL document makes every request without an `Origin` header fail
for every mode but Control; the restriction is not scoped to the rule that
carries it; and a malformed value is dropped, so a rule whose only origin
values are malformed carries no origin restriction, and if no other rule has
one the gate is inactive.
The reading of the WAC specification on rule scope is from memory, and
today's no-`Origin` behaviour is pinned by a test, so a change is an owner
decision.

### 6. Group, client and issuer terms (confirmed)

See ADR-2002, note of 2026-12-28. The terms fail closed in the server, except
that a client or issuer condition whose class is `foaf:Agent` is satisfied for
every caller, and they are accepted on write.

### 7. Admin-provisioned pods (partly)

Holds: the handler writes with `tokio::fs` rather than through the confined
storage backend (ADR-2002 note), and writes to these pods are never
git-marked (ADR-2004 note).

Stale: the tombstone and `account delete` points. The handler refuses a
tombstoned key with 409 and records the pod's owner before creating it, since
commit `6a24f21` (in `v0.5.0-alpha.29`); see
`solid-pod-rs-server/tests/account_delete_every_pod.rs`.

### 8. JSON Patch on RDF (confirmed)

See ADR-2002, note of 2026-12-28, and the limitation now stated in
[`patch-semantics.md`](patch-semantics.md). The caller needs Write.

### 9. Payment surface (confirmed)

- Always-mounted routes and the unread `PayConfig::enabled`: ADR-2008 note.
  Nine routes need a NIP-98 identity; `/pay/.info`, `.address`, `.offers` and
  `GET /pay/.pool` are public.
  In the shipped binary no pay token is configured, so deposits, purchases
  and token withdrawals refuse.
- Local mutable balances: already ADR-2008's own "Not built: D4". The D5 half
  of that line is out of date (`credit` and `debit` are `pub(crate)`).
- Anchor charge order, repeat charge and the pending-refunds file that nothing pays back:
  ADR-2004 note.
- Start-up log: ADR-2007 note. The endpoint used is the configured one; the
  record is wrong.
- Git-mark intent recovery: ADR-2008 note. The mechanism is as claimed;
  altering the intent record needs the pod's Control holder.

### 10. Pull-request CI (partly)

Not so for the server crate: the `workspace` job runs
`cargo test -p solid-pod-rs-server -p solid-pod-rs-idp --all-features
--all-targets` on pull requests (since commit `02125a4`), which builds and
tests the server with `forge`, `forge-full` and `tls`.

Holds for two sets of tests. The `with-git-binary` tests of `solid-pod-rs-git`
(`tests/hidden_ref_fetch.rs` and part of `tests/git_service_sprint10.rs`) and
the `solid-pod-rs-forge` tests behind `anchoring`, `announce` and `mirror`
run only in the coverage job (`cargo tarpaulin --all-features --workspace`),
which is skipped on pull requests. A pull request gets `cargo check` of the
forge's `mirror` feature and nothing more for these. Clippy is not run with
all features for the server on pull requests either. Suggestion: add
`cargo test -p solid-pod-rs-git -p solid-pod-rs-forge --all-features` to the
`workspace` job. Size: one step in one file.

## What was not checked

- Anything at run time, on any deployment.
- The crates.io release against the tag.
- The WAC specification text on `acl:origin` (not vendored here).
- Whether the `_prov` routes resolve admin-provisioned pods.
- What a verifier of a published git-mark trail accepts after an intent
  recovery.
- The review's claims about other repositories.
