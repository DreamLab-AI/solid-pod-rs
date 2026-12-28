# solid-pod-rs documentation

Rust implementation of a Solid Pod server: WAC + LDP + NIP-98 +
Solid-OIDC + Notifications, on a pluggable `Storage` trait — with a
sovereign, Bitcoin-settled HTTP 402 trust ledger and verifiable,
tamper-evident provenance (git-marks + Bitcoin block-trails, ADR-059).

This site follows the [Diátaxis](https://diataxis.fr/) framework: four
distinct documentation modes, each optimised for a different user
need. Pick the quadrant that matches what you want to do *right now*.

| | Practical | Theoretical |
|---|---|---|
| **Study (acquire skill)** | [Tutorials](#tutorials) | [Explanation](#explanation) |
| **Work (apply skill)** | [How-to guides](#how-to-guides) | [Reference](#reference) |

## Tutorials

Learning-oriented. Start here if you have never touched the crate.
Each tutorial is a complete, copy-paste-able walkthrough and takes
≤ 15 minutes.

- [01. Your first Pod](tutorials/01-your-first-pod.md) — spin up the
  example server and make your first request.
- [02. Storing your first resource](tutorials/02-storing-your-first-resource.md)
  — `PUT`, `GET`, `DELETE` over HTTP; read ETag and Link headers.
- [03. Adding access control](tutorials/03-adding-access-control.md) —
  author a `.acl` sidecar and verify the WAC-Allow response.
- [04. Subscribing to changes](tutorials/04-subscribing-to-changes.md)
  — attach a WebSocket client and see live change notifications.

## How-to guides

Goal-oriented. You know what you want to accomplish and need the
shortest procedural recipe.

- [Configure NIP-98 authentication](how-to/configure-nip98-auth.md)
- [Enable Solid-OIDC](how-to/enable-solid-oidc.md)
- [Swap storage backends](how-to/swap-storage-backends.md)
- [Migrate from JSS (JavaScriptSolidServer)](how-to/migrate-from-jss.md)
- [Enable webhook notifications](how-to/enable-notifications-webhook.md)
- [Enable WebSocket notifications](how-to/enable-notifications-websocket.md)
- [Object-store backend status](how-to/scale-with-s3-backend.md)
- [Deploy to production](how-to/deploy-to-production.md)
- [Debug ACL denials](how-to/debug-acl-denials.md)

## Reference

Information-oriented. Dry, exhaustive, accurate. Look things up here.

- [Public Rust API](reference/api.md) — traits, structs, functions.
- [HTTP endpoints](reference/http-endpoints.md) — method matrix per
  path kind.
- [`Link` headers](reference/link-headers.md) — every value the server
  emits and why.
- [`Prefer` header](reference/prefer-headers.md) — LDP representation
  selection.
- [WAC modes](reference/wac-modes.md) — `acl:Read` / `Write` /
  `Append` / `Control`.
- [Content types](reference/content-types.md) — Turtle, JSON-LD,
  N-Triples, RDF/XML negotiation matrix.
- [PATCH semantics](reference/patch-semantics.md) — N3 Patch +
  SPARQL-Update subset.
- [Environment variables](reference/env-vars.md) — every config knob.
- [Error codes](reference/error-codes.md) — HTTP status → `PodError`
  mapping.
- [Agent integration guide](reference/agent-integration-guide.md) —
  feature → module → JSS breadcrumbs map, for LLM-driven integration.
- [JSS source breadcrumbs](reference/jss-source-breadcrumbs.md) —
  inverse lookup (JSS file → Rust equivalent + parity row).
- [JSS feature inventory](reference/jss-feature-inventory.md) —
  the canonical reference JSS surface we track against.
- [Security and quality audit (2026-08-19)](reference/security-audit-2026-08-19.md)
  — reproducible gates, findings, and remediation order for `0.5.0-alpha.7`.
- [External review reconciliation (2026-12-28)](reference/external-review-2026-12-28.md)
  — ten claims about `0.5.0-alpha.30` checked against source, with where
  each is recorded.

## Explanation

Understanding-oriented. Why did we build it this way? What are the
tradeoffs?

- [Solid primer for Rust developers](explanation/solid-primer.md)
- [Architecture decisions](explanation/architecture-decisions.md) —
  the big "why X over Y" calls.
- [Comparison vs JSS](explanation/comparison-vs-jss.md) — what's the
  same, what's different, what's deliberately missing.
- [Security model](explanation/security-model.md) — threat model +
  auth layering.
- [Storage abstraction](explanation/storage-abstraction.md) — the
  trait shape and why.
- [Ecosystem integration](explanation/ecosystem-integration.md) — how
  this crate sits alongside URN-Solid, solid-schema, and Solid-Apps.
- [Provenance and the trust ledger](explanation/provenance-and-trust-ledger.md)
  — the two cost-tiered provenance primitives (git-marks + Bitcoin
  block-trails), how they compose, epoch batching, the `_prov` API, and
  independent (pod-trustless) verification.
- [Payments and the web ledger](explanation/payments-and-web-ledger.md) —
  the routed HTTP-402 economy: `did:nostr`-keyed Web Ledger,
  `acl:PaymentCondition` gating, deposits, replay protection, and the live
  order book + constant-product AMM.
- [ADR-059 — block-trails & git-marks](archive/adr/ADR-059-provenance-primitives-block-trails-git-marks.md)
  — the two provenance primitives, their composition, and why
  Bitcoin-anchored (and not EVM).
- [Provenance upgrade master plan](design/provenance-upgrade-master-plan.md)
  — the full JSS payment inheritance matrix and phased delivery of the
  trust ledger and provenance trail.

## Reading order

- **New to Rust + Solid?** Tutorials 01 → 02 → 03, then
  [Solid primer](explanation/solid-primer.md).
- **Experienced Solid implementer (from JSS)?** Start with
  [Comparison vs JSS](explanation/comparison-vs-jss.md) then
  [migrate-from-jss.md](how-to/migrate-from-jss.md).
- **Integrating into an existing actix/axum service?** Jump to
  [Rust API reference](reference/api.md) and
  [HTTP endpoints](reference/http-endpoints.md).

## Related material

- [Top-level README](../../../README.md) — repository front door and ecosystem context.
- [README.md](../README.md) — crate-level overview.
- [PARITY-CHECKLIST.md](../PARITY-CHECKLIST.md) — feature-by-feature
  status against JSS.
- [CHANGELOG.md](../CHANGELOG.md) — release history.
- [CONTRIBUTING.md](../CONTRIBUTING.md) — how to contribute.
- [diagrams/](diagrams/) — pointer to the architecture diagrams, which live in
  the VisionFlow diagrams-as-code corpus ([solid-pod-rs area](https://github.com/DreamLab-AI/VisionFlow/tree/main/docs/diagrams/solid-pod-rs)).
- [benchmarks.md](benchmarks.md) — performance numbers.
- [examples-index.md](examples-index.md) — runnable examples.
