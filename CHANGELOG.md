# Changelog

All notable changes to solid-pod-rs will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.5.0-alpha.30] — 2026-12-22

Summary: a security release for signed requests. NIP-98 signs the method, URL and body of a request; three places took
something else on trust. A signed `COPY` now names its source in the signed URL, the git control panel's writes check
the body, and the forge refuses a request whose body was removed. Each gap needed a signed request that had not yet
reached the server, and could be used once, within 60 seconds. The `COPY` gap is in every build of the server; the
other two need the features `git` and `forge`.

Upgrade notes:

- A client that signs a `COPY` must add `?source=<percent-encoded path>` to the URL it signs. It may keep the `Source`
  header, which earlier servers need.
- A client of the git control panel must send the `payload` tag.
- No library API is removed or changed. Every crate of the workspace moves together, so this is `0.5.0-alpha.30` for
  all eight.

### Security

- `solid-pod-rs-server` (feature `git`): the git control panel's writes, `POST /pods/{pubkey}/_git/{stage,unstage,
  commit,branch,discard}`, require a NIP-98 `payload` tag equal to the SHA-256 of the body, as every other write does.
  Before, a signed request intercepted before delivery could carry another body: other paths to discard, another
  commit message and author. A delivered request could not be replayed. **Behaviour change:** a panel client that sends
  no `payload` tag now gets `401`. The security audit's AUD-010 entry, which called this fixed, is corrected.
- `solid-pod-rs-server`: a signed `COPY` must name its source in the signed URL, `?source=<percent-encoded path>`.
  Before, the source came from the `Source` header, which NIP-98 does not sign: a request intercepted before delivery
  could be made to copy any other resource its signer may read to the signed destination. **Breaking for clients that
  send only the header:** their signed `COPY` now answers `400`, as does one whose header names another resource. A
  client that sends both works with this release and earlier ones. An unsigned `COPY` is as before.
- `solid-pod-rs-forge`: a NIP-98 request with an empty body is refused when its event carries the `payload` tag of
  another body, so the body of a signed request cannot be removed (a merge lost its `expectedBase` check that way). A
  request signed without a body needs no tag, as before.
- `solid-pod-rs`: addition `auth::nip98::verify_received_at`, which holds that rule.
- `solid-pod-rs-idp` (feature `schnorr-sso`): `Nip07SchnorrSso::verify_response` and
  `verify_response_with_username_fallback` refuse a public key that is not lower-case hex, and
  `SchnorrAssertion.pubkey` is always the re-encoded key. Before, a client could sign over any spelling of its own key
  and be reported under each, so an integrator keying accounts or bans on that field saw several identities for one
  key. Nothing in this workspace calls these methods.

### Fixed

- `solid-pod-rs-forge`: two forges in one process no longer share the locks of repositories with the same
  `owner/name`, so a fetch in one cannot make the other answer `503`. The shared locks also failed the `pr_flow` tests
  under load. The `503` message no longer names the repository.

### Documentation

- The security model, NIP-98, deployment, environment-variable and ecosystem pages are corrected for 0.5.0-alpha.29.

## [0.5.0-alpha.29] — 2026-12-21

Summary: a security release for outbound requests. Every fetch the server makes for a caller goes through one SSRF
check that judges every resolved address, knows NAT64, Teredo and the other special-purpose IPv6 blocks, and pins the
connection to the addresses it judged. Webhook delivery, which had no check at all, now uses it. Also: `account
delete` finds pods made by admin provisioning, and an MRC20 deposit is credited only once its trail is confirmed and
only on a chain the pod configured. Two defaults change what a client sees and have upgrade notes below: stored
active content is sandboxed, and NIP-98 replay accounting is partitioned and answers `429` when a share is full.

### Breaking changes, other API changes and wire changes

Every crate of the workspace moves together, so this is `0.5.0-alpha.29` for all eight (`solid-pod-rs`, `-git`,
`-nostr`, `-idp`, `-didkey`, `-activitypub`, `-forge`, `-server`). It carries breaking API changes, which the
pre-release line permits but which a caret requirement such as `"0.5.0-alpha.28"` picks up on `cargo update`; pin
`=0.5.0-alpha.28` to stay on the previous release, and install the previous server with `--locked`.

- `solid-pod-rs`: `WebhookChannelManager::with_client` is removed; `SsrfError` gains `UnsupportedScheme` and
  `WebhookDelivery` gains `Refused`, and neither enum is `#[non_exhaustive]`, so an exhaustive `match` stops compiling.
  `SsrfPolicy::approve`, `approve_url`, `check_resolved`, `ApprovedTarget` and the `ssrf-client` feature
  (`pinned_client_builder`) are additions, as is `security::contained::check_within`; no existing signature
  changed.
- `solid-pod-rs-server` (library): `cli::run_account_delete` returns `AccountDeleteOutcome`; `AppState` gains the
  public fields `serve_active_content` and `active_content_paths` (a struct literal must name them), and
  `parse_active_content_paths` is an addition.
- `solid-pod-rs`: additions `oidc::check_webid_profile_declares_issuer`, `webid::extract_oidc_issuers_for_webid`;
  `oidc::check_profile_declares_issuer` is deprecated.
- `solid-pod-rs`: additions `auth::replay::Nip98ReplayCache::capacity_refusals` and
  `auth::replay::FULL_WARNING_INTERVAL`.
- NIP-98 replay guard (SP-NIP98-REPLAY-FILL). `solid-pod-rs`: new module `auth::replay_guard` (feature
  `nip98-replay`) with `Nip98ReplayGuard` (`new`, `with_start`, `from_env`, `admit`, `admit_origin`,
  `admit_session`, `admit_session_origin`, `purge_expired`, `stats`), `Nip98GuardConfig` (`from_env`,
  `try_from_env`; fields include `max_unaddressed` and `refuse_before_start`), `GuardConfigError`
  (`AboveCeiling`), `Nip98GuardStats` (`global_refusals`, `restart_refusals`, `window_refusals`), the `DEFAULT_*` (including
  `DEFAULT_MAX_UNADDRESSED`), `ENV_*` (including `ENV_MAX_UNADDRESSED`, `ENV_REFUSE_BEFORE_START`),
  `MAX_ENTRIES_CEILING`, `MIN_NETWORKS_AT_BOUND` and `GUARD_WARNING_INTERVAL` constants, `ClientOrigin` (how the
  client address is known), `PeerPolicy` (named proxy peers, `proxies()`, and the local-peer switch) with `InvalidProxyPeer` (`NotAnAddress`, `TooBroad`) and `MIN_PROXY_PREFIX_V4` / `MIN_PROXY_PREFIX_V6`,
  `is_local_peer` and `is_shared_address`; the config, stats and `ClientOrigin` are `#[non_exhaustive]`.
  `auth::nip98` gains `Nip98Window`, `MAX_WINDOW_SECS`, `ENV_MAX_AGE_SECS`, `ENV_MAX_FUTURE_SECS` and
  `verify_at_with_window`; `auth::replay_store::ReplayError` gains `RateLimited { scope, retry_after }` and
  `WindowPassed { behind }` (the enum is `#[non_exhaustive]`, so no `match` breaks), with a new `ReplayScope`
  (`Key`, `Address`, `Network`, `Global`, `Restart`; `#[non_exhaustive]`; also re-exported from `auth::replay`).
  `Nip98ReplayCache` and the `ReplayStore` seam are unchanged and still exported.
  `solid-pod-rs-forge`: additions `auth::resolve_agent_guarded`, `ForgeService::with_nip98_guard`,
  `ForgeService::nip98_guard` and `ForgeService::resolve_agent_from` (both take `impl Into<ClientOrigin>`; an
  `Option<IpAddr>` still works); `auth::resolve_agent` (store-based) is deprecated; `ForgeService::resolve_agent`
  keeps its signature but is **deprecated**: it knows no address, so every caller shares one 10,000-id partition
  (82 future-dated events a second from anyone refuse every such caller, as with the alpha.28 store), and a full
  partition resolves to anonymous. `solid-pod-rs-git`: depends on `solid-pod-rs` with `nip98-replay`, which also
  pulls in `lru` and the `tokio-runtime` feature; additions `GitAuthRefusal`, `BasicNostrExtractor::with_replay_guard`,
  `replay_guard`, `authorise_from` and `authorise_at` (both take `impl Into<ClientOrigin>`); the trait method
  `GitAuth::authorise` keeps its signature but is **deprecated** (calling it warns; implementing it does not): for
  `BasicNostrExtractor` it records each event in a process-wide guard as the one shared unaddressed client (10,000
  ids: a new lockout at 82 a second where alpha.28 had no replay check), a full partition is
  `AuthError::Verification`, and an embedder that calls it twice for one request is refused the second time.
  `GitHttpService::handle` still calls it. `solid-pod-rs-server` (library): additions `Nip98Throttled`
  (`ResponseError`, `429`), `scheme::client_ip`, `scheme::nip98_origin`, `scheme::nip98_origin_with`,
  `scheme::nip98_origin_for` and `scheme::proxy_suspected`; `AppState` gains the public field `nip98_peers` (a
  struct literal must name it); binary flags `--nip98-proxy-peers` (`JSS_NIP98_PROXY_PEERS`) and
  `--nip98-local-clients` (`JSS_NIP98_LOCAL_CLIENTS`).
- `solid-pod-rs-idp`: additions `MAX_REGISTERED_CLIENTS`, `UNUSED_REGISTRATION_TTL`, `REGISTRATION_IDLE_TTL` and
  `ClientStore::registered_len`; a dynamically registered client now lapses (a behaviour change for an embedder that
  registers a client and completes no login with it within an hour, or none for 30 days: only redeeming a code
  issued to it counts as use).
- `solid-pod-rs-nostr`: `Relay::store()` is no longer public. `solid-pod-rs-idp`: `DiscoveryDocument` loses
  `introspection_endpoint`, `revocation_endpoint` and `end_session_endpoint`; additions `ClientStore::with_ssrf_policy`,
  `CLIENT_FAILURE_CACHE_TTL`, `MAX_CLIENT_DOCUMENT_BYTES` and `MAX_CLIENT_CACHE_ENTRIES`, and `RegError` derives
  `Clone`. `solid-pod-rs-git`: `GitError` gains `public_message`; additions `hardened_git_transport`,
  `hardened_git_transport_async`, `hardened::NETWORK_CONFIG`, `NETWORK_ENV` and `NETWORK_ENV_REMOVED`, and
  `hardened_git()` now allows no transport (a behaviour change for a library caller that cloned or fetched with it).
  `solid-pod-rs-activitypub`: `store::registrable_domain` and `Store::follower_count_for_domain` are additions.
- Wire: stored documents over LDP are sandboxed by default (`--serve-active-content`, or `--active-content-path` per
  prefix, opts out); git error bodies are generic; IdP discovery lists fewer endpoints and grants; a lock timeout on a
  paid resource is 503; `/.well-known/solid` no longer carries `solid_oidc_issuer`; `/_admin/provision` answers 409
  for a deleted key; `/pay/.deposit` answers 409 for an unconfirmed trail and 400 for an unconfigured chain; an IdP
  Client Identifier Document over 256 KiB is refused and a failed one is not fetched again for 30 s; an
  operator-configured mirror clone URL that redirects no longer works.
- Operators: `account delete` refuses (deleting nothing) when `pods/` or `.server/` under `--root` is a symbolic link.
- Wire, NIP-98: a verified credential over its key's, address's or network's share, or arriving while the guard
  holds its global bound, or dated before the server started within its first minute (scope `restart`), is `429`
  with `Retry-After` (see the upgrade note); after a backward clock step an event whose window ends where the
  guard has forgotten ids is unauthenticated (at most about 120 s after a correction); git `*` credentials are now replay-checked. Operators: the server refuses to
  start (exit 2) when `SOLID_POD_NIP98_REPLAY_MAX_ENTRIES` is above 1,048,576 or `--nip98-proxy-peers` has an entry
  that is not an address or prefix, or is a prefix shorter than /16 (IPv4) or /32 (IPv6). Forge: an announcement to a relay that the SSRF
  check approved by address is sent over a connection pinned to that address.

### Upgrade notes

> **Upgrade note: stored active content is sandboxed by default (SP-LDP-HTML-SANDBOX).** Every `GET`/`HEAD` of a
> stored resource whose type is not exactly one of `text/plain`, `text/turtle`, `application/ld+json`,
> `application/json`, `application/n-triples`, `application/octet-stream`, `image/png`, `image/jpeg`, `image/gif`,
> `image/webp`, `audio/*` or `video/*` now carries `Content-Security-Policy: default-src 'none'; sandbox`. What
> changes in a browser:
>
> - `text/html`, `application/xhtml+xml` (a page, or a container's `index.html`): renders, but runs no script, loads
>   no stylesheet, image, font or other sub-resource, submits no form, and has an opaque origin (no cookies, no
>   storage). Web apps and static sites hosted from pod storage, including apps pushed to `/public/apps/`, stop
>   working; `--live-reload` stops reloading.
> - `text/javascript`, `application/javascript`: run as a web worker or service worker, the worker inherits
>   `default-src 'none'` and loses `fetch`, `importScripts`, WebSocket and every other network access; a service
>   worker also cannot be registered from a sandboxed page. A script loaded by a page that is *not* served from pod
>   storage is not affected (a sub-resource's own policy does not govern it).
> - `image/svg+xml`, `application/xml` and other XML opened directly: render without script or sub-resources.
> - `application/pdf` opened directly: sandboxed; browsers that show PDFs through a plugin-style viewer may refuse to
>   display it inline (not tested here).
> - `text/css`, fonts, `text/markdown`, `text/csv` and any other unlisted, missing, multi-valued or `multipart/*` type
>   carry the policy too; it matters only when one is opened as a document.
>
> Data reads are unchanged: Turtle, JSON-LD and JSON keep their headers, so clients such as Mashlib or SolidOS loaded
> from elsewhere work as before. To opt out, the operator sets `--serve-active-content`
> (`JSS_SERVE_ACTIVE_CONTENT=true`) for the whole process, or, new, `--active-content-path <prefix>` (repeatable;
> `JSS_ACTIVE_CONTENT_PATHS` takes a comma-separated list) for named pod path prefixes only, for example
> `--active-content-path /alice/public/apps/`. Anyone who can write under an opted-out path can run script as the pod
> origin, so opt out only where every writer is trusted. Neither applies under `/remotestorage/`, and neither can be
> set by a pod's content or ACL.

> **Upgrade note: NIP-98 replay accounting is partitioned, and a refused credential is `429` (SP-NIP98-REPLAY-FILL).**
> The server, the forge and the git bridge now share one `Nip98ReplayGuard` instead of one `Nip98ReplayCache`. Each
> accepted event id is counted against its signing key (default 1,024 live ids), its client address (an IPv4 address
> or IPv6 /64, default 2,048) and its client network (an IPv4 /24 or IPv6 /48, default 8,192), and kept only until
> the event stops verifying (`created_at` + 60 s: about 60 s for a client with a correct clock, instead of a fixed
> 122 s). The guard holds at most 65,536 live ids in all; at that bound it **refuses** new ids and never evicts a
> live one, as the store it replaces did (ADR-2006), so no flood can make an admitted request replayable. Callers
> with no address (the library entry points given none) share one partition of 10,000, the old store's size. The
> design is the coordinating agent's, under the owner's general instruction of 2026-12-21; the owner did not choose
> it in their own words and may reverse it. What a client sees:
>
> - A verified NIP-98 request whose key, address or network already holds its share, or that arrives while the guard
>   holds its global bound, is answered `429 Too Many Requests` with `Retry-After: <seconds>` and a JSON body
>   `{"error":"too many NIP-98 requests","reason":"nip98_rate_limited","scope":"key|address|network|global",…}`,
>   instead of being treated as unauthenticated. A replayed event is still unauthenticated (`401` where the resource
>   needs authentication).
> - For one window (60 s) after the server starts, an event dated more than a second before the start is answered
>   `429` with `Retry-After` and `{"error":"NIP-98 event dated before this server started; sign a new event and
>   retry","reason":"nip98_event_predates_start","scope":"restart",…}`, so a restart does not grant one more use of
>   an event captured before it. A client that signs a new event is admitted at once (one whose clock lags by L
>   seconds waits up to L). Turn it off with `SOLID_POD_NIP98_REPLAY_REFUSE_BEFORE_START=false`.
> - Server clock steps. The guard records the window end of every id it forgets and refuses an event whose window
>   ends on one of those seconds (unauthenticated), so a forgotten id can never be used again whatever the clock
>   does. After a server clock that ran ahead by D is corrected, honest events are refused for at most about 120 s
>   (at most the client's clock lag when every event before the step was on time) for any step shorter than a day,
>   and requests sent while the clock is ahead cannot lengthen that; and, when the
>   corrected clock reaches the times of the forward period D seconds later, at most once more for no longer than
>   that period lasted. Ids admitted while the clock was ahead are held until the corrected clock passes their window
>   (up to D + 120 s). A restart clears it at once (the start rule is then harmless because the start is the
>   corrected clock). These refusals are counted (`Nip98ReplayGuard::stats().window_refusals`) and logged at most
>   once a minute with a running count.
> - Nothing else changes for a client below those rates: the window is still ±60 s, every vector of the estate's
>   NIP-98 conformance corpus passes, and a client that signs one event per request is far from its key's share.
> - Git: an event signed for method `*` (the stock-client `Basic nostr:` credential) is accepted for up to 32
>   requests of one clone or fetch, inside its window, from the origin of its first use (the same IPv4 address or
>   IPv6 /64; for an unforwarded proxy or private peer, the exact same peer address); before, it was not checked for
>   replay at all.
>
> **Who can lock whom out, against the store this replaces.** Lockout cost is the rate of valid signed events
> (fresh keys, dated 60 s ahead, so each id lives 121 s) at which honest NIP-98 requests start being refused; an
> attacker who sends its quota at the start of each second refuses about all of them at that rate. The original
> store held 10,000 ids for 122 s: 82 a second from one source, in every deployment. Figures from the independent
> reviews of 21 December 2026 and this release's tests.
>
> | Deployment shape | Original store | Now, defaults | Now, with the new settings | Who can cause it now |
> |---|---|---|---|---|
> | Directly exposed | 82/s | 542/s, needing ≥ 32 addresses in ≥ 8 networks (IPv4 /24s or IPv6 /48s); 17/s locks out one address, 68/s one network | same | everyone: a multi-network attacker (cheap where IPv6 /48s are free); an address or network: anyone sharing it |
> | Behind a proxy, `--trust-proxy` on and the proxy writing real addresses | 82/s | as directly exposed | same | as directly exposed |
> | **Behind a trusted proxy that writes `unknown` or obfuscated `for=` nodes** | 82/s | **17/s: every client is the proxy's one address partition. WORSE than the original** | same until the proxy writes real addresses | any one client |
> | Behind a loopback or private proxy, no `--trust-proxy` | 82/s | 542/s from one source (honest capacity about 1,074 on-time requests a second) | `--nip98-proxy-peers` naming it: same. `--nip98-local-clients` without naming it: **17/s, worse** | any one client, unauthenticated |
> | **Behind a proxy on a public or 100.64.0.0/10 address (cloud load balancer, Kubernetes, Tailscale), no `--trust-proxy`** | 82/s | **17/s: one shared address partition. WORSE than the original** | `--nip98-proxy-peers` naming it: 542/s from one source; `--trust-proxy`: as directly exposed | any one client |
> | Clients on a private network (LAN, VPC, campus), no proxy | 82/s | 542/s from one internal host; no per-address isolation | `--nip98-local-clients`: as directly exposed (17/s one address, 68/s one /24) | any internal host (defaults); neighbours (setting on) |
> | Library embedder with no client address (`ForgeService::resolve_agent`, `GitAuth::authorise`, both deprecated) | 82/s (forge); git had no replay check and no lockout | 82/s (10,000-id partition); for git that is a new lockout where there was none | the `*_from` forms with the address: as directly exposed | any caller of that entry point |
>
> So the sentence "one party can no longer lock every user out" is true only directly exposed or behind a correctly
> trusted proxy. Behind an unconfigured local proxy, a named proxy, or on a private network at the defaults, one
> unauthenticated source still can, at about 542 events a second instead of 82; in the two shapes marked WORSE it
> takes 17 a second until the operator acts.
>
> **Residual risks an operator accepts.**
> - Behind an unconfigured local proxy, a named proxy, or on a private network at the defaults: one unauthenticated
>   source can refuse every NIP-98 request at about 542 events a second for as long as it keeps sending; there is no
>   per-address isolation there.
> - Behind a proxy on a public or 100.64.0.0/10 address without `--trust-proxy` or `--nip98-proxy-peers`, or a
>   trusted proxy writing unusable forwarded entries: one source does it at 17 a second.
> - Elsewhere: 32 addresses in 8 networks (cheap with IPv6 where /48s are handed out freely) do it at about 542 a
>   second. Neighbours on one address, /24 or /48 lock each other out at 17 or 68 a second; anyone sharing a
>   client's exact address (or /64) can replay that client's git session tokens up to 31 times inside their window.
>   `Retry-After` reaches about 121 s while a partition is held full.
> - A restart refuses events dated more than a second before it for one window (each refusal counted in
>   `restart_refusals` and logged at most once a minute with a count), but an event captured before a restart and
>   dated after, or within about a second before, the restart instant (a client clock running ahead, or an on-time
>   event used in the last second before the restart) can still be used once more; every replica allows one use of
>   a captured event within its remaining window (at most 120 s), because replicas share no state.
> - Replay protection relies on the server's clock: after it steps back, honest events are refused until it catches
>   up (never the reverse).
> - Everything depends on the proxy honestly writing the last `X-Forwarded-For` entry when `--trust-proxy` is on.
> - Memory: at the default bound of 65,536 live ids, about 53 MiB for a fresh-key flood from one source (about 850
>   bytes per id) and up to about 75 MiB in the worst case (a distinct IPv6 /64 per id, about 1.2 KiB per id), as
>   the review measured, against about 1.4 MiB for the old store at 10,000. Hash-map capacity is released after a
>   purge that leaves a map under a quarter full. At the ceiling (1,048,576) the worst case is about 1.2 GiB.
>
> What an operator must do behind a reverse proxy: enable `--trust-proxy` (`JSS_TRUST_PROXY`) and have the proxy
> write `X-Forwarded-For` with real addresses (as for the WebRTC and notification limits); or, if the proxy cannot,
> name it with `--nip98-proxy-peers` (`JSS_NIP98_PROXY_PEERS`, comma-separated addresses or prefixes; default empty),
> which exempts it from the per-address limits explicitly instead of by the private-range rule. A named prefix must be a
> host or a small subnet: one shorter than /16 (IPv4) or /32 (IPv6), or an IPv4-mapped prefix mapping to such an
> IPv4 one (`0.0.0.0/0`, `::/0`, `::ffff:0:0/96`) stops the server at start-up with exit status 2 and a message
> naming the entry, and the named peers are listed in one start-up warning, so an operator sees what is exempt. Without either,
> every client arrives from the proxy's address. The server warns at start-up when the configuration suggests a
> proxy (the public base URL is https on a plain-HTTP listener, or the listener is bound to a loopback, private or
> 100.64.0.0/10 address) and neither is set, and logs once at runtime when an address partition of a loopback,
> private or 100.64.0.0/10 address fills. A deployment whose clients connect from a private network themselves sets
> `--nip98-local-clients` (`JSS_NIP98_LOCAL_CLIENTS`, default off) to give them the normal per-address limits; with
> it on, a proxy on a private address that is not named is one shared partition again (17 a second). Settings
> (environment): `SOLID_POD_NIP98_REPLAY_MAX_ENTRIES` (the global bound, default 65,536; never raised; above
> 1,048,576 the server refuses to start), `SOLID_POD_NIP98_REPLAY_MAX_PER_KEY` (1,024),
> `SOLID_POD_NIP98_REPLAY_MAX_PER_ADDRESS` (2,048; lowered with a warning to at most the per-network cap),
> `SOLID_POD_NIP98_REPLAY_MAX_PER_NETWORK` (8,192; lowered with a warning to `MAX_ENTRIES / 8`, so raising the caps
> for a CGNAT pool needs `MAX_ENTRIES` raised too), `SOLID_POD_NIP98_REPLAY_MAX_UNADDRESSED` (10,000; at most
> `MAX_ENTRIES`), `SOLID_POD_NIP98_REPLAY_SESSION_MAX_USES` (32), `SOLID_POD_NIP98_REPLAY_REFUSE_BEFORE_START`
> (`true`), and the window, `SOLID_POD_NIP98_MAX_AGE_SECS` and `SOLID_POD_NIP98_MAX_FUTURE_SECS` (each 60 by default
> and at most 60; the corpus needs the age side at 60). **Retired, ignored with a warning (once per process):**
> `SOLID_POD_NIP98_REPLAY_TTL_SECS` and `SOLID_POD_NIP98_REPLAY_MAX_SIZE` (it sized a store that refused when full;
> reading it as the new bound would have changed its meaning, so set `SOLID_POD_NIP98_REPLAY_MAX_ENTRIES` instead: a
> deployment that set `MAX_SIZE=1000` to limit memory now uses up to the default bound's 53 to 75 MiB under attack
> unless it sets `MAX_ENTRIES=1000`, which also lowers the per-network and per-address caps to 125). Logged at
> `warn`, at most once a minute per kind, with keys cut to 8 hex digits and addresses to their /24 or /48:
> "partition full" (with the scope and `Retry-After`) and "window has passed" (after a clock step); counters in
> `Nip98ReplayGuard::stats` (`global_refusals`, `restart_refusals`, `window_refusals`; `evictions` is always 0). The network prefix lengths (/24, /48) are fixed in this release.

### Fixed

- **NIP-98: the replay store is partitioned, and refusing every user's login now costs far more than one source at
  82 events a second, except in two deployment shapes (SP-NIP98-REPLAY-FILL).** The replay store was one bounded
  store shared by everyone and refused every new credential when full; about 82 valid signed events a second from
  fresh keys (unauthenticated, from any address) kept the default store full. On the server, the forge and the git
  bridge it is replaced by `Nip98ReplayGuard`: one implementation and one shared instance, called at three sites
  (`nip98_verify_and_record` in the server, `auth::resolve_agent_guarded` in the forge, and
  `BasicNostrExtractor::authorise_from` in the git bridge, which had no replay check). It is partitioned per signing
  key, client address and client network, keeps ids only while their event can still be admitted, answers a full
  partition with `429` + `Retry-After`, and at its global bound refuses new ids and never evicts a live one, so
  replay protection is never worse than the old store's for anyone not sharing the victim's exact address. What is
  true of availability depends on the deployment (the table in the upgrade note): directly exposed or behind a
  correctly trusted proxy, one address or network refuses only itself and refusing everyone takes at least 32
  addresses in at least 8 networks at about 542 events a second; behind an unconfigured local proxy, a named proxy
  or on a private network at the defaults, one unauthenticated source can still refuse everyone, at about 542 a
  second instead of 82; behind a proxy on a public or 100.64.0.0/10 address that is neither trusted nor named, or a
  trusted proxy writing `unknown`/obfuscated forwarded entries, one source does it at 17 a second, **worse than the
  old store** until the operator sets `--nip98-proxy-peers` or `--trust-proxy` (or fixes the proxy). An intermediate
  revision of this branch evicted a live id at the global bound; the first independent review showed that let a party
  outside the victim's address make the victim's request replayable (37 addresses when 5 are in the victim's /24;
  132 IPv6 /48s against a victim behind a large NAT; one host on the entry points with no address), so it was
  withdrawn before release. The second independent review then found: the global bound could be raised without limit by raising a cap
  (now never raised; caps are lowered to fit it, with a 1,048,576 ceiling); an unusable trusted forwarded entry
  dodged the per-address limit (now the peer); internal hosts could reuse each other's git tokens (now bound to the
  exact peer); proxies on 100.64.0.0/10 or public addresses had no remedy (now `--nip98-proxy-peers`) and private
  networks no opt-out (now `--nip98-local-clients`); a clock step forward and back, or a step back after expiry,
  reopened a live id (now every forgotten window end is recorded and refused); a restart granted one more use (now refused for one
  window); and the no-address entry points had a 2,048-id partition (now 10,000, deprecated). The design is the
  coordinating agent's recommendation under the owner's general instruction of 2026-12-21 ("follow your own
  recommendations and re-engineer around the design toward best utility"); the owner did not choose it in their own
  words and may reverse it; ADR-2002 and ADR-2006 carry notes. Tests: `crates/solid-pod-rs/tests/nip98_replay_partitions.rs`
  (replacing the pinned `nip98_replay_owner_decision_pinned.rs`), `nip98_replay_eviction_attacks.rs`,
  `nip98_replay_proxy_capacity.rs`, `nip98_replay_{memory_bound,ceiling,session_binding,proxy_peers,proxy_prefix_bound,
  clock,clock_correction,restart,refusal_logging,unaddressed,legacy_warning_once}.rs`, the server's
  `nip98_proxy_warning.rs`, `nip98_forwarded_fallback.rs` and `nip98_proxy_peers_startup.rs`, `nip98_conformance_corpus.rs` (the forum's 17-vector corpus, vendored), and unit
  tests in each crate.
- **IdP: dynamic client registration is bounded.** `register_client` held every registration for ever; a store now
  holds at most 4,096, drops a registration that has completed no login after an hour and one idle for 30 days, and,
  when full, drops lapsed ones, then the oldest never-used one, then the least recently used. A registration counts
  as used only when an authorization code issued to it is redeemed at the token endpoint (an intermediate revision
  counted any lookup, and `Provider::authorize` looks the client up before any login check, so 4,096 pairs of
  register plus one unauthenticated authorize displaced every idle legitimate client; both independent
  reviews). A flood now displaces only its own entries and registrations that have not completed a login yet; a
  displaced client gets `invalid_client` ("unknown: <id>") at authorize and must register again. Boot-time clients
  (`ClientStore::insert`) are never dropped. The server binary does not mount the IdP, so this reaches library
  embedders only. Test: `provider::tests::registration_flood_does_not_displace_a_client_that_logged_in`.
- **Forge: relay publish is pinned to the approved address.** `publish_to_relay` checked the relay host with the SSRF
  policy and then let the socket resolve the name again (a DNS-rebinding window). It now connects to the address the
  check approved, keeping the host for TLS and `Host`, as the mirror's relay sessions do.

- **Behaviour change: `account delete` finds every pod an account owns, however it was created
  (SP-ACCOUNT-DELETE-MISSES-ADMIN-PODS).** Before, it found only pods `POST /.pods` made (`<root>/<name>/`), so a pod
  `/_admin/provision/<pk>` made (`<root>/pods/<pk>/`) could not be deleted, and the deleted-name tombstone did not
  stop the admin route re-creating it. Both creation routes now record ownership the same way, before anything else of
  the pod, under `<root>/.server/pod-owners/<account>/` (`named` or `admin`), and `account delete` reads that one
  record. Pods made before this release are recognised as before (a card or layout record for a named pod) or by the
  owner ACL `/_admin/provision` wrote for `did:nostr:<pk>`. `account delete <pk>` (64 lower-case hex) removes both the
  named pod `<pk>` and the admin pod `pods/<pk>`, each with the sidecars beside it (`.acl`, `.meta` and their
  `.meta.json`); nothing else is destroyed (not `pods/` itself, not the IdP account store, not invites).
  `/_admin/provision/<pk>` now answers 409 for a tombstoned key. A recorded pod whose directory is missing, and a
  delete that stopped part-way (tombstone written), are finished by running the command again instead of failing with
  "no such pod". A damaged record, or a symlink at a recorded pod's place, deletes nothing.
- **Behaviour change: nothing is deleted through a symbolic link below the storage root
  (SP-ACCOUNT-DELETE-SYMLINK-PARENT).** `account delete` checked only the last component of a pod's path, so with
  `<root>/pods` a link to another directory it removed `<that directory>/<pk>` and its sidecars, and with
  `<root>/.server` a link it read the owner record and wrote the tombstone through it. It now walks every component
  from `--root` down to each pod, sidecar, record and tombstone, and fails, deleting nothing, if one is a symbolic
  link, is not a directory where one is needed, or leaves the root (`--root` itself may be a link). A deployment that
  links `pods/` or `.server/` elsewhere must point `--root` at the real tree or use a bind mount. The same check now
  guards every other directory-tree removal of the server and forge: the mirror's candidate, staging and stale
  quarantine stores, the migration's staging and candidate stores, the fork's temporary clone, and the git push
  quarantine. New: `security::contained::check_within` in `solid-pod-rs`.
- **NIP-98 replay store: a full store is counted and logged (SP-NIP98-REPLAY-FILL, part).** When
  `Nip98ReplayCache` refuses a new credential because it is full of unexpired ids, it now counts the refusal
  (`Nip98ReplayCache::capacity_refusals`, new) and logs one `warn` ("NIP-98 replay store full …", with the capacity,
  TTL and running count) at most every 60 s (`FULL_WARNING_INTERVAL`, new). The server no longer logs each such
  refusal as "replay rejected". Re-verified, unchanged: the server and the forge record an event id only after the
  whole event verified (signature, kind, URL, method, window, bound body). How insertions are limited remains an
  owner decision (ADR-2002, note of 2026-12-21).
- **Behaviour change: an MRC20 deposit is credited only once its trail is confirmed (SP-MRC20-FOLLOWUPS-PREEXISTING).**
  `POST /pay/.deposit` credited a trail whose head mark was still in the mempool. Such a transaction can be replaced
  by fee (BIP-125) with one that spends the same input and pays elsewhere, and the credit outlived the coin. A deposit
  whose trail is not wholly in blocks now answers 409 (`pending` names the unconfirmed outpoint) and credits nothing;
  the same proof credits once it confirms. This diverges from JSS, which credits on a mempool UTXO. Clients that
  deposit the proof `.buy` or `.withdraw` returned must wait for a block. `verify_mrc20_anchor` itself is unchanged
  (it still reports a pending head as intact); the credit decision is the server's.
- **Behaviour change: with no `PayConfig::chains` configured, the caller no longer chooses the chain.** The deposit
  route accepted any `anchor.network`, and `/pay/.address?chain=` and `/pay/.withdraw-sats` any chain id, when no
  chains were configured. They now accept only the documented default chain, `tbtc4` (network `testnet4`, that of the
  default mempool endpoint), and answer 400 otherwise (`deposit network not configured`, `Chain not enabled`). A
  deployment that wants another chain configures it. The stock `solid-pod-rs-server` binary configures no token, so
  its MRC20 deposit route was not reachable; embedders that set `PayConfig` are affected.
- **Behaviour change: a payment-ledger lock timeout on a paid resource is `503`, not `403`
  (SP-LEDGER-LOCK-TIMEOUT-403).** When WAC grants a request whose rule carries an `acl:PaymentCondition`, a debit that
  could not take the payment-state lock (another process held it past the 30 s wait) now answers `503` with
  `Retry-After: 1`, and a ledger that cannot be read or written answers `500`; only a debit the ledger refuses is still
  the caller's `403`. Before, all three were `403`, so a client did not retry. Minting a name for `POST` now waits at
  most one 30 s deadline in total, not up to 30 s for each of its 64 attempts.
- **Breaking (server library API):** `solid_pod_rs_server::cli::run_account_delete` returns `AccountDeleteOutcome`
  (`removed`, `already_gone`) instead of the one removed `PathBuf`. New: `cli::PodKind`, `cli::record_pod_owner`,
  `cli::recorded_pods`.

### Security

- **Behaviour change: NAT64, Teredo and other special-purpose IPv6 addresses are refused as outbound targets
  (SP-SSRF-NAT64-TEREDO).** `64:ff9b::/96` and the IPv4-translated `::ffff:0:0:0/96` are judged by the IPv4 address
  they embed (so `64:ff9b::a00:1` is private 10.0.0.1); the local-use NAT64 prefix `64:ff9b:1::/48` is never public;
  Teredo (`2001::/32`), benchmarking, ORCHID, documentation (including `3fff::/20`) and SRv6 SID space are reserved.
  Before, all of these passed as public. This applies to every caller of `SsrfPolicy::classify`: the proxy route, MCP
  federation, WebID and `did:nostr` resolution, OIDC discovery and JWKS fetches, client-identifier documents,
  ActivityPub delivery and key fetches, and forge relay and clone checks.
- **Behaviour change: `SsrfPolicy::resolve_and_check` refuses a host if any resolved address is blocked, not only the
  first, and refuses schemes other than `http` and `https`** (new `SsrfError::UnsupportedScheme`). New
  `SsrfPolicy::approve` / `approve_url` return an `ApprovedTarget` with every judged address; `check_resolved` is the
  I/O-free decision; the new `ssrf-client` feature (enabled by every feature that makes HTTP requests) adds
  `pinned_client_builder`, a `reqwest` builder that reaches only the approved addresses, uses no environment proxy and
  never follows a redirect.
- **Behaviour change for embedders: webhook delivery is SSRF-checked (SP-WEBHOOK-NO-SSRF-GUARD).**
  `WebhookChannelManager` re-runs the check on every attempt, connects only to the approved addresses and no longer
  follows redirects. The default policy is strict, so a webhook on loopback, a private network, link-local, CGNAT or
  metadata space is refused: the new `WebhookDelivery::Refused` outcome, and the subscription is dropped (as for a
  `410`) without tripping the circuit breaker. Pass an explicit policy with `with_ssrf_policy` (for example
  `SsrfPolicy::from_env()` with the receiver's host on `SSRF_ALLOWLIST`) to reach an internal receiver.
  `with_client` is removed (an injected client could not be pinned); `with_timeout` sets the per-attempt timeout.
- **Behaviour change: the forge's pod-body fetch is SSRF-checked, pinned and redirect-free.** Its URL is on the request
  origin, which is the `Host` header when no public base URL is configured, so a forge caller could aim it at any host.
  A URL on the configured public origin (`--public-base-url` / `JSS_PUBLIC_BASE_URL`) may still reach loopback or
  private space; any other is judged by the `SSRF_*` environment policy. Operators who run the forge without a public
  base URL on a private address must set one, or verification of pod-hosted issue bodies is refused.
- The proxy route and the MCP `call_remote_pod` tool use the shared check (each redirect hop of the proxy is approved
  again, as before). A public IPv6 literal target, previously refused by a lookup quirk, is now accepted.
- **Per-path opt-out of the stored-content sandbox (SP-LDP-HTML-SANDBOX follow-up).** `--active-content-path
  <prefix>` (repeatable) and `JSS_ACTIVE_CONTENT_PATHS` (comma-separated) serve stored active documents without the
  sandbox under the listed pod path prefixes only, where before the only way back was the process-wide
  `--serve-active-content`. Off (empty) by default and set only by the operator. Prefixes are validated at start-up
  (`parse_active_content_paths`, new: absolute, no `.`/`..`/backslash/NUL segment, not under `/remotestorage/`, made
  canonical with a trailing `/`, so `/app/` never matches `/apple/`); a request matches only when the path it read is
  already canonical and starts with a prefix. **Breaking (server library API):** `AppState` gains the public field
  `active_content_paths`.
- **Behaviour change: stored documents are sandboxed over LDP by default (SP-LDP-HTML-SANDBOX, owner decision of
  2026-11-21).** A `GET` or `HEAD` of a stored resource now carries `Content-Security-Policy: default-src 'none';
  sandbox` unless its stored `Content-Type` parses as exactly one type on a passive allowlist (`text/plain`,
  `text/turtle`, `application/ld+json`, `application/json`, `application/n-triples`, `application/octet-stream`,
  `image/png`, `image/jpeg`, `image/gif`, `image/webp`, `audio/*`, `video/*`; parameters and case ignored). HTML,
  XHTML, SVG, XML, JavaScript, PDF, `multipart/*`, a comma-valued type (browsers take the last entry), and a missing,
  empty or unlisted type are sandboxed: the document still renders but runs no script, loads no sub-resource and has
  an opaque origin. Covers a plain resource, a container's `index.html` and a negotiated representation. Effect on
  the documented feature: a pod serving a static site shows its markup without script, styles or images, a web app
  hosted from pod storage (including apps a git push deploys to `/public/apps/`) stops working, and `--live-reload`
  no longer reloads. `--serve-active-content` (`JSS_SERVE_ACTIVE_CONTENT=true`, off by default) restores the earlier
  LDP headers. It never applies under `/remotestorage/`, which stays sandboxed, `nosniff` and a download; there the
  same allowlist now decides `Content-Disposition: attachment`. Mashlib and forge pages keep their own headers.
  Brought in from `2865c54`, `9e42a12`, `29b78a7` and `55328d2` (branch `parity3/2026-11-21`). **Breaking (server
  library API):** `AppState` gains the public field `serve_active_content`, so a struct literal must name it.

- **Behaviour change: behind `--trust-proxy`, the per-client address is the last `X-Forwarded-For` entry
  (SP-WEBRTC-FORWARDED-TRUST).** `scheme::client_ip_with` read the first entry (actix-web's `realip_remote_addr`,
  which also prefers `Forwarded`), so behind a proxy that appends to `X-Forwarded-For` a client chose the address its
  WebRTC socket budget was counted under. It now takes the entry the proxy itself wrote: the last `X-Forwarded-For`
  entry over every line of the header, or with no `X-Forwarded-For` the last `for=` of `Forwarded`; an unusable value
  is the socket peer. Proxies that append (nginx `$proxy_add_x_forwarded_for`) and that overwrite both work; one that
  sets only `Forwarded` must drop a client-sent `X-Forwarded-For`.

- **Behaviour change: notification sockets are counted per client behind `--trust-proxy` (SP-NOTIFY-SOCKET-COST,
  part).** `/.notifications` admitted sockets by the TCP peer, so behind a reverse proxy the per-peer cap of 16 was 16
  sockets for every client together. With `--trust-proxy` the cap now counts the address the proxy recorded, as the
  WebRTC relay does; without it, nothing changes. The per-delivery WAC re-check is unchanged (still one resolver walk
  per matching socket per event, bounded by the socket and subscription caps).

- **Behaviour change: glob `GET <folder>/*` and MCP skill discovery apply the listing filter
  (SP-WELLKNOWN-LISTING-DENYLIST, part).** The glob merged every WAC-readable Turtle child, including a dotfile the
  request guard refuses to serve and a listing hides; it now merges only the children a container listing names.
  Skill discovery no longer offers a dot-named container under `/public/apps/` or `/private/bots/` as a skill. The
  `/.well-known` listing rule itself (a named list of server-state paths) is unchanged.

- **Behaviour change: a pod may not be named after a custom `--nostr-path` or `--webrtc-path`
  (SP-REMOTESTORAGE-RESIDUALS, part).** The reserved pod names covered only the default mount paths (`relay`,
  `webrtc`); the first segment of a configured mount path is now refused too (case-insensitively) while that service
  is mounted.

- The 5xx logger (`ErrorLoggingMiddleware`) is now the outermost middleware, as its comment always said (AW1-07). It
  had been wrapped first, which in actix makes it the innermost; no response changes.

- **Behaviour change: a JSON-LD ACL that names the relative-reference placeholder in any spelling is refused
  (SP-JSONLD-ACL-PLACEHOLDER-BYTEMATCH).** The refusal of `acl-base.invalid` was a raw byte match, so a JSON escape
  (`acl-base\u002einvalid`) or upper case got past it, and the escaped form was then read as a relative reference: a
  rule on `https://acl-base\u002einvalid/private/` governed this pod's `/private/`. Relative references now resolve
  against an authority drawn afresh for each parse, and any expanded IRI that still contains the placeholder host is
  refused, as the literal spelling already was. Only the document's own author could write such a rule.

- **OIDC library hardening (SP-OIDC-PRE-EXPENSIVE-API-ABUSE, SP-OIDC-PRE-OTHER-CACHE-EXHAUSTION,
  SP-OIDC-PRE-OTHER-LOGIC-BUG).** `oidc::jwks::fetch_oidc_config` and `fetch_jwks` refuse a response body over
  256 KiB (a declared `Content-Length` before reading, the chunked read otherwise). `OidcConfigCache` and `JwksCache`
  hold at most 1,024 issuers each and drop expired entries on insert (then the oldest). `CachedFetcher::jwks` reuses
  the cached discovery document on a JWKS miss instead of fetching discovery again. No server route uses these
  fetchers today; they are library API.
- **Behaviour change (library): `oidc::verify_webid_issuer_binding` reads the profile as RDF (SP-OIDC-05).** The issuer
  must be the object of a triple whose subject is exactly the WebID and whose predicate expands to
  `http://www.w3.org/ns/solid/terms#oidcIssuer`; a compact `solid:oidcIssuer` key under another subject, with no
  context, or with `solid` bound elsewhere no longer counts. The cards this crate generates still bind. New:
  `oidc::check_webid_profile_declares_issuer`, `webid::extract_oidc_issuers_for_webid`. Deprecated:
  `oidc::check_profile_declares_issuer` (it does not bind the subject). The helper still has no caller in the server.
- **Behaviour change (library): `oidc::extract_webid` requires the WebID to parse as an absolute `http(s)` URL with a
  host (SP-WEBID-SCHEME-ONLY).** A value that only started with `https://` (`https://`, `http://#me`, one with a space)
  was accepted. The documented fallback from an absent `webid` claim to a URL-shaped `sub` is unchanged, and held to
  the same test.

- **Behaviour change: git errors no longer show the backend's stderr or server paths (SP-GIT-03, SP-GIT-04,
  SP-GIT-05).** The smart-HTTP git route and the owner's control-panel routes (`/pods/<pk>/_git/*`) answered
  `{"error": <the error's text>}`, which carried `git-http-backend` stderr and absolute data-root paths; they now
  answer a fixed message per error class (`GitError::public_message`, new) with the same status, and log the detail.
  Their JSON is built by `serde_json` (`GitResponse::error` and the control-panel helper interpolated the message
  unescaped, so a quote, backslash or newline made it invalid). `GitRequest::is_write` and `is_read` classify by the
  trailing path segments and the decoded `service` value instead of substrings, so a repository named like a service
  (`git-receive-pack-notes`) is no longer a push, and only the receive-pack advertisement and push may create a
  missing repository: a read never does. New dependency of `solid-pod-rs-git`: `form_urlencoded`.
- The forge token key (`.forge-token-key`) is written to a private temporary file and published with a no-clobber
  hard link, so concurrent starts agree on one key and no reader sees a partly written one
  (SP-FORGE-TOKEN-KEY-RACE). It now needs a filesystem with hard links.

- **Behaviour change (ActivityPub): per-origin bounds count the registrable domain (SP-AP-PER-ORIGIN-BOUNDS, part).**
  The per-host follower cap (50) and the inbox trim's sender weight counted exact hostnames and single actors, so
  wildcard subdomains got round the cap and many minted actors out-weighed a busy sender. Both now count the
  registrable domain (`store::registrable_domain`, new: the last two DNS labels, or three under a two-letter country
  code with a common second level such as `co.uk`; no public-suffix list, so hosts under a shared suffix such as
  `github.io` count as one domain). Owner fan-out (`handle_outbox`, `enqueue_to_inboxes`) stops at the delivery-queue
  cap instead of queuing every inbox; `OutboundDelivery::queued_inboxes` counts what was queued. New:
  `Store::follower_count_for_domain`. Unchanged: inbox bodies are read before the concurrency slot.
- **Breaking (nostr): `Relay::store()` is crate-private (AW1-04).** It handed out the `EventStore`, whose `put` stores
  an event unverified; events now enter only through `Relay::ingest` or the typestate `ingest_verified`.
- **Behaviour change (IdP): discovery advertises only what the IdP implements (AW1-06).** `introspection_endpoint`,
  `revocation_endpoint` and `end_session_endpoint` are gone (breaking: the three `DiscoveryDocument` fields are
  removed), as are the `refresh_token` and `client_credentials` grants and the `offline_access` scope.
  `Provider::token` serves `authorization_code` only. Client registration metadata still lists `refresh_token`.
- IdP documentation corrected: `Nip07SchnorrSso` verifies BIP-340 with `k256` directly, not through the core crate's
  verifier; the DPoP and SSRF function names are current (SP-ID-04).
- **Behaviour change (IdP): Client Identifier Document fetches are bounded and use the shared SSRF policy
  (SP-IDP-CID-FETCH-BOUNDS).** `ClientStore` cached every fetched document URL for ever (the five-minute TTL was
  checked on read but nothing was evicted), read a body of any size, and fetched a failing URL again on every lookup.
  A body over 256 KiB is now refused (`MAX_CLIENT_DOCUMENT_BYTES`); the cache holds at most 1,024 URLs
  (`MAX_CLIENT_CACHE_ENTRIES`), dropping expired entries and then the oldest on insert; a failed fetch (refused by
  the SSRF policy, a non-2xx status, a body over the cap, a document that does not validate) is remembered and
  answered for 30 s (`CLIENT_FAILURE_CACHE_TTL`) without fetching again. The fetch is approved by
  `SsrfPolicy::approve` (strict by default; `ClientStore::with_ssrf_policy`, new, takes the deployment's policy, so
  its allowlist, denylist and toggles apply) and pinned to every address it approved, where before it used the
  strict host-only `resolve_and_check` and pinned the first address. `RegError` is now `Clone`.
- **Behaviour change (git, forge, server): every `git` subprocess runs under one network policy
  (SP-FORGE-GIT-LAUNCHER).** A mirror fetch from an operator-configured clone URL (`[[mirror]]` `clone`) skipped the
  settings remote fetches had, so it followed HTTP redirects (git's default, `initial`) and used `http_proxy`,
  `https_proxy` or `all_proxy` from the server's environment. The launcher in `solid-pod-rs-git`
  (`hardened_git`, `hardened_git_async`), which every forge, git-crate and pod `git init` spawn goes through, now
  sets `http.followRedirects=false`, an empty `http.proxy` (no proxy from the environment) and an empty
  `credential.helper`, removes the proxy, askpass, ssh-program and `GIT_CONFIG_PARAMETERS`/`GIT_CONFIG_COUNT`
  variables, and allows **no transport** (`GIT_ALLOW_PROTOCOL` empty); the new `hardened_git_transport(protocols)`
  and `hardened_git_transport_async` name the ones a command needs. The forge allows `http:https` for remote mirror
  fetches, `http:https:file` for operator ones, and `file` only for the publication and migration pushes, the fork
  `clone --local` and the compare fetch of a head path. The `git-http-backend` CGI environment also gets
  `GIT_ALLOW_PROTOCOL` empty. An operator clone URL that redirects (for example `http://` to `https://`) now fails:
  configure the final URL. Library callers of `hardened_git()` that clone, fetch or push must switch to
  `hardened_git_transport`. The `install` CLI keeps its own constructor (it must use ssh, and is run by the operator
  in their own shell, so environment proxies stay honoured) but now refuses redirects (its push carries an
  `Authorization` header), clears credential helpers and allows only `http:https:ssh:file`.

### Changed

- **Behaviour change: `/.well-known/solid` from the server names no `solid_oidc_issuer` (SP-WELLKNOWN-OIDC-ISSUER).**
  Resource routes accept NIP-98 only and the server serves no OpenID discovery, so the advertised issuer could never
  yield a usable token. The library's `interop::well_known_solid` still emits the field for embedders that run an
  issuer.

## [0.5.0-alpha.28] — 2026-12-10

Summary: a security release. The NIP-98 verifier and the relay's event verifier refuse a `pubkey`, `id` or `sig` that is
not lower-case hex, so one key can no longer present as a second agent by changing the case of its public key.

### Security

- **Behaviour change: the NIP-98 verifier refuses an event whose `pubkey`, `id` or `sig` is not lower-case hex of the
  NIP-01 length (64, 64 and 128 characters).** Before, the verifier only hex-decoded these fields, and the event id is
  hashed over the `pubkey` string as written, so one key holder could sign an event with an upper-case or mixed-case
  `pubkey` and be accepted as `did:nostr:<UPPER>`: a second agent string for ACL matching, quota, ledger and rate-limit
  keys. NIP-01 and the did:nostr method specification fix the spelling as lower-case hex. The check runs before any
  signature work, in `verify_at_with_policy` (so every `verify*` entry point) and in the public
  `verify_schnorr_signature`; the error is `PodError::Nip98`. The event-id comparison is now exact rather than
  case-insensitive. Clients that mint tokens through `nip98::mint` or any conforming Nostr library are unaffected.
- `solid_pod_rs_nostr::relay::Event::verify`, the relay's own NIP-01 verifier, applies the same rule (`pubkey`, `id` and
  `sig` must be lower-case hex), because it keys replaceable events on the author string and an upper-case spelling
  would have been a second author for one key. The error is `RelayError::InvalidEvent`.

## [0.5.0-alpha.27] — 2026-12-10

Summary: new pods get a plain JSON-LD WebID profile at `profile/card.jsonld` (WebID `…/profile/card.jsonld#me`, with an
`owl:sameAs` `did:nostr` back-link, matching JSS v0.0.231); existing pods keep `profile/card` and their WebID, decided by a
server-owned `/.webid-layout` record. Pod creation (`POST /.pods`, `POST /api/accounts/new`) now binds the NIP-98 signature
to the request body, refuses a 64-hex pod name unless the signer holds that key, answers 401 to an unverifiable
`Authorization` header, and `/_admin/provision` accepts lower-case hex only. Dependency advisory RUSTSEC-2026-0620 is cleared.
See Added, Changed and the documented divergences below.

### Security

- Clears RUSTSEC-2026-0620 (`curve25519-dalek` AVX-512 backend scalar-multiplication bug, fixed in 5.1.0): `ed25519-dalek`
  2 → 3 (`solid-pod-rs`, `solid-pod-rs-didkey`) and `jsonwebtoken` 10 → 12 (`solid-pod-rs`, `solid-pod-rs-idp`), so no
  `curve25519-dalek` 4.x remains in the lock file. The vulnerable backend is only built on nightly or with
  `target-cpu=native` on AVX-512 hardware, which this workspace does not do; the bump removes the advisory regardless.
  `jsonwebtoken` 12's `EncodingKey::from_secret` and `DecodingKey::from_secret` return `Result`. The HS256 test-path
  secret is now checked, and a rejected secret is a `PodError::Nip98`. RFC 8032 §7.1 Ed25519 vectors are now tested in
  `solid-pod-rs-didkey`.

### Added

- `webid::Layout` (`JsonLd`, `Legacy`) and `webid_url_for`: the plain JSON-LD WebID profile card current JavaScriptSolidServer
  (JSS, v0.0.231) writes at `profile/card.jsonld`, WebID `…/profile/card.jsonld#me`. New builders `webid_jsonld_document_url`,
  `webid_jsonld_url`, `webid_legacy_document_url`, `webid_legacy_url`; generators `generate_webid_jsonld` (a `serde_json::Value`)
  and `generate_webid_jsonld_string`; `generate_webid_html_legacy` and `generate_webid_html_with_issuer_legacy`. The card
  carries `"owl:sameAs": {"@id": "did:nostr:<key>"}`, the link JSS's `did:nostr` back-link check reads, so JSS accepts
  solid-pod-rs cards. Its verification method stays `feb<hex>` (ADR-124 D-2). The generator takes the pod's URL segment
  and the **proved key** as separate arguments (`generate_webid_jsonld(pod_segment, proved_key: Option<&str>, …)`): with
  `None` the card carries no DID link, no verification method and no key material at all, so a pod name can never flow
  into a `did:nostr`.
- `webid::validate_webid_jsonld` (UTF-8, at most 64 KiB, a JSON object) and `MAX_PROFILE_BYTES`.
- `webid::profile_layout`, `record_layout`, `read_layout_record`, `begin_layout_record`, `complete_layout_record` and
  `LayoutRecord`: a pod's layout is recorded **once**, at provision time, in a server-owned record (`/.webid-layout`,
  pod-relative) that no HTTP request to `solid-pod-rs-server` can write; a missing record means Legacy for ever and file
  presence never decides it. Only an **absent** record is Legacy: a record that exists but is not exactly `jsonld`
  (one optional trailing newline allowed; or the server's interrupted-provisioning forms `jsonld`, newline,
  `provisioning`, optionally followed by a newline and the 64 lower-case hex digits of the key that began the creation)
  is an error. `begin_layout_record` takes that key (`Option<&str>`); `LayoutRecord::JsonLdProvisioning` carries it as
  `began_by`. `profile_layout` returns `Err`, the server's WebFinger, `did:nostr`, NIP-05 and pod-creation
  routes answer 503, and provisioning refuses to write anything over it. An empty file, `json-ld`, a BOM, a NUL or a
  carriage return are all damaged. `Layout::from_record` now returns `Option<Layout>`. The dotfile policy (`DotfileAllowlist::is_allowed`, `is_path_allowed`)
  refuses the name whatever the operator's allow-list says, so a PUT, PATCH, DELETE, POST `Slug` or COPY cannot create,
  change, read or remove it, and the server's container listing and the library `export` walk never show it (a raw
  `Storage::list` does). The server refuses `git-receive-pack` altogether (ER-28); an embedder that mounts
  `solid_pod_rs_git::GitHttpService` itself with `updateInstead` writes the working tree directly and must refuse this name in
  its `with_push_guard` classifier. The record is not carried by a data-tree copy that skips dotfiles: such a pod reads as
  Legacy, which fails safe.
- `provision::settings_seed`, `provision_pod_with_acl_layout`, `ProvisionOutcome::layout` and `ProvisionOutcome::profile_acl`,
  and `provision::planned_webid(storage, plan)`: the WebID `provision_pod` will give the pod. Build
  `ProvisionPlan::root_acl` from it. `webid_url` (unchanged, legacy) would name `…/card#me` in the root ACL of a new pod whose
  WebID is `…/card.jsonld#me`, and lock the owner out.
- Provisioning writes `settings/prefs.jsonld` and a JSON-LD ACL for the public type index (JSS `generateOwnerAcl` shape), and,
  for a **new** (JSON-LD) pod only, a public-read ACL on the `profile/` container so the card can be read for WebID
  verification. A pre-existing pod's access rules are left alone: nothing is added to its `profile/`.
- Parsers (`extract_oidc_issuer`, `extract_nostr_pubkey`, `extract_cid_openid_provider`) accept both the plain JSON-LD
  document and the legacy HTML data island; `extract_oidc_issuer` also reads the bare `oidcIssuer` term.

### Changed

- **Breaking:** `provision_pod` and `POST /.pods` create a JSON-LD pod: `profile/card.jsonld` (`application/ld+json`) and
  a recorded layout, `ProvisionOutcome::webid` is `…/profile/card.jsonld#me` for a new pod, and the type-index ACL is
  JSON-LD instead of Turtle. "New" means the pod's store is **empty** (nothing at all under the pod, apart from what the
  call itself writes). A non-empty store with no record is a pre-existing pod and stays Legacy (WebID
  `…/profile/card#me`, nothing recorded, no public-read `profile/` ACL added), whether or not its `profile/card` is still
  there: an owner who deletes the card does not move the WebID.
- **Breaking:** provisioning is write-once. Each document is written only when absent (it no longer replaces an existing
  card, type index or type-index ACL), and a pod whose record says its first provisioning finished is **left untouched** by
  a repeat call, so a document or ACL the owner deleted stays deleted. Only an interrupted first provisioning (the record
  holds the interim `jsonld` + `provisioning` form, replaced by `jsonld` as the last step) is completed by a repeat. A
  legacy pod's repeat call still writes the files it lacks, as before.
- **Breaking:** `ProvisionOutcome` gains the public fields `layout` and `profile_acl`. The struct is not
  `#[non_exhaustive]`, so a struct literal or an exhaustive destructuring of it stops compiling; construct it with the
  provisioning functions.
- **Breaking:** `POST /.pods` and `POST /api/accounts/new` write a DID link, verification method and key material into
  the new pod's card only when the request is NIP-98-signed, and then only for the signing key. Before, the pod **name**
  was written as if it were the key (`feb<name>` on `main`, and under the first form of this change a JSS-verifiable
  `owl:sameAs did:nostr:<name>`), so an anonymous caller could mint a card that asserted somebody else's `did:nostr` by
  naming a pod after their key. A pod name of exactly 64 hex characters (any case) is now refused with 403 unless the request
  is signed by that key and the name is its lower-case spelling. Pods created anonymously have a card without any key,
  so the key-based elevation (`try_elevate`) does not apply to them.
- A creation that crashed after recording the layout (`POST /.pods` now writes the record first, in its interrupted form)
  is completed by repeating the request instead of answering 409, and `account delete` accepts a pod directory that holds
  the record but no card yet. Only the party that began the creation may finish it: the interrupted record names the key the
  beginning request proved (or none), a retry must prove the same key (an anonymous creation may be resumed anonymously),
  and anyone else gets 409 and nothing is written. A resumed creation writes the card exactly as the first attempt would,
  key included. A damaged record answers 503.
- **Client-visible changes to `POST /.pods` and `POST /api/accounts/new`:** (1) registering a 64-hex pod name without
  signing with that key is now 403; (2) an `Authorization` header that is present but does not verify (bad signature, wrong
  URL, stale clock, replayed token) is 401 and creates nothing, where it used to fall through to an anonymous creation. This
  includes a `Bearer` header that does not verify: it used to be ignored and the pod was created anonymously, it now answers 401;
  (3) the NIP-98 signature must cover the request body (a `payload` tag), so a token signed for one pod name cannot create
  another; (4) the JSON body is parsed from the raw bytes, so a malformed body is 400 whatever the `Content-Type`.
- `/_admin/provision/<pk>` now rejects an upper-case key, as its error text always said (Stratum sends lower case).
- `Storage::holds_nothing(container)` (default: the listing is empty). The filesystem backend overrides it to count
  `*.meta.json` sidecars, so a directory holding only sidecars is not a new pod. `provision_pod`, `planned_webid` and
  `POST /.pods` use it. Embedders must pass the root ACL and containers in the plan rather than writing them first, and a
  pod emptied of every resource and provisioned again is treated as new.
- **Behaviour change:** `DotfileAllowlist::is_allowed` and `is_path_allowed` refuse any path segment whose case-folded form
  starts with `.webid-layout` (so `.webid-layouts` too, the same prefix match `.meta.json` has), even when an operator
  allow-list names it.
- **Behaviour change:** `extract_oidc_issuer`, `extract_nostr_pubkey`, `extract_cid_openid_provider` and
  `validate_webid_html` now also accept a body that starts with `{` (a plain JSON-LD card); `extract_oidc_issuer` also
  reads the bare `oidcIssuer` term. A card that uses `@graph` still yields `None`.
- The JSON-LD card does not carry `schema:identifier` or `solid:account`, which the legacy card writes. A search of this
  repository, Stratum and nostr-rust-forum found no reader of either.
- The server's cross-identity resolver, WebFinger, `did:nostr` document, NIP-05 endpoint and `account delete`, and the IdP's
  `provision_pod_keys`, follow the pod's recorded layout instead of assuming `/profile/card`. `provision_pod_keys`
  patches the plain JSON-LD card directly for a JSON-LD pod.
- Unchanged and not deprecated: `webid_url`, `webid_document_url`, `generate_webid_html` and
  `generate_webid_html_with_issuer` keep their exact output; they are the legacy layout's helpers.

### Known limits

- `/_admin/provision` (`/pods/<hex>/`, the forum flow) writes no layout record and no card: admin-provisioned pods are
  Legacy, and no HTTP route can make one JSON-LD. A client of that route that moves to `card.jsonld` must also have the
  operator write the record (see the migration guide).
- The git control panel (`/pods/<hex>/_git/{add,commit,diff,discard}`) works on the working tree outside the dotfile policy,
  so the owner can stage and read the record; its value is not sensitive and no path writes it.

### Documented divergences from JSS

- The stored `Content-Type` is served, not one derived from the extension on every read; content negotiation is always on;
  Turtle input is accepted; a JSON-LD body is stored without parsing it. See `PARITY-CHECKLIST.md` rows 311-313.

## [0.5.0-alpha.26] — 2026-11-24

### Fixed

- `solid-pod-rs` failed to compile in any build that also enables `oxrdf/rdf-star`, for example a consumer that
  depends on `oxigraph`. Cargo unifies the feature, which adds `oxrdf::Term::Triple`, and the object match in
  `wac::jsonld_acl` did not cover it. A quoted-triple object in a JSON-LD ACL is now rejected like a quoted-triple
  subject. The crate's own tests now build with `rdf-star` on (dev-dependencies on `oxttl` and `spargebra` with that
  feature), so a new non-exhaustive match fails CI instead of downstream builds. Introduced in 0.5.0-alpha.23.

## [0.5.0-alpha.25] — 2026-11-24

### Security

- MRC20 deposits (`POST /pay/.deposit` with an MRC20 anchor proof) no longer accept a one-string proof or credit a
  caller-asserted amount. The proof must be the full canonical state trail from genesis to tip (at least two states,
  `seq`/`prev` hash-linked, constant ticker, at most 256 states), and the credited amount is the net balance increase
  at the deposit address between the last two committed states (`after - before`, checked, above zero). Self-transfers
  and round trips credit nothing. The anchor walk now records a real link (an input of each mark must spend an output
  committing to the previous chained key) and stops at the first mark that does not commit. The depositor may name
  the anchor coin as `anchor.outpoint` (`txid:vout`); it must be a coin at the address and only it is walked. Without
  it, at most four coins are walked in a deterministic order (confirmed first, then block height, then outpoint), so
  dust cannot crowd out the anchor. Network verification runs outside the payment lock; every replay and outpoint
  check is repeated under it before crediting.

### Changed

- `anchor_proof_json` (the `anchor` block of the proof `.buy` and `.withdraw` return) now names the head coin as
  `outpoint` (`txid:vout`, the transfer's single output) once the transfer txid is known, so a recipient who deposits
  the proof unchanged verifies that coin alone and dust at the address cannot crowd it out. Without a known head
  txid the field is omitted and verification falls back to the bounded walk.
- `mrc20::total_transferred_to` now returns `Option<u64>` (checked addition) instead of `u64`.
- New `blocktrail`/`mrc20` entry point `verify_mrc20_anchor_at(.., outpoint: Option<(&str, u32)>, ..)`;
  `verify_mrc20_anchor` keeps its signature and passes `None`.
- `solid-pod-rs-server account delete` now removes the real pod directory under `--root` (it previously operated on an
  empty in-memory store). It accepts exactly the names pod creation accepts and refuses non-pods. Deleting writes a
  tombstone at `<root>/.server/deleted-pods/<name>`, and provisioning returns 409 for a tombstoned name so a new owner
  cannot inherit the old WebID's grants; remove the tombstone file to release the name. Unreadable tombstone state
  counts as reserved.

### Security (dependencies)

- `jsonwebtoken` 9 → 10.3 in `solid-pod-rs` (feature `oidc`) and `solid-pod-rs-idp`, with `default-features = false`
  and the `rust_crypto` backend (`use_pem` added only for the idp tests). This clears the Dependabot alert on the 9.x
  line. Access-token validation is unchanged: `exp` is still required and `iss` must still match, and a new test pins
  both.
- RUSTSEC-2026-0594 (`cookie` 0.16.2, private cookie nonces can repeat after `fork()`): `cookie` is no longer
  in the dependency graph. It arrived only through the `actix-web` dev-dependency of `solid-pod-rs`, which used
  the default features; that dev-dependency now uses `default-features = false, features = ["macros"]`, matching
  `solid-pod-rs-server`. This also drops 14 compression and HTTP/2 crates the test client never used. No shipped
  crate depended on `cookie`, and nothing called actix's cookie API.

### Fixed

- `FsBackend::lock_exclusive` and first-use lock-key creation no longer fail with `lock setup: …: Invalid argument (os
  error 22)` when `.solid-pod-locks` is removed while a lock is being set up. macOS CI has reported `EINVAL` rather
  than `ENOENT` from three different calls in that directory during such a removal: `open the lock file`, `create the
  key candidate` and `install the lock key`. Every filesystem call in lock setup (creating, inspecting and opening the
  directory; reading the key; creating, writing and linking the candidate; opening the lock file) now goes through one
  step helper. An `EINVAL` from any of them is retried (bounded, with the existing backoff) only when `.solid-pod-locks`
  is then gone, or is no longer the directory the step used. That is judged against a handle held for the attempt, or a
  `dev`/`ino` snapshot for the open of the directory itself. An `EINVAL` while the same directory is in place is still
  returned unchanged. Seen as an intermittent `first_use_survives_the_lock_directory_vanishing_underneath_it` failure
  on macOS CI. The helper takes a fault-injection hook, and unit tests use it to drive every step through removal,
  replacement and the intact case, so Linux CI covers each retry and pass-through.
- `FsBackend::lock_exclusive` no longer admits a second holder when `.solid-pod-locks` (or its `key`) is deleted while
  a lock is held. Before, the holder kept its `flock` on the now-unlinked file, and a contender recreated the directory
  and locked a new file at the same path, so both proceeded. A contender started after the deletion also generated a
  new stripe key, which put it on a different stripe from every process that had cached the old one, for good. This
  happened on every platform. Every holder now also holds a shared `flock` on the data root, which cannot be removed
  while its data is in use. The lock directory and key are only created under an exclusive `flock` on the data root,
  and that is granted only while no process holds a lock there. After a deletion, contenders get `PodError::Conflict`
  until every holder has released, and the next contender then recreates the directory. Each acquisition also checks
  that the file it locked is still the file at the path (`fstat` against `stat`, same `dev`/`ino`, `nlink > 0`), and the
  directory still the one it opened. If not, it drops the lock and starts again, within the existing bounded retries.
  The stripe key is read on every acquisition rather than cached for the life of the handle, so every process agrees on
  the stripe after a recreation. Two new error labels: `lock setup: open the data root` and `lock setup: lock the data
  root`. Two further labels name steps that previously reported only as raw I/O errors: `lock the lock file` and
  `verify the lock file`. Existing labels are unchanged. A `flock` failure other than "would block" is now
  `PodError::Backend` with one of those labels, not `PodError::Io`. Not covered: deleting a single lock file, as opposed
  to the directory or key, while it is held. Lock files are still created lazily without the exclusive lock, because a
  task may take a state lock while it holds a resource lock. Also not covered: a lock directory put back from outside
  (for example, restored from a backup together with its key) while a lock is held. The root lock needs `flock` on a
  read-only directory descriptor. Linux and macOS local filesystems support this. Where the exclusive form is refused
  (expected on Linux NFS, which emulates `flock` with POSIX locks), creating the lock directory, and therefore the first
  lock on a data root, fails with `lock setup: lock the data root: …`. Regression tests:
  `deleting_the_lock_directory_while_held_does_not_admit_a_second_holder` and
  `deleting_the_lock_key_while_held_does_not_admit_a_second_holder` both fail on the previous code. The key test fails
  whenever the new key moves `/doc` to another stripe, which is 255 times in 256. Unit tests cover a lock taken on an
  unlinked or replaced file, and a removed directory not being recreated while a lock is held.

### Removed

- The in-repo diagram set (`crates/solid-pod-rs/docs/diagrams/src/*.mmd`, the rendered SVG and PNG files and
  `puppeteer.config.json`), the RES-c staleness guard `scripts/check-diagram-staleness.sh`, and the `diagrams` CI
  job, which `ci-required` no longer waits for. The diagrams now live in the VisionFlow diagrams-as-code corpus
  (https://github.com/DreamLab-AI/VisionFlow/tree/main/docs/diagrams/solid-pod-rs), cited to the code at a stamped commit.
  `crates/solid-pod-rs/docs/diagrams/README.md` remains as a pointer with a map from each removed source to the
  section that now shows it. The rendered images were inside the `solid-pod-rs` crate directory, so the published
  package no longer carries them. No code changed.

### Security

- `url` 2.5.8 to 2.5.9: RUSTSEC-2026-0592 (stack overflow in `Url::origin()` on nested `blob:` URLs). Every workspace
  crate that depends on `url` now requires `>= 2.5.9`, so a consumer's resolver cannot select a vulnerable release.
- `RUSTSEC-2026-0543` (`chrono` unmaintained) re-assessed; the ignore stays. `chrono` types are public API
  (`ResourceMeta::modified`, `server_managed_triples`, the `export` manifest, ActivityPub store rows, invites), so
  replacing it is a breaking change for a later release. The rationale in `deny.toml` and `.cargo/audit.toml` now says
  so, and corrects the earlier claim that `sqlx` makes `chrono` mandatory: it is opt-in there.

## [0.5.0-alpha.24] — 2026-11-22

### Security

- `actix-http` 3.20.5 to 3.22.0: RUSTSEC-2026-0552, RUSTSEC-2026-0553 and RUSTSEC-2026-0554 (HTTP/1.1 chunked-trailer,
  chunk-extension and keep-alive partial-request handling; remotely triggerable, request-smuggling class).
- `quinn-udp` 0.5.15 to 0.5.16: RUSTSEC-2026-0538 (the receive loop could spin after a truncated datagram).
- `RUSTSEC-2026-0543` (`chrono` unmaintained, no fixed version) is ignored in `deny.toml` and `.cargo/audit.toml` with a
  dated rationale: `chrono` is mandatory transitively via `oauth2`/`openidconnect` and `sqlx-core`. Review by 2026-12-20.

### Fixed

- `FsBackend` first-use lock setup (`concurrent_first_use_settles_on_one_key`, macOS): key creation and the stripe-file
  open now redo the whole attempt when the filesystem reports `NotFound` for an entry another creator is racing to make,
  and name the failing step in the error. Regression: `first_use_survives_the_lock_directory_vanishing_underneath_it`.
- Test helpers minted NIP-98 events from a base fixed at process start, so a slow run (the tarpaulin coverage build) made
  the server rightly refuse them as stale, failing `two_servers_follow_accept_and_deliver_a_note` with 401. The helpers in
  eleven `solid-pod-rs-server` test files now use the wall clock. No server change.
- Rustdoc: an intra-doc link in `AccessTokenPolicy::clock_leeway_secs` that resolved only with `dpop-replay-cache` broke
  `cargo doc` for the `oidc` feature set.

## [0.5.0-alpha.23] — 2026-11-21

### Documentation

- Web-Ledger fees are charged for admission: debited when access is granted, before the handler runs, and not
  refunded if the request then fails (ADR-2002, owner decision 2026-11-21).

### Security (review of the ActivityPub, remoteStorage and WebRTC additions)

ActivityPub (`solid-pod-rs-activitypub` and the server mount):

- **Bounded growth.** A `Follow` from an existing follower is idempotent (no inbox row, no `Accept`, no delivery); the
  `Accept` embeds only the Follow's verified `id`, `actor` and `object`, never the sender's body; activity ids over
  2 KiB are refused. Inbox rows carry their sender, dedup is on `(sender, id)`, retention is 200 rows per sender, and the
  10 000 global backstop trims the sender holding the most rows first (bounds are per actor: one origin minting very
  many actors is limited only by the global bound, but cannot push another sender's rows out); server-generated `Accept` rows are trimmed to 5 000; the delivery queue refuses new work
  past 20 000 (logged once per episode). An `inbox` table from an older `ap.db` is migrated in place.
- **Delivery.** A follower's `inbox` and `sharedInbox` must be on the origin of its actor document or the Follow is
  refused; new followers per remote host are capped (default 50; `--ap-max-followers-per-host` / `JSS_AP_MAX_FOLLOWERS_PER_HOST`,
  `InboxLimits`, `Federation::start_with_limits`).
  `DeliveryWorker::run` delivers concurrently (8 at once, 2 per host) with a per-host circuit breaker (5 failures,
  30 s doubling to 1 h), so one stalled host no longer delays the rest. `drain_once` is still one attempt.
- **Inbox.** The body is read first under a 5 s deadline (`BODY_READ_TIMEOUT`, `408`) and only then is a concurrency
  slot taken, so trickling clients cannot lock out senders. Resolved actor keys are cached (5 min; failures 30 s;
  1024 entries) by `keyId` document URL; a failed signature triggers one re-fetch (at most one per key per 60 s) to
  allow key rotation.
- **No proxy bypass of address pinning.** reqwest honours `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` by default, and a
  proxy connects for the client, so a pinned address was not the one used. Every guarded client now calls
  `.no_proxy()`: AP actor fetch and delivery, did:nostr (core interop), OIDC JWKS/discovery, the WebID resolver, the IdP
  client-document fetch, the MCP federation call and the server outbound proxy; the forge mirror's `git fetch` from an
  untrusted remote passes `-c http.proxy=`. Not changed (operator-configured or loopback): jev, mempool, the forge
  loopback fetch. The core notifications webhook client has no SSRF guard at all (pre-existing, reported).
- **Hardening.** `SsrfGuard::permit_loopback_for_tests` exists only under the new feature `test-loopback`, enabled only
  from dev-dependencies, so a release build cannot reach loopback; `SsrfGuard::strict()` now refuses plain `http`
  (https only); an inbound activity's `id` must share its actor's origin; `.ap/ap.db` is created 0600 (so `-wal` and
  `-shm` are too) and an existing `keys.json` is tightened to 0600 at start.

remoteStorage:

- **Stored XSS.** Every `/storage/` response carries `X-Content-Type-Options: nosniff` and
  `Content-Security-Policy: default-src 'none'; sandbox`; HTML, XHTML, SVG, XML (`+xml`) and JavaScript documents are
  also `Content-Disposition: attachment`. LDP responses gain `X-Content-Type-Options: nosniff` app-wide. LDP is not
  sandboxed: the pod serves stored `index.html` pages and live-reload HTML by design. **Owner decision:** whether
  stored HTML on the pod origin should be sandboxed on LDP too (options: keep; sandbox unless a pod opts in; serve
  pod HTML from a separate origin).
- **Name guard.** Sidecar names are compared case-folded on the decoded segment and the pod's dotfile policy runs on
  each segment, so `x.ACL`, `x.%41CL`, `X.Meta`, `y.META.JSON` are refused.
- **Private from LDP.** At mount time `/remotestorage/` gets an owner-only ACL (the agents the root ACL gives Control
  on `/`), in the form `--acl-layout` reads, so a public-read root no longer exposes remoteStorage documents; an
  existing ACL is never overwritten.
- **Quota.** `DELETE` now returns the document's bytes to the quota. Still open: tokens can only be revoked all at
  once; the `remotestorage` quota bucket is separate from the pod's own.

WebRTC:

- A well-formed message to an absent, present, busy or over-budget peer gets no reply, so the relay no longer reveals
  whether a pubkey is online (the module documentation said it did not). At most 8 sockets per client address (see the
  follow-up below for reverse proxies), a 1 h session limit, every frame type counts against the rate limit, and one
  sender may hold at most 8 of a recipient's 32 queue slots.

### Security (re-review follow-up: remoteStorage, pod names, WebRTC behind a proxy)

- **Stored XSS no longer depends on an ACL being written.** LDP `GET`/`HEAD` of anything under `/remotestorage/` (also
  percent-encoded, case-varied and dot-segment spellings, and refusals) now carries the `/storage/` headers:
  `Content-Security-Policy: default-src 'none'; sandbox`, `X-Content-Type-Options: nosniff` and, for active types,
  `Content-Disposition: attachment`; with the feature flag on or off, since the data may predate it. Other LDP paths are
  unchanged. When the root ACL names no `acl:agent` with Control (Control only through `acl:agentGroup` or
  `acl:agentClass`, to nobody, or no root ACL) the mount step now writes an ACL with no authorisations for
  `/remotestorage/` (denied over LDP; the token route is not WAC-gated and keeps working) instead of only warning, so a
  public-read root cannot expose uploaded HTML. An existing container ACL is still never overwritten; one that grants
  Read to the public or to authenticated agents is reported as `ContainerAcl::ExistingPermissive` and logged as a
  warning at start. The earlier "owner decision" on sandboxing LDP applies to the rest of the pod, not to this container.
- **Reserved pod and account names.** `valid_pod_name` refused no name by meaning, so `remotestorage` could be
  registered: pod creation writes the ACL for `/<name>/`, which would overwrite the owner-only container ACL or, if
  registered first, give a tenant Control over every remoteStorage document. Now refused, always and
  case-insensitively, on `/.pods` and `/api/accounts/new`: `_admin`, `_git`, `account`, `ap`, `api`, `forge`, `idp`,
  `inbox`, `login`, `mcp`, `nostr`, `notifications`, `pay`, `pods`, `private`, `profile`, `proxy`, `public`, `relay`,
  `remotestorage`, `storage`, `webrtc`. Dotted names were already refused by the character set. A custom
  `--nostr-path` or `--webrtc-path` is not covered by the list.
- **WebRTC per-address cap behind a reverse proxy.** The cap keyed on the socket peer and ignored `--trust-proxy`, so
  behind nginx or Caddy the relay held 8 sockets in total. `--webrtc-max-per-ip` / `JSS_WEBRTC_MAX_PER_IP` (default 8,
  minimum 1) sets it, and with `--trust-proxy` the client address is the one the proxy forwarded
  (`scheme::client_ip_with`, reading `Forwarded`/`X-Forwarded-For` through actix-web's own parser, falling back to the
  peer when the value is not an IP). Without `--trust-proxy` the header is ignored. As for the scheme and host, this is
  only sound behind a proxy that overwrites those headers. Residual risk: actix-web reads `Forwarded` before
  `X-Forwarded-For` and takes the first entry, so a proxy that appends to `X-Forwarded-For` (nginx
  `$proxy_add_x_forwarded_for`) or passes a client-sent `Forwarded` through lets a client choose its own budget; only
  the 128-socket total then holds. The README and `--help` say what the proxy must do.

### Changed (source breaks and behaviour)

- `AppState` gained the fields `ap_federation`, `remotestorage` and `webrtc` (earlier in this release): code that
  builds `AppState` with a struct literal must add them (`AppState::new` sets them to `None`).
- `solid_pod_rs_server::webrtc_mount::Limits` gained `max_per_ip`, `max_session` and `per_sender_queue`; literals
  need `..Limits::default()`.
- `solid-pod-rs-activitypub`: `SsrfGuard::permit_loopback_for_tests` needs the `test-loopback` feature, and
  `SsrfGuard::strict()` refuses `http`, so deliveries to plain-http inboxes are dropped; `ActorKeyResolver` gained a
  default method `resolve_fresh`; the `inbox`, `followers` and `delivery_queue` tables gained `sender`/`host` columns
  (migrated automatically); `Store` gained `record_inbox_from`, `trim_inbox_for_sender`, `trim_outbox_kind`,
  `try_enqueue_delivery`, `delivery_queue_len`, `follower_count_for_host`, `next_due_delivery_excluding`;
  `handle_inbox_with`/`InboxLimits`, `HttpActorKeyResolver::with_cache_policy`/`KeyCachePolicy`,
  `solid_pod_rs_server::activitypub::{open_store, BODY_READ_TIMEOUT}` and
  `solid_pod_rs_server::remotestorage::{secure_container, ContainerAcl}` are new (`ContainerAcl` gained
  `ExistingPermissive`; `NoOwner` now means a deny-all ACL was written), as is `scheme::client_ip_with`.
- The `Accept` returned by `build_accept` no longer carries the Follow's other fields.
- An `ap.db` created by an earlier build keeps its old file mode until the server starts once with this version.

### Added (WebRTC signalling, SP-PAR-282)

- **`--webrtc` (`JSS_WEBRTC`, `--webrtc-path`, default `/webrtc`) mounts a bounded WebSocket relay of WebRTC
  offers, answers, ICE candidates and hang-ups between authenticated peers.** Off by default; no storage access.
  A peer is its `did:nostr`, proved by a NIP-98 `Authorization` header on the upgrade (so browsers cannot connect);
  the relayed `from` is always the authenticated sender. Bounds: 128 sockets, one per identity (a new connection
  replaces the old), 64 KiB frames, 120 s idle close, 60 messages per 10 s, 32 queued per peer. Unlike JSS there is
  no anonymous announce/tracker relay and no peer list or join/leave broadcast.

### Added (remoteStorage, SP-PAR-283)

- **`--remotestorage` (`JSS_REMOTESTORAGE`, `--remotestorage-user`, default `me`) serves remoteStorage
  (draft-dejong-remotestorage-22) at `/storage/<user>/`.** Off by default (JSS has it always on). GET, HEAD, PUT,
  DELETE and OPTIONS on documents and folders, folder listings as JSON-LD with ETags (a folder's ETag changes when
  anything beneath it does; empty folders are omitted), `If-Match` / `If-None-Match` (304, 412), the WebFinger link.
  The data is the pod subtree `/remotestorage/`, not the pod root. Access is by bearer token only, minted by the pod
  owner at `POST /remotestorage/tokens` (NIP-98 bound to the body, `acl:Control` on `/`; `DELETE` revokes all): a
  token is 32 random bytes, only its SHA-256 is kept, scopes are `module:r|rw` or `*:r|rw`, and it covers
  `/<module>/` and `/public/<module>/` only. Documents under `/public/` are readable without a token; their folder
  listings are not. ACL and metadata names, dotfiles and `..` are refused. Not provided: the OAuth authorisation
  endpoint, `.notifications` events, `Last-Modified`. New dependency: `rand` (already in the lock file) for token
  entropy. 

### Added (ActivityPub federation, SP-PAR-281)

- **`--ap-federation` (`JSS_AP_FEDERATION`) mounts the ActivityPub inbox, outbox, collections and signed delivery.**
  Off by default and separate from `--activitypub`, which still serves only the actor document, so existing
  deployments gain no inbound surface. It needs `--activitypub` and an explicit `--public-base-url`: the actor, key and
  collection ids come from that origin, never from `Host`. Routes: `POST /inbox`, `POST /profile/card.jsonld/inbox`,
  `GET`/`POST /profile/card.jsonld/outbox`, `GET /profile/card.jsonld/followers` and `/following`; WebFinger gains the
  actor's `self` link. A pod resource stored at one of these exact paths is shadowed while federation is on.
  State lives in `<data root>/.ap/` (`keys.json`, `ap.db`), which the dotfile guard keeps off HTTP and MCP.
  Inbound requests must carry a valid HTTP Signature over host, date, digest and request target, a body that matches
  the digest, a fresh `Date`, and an `actor` equal to the signer (JSS logs a bad signature and accepts anyway).
  The outbox takes only a NIP-98 token bound to the body whose signer holds `acl:Control` on `/` (JSS needs none).
  Bounds: 256 KiB bodies, 16 concurrent inbox requests, 5 000 followers, 10 000 inbox rows, actor documents of at most
  256 KiB fetched in 10 s, deliveries with 10 s connect and 30 s total limits and no redirects.
  Every outbound fetch resolves with the AP crate's check (all addresses must be public) and pins the connection to the
  address it checked.
- **AP crate (library) changes**: `SsrfGuard` (strict by default; `permit_loopback_for_tests()` for tests only),
  `HttpActorKeyResolver::with_guard` / `with_limits` / `fetch_document`, `DeliveryWorker::with_guard`, a non-blocking
  `resolve_ssrf_safe_with`, `Store` listing methods and `trim_inbox`, `InboxError::Limit` (a new variant: exhaustive
  matches need an arm). **`sign_request` now signs `Host` with a non-default port** (RFC 9110 section 7.2); before, the
  signed value differed from the one sent, so no verifier could accept a delivery to a non-default port. The outbox now
  replaces a caller's `actor`, ignores a caller `id` outside the actor's origin, never stores `targetInbox`, and records
  an outbound `Follow` so the target's `Accept` can be acknowledged. The resolver takes the actor id from the fetched
  document's `id` only when it names the fetched document (so `.../card.jsonld#me` actors verify).
- `AppState` gains `ap_federation` (a type-erased `Option<Arc<dyn Any + Send + Sync>>`, always present; set with `AppState::set_ap_federation`), `remotestorage` and `webrtc`: a source break for code that builds `AppState` with a struct literal.

### Upgrade notes

- **A SPARQL Update that deletes a triple the resource does not hold is now `409` and writes nothing** (row 41),
  as an N3 Patch already was and as JSS is for both dialects. Before, `DELETE DATA` of an absent triple (and an absent
  `DELETE` template instance) answered `204`, so a revocation on a Turtle ACL could report success and leave the
  grant. Clients that sent a blanket `DELETE DATA` and relied on it being a no-op must now catch the `409` (or use
  `DELETE ... WHERE`). A `DELETE DATA` that names triples now needs `acl:Read` as well as `acl:Write`, because the
  `409` against `204` says whether they exist; an empty `DELETE DATA {}` is still insert-only (`acl:Append`).
- **SPARQL Update limits**: at most 32 `WHERE` patterns and 16 operations per update (`400`), and one work budget per
  request across all its operations (`409` when exceeded), all checked before anything is written.

- **Container ACL layout is a setting, `--acl-layout sidecar|inner|both` (`JSS_ACL_LAYOUT`), default `sidecar`** (SP-PAR-290).
  The default reads and writes exactly what earlier releases did. `inner` reads only `<container>/.acl` (the
  reference server's layout) and drops every sidecar ACL, widening access to the parent's grant: run
  `--acl-layout-report` first (read-only; lists inner ACLs, both forms and whether they differ, and sidecar-only
  containers). `both` reads the sidecar first and the inner file only when the sidecar is absent: the upgrade path.
  **Both `inner` and `both` honour inner `<container>/.acl` files that early releases let agents create without
  `acl:Control`; review the report before opting in.** It also lists symlinked ACL files (not followed by the report;
  the server reads a relative link that stays inside the data root and refuses an absolute or outside one), reports a
  read failure or a tree deeper than 64 levels as an error per path, and exits non-zero if anything could not be read.
  A container that is a symbolic link to a directory is listed as `symlinked-directory` and also fails the report: the
  report does not descend into it, but the server follows a relative link beneath the root, so an ACL inside the
  target governs the link's path too.
- **Two hardenings apply in every layout, including the default**: (1) nothing can be created beneath an ACL or meta
  document, by HTTP or MCP (`PUT /docs.acl/x`, `/docs/.acl/x`, `/x.meta/y`, and a container at those names: 400;
  before, the first was accepted and then every request under `/docs/` answered 503 to everyone); DELETE beneath
  is still allowed so junk can be removed; (2) a directory at an ACL key reads as absent (an unreadable ACL file
  still denies): **a subtree beneath a directory that sits at an ACL key used to answer an error and now inherits its
  parent's ACL**, so access can widen there; `--acl-layout-report` lists every such directory
  (`directory-at-acl-key`) so you can find those subtrees. `/_admin/provision` writes what it always wrote (`sidecar`, `both`) and only the inner file under
  `inner`; `POST /.pods` writes each pod's ACLs in the active layout.

- **A JSON-LD ACL with a plain string on a rule predicate** (for example `"acl:mode": "acl:Read"` without an
  `@type: @id` coercion) is now unreadable and denies; before, that one value was silently dropped.
- **`/.notifications` is on by default** (`--no-notifications` removes it). Its per-peer cap counts the TCP peer
  address, so behind a reverse proxy the cap is 16 sockets in total unless raised with `NotifyHub::with_limits`.
- **Container ACLs are read only at `<container>.acl`** (unchanged). A pod migrated from the reference
  JavaScript server's layout (`<container>/.acl`) must have its container ACLs moved to the sidecar location, or
  the container inherits its parent's access. See the ADR-2002 note (2026-11-21).

### Security

- **Git subprocesses run with `maintenance.auto=false` and `gc.auto=0`**, so no detached maintenance writes into a
  repository after a command returns (fixes a flaky mirror test).
- **The forge token key is created `0600` atomically** (`create_new` with mode `0600`), instead of written and then
  chmodded, which left a window under a permissive umask. An existing key is never overwritten.
- **Only `GET /.notifications` passes the dotfile guard** (SP-PAR-279 follow-up). The carve-out ignored the
  method, so a PUT by a root Write holder created a `/.notifications` dotfile the guard otherwise refuses.
- **`/.notifications` is bounded per peer and reaps dead sockets** (SP-PAR-279 follow-up): 16 sockets per remote
  address beside the global 1024, a ping every 30 s, a close after 90 s of silence, a 100-subscription and 4 KiB
  frame cap per socket. The empty-`allowed_origins` policy is now documented plainly (module doc and README).
- **A literal on an ACL rule predicate is a parse error, in JSON-LD and Turtle** (SP-PAR-265 follow-up). The
  JSON-LD reader dropped a non-IRI object on `acl:agent`, `agentClass`, `agentGroup`, `origin`, `accessTo`,
  `default` or `mode`; for `acl:origin` that would have turned a restricted rule into an unrestricted grant. The
  document is now unreadable (denies), as is a Turtle ACL with such an object. The JSON-LD placeholder host is
  also stripped only as an exact host and may not be spelled out in a document.
- **The Nostr relay can be mounted: `--nostr`, `--nostr-path`, `--nostr-max-events`, off by default**
  (SP-PAR-278, SP-PAR-280). `solid-pod-rs-server` now depends on `solid-pod-rs-nostr`. The relay answers the NIP-11
  information document at its URL (`Accept: application/nostr+json`) and speaks NIP-01 over a WebSocket. Only its
  two exact paths (`<path>`, `<path>/info`) are exempt from WAC, matched as whole segments; `/relayx` and
  `/relay/other` remain pod paths. It is an open relay, bounded by the max-events cap, the relay's frame limits and
  a 256-socket cap.
- **`GET /.notifications` is served, and `Updates-Via` is sent only when it is** (SP-PAR-279). The server now
  mounts the library's `solid-0.1` session on an actix WebSocket (`actix-ws`). Every `sub` and every delivery is
  checked against WAC `acl:Read` on the resource concerned, at that moment; subscriptions must name this server's
  own origin; an unreadable change is dropped without an `err` that would name it. `--no-notifications` removes
  the route, the `Updates-Via` header and the `/.well-known/solid` gateway together. `AppState::notifications`
  and `DotfileGuard::with_notifications_route` are new.
- **JSON-LD ACLs are read by expanded IRI** (SP-PAR-265). `parse_jsonld_acl*` now expands the document with
  `oxjsonld` instead of reading literal `acl:` keys, so `@context` with any prefix, `@vocab`, a context array, the
  expanded form, a single node and an array `@type` all read as written. A remote `@context` is never fetched and
  makes the ACL unreadable, which denies. New `wac::parse_jsonld_acl_at` anchors relative IRIs to the ACL's path.
  A rebound `acl` prefix grants nothing; named-graph quads add no rule; an `acl:condition` that cannot be read
  voids the document instead of dropping the restriction.
- **`acl:accessTo` / `acl:default` as absolute or relative IRIs now match, and relative `acl:agent` IRIs resolve
  against the ACL document** (SP-PAR-288, SP-PAR-289). New `wac::AclBase` and
  `wac::resolve_policy_from_storage_with_base`; the server builds the base from `public_base_url` only (never a
  request `Host`). A target matches only when its origin is exactly the configured one; another origin, a
  look-alike host, another port or scheme, userinfo, a query, a fragment or an encoded separator matches nothing.
  With no `public_base_url` absolute IRIs, and relative targets in a Turtle ACL, still fail closed; a JSON-LD ACL (SP-PAR-265) resolves its relative targets against its own path even then, since a relative reference can only name this pod. The lockout guard judges a candidate ACL
  with the same resolution.
- **The 401 challenge no longer advertises schemes the server does not honour** (SP-OIDC-02). Resource admission
  dispatches NIP-98 only (and the `dev-bearer` HMAC token in those builds), so `WWW-Authenticate` is now
  `Nostr realm="Solid"` (plus `Bearer realm="Solid"` under `dev-bearer`); `DPoP` and the unconditional `Bearer`
  are gone. Dispatching DPoP-bound access tokens stays open: see the ADR-2003 note for the decisions it needs.
- **PATCH and COPY of an unparseable ACL answer 400, like PUT and POST** (SP-PAR-266). The patched result (JSON
  Patch) or the stored source bytes (COPY) that are not an ACL document no longer share the lockout `409`; a
  well-formed ACL that would lock the caller out is still `409`.
- **Access-token `exp` and `nbf` take a configurable leeway, and DPoP `htm` is compared case-sensitively**
  (SP-TOKEN-CLOCK-SKEW). `AccessTokenPolicy::clock_leeway_secs` defaults to the DPoP skew (60 s);
  `with_clock_leeway_secs(0)` restores strict comparison. `htm` follows RFC 9449 (`get` no longer matches `GET`).
- **The forge mirror parses a relay URL once** and judges the `http`/`https` twin of the very URL it dials
  (SP-MIRROR-WS-REWRITE); it had rewritten `ws` with a first-match `replacen`, so `WSS://ws.example/` was
  judged as `http.example`. Non-`ws`/`wss` relay URLs are refused.
- **The IdP token endpoint records a DPoP `jti` only after the authorisation code is accepted** (AW1-05
  follow-up). It recorded first, so an unauthenticated client holding any key could fill the global replay cache
  with valid proofs and lock out real code exchanges. New `oidc::verify_dpop_proof_unrecorded`, which
  returns a `#[must_use]` `PendingDpopProof` whose only exit is `.record(cache)` (SP-DPOP-UNRECORDED-API: the
  through `verify_dpop_proof_unrecorded` the claims are unreachable without spending the `jti`; `verify_dpop_proof(..., None)` still returns unrecorded claims through the public API, by design, for callers that opt out of replay detection; and `record_dpop_jti` is now private; both now sit behind the
  `dpop-replay-cache` feature, as the cache type does); a replayed `jti` after the code is consumed fails the exchange (the code stays
  spent) and issues no token. `Provider::with_dpop_replay_cache` added.
- **A full DPoP replay cache and a replayed proof give the same generic client message** (`DPoP proof rejected`);
  the capacity and lifetime stay in the server log.
- **The DPoP `jti` lifetime covers the whole `iat` window** (same class as SP-ID-02): default and floor are
  `replay::MIN_TTL_SECS` (122 s, `2 * skew + 2`; the default was 60 s, inside the +/-60 s window), and
  `DpopReplayCache::from_env` no longer accepts a shorter or zero lifetime.
- **The LWS-CID and did:key JWT verifiers compare `htu` per RFC 9449** (security review follow-up to
  SP-OIDC-03): they lower-cased and trimmed the trailing slash, so a proof for `/r` matched `/r/`. All three
  comparators now share `auth::htu::htu_matches`.
- **DPoP `htu` is compared per RFC 9449** (SP-OIDC-03): scheme and host case-insensitive, query and fragment
  ignored, path exact. It was lower-cased and trailing-slash-trimmed, so a proof for `/r` or `/Private` was
  accepted for `/r/` or `/private`.
- **Access tokens are refused at `exp == now` and before `nbf`** (SP-OIDC-06; both now take the leeway of
  SP-TOKEN-CLOCK-SKEW).
- **A present but malformed `webid` claim is refused instead of falling back to `sub`** (SP-OIDC-06 remainder).
  Solid-OIDC says the `webid` claim MUST be the user's WebID, so `""`, `"not-a-url"` or a `did:` there is an
  invalid token. An absent (or null) claim still falls back to a URL-shaped `sub`, the documented WebID-OIDC
  predecessor convention; ADR-2003 records that as the open compatibility decision. Compatibility matrix D2
  updated (new error `webid claim is present but is not an http(s) URL`).
- **The DPoP `jti` caches refuse a new proof at capacity instead of evicting a live one** (AW1-05),
  matching the NIP-98 policy of ADR-2006. `oidc::ReplayError` gains `CapacityExhausted`.
- **The NIP-98 replay TTL is never below the freshness window** (SP-ID-02): `from_env` raises
  `SOLID_POD_NIP98_REPLAY_TTL_SECS` to `MIN_TTL_SECS` (122 s). The default is now 122 s (was 120 s).

### Changed

- **MCP `write_acl` and `read_acl` take the same gate as an HTTP PUT or GET of the ACL** (SP-PAR-290 review). They
  authorised with a bare Control check on the path and wrote `{path}.acl`; under `both` an agent with Control only from a
  parent's default could write `/docs.acl` and take over a container whose inner ACL excludes it, and for `/docs/` the
  tool always wrote the inner form, which the default layout ignores. They now go through `enforce_write_ctx` /
  `enforce_read_ctx` on the key the active layout reads (under `both`: the sidecar if present, else the inner form); a
  path without a trailing slash that names a container is that container.

- **Container listings and `GET /api/exports/all` hide the names the dotfile guard refuses and the server's own state.**
  Listing the filesystem root now works (see the lock entry), which would otherwise have named `.git/`, `.forge/`,
  `.solid-pod-locks/`, other dotfiles and `/.well-known/{webledgers,token,gitmark,prov}` in `GET /` and MCP
  `list_resources("/")` and walked all of them in the export. Every container listing (the root included) and the export
  walk now drop those names (`listing_visible`); `/.well-known/` itself stays listed. The core
  `export::export_pod_jsonld` applies the dotfile guard's path rule by default, and the new
  `export::export_pod_jsonld_filtered` takes a further caller predicate. `FsBackend::exists("/")` is now true (it was
  false for the root, so MCP `list_resources("/")` answered "not found").

- **Cross-process resource lock** (SP-PAR-275, ER-29): two server processes sharing one filesystem data root can no longer
  interleave a read-modify-write. `Storage::lock_exclusive` (new, defaulted) is taken by `FsBackend` as an OS `flock` on
  one of 256 stripe files under `.solid-pod-locks/` (hidden from listings), inside the in-process lock, for every write.
  After 30 s the write answers `503` with `Retry-After: 1`, on every write path (POST minting included; it answered
  `409` in an earlier draft). Which stripe file a path uses is HMAC-SHA-256 under a per-data-root random key in
  `.solid-pod-locks/key` (32 bytes, mode 0600, created atomically; a key file of the wrong length is refused), so a client
  cannot pick names that share a victim's stripe. The payment ledger's read-modify-write takes the same lock on its own
  file (`state:payments`). The in-process mutex is not held while waiting for another process. **Unix only**: elsewhere,
  and for any custom `Storage` that does not override `lock_exclusive`, there is no cross-process exclusion. New direct
  dependencies `rustix`, `hmac`, `getrandom` (all already in the tree).
  Also fixed: listing the filesystem root (`FsBackend::list("/")`) returned nothing.
  **Source-breaking for library users**: `AppState` has a new public field `acl_layout` (code that builds it with a struct
  literal must add it; `AppState::new` is unchanged); `Storage` has two new defaulted methods, `lock_exclusive` and
  `is_directory` (existing implementations compile, and get the defaults: no cross-process lock, no directory
  detection, so a custom backend gets neither the lock nor the directory-as-absent hardening).

- **The twelve JSS #631 ACL fixtures run as Rust tests** (row 268): `crates/solid-pod-rs-server/tests/jss_wac_fixtures.rs`.
  No failing case: the four differences (remote `@context`, bare modes under `@id` coercion, 409 against 400, short
  against full IRIs) are recorded in the row as kept, fail-closed behaviour.

- **SPARQL Update `WHERE` is evaluated** (row 41). `DELETE/INSERT ... WHERE`, `DELETE WHERE` and `INSERT ... WHERE`
  with variables now apply per solution of a basic graph pattern, with the same join bounds as an N3 `solid:where`;
  before, a variable pattern was dropped and the PATCH answered 204 having done nothing. Named-graph quads,
  `WITH`, `USING`, `FILTER`, `OPTIONAL`, `UNION` and the other forms the evaluator cannot honour are now refused
  instead of silently ignored. A PATCH with a `WHERE` clause now needs `acl:Read` as well as `acl:Write`
  (`ldp::sparql_update_inspects`), so a write-only agent cannot copy or probe content through it.

- **`Accept-Ranges` is sent on GET, HEAD and write responses** (`bytes` on a resource, `none` on a container, as JSS
  does); before, only OPTIONS carried it (SP-PAR row 23).
- **POST refuses a `Slug` that would mint a name the dotfile guard refuses** (`.git`, `.env`, `x.meta.json`): 400.
  JSS accepts such slugs and creates a file nothing can read or remove; the refusal is a deliberate difference
  (row 6).

- **Parity comparator moved from JSS 0.0.224 to 0.0.231** (`PARITY-CHECKLIST.md` §29, rows 301-306). Of the
  35 upstream commits since 0.0.224 only six behaviours are user-visible server behaviour; this server already had
  five of them (encoded dot segments, bounded auth fetches, strict NIP-98, atomic conditional writes, the `<>`
  subject) and the sixth (percent-encoded listing names) is a recorded semantic difference. Regression tests:
  `crates/solid-pod-rs-server/tests/jss_0231_delta.rs`. No behaviour changed.

- **An insert-only PATCH needs only `acl:Append`** (SP-PAR-273). This widens what an Append holder can do: an
  agent with `acl:Append` and no `acl:Write` can now PATCH a resource when the patch provably only inserts (an N3
  Patch with no `solid:deletes` and no `solid:where`, or a SPARQL Update of `INSERT DATA` only). Any delete,
  `where`, `INSERT ... WHERE`, JSON Patch or unparseable body still needs `acl:Write`; `.acl` and `.meta`
  sidecars and server-state paths still need `acl:Control`. For such a caller the server only appends: the
  inserted triples are added to the end of the stored bytes as N-Triples with absolute IRIs, every existing byte
  and the content type are left alone, and only a stored `text/turtle` or `application/n-triples` body is
  accepted (anything else is refused 409 with one generic message). Inserted blank nodes are renamed so they
  cannot merge with stored ones, and a relative IRI in an N3 insert is refused (400) unless `public_base_url` is
  set, because otherwise the request's `Host` would choose the IRI space. An absent resource is still created.
  A caller who also holds `acl:Write` is unchanged. New `ldp::sparql_update_is_insert_only`.

### Fixed

- **A stored JSON-LD document, `@graph` included, is served as Turtle or N-Triples on request** (SP-PAR-277).
  New `rdf_input::parse_jsonld` on `oxjsonld` (new dependency, same oxigraph family and `oxrdf` pin). Remote
  contexts are never fetched; unreadable JSON-LD and named graphs are served verbatim.
- **The server closes the forge mirror's relay sessions at shutdown** (SP-PAR-292) through the new
  `stop_forge`, rather than cutting them when the runtime drops.
- **A forge that cannot start fails boot** (SP-PAR-293): `start_forge` now returns `Result` (was `()`) and the
  binary refuses to boot on `Err`, instead of logging it and answering every `/forge` request 500.
- **The dotfile guard defers to the `/forge` plugin mount** (SP-PAR-291), so a dot segment under it reaches
  the forge instead of a 403 from the guard. Whole-segment match, forge feature only, never for a path with a
  `.` or `..` segment.
- **The forge mirror admits the operator's loopback relay** (AW1-01) through `Mirror::with_relay_ssrf`,
  built from `FORGE_MIRROR_RELAYS`; clone URLs keep the default SSRF policy. `OperatorRelays` moves to
  `solid_pod_rs_forge::operator_relays` (still re-exported from `publish`).
- **An unparseable `.acl` body sent by `PUT` or `POST` answers 400** (SP-PAR-266); a lockout stays 409.

## [0.5.0-alpha.22] — 2026-11-11

### Security

- **cap-primitives 3.4.5 → 3.4.6** (RUSTSEC-2026-0482, paths or symlinks ending in a slash escape the
  `cap-std` sandbox) and **rustix 1.1.4 → 1.1.6** (RUSTSEC-2026-0486, xattr functions with a zero-length
  buffer). Lockfile only. `cap-std` backs the filesystem storage backend.
- **RUSTSEC-2026-0459 (SQLite < 3.54.0, uninitialised memory with a mismatched `-wal` sibling) is a dated,
  justified ignore** in `deny.toml` and `.cargo/audit.toml`. `libsqlite3-sys` 0.30.1 is pinned by
  `sqlx-sqlite` 0.8.6, the last 0.8 release, and the patch needs `libsqlite3-sys` >=0.39, so there is no
  in-semver fix. Only `solid-pod-rs-activitypub`'s own local database is affected; the exit is the sqlx 0.9
  migration. Review by 2026-12-20.

### Fixed

- **`solid-pod-rs-server` MCP Jev tests are hermetic.** `propose_flag_off_tool_is_absent_and_unknown` and
  `rerank_fallback_equals_pre_change_output_for_every_trigger` assert the flag-off baseline but read
  `SOLID_POD_JEV` from the real process environment, so they failed on any host that exports
  `SOLID_POD_JEV=1`. Their shared fixture now clears the variable.
- Beta-clippy lints cleared: `manual_range_patterns` in `export_jsonld_smoke`; `mrc20::anchor`'s `vector_tests` module moves to the end of the module, clearing clippy's
  `items_after_test_module` on the beta toolchain. A pure move.

No library or server behaviour changes since alpha.21.

## [0.5.0-alpha.21] — 2026-11-08

### Security

- **RUSTSEC-2026-0387 cleared from the OIDC path.** `openidconnect` moves from 4.0.1 to 4.1.0 (lockfile only;
  the manifest's `"4"` already admits it). 4.0.1 pulled `p256`/`p384` 0.13 and with them `elliptic-curve` 0.13
  and `crypto-bigint` 0.5.5. 4.1.0 is on the 0.14 line, so `crypto-bigint` 0.5.5 leaves the lock entirely.
  This reaches every build with the `oidc` feature, which includes `solid-pod-rs-server` through
  `solid-pod-rs-idp`. `ed25519-dalek` moves 2 → 3 inside `openidconnect`'s graph only.
- **actix-web 4.18.2 / actix-http 3.20.5** (lockfile only) for RUSTSEC-2026-0446 (request smuggling through
  malformed chunked trailers), RUSTSEC-2026-0447, RUSTSEC-2026-0448 and RUSTSEC-2026-0455 (unbounded or
  large-window decompression exhausting memory before extractor limits apply). `solid-pod-rs-server` serves
  over actix, so every deployed pod server was exposed.
- **NIP-98 `GitLenient` matching no longer accepts a sibling repository** (#14). A token minted for
  `https://pod.example/alice/notes` was accepted for `https://pod.example/alice/notes-backup/info/refs`, because
  the byte prefix was matched without a path-segment boundary. The remainder must now start with `/`, or the
  signed base must end with `/`.
- **The in-memory storage backend refuses `../` and NUL paths** (#12), as the filesystem backend already
  did, so the two backends agree under the shared conformance suite.

### Performance

- `FsQuotaStore::pod_lock` returns the existing lock for a pod it has already seen without allocating a key
  string (#13).

## [0.5.0-alpha.20] — 2026-11-03

### Security

- Pods created through `POST /.pods` now get an owner ACL tree (owner
  Read/Write/Control everywhere; public read on the pod root, `profile/` and
  `public/`; public append on `inbox/`), following JSS `createPodStructure`.
  Previously the server wrote no ACL, so on a fresh server the owner was
  refused on their own pod, and under an operator root ACL with `acl:default`
  the new pod inherited the root's grants, public ones included (parity
  row 287).
- The Turtle ACL reader accumulates a repeated predicate instead of keeping
  its last occurrence. It joins a subject's statements into one predicate
  list, so an ACL stored as N-Triples (the form PATCH writes back) kept only
  the last `acl:mode`, `acl:agent` and `acl:accessTo` of each authorisation.
- Pod and account creation hold the pod root's write lock across the
  existence check and provisioning, and refuse when the existence probe
  fails, so a concurrent or retried creation cannot overwrite an existing
  pod's ACL tree. Eight concurrent creations of one name previously all
  answered 201. The ACL tree is written first, before the `.meta` documents
  and the profile. Provisioning is not transactional: a storage failure part
  way leaves a partial pod, and a retry then answers 409.

### Fixed

- **N3 Patch is parsed with the full N3 grammar** (`oxttl`) against the
  resource URL, and applied with JSS 0.0.224 semantics (#633): prefixed names,
  `a`, `;`/`,` lists, long and typed literals and relative IRIs are accepted;
  `solid:where` variables are bound and must match exactly once; deleting an
  absent triple, a `where` miss and an unbound variable are 409 (previously a
  `where` miss was 412); patch blank nodes are minted fresh. JSS's own chat
  bodies used to get 400.
- **Non-ASCII literals are no longer corrupted by PATCH.** The N-Triples reader
  decoded byte by byte, so every PATCH re-encoded stored non-ASCII text (`é`
  became `c3 83 c2 a9`). It now decodes UTF-8 and `\uXXXX` / `\UXXXXXXXX`.
  This stops further damage but does not repair text already double-encoded.
- **The N-Triples reader refuses trailing content** instead of dropping the
  triples after a `;` or a second statement on one line. PATCH reads such a
  stored body (and any prefixed Turtle a client PUT) with the Turtle parser,
  so it is patchable rather than refused or truncated.
- **Writes to one resource are serialised in-process**: LDP PUT (including
  container creation), PATCH, POST, DELETE and COPY, pod creation, and the
  MCP `write`, `create`, `delete` and `write_acl` tools, through a striped lock held across the read,
  the precondition check and the write. Concurrent PATCHes previously lost
  updates while every one answered 204 (3–4 of 20 inserts survived).
- **POST never overwrites a sibling under concurrency.** A minted name is
  re-checked under its lock and re-minted on collision; twenty concurrent
  POSTs with one `Slug` previously all answered 201 at one `Location`.
- **`If-Match` and `If-None-Match` are honoured on PUT, PATCH and DELETE**
  (412), evaluated under the write lock.
- **`If-Match` uses strong comparison** (RFC 9110 §13.1.1): a weak tag
  (`W/"…"`) never satisfies it, so a weak validator can no longer authorise
  a conditional PUT, PATCH or DELETE. `If-None-Match` keeps weak comparison.
  The server issues only strong ETags. `*` is a wildcard only as the whole
  `If-Match` value: `"x", *`, a quoted `"*"` and `W/"*"`, which all matched
  any existing resource, now fail (412).
- **PATCH reads the stored body in the patch's IRI space.** The body is read
  as Turtle against the resource URL, so a delete or `where` naming a triple
  stored with relative IRIs (`<#a>`, path-form ACL targets) matches it.
  Relative IRIs in a patched document are written back absolute, resolved
  against the request's origin (the configured public origin, else `Host`).
  Bodies the Turtle reader refuses, including stored bodies over its input
  bound, are read as before, with relative IRIs left unresolved.
- **N3 Patch `where` evaluation is bounded**: at most 32 patterns (400);
  document terms are interned so every comparison is constant-time,
  patterns are joined most-selective-first (connected to bound variables,
  then fewest matching triples), and a clause whose join exceeds a fixed
  budget of partial bindings or comparisons is refused as too broad (409). Three all-variable patterns over 1,000 triples previously
  did not finish, holding the resource's write lock.
- **A patch whose outcome depends on the stored content needs Read as well
  as Write** (Solid Protocol §5.3.1): an N3 Patch with `solid:deletes` or
  `solid:where`, and any JSON Patch (`test` is a value oracle), including a
  JSON Patch that creates a resource. The Read check runs before the Write
  check and never charges a `PaymentCondition`: a PATCH refused for lack of
  Read is not billed, and where Read is paid such a PATCH is refused rather
  than charged twice (so JSON Patch is unavailable on a paid-Read resource).
  A PATCH refused after the Write check (bad syntax, failed precondition,
  `where` miss, lockout guard, quota) is still billed for its Write, as
  before. SPARQL Update here ignores `WHERE` and absent deletes, so its
  outcome reveals no triple values and it needs Write only. An unauthorised
  caller is still refused before its patch body is judged.
- An RDF PATCH of an ACL that carries an `acl:condition` is refused (409):
  the N-Triples write-back turns the inline condition into a blank node the
  WAC reader does not resolve. PUT the whole document instead.
- **An owner can PATCH their ACL again.** The lockout guard evaluated the
  re-serialised ACL as `application/n-triples`, which the shared policy
  reader refuses, so every RDF PATCH of an `.acl` answered 409. It now
  evaluates the bytes under `text/turtle`, the type they are stored and read
  back as; a PATCH that removes the caller's own Control is still refused.
- PATCH to an `.acl` keeps same-origin `acl:accessTo` / `acl:default` targets
  in server-root path form, the form the WAC evaluator matches, so patching an
  ACL no longer locks its owner out.

### Added

- `ldp::N3Patch` (`parse` / `is_insert_only` / `apply`), `ldp::PatchTerm`,
  `ldp::PatchTriple`, `Term::lang_literal` and `PodError::Conflict` (HTTP 409).
  `PodError` gains a variant, so exhaustive matches on it must add an arm.
  `apply_n3_patch` keeps its signature as a wrapper over `N3Patch` with no base
  IRI; bodies must now declare their prefixes, as N3 requires. Breaking for
  library callers of `apply_n3_patch` and `apply_patch_to_absent` with the
  N3 dialect: the old permissive reader's bare `insert`/`delete`/`where`
  keywords, undeclared `solid:` prefix and relative IRIs (with no base) are
  now refused as syntax errors.

## [0.5.0-alpha.19] — 2026-11-03

### Security

- Forge: forks of pre-release mirror stores are swept at boot (SP-GIT-02
  Commit B2). A fork made with `clone --local` hardlinks its parent's packs,
  held objects included. After the mirror-class stores, `ForgeService::new`
  reads every served repository's `forge.parent` and follows each fork's
  lineage to its root, transitively and cycle-safe. Lineage is parsed with
  the path-segment rule the readers use, so a fork of a mirror named
  `foo.git` is followed; a `forge.parent` that is present but does not parse
  is a fork of unknown lineage, checked against every mirror-class report,
  refused while the pass is incomplete, and it keeps every report unstamped.
  A fork is rebuilt when it holds any object of a migrated mirror-class
  ancestor's dropped set (`.dropped`, every object the ancestor's migration
  left behind, so a held branch that upstream force-pushed away still
  counts), checked with a streamed `cat-file --batch-check`, or when it holds
  any object that the refs a rebuild keeps do not reach (an object the
  legacy parent's `gc` pruned before migration but a fork taken earlier
  still holds), found by counting streamed `cat-file --batch-all-objects`
  and `rev-list --objects --all` output, the latter excluding
  `refs/mirror/*` and `refs/replace/*`; either walk failing gates the fork. The
  publication marker never decides.
  The rebuild uses the same journal, staging, verification and recovery as
  a mirror-class store. Every ref is copied except `refs/mirror/*` and
  `refs/replace/*`, pull request heads included. A ref that reaches an
  object in the ancestors' held sets (`.held`) beyond the ancestors' roots is
  dropped and listed in the fork's report as `reaches-held`; where an
  ancestor's root itself reaches held (a followed fork's root that its own
  fork pass later dropped), the filter cannot drop the ref, verification
  finds held in staging, and the whole rebuild fails and stays refused. The fork keeps `forge.parent`,
  `http.receivepack` and its `refs/forge/` hides, gets no served config, and
  keeps the marker only if it had one. A followed fork (one with a mirror
  record) also gets the mirror's config and marker, and its branches and
  tags are filtered too. A mirror-class rebuild now keeps a valid
  `forge.parent`. Forking a repository whose name the lineage parser
  rejects (one ending in `.git`) is refused with 422, so no new fork of
  unknown lineage is made.
  - **Claim:** the sweep covers objects present when it runs. A fork owner
    who later pushes held bytes they kept back into their own fork is
    re-publishing content they hold, which is outside the claim, as risk 4
    is.
  - **Fail closed:** a fork whose lineage passes a store still behind a
    journal, under any owner (a fork whose own rebuild failed included), or
    whose ancestor's report cannot be read, is gated behind a journal; a fork
    crash-resumed with its rebuilt store already in place is not published
    while its lineage is gated; and a gate anywhere in a fork's lineage keeps
    every report unstamped. A repository config that cannot be read makes the
    pass incomplete, and an incomplete pass now refuses every fork (any
    repository whose config names a `forge.parent` or cannot be read) as
    well as every repository under a 64-hex owner. A fork whose lineage stops
    at a repository that is gone is checked against every mirror-class
    report.
  - **Once clean:** a fork rebuilt against an ancestor's reports is not
    rebuilt again, and once a complete pass finds every fork of a parent
    clean, `forksCleanAt` is stamped into the parent's report and its forks
    are no longer checked.
  - **Partial forks:** `repos/<owner>/.fork-*.tmp` directories older than an
    hour, left by a crashed fork build, are moved to `mirror-recovery/`.
  - **Size cap:** a fork whose rebuilt copy exceeds `MAX_REPO_BYTES`
    (512 MiB) is not migrated and stays refused, as a mirror-class store
    does.
  - **Residual (risk 4):** a fork owner's own ref that reaches an object a
    mirror's upstream force-pushed away before migration is in the dropped
    set but not the held set, so it is kept, and that object stays served
    from the fork.
  - **Residual (pruned parent, reachable):** an object a legacy parent had
    already garbage-collected before migration is in neither set. A fork
    holding it outside its kept refs is rebuilt, which removes it; a fork
    whose own kept ref (a branch, tag or pull request head) reaches it keeps
    it, as with risk 4. A ref with a name unsafe on a push command line is
    also dropped by the rebuild but still counts as reaching.
  - **Residual (overlapping roots):** the rebuild failure described above is
    an availability defect, recorded and not fixed.
- Forge mirror publication isolation (part 2 of 2, mirror-class stores):
  `ForgeService::new` now migrates every served repository left in the
  pre-release mirror layout before it returns, with or without the `mirror`
  feature. A repository at a 64-hex owner is migrated when it is unmarked and
  has a mirror record that is flagged, pre-release (`isolated` absent) or
  unreadable, or has `refs/mirror/*`, `hideRefs` naming them, alternates, or
  an earlier migration report; each signal is checked on its own. A marked
  repository whose record is still flagged is only finished, not rebuilt,
  when a migration report names the migration id the store carries;
  otherwise it is rebuilt.
- Forge: migration copies the roots only. The roots are the branches and
  tags with names the push accepts. Every other ref, including notes,
  stashes and `refs/misc/*`, is copied only if everything it reaches is
  reachable from the roots; otherwise it is dropped and reported as
  `outside-roots`. `refs/mirror/*`, pull request heads (`refs/forge/heads/*`)
  and refs with unsafe or non-UTF-8 names are dropped and reported too, and
  are never renamed. The held set is every object any ref reaches that the
  roots do not; it does not depend on `refs/mirror` still being present.
  History no ref reaches any more (for example, a held branch that upstream
  force-pushed away) is kept out by the verification instead: nothing outside
  the roots' closure may be in the rebuilt store. Replacement refs and a
  legacy `info/grafts` are ignored while closures are computed and while the
  push runs, so the closures are the store's real history. `refs/replace/*`
  refs are never copied; they are dropped and reported as `outside-roots`.
  The rebuilt store is pushed by SHA, through the fixed receive-pack command,
  into a fresh store under `plugin_dir/mirror-work/staging/`, and the push is
  killed if staging grows past `MAX_REPO_BYTES` (512 MiB) while the push
  runs (the size is polled every 500 ms), and staging is measured once more
  after each push completes, so a push that finishes between two polls is
  still checked. A store whose rebuilt, roots-only copy is larger than that
  is not migrated and stays refused (git may briefly write past the cap
  between polls before the push is killed or the final check fails it). The
  cap bounds the staging store when its last push completes; it is not
  re-measured after `HEAD` is set and the store is sealed, nor when no ref is
  copied, so the published store can exceed it by those small writes. The rebuilt store is
  then verified at object level: no held object; nothing outside the roots'
  closure; no alternates; no object file shared with the old store. It is
  then marked, given a `migration-id` file naming the migration, and renamed
  into `repos/`. The old store moves to
  `plugin_dir/mirror-recovery/<owner>/<name>.git.<ts>`, outside the served
  tree. Beside it go a `.migration.json` report (the migration id, refs
  copied and dropped with reasons, and the bytes of an unreadable record) and
  `.held` and `.dropped` object lists. A report is never overwritten. The
  record's `awaitsMigration` flag is then removed, every other field kept,
  and the candidate is wiped.
  - This closes a live exposure that predates part 1: a legacy repository
    whose mirror record had been deleted, with its `refs/mirror` still in
    place, was served with 200, held objects included.
  - Notes, commits orphaned by approved force moves, and pull request heads
    of legacy mirrors are no longer served; they stay in recovery.
  - Forks of legacy mirrors are not swept until the follow-up change (B2).
- Forge: a migration journal (`plugin_dir/mirror-work/migrations/<owner>/<name>.json`)
  acts as a tombstone, and the migration resumes from it at the next boot.
  - **Readers:** while anything is at that path, in any state (`published`
    included), whether a file that cannot be read or a symbolic link
    (dangling or not), every reader of the repository returns 503, marked or
    not. The reader gate in `ForgeService` gains this check. A migrated
    repository is therefore refused for the moment between the `published`
    write and the journal's removal.
  - **Writers:** while any entry exists there, smart-HTTP pushes into the
    repository and forks onto its name return 503. The mirror engine neither
    creates nor prepares the store (a retryable error).
  - **Journal paths:** the journal's recovery and staging paths must lie
    inside `mirror-recovery/` and `mirror-work/staging/`, or the migration
    fails closed.
  - **Crash recovery:** the journal, report and object lists are `fsync`ed,
    with their directories, before each rename that depends on them. A crash
    after the rebuilt store is renamed into place is finished at the next
    boot, recognised by its migration id, and never rebuilt. A journal in any
    state, `published` included, never finishes a store that does not carry
    its migration id, and it keeps gating that store. The migration id is
    continuity bookkeeping, not an integrity check: anyone who can write the
    served store's directory can already serve anything. A crash before that
    rebuilds from the old store, read from recovery once it has moved
    there. An attempt counts when it starts, so after 3 attempts (crashes
    included) boot stops retrying, and the repository stays refused until an
    operator acts.
  - **Journal first:** once detection decides to rebuild a store, its
    journal is written durably before anything else is checked, so a later
    failure (an unreadable recovery directory, a path that fails its
    containment check) leaves the store refused. If that journal cannot be
    written, or a failure leaves no journal behind, the pass counts as
    incomplete and every store under a 64-hex owner is refused until a boot
    completes it.
  - **Failed migration:** a failure (for example, an old object that
    `receive.fsckObjects` rejects, a timeout, or the size cap) leaves a
    `failed` journal with the reason and the attempt count. A timeout kills
    every process group the build spawned. Before the old store is moved it
    stays in `repos/`, refused; after, `repos/` has no store (404) and the old
    store is in recovery.
  - **Gate journals:** if detection cannot examine a store (a check fails,
    including the check of the store's directory itself, and no signal is
    positive), or the store's lock is not free within 600 s, the store is
    gated by a `failed` journal created exclusively (an existing journal is
    never replaced) and is not migrated that boot. A `detection-error`
    journal is removed only at a later boot that examines every signal of
    the unmarked store successfully and finds them all negative. A marked
    store whose record is not flagged is not examined, so its journal stays.
  - **Incomplete pass:** if the migration pass itself cannot complete, every
    repository under a 64-hex owner, marked or not, returns 503 until a
    restart completes it. This covers a runtime that cannot be built, a
    thread that panics, a store that cannot be gated by a journal, and any
    error listing the served repositories or the journals (a directory that
    cannot be listed, an entry that cannot be read or whose type cannot be
    checked). The reader gate and detection apply the same marker test: a
    regular file at the store root.
  - **Operator recovery:** no recourse is built in for a store that gave up
    (for example, on an fsck rejection). Deleting the journal of a
    record-less legacy store serves its old objects, held ones included,
    until the next boot gates it again. Stop the server before deleting a
    journal.
  - **Boot time:** boot is bounded per store (600 s for the lock and 600 s for
    the build), not in total. Stores are migrated one after another.
- Forge: smart HTTP accepts exactly `/<owner>/<name>[.git]/<suffix>` with
  `<owner>` and `<name>` valid single segments, and always hands the Git CGI
  `/<owner>/<name>.git/<suffix>`, the directory the reader gate checks.
  Anything else returns 404 before the CGI runs: deeper nesting, a dot-led or
  encoded segment, or a crashed fork's `repos/<owner>/.fork-*.tmp`
  directory. A suffix-less clone URL now opens `<name>.git` instead of a bare
  `repos/<owner>/<name>` directory. Any other refusal from the reader gate
  also stops the request; only a missing repository is still answered by the
  CGI.

- Forge mirror publication isolation (part 1 of 2). The mirror now fetches
  into a private candidate store (`plugin_dir/mirror-work/candidates/`),
  outside the Git-served `repos/` tree, and reaches each verdict there. Only
  approved commits are published into the served repository: one atomic
  `git push` by SHA, leased on the served heads the plan was made against,
  through a fixed hardened receive-pack command, so served hooks never run.
  Held commits (those not reachable from any approved tip) are no longer
  readable through raw, HTML, JSON, archive or smart-HTTP readers;
  publishing an approved commit still publishes its whole history. A failed,
  oversize or timed-out fetch now removes the candidate instead of running
  `gc`. New served repositories carry the `mirror-publication-v1` marker,
  and an existing clean repository is marked when it is first followed;
  readers return 503 for a mirrored repository without it, including the
  pull request, merge and compare internals, a compare naming it as the head,
  and `GET /api/repos/<owner>/<repo>`. Repository listings leave such a
  repository out. Repositories mirrored before this change are migrated at
  boot (part 2).
  `/commits/<full sha>` now returns 404 when the commit is absent instead of
  an empty page. Mirror git commands name each store with an explicit
  `--git-dir`, so a damaged store is rebuilt instead of git resolving an
  enclosing repository, and errors saved in the public mirror record no
  longer contain plugin-directory paths.
- Forge: nothing but the mirror's publication writes into a mirrored
  repository. A compare or new pull request whose head is another
  repository is refused (409) instead of fetching that head into the
  mirror's served store, where its objects would have been readable by SHA;
  an existing pull request's view reads only a head already held. Merging,
  web edits and forking onto a mirror's name are refused (409) too. A
  mirror record path that cannot be checked (any error but "not found")
  counts as a mirror: writes are refused (503) and the reader gate stays
  closed.
- Forge mirror: an existing repository is marked for publication when it is
  first followed unless it shows the old shared layout (`refs/mirror`, or
  `hideRefs` of them) or has `objects/info/alternates` or `http-alternates`.
  A repository whose mirror record predates this release is also scanned
  once, streamed, for objects no branch or tag reaches (`HEAD` and other ref
  namespaces are not roots); any such object leaves it unmarked and refused,
  like the pre-isolation layout. An owner's repository first followed now is
  not scanned, so commits a force push left behind do not take it offline.
  The awaits-migration verdict is kept in the record, and only when it rests
  on evidence (a legacy trace, an alternates file, an unreachable object): a
  check that could not be made (a failed config or refs read, an alternates
  check that errors, a scan that fails or times out) leaves the store
  unmarked and is retried, not recorded. A config read that fails is never
  taken to mean "no hideRefs". A mirror record file that exists but cannot
  be read or parsed still makes the repository a mirror: the engine treats
  the store as awaiting migration and leaves the file in place, the owner's
  push is refused, and the record API answers 503. A replayed state never
  re-examines the store. The marker now means "publication allowed; legacy
  layout not detected": for a repository first followed after this release
  it does not certify that every object is reachable. Publication into a marked repository that has since
  gained alternates is refused. Only receive-pack quarantines older than the
  publication timeout (120 s) are removed, before a publication; a failed
  publication's own leftover waits for a later one. An owner push stalled
  for longer than that may lose its quarantine and fail; this affects
  availability only, and nothing is exposed.
- Git HTTP no longer permits direct requests for hidden or unadvertised
  object hashes, including when repository-local configuration enables them.
  Advertised-tip fetches remain supported. This closes a direct fetch path
  around mirror ref hiding; it does not isolate held objects in a shared
  repository or repair the pod adapter's root-only history authorisation.
- ACL mutation checks now evaluate effective Control on the destination using
  the shared parser, condition evaluator and linked identities. Unreadable or
  misdirected policies are refused before PUT, POST, PATCH or COPY stores them;
  JSON PATCH no longer bypasses this check. COPY also validates Turtle syntax
  and skips an accompanying ACL that would remove destination Control.
  Ordinary metadata remains Control-protected without requiring an ACL body.
  This does not repair parser information loss.
- ACL discovery now uses the resolver's canonical sidecar helper for ordinary
  and not-found responses: `/folder/` advertises `/folder.acl`, and the root
  advertises `/.acl`. Existing inner ACL copies are not moved or given new
  precedence; the migration guide describes the required policy review.
- OIDC discovery and JWKS fetching now refuse HTTP redirects. Previously a
  checked endpoint could redirect to a destination that the supplied SSRF
  policy denied. Discovery and JWKS endpoints must return their documents
  directly. Regression tests cover both redirect paths and direct fetching.
- NIP-98 now checks the payload hash for every supplied body, including empty
  bytes. A token signed for nonempty content can no longer authorise an empty
  PUT that replaces the resource. `mint_with_payload(..., Some(b""), ...)`
  now includes SHA-256 of the empty body. Callers supplying an empty body to
  the verifier must include that payload tag; `None` remains an explicit
  opt-out from body verification. Publication and consumer upgrades are pending.

### Changed

- `solid-pod-rs-forge`: new public module `migrate`, outside the `mirror`
  feature, holding what the mirror engine and boot migration share:
  `RECEIVE_PACK` and `SERVED_CONFIG` (moved from the private items of
  `mirror`, values unchanged), `AWAITS_MIGRATION_KEY`, `lock_path` (the
  engine's lock path, now also for any valid owner segment),
  `journal_path`, `MAX_ATTEMPTS`, `MIGRATION_ID_FILE` and `MAX_REPO_BYTES`
  (moved from `mirror`, value unchanged; `mirror::MAX_REPO_BYTES` re-exports
  it). The mirror record types
  (`MirrorRecord`, `MirrorStore`, `StoredRecord` and the types they contain)
  are now defined outside the feature so migration reads records with the
  engine's own parser; their public path is still `mirror::*`. The
  process-group git runner moved with them, unchanged.
- `ForgeService::new` blocks, once per legacy store, while it migrates (on its
  own thread and current-thread runtime, so it is safe inside actix or any
  `tokio` runtime). The server's lazy forge start in `handle_forge` now runs
  on the blocking pool (`web::block`).

- **Breaking (`solid-pod-rs-forge`, feature `mirror`):** `MirrorGit` loses
  `update_ref` and `set_head` and gains `publish(owner, name, &[RefUpdate],
  head)`; `RefUpdate` and `PUBLICATION_MARKER` are new public items. The
  verdict reads (`has_commit`, `is_ancestor`, `read_trail`) now evaluate the
  candidate store. Approved branches in one state now move together or not
  at all. `MirrorGit` also gains a required `prepare(owner, name, scan)`, which the
  engine calls under the repository lock before saving any record for an
  existing served store and which returns the new `Prepared` (`Ready`, or
  `AwaitsMigration` for a store in the pre-isolation layout). `publish`
  returns the new `PublishError` (a path-free reason, whether a retry may
  succeed, and whether the push timed out). `MirrorRecord` gains `isolated`,
  `awaitsMigration` and `timeouts`; `MAX_TIMEOUTS` is new. `MirrorStore::load`
  and `StoredRecord` (missing, unreadable, valid) are new; a record path that
  is a symbolic link, dangling or not, or that cannot be read or parsed, makes
  the repository a mirror (readers 503, writers refused) that awaits
  migration, and the file is never overwritten. `Mirror::apply` and `Mirror::on_event` (both event
  kinds) hold a cross-process file lock per repository
  (`plugin_dir/mirror-work/locks/`). `GitCli::new` must be given
  `plugin_dir/repos`.
- Forge mirror: a publication that fails transiently is retried for the same
  state after the backoff (`retryAt`), never sooner than the reconnect delay
  (2 s, doubling to 60 s) even with `minIntervalMs: 0`, instead of waiting
  for a newer state; a newer state arriving meanwhile is applied at once. A
  refusal that cannot pass on a retry is not retried. The failure count is
  reset only by a completed apply, so repeated publication failures back
  off. The publication size cap now bounds what one push adds to the served
  repository. A new admission threshold (`MAX_SERVED_BYTES`, 2 GiB, not
  counting receive-pack quarantines) refuses publication into a served
  repository already past it; an admitted publication may still add up to
  `MAX_REPO_BYTES` (512 MiB), measured by polling, so a store can reach
  about 2.5 GiB. Stale receive-pack quarantine directories (older than the
  publish timeout, 120 s) are removed.
- Forge mirror retries: only a verified event can replace a queued or
  pending state, and a pending retry is put back over an older state when
  its timer fires. A fetch or materialise failure that may pass (a network
  error, a timeout, a clone host whose DNS lookup failed) is retried too; a
  fetch past the size cap, or a clone URL or resolved address the policy
  refuses (on either the engine's or the adapter's check), is not. A store
  that could not be examined is retried as well. The retry delay counts from
  the failure, not from the start of the attempt. A push killed by the
  growth cap, and a publication into an unmarked store, are terminal for the
  state. Timeouts of one state (fetch, publication, or examining the store)
  and failed DNS lookups of its clone host stop being retried after
  `MAX_TIMEOUTS` (3); another kind of failure in between does not reset the
  count, only a newer state or a completed apply does. The count is kept in
  the saved record, so it does not bound a repository followed for the
  first time whose existing store cannot be examined (no record is saved
  beside it); that case is retried at the backoff floor. Two states at
  the same second are ordered by id for "acted on" as for "seen", so the
  lower-id one (the NIP-01 winner) is applied even after its sibling.
- Forge mirror: a followed repository in the pre-isolation layout is no
  longer fetched (its state is recorded as skipped, awaiting migration).
- Forge: a repository's `lastPush` is read from branches and tags only.
- MSRV raised from 1.88 to 1.89 for `std::fs::File::lock`.

## [0.5.0-alpha.18] — 2026-10-29

Security maintenance: clears the RUSTSEC-2026-0386, -0387, -0391 and -0395 to
-0403 advisories that were failing `cargo-audit` and `cargo-deny` on `main`.

### Changed (breaking)

- **RustCrypto 0.14 line.** `k256` 0.13 → 0.14, `p256` 0.13 → 0.14 (with
  `elliptic-curve` 0.14, `ecdsa` 0.17, `signature` 3, `crypto-bigint` 0.7).
  `k256::PublicKey` appears in the public API of `did_nostr_types`, so
  downstream crates that name `k256` types must move to 0.14 as well.
  Signing and verification keys are now built with `from_slice`; SEC1 points use
  `ToSec1Point::to_sec1_point`; random keys use `elliptic_curve::Generate`.
  Wire formats are unchanged: the did:key and DID:nostr fixtures pass byte for
  byte.
- `tokio` 1.54.1, `actix-http` 3.19 (pulls `zstd` 0.14.3 / `zstd-safe` 8.2).

### Added

- `tests/bip340_vectors.rs`: all 19 published BIP-340 vectors (8 signing,
  19 verification) run against `k256::schnorr`.

### Security

- `RUSTSEC-2026-0387` (`crypto-bigint` 0.5.5) is ignored in `deny.toml` and
  `.cargo/audit.toml` for the single remaining path, `openidconnect` 4.0.1 →
  `p256`/`p384` 0.13 (feature `oidc`). Exposure there is **unassessed**. Remove
  the ignore when `openidconnect` moves to the 0.14 line.

## [0.5.0-alpha.17] — 2026-10-20

The rest of the JSS `plugins/forge` feature set, the mirror hardening that lets
the forge and the kind-30618 mirror ship on (ADR-2010), and the fixes from an
independent security review. Parity: 264 rows, 99.2% strict (`PARITY-CHECKLIST.md`
§26 and rows 245 to 264).

### Added

- **`solid-pod-rs-forge`:** JSON API (repo list, meta, tree, blob, commits,
  commit with structured diff), issue state/retitle, repo PATCH, labels, search,
  releases and archives, private repositories, `FORGE_CONFIG`, forks with hidden
  `refs/forge/*`, compare, pull requests, real merges (`merge-tree
  --write-tree`, compare-and-swap, git 2.38+), forge-held Blocktrails trails and
  the Anchors page, the NIP-34 builder, signer and relay publisher, `POST
  /announce`, `GET /nostr`, web-edit (`POST api/repos/<o>/<n>/edit`) and the
  ephemeral preview, an escape-first markdown renderer, and the vendored login
  widget with a page CSP.
- **`solid-pod-rs-server`:** a long-lived forge service per data directory, read
  from `FORGE_CONFIG` and `FORGE_*` environment overrides; the mirror started at
  boot from `FORGE_MIRROR_RELAYS` and `FORGE_MIRROR_FOLLOW`; features
  `forge-mirror` and `forge-full`; `X-Invite-Token` redeemed at registration;
  `--trust-proxy` with `cf-visitor`; ActivityPub actor knobs (`activitypub`
  feature); cross-identity between a Nostr caller and its WebID; a configurable
  public origin (`JSS_PUBLIC_BASE_URL`, host allow-list).
- **`solid-pod-rs`:** Turtle and N3 request bodies (oxttl), with N3 formulas
  and rules refused.

### Changed

- **Mirror hardening:** DNS pinned to the SSRF-approved address, remote clone
  URLs normalised, a repository size cap enforced by a watchdog that kills the
  git process group, cheap event filters before signature checks, a bounded
  per-repository queue, per-repository failure backoff, pushes to a mirrored
  repository refused, the trail bound to the followed key, the marked commit
  required to be reachable, replayed and far-future states dropped, `refs/mirror`
  hidden from upload-pack.
- **Security review fixes:** cross-owner compare/PR heads refused in private
  mode (H1), NIP-98 and absolute URLs no longer trust forwarded host headers
  (M1), cross-fork fetches limited to the head owner or an open pull request
  (M2), did:nostr resolver pins the vetted address (M3), wall-clock limits on
  `git grep`/archive (L1), invite use counts and hashed tokens (L7), and more.
- **Behaviour to know about:** behind a TLS-terminating proxy, NIP-98 URL
  matching needs `--trust-proxy` (or a configured public origin) to see `https`.


## [0.5.0-alpha.16] — 2026-10-19

Tracks JSS `0.0.221` (`8d68ceb`) and the JSS `plugins` repository's forge at
`63a16cb`. Parity: 264 rows, 99.2% strict (see `PARITY-CHECKLIST.md` §24, §25).

### Added

- **`solid-pod-rs-forge`: repo-held git-mark trails (`gitmark` module).** A
  repository that commits a `blocktrails.json` (profile `gitmark`) now has it
  read at the default-branch tip and every mark's taproot address re-derived
  with gitmark's state bytes (`SHA-256` of the commit hash as text). Served at
  `<forge>/<owner>/<repo>/blocktrails.json` with `Access-Control-Allow-Origin: *`
  for the hosted verifier. Address derivation needs the `anchoring` feature.
  Also: per-chain explorer links, `anchor_tags` (the `r`, `anchor`, `chain`,
  `txo` and `commit` NIP-34 tags) and `did_short`. Differential vectors were
  generated by running the JSS `trailAddress` and `trailProgram`.
- **`solid-pod-rs-forge`: `did:nostr` agents are displayed as
  `did:nostr:<8 hex>…`** in owner crumbs, headings, the repo list and author
  names. Links, ids and paths keep the canonical hex.
- **`solid-pod-rs-forge`: kind-30618 mirror (`mirror` feature, default off).**
  Follow `(pubkey, name)` pairs on configured relays and `git fetch` into
  `refs/mirror/*` when the agent's repository state changes; a branch moves
  only to a fetched commit whose committed trail lists the marked commit. Record
  served at `api/repos/<owner>/<repo>/mirror` ahead of the repo-exists check.
- **`solid-pod-rs`: `mrc20::bt_trail_addresses`**, every link's taproot address
  in one linear walk.

### Changed

- **CORS `Access-Control-Expose-Headers`** now also lists `Accept-Query`,
  `Last-Modified` and `WWW-Authenticate` (JSS PR #629). `Accept-Query` is
  listed for parity; the server emits no such header yet.
- **Forge prefix precedence is pinned by a test** (JSS #616): a git-looking URL
  under `/forge` reaches the forge, never the pod git lane's `push_not_served`.
  No behaviour change; the routes were already registered in that order.


## [0.5.0-alpha.15] — 2026-10-19

### Removed

- **solid-pod-rs-server no longer serves `git push`.** `git-receive-pack` and
  its `info/refs?service=git-receive-pack` discovery are refused with 403
  (`push_not_served`) for every caller, before any credential is read. The
  path never worked (the git service had no auth provider, so every push was
  refused), and serving it safely would have needed a WAC check on every
  pushed file. The route stays registered so the request cannot fall through
  to the LDP catch-all. The server's pre-receive guard module goes with it;
  the `solid-pod-rs-git` push guard is unchanged. Clone and fetch are
  unaffected.

## [0.5.0-alpha.14] — 2026-10-18

### Security

- **MCP skill reads are charged.** `get_skill` and `get_pod_skill` returned the
  body of an `acl:PaymentCondition`-gated `SKILL.md` without debiting the
  caller, so a paid skill was free over MCP. Both now go through the same
  charging check as `read_resource`.
- **Dependency advisories.** rustls 0.23.46+ and quinn-proto 0.11.19, and the
  unmaintained `serde_yaml` (unsafe-libyaml) replaced by the API-compatible
  `serde_norway`.

- **One hardened `git` constructor** (`solid_pod_rs_git::hardened_git`,
  `hardened_git_async`, `hardened_cgi_env`) now backs every production `git`
  spawn in the git, forge and server crates: no repo-local hooks, no
  fsmonitor, no system/global config, no terminal prompt. The `git-http-backend`
  CGI gets the same settings through `GIT_CONFIG_COUNT`.
- **Solid-OIDC `aud` is checked.** `verify_access_token` requires `aud` to be
  (or contain) `solid`; `verify_access_token_with_policy` takes an explicit
  `AccessTokenPolicy`. A `kid` resolving to a JWK of the wrong key family for
  the header `alg` is rejected. New `WebIdProfileSource` and
  `verify_webid_issuer_binding` check that the WebID profile declares the
  token's `iss` as `solid:oidcIssuer`; the caller supplies the profile fetch.
- **Dev bearer behind a feature.** `verify_dev_bearer` exists only with the
  `dev-bearer` feature (off by default) and now requires
  `aud = solid-pod-rs-dev-bearer` and a lifetime of at most 24 h.
- **Case-insensitive filesystems.** The dotfile guard refuses `doc.ACL`,
  `X.META.JSON` and similar case variants of guarded names. New public
  `solid_pod_rs::security::dotfile::fold_case` folds the way a case-insensitive
  filesystem does, including the long s, the sharp s and the Latin ligatures
  that plain lower-casing leaves alone; both the dotfile guard and the
  well-known trail guard use it.

### Changed

- Every production `git` site, including the `git-http-backend` CGI, now
  ignores system and global config. This drops operator `safe.directory`
  entries, and `solid-pod-rs-server install` loses credential helpers, proxy
  settings and terminal prompts (it authenticates with its explicit
  `http.extraHeader`).
- `verify_access_token` rejects tokens whose `aud` does not name `solid`
  (previously any `aud` verified); `CachedFetcher::verify_access_token_cached_with_policy` is the cached equivalent. Deployments with another audience use
  `verify_access_token_with_policy`.
- Dev-bearer tokens need `aud` and `exp - iat <= 24 h`; build with
  `--features dev-bearer` to use them.

## [0.5.0-alpha.13] — 2026-10-14

### Security

All fixes are in `solid-pod-rs-server` and `solid-pod-rs-git`. Every
`solid-pod-rs-server` release from `0.4.0-alpha.3` through `0.5.0-alpha.12` is
affected and is yanked; upgrade to `0.5.0-alpha.13`.

- **COPY authorises its source.** `COPY` requires read access on `Source` (the
  dotfile allowlist applies), rejects relative, query, fragment and cross-host
  values with 400, and accepts same-host absolute URLs. The source `.acl`
  sidecar is copied only for a caller with Control on both ends who keeps
  Control. A pay-per-read source debits the caller once.
- **Glob GET authorises each child.** Unreadable children, `.acl`, `.meta` and
  `.prov.ttl` are no longer merged; pay-per-read children are left out; a
  response with private parts carries `Cache-Control: no-store` and
  `Vary: Authorization`.
- **One path canonicaliser** now feeds both the permission check and the
  storage call on every route (REST, COPY, glob, MCP). Previously MCP and COPY
  could reach guarded files through `//`, `/./` or a missing leading `/`.
- **Server-managed state needs Control.** `/.well-known/token/`,
  `/.well-known/gitmark/`, `/.well-known/prov/` and `/.well-known/webledgers/`
  (except `blocktrails.json`) require `acl:Control` to read or write, over HTTP
  and MCP. Trail files hold anchor signing keys; the web ledger holds every
  balance. **Operators who served a public-read root, or enabled `--mcp`, should
  rotate trail keys and audit ledger balances.**
- **MCP enforces the dotfile allowlist** and routes through the REST read,
  write and quota path. Previously a Writer could create `.git/config`,
  `*.meta.json` and temp-file names via MCP.
- **Container `index.html` negotiation** checks Read on the `index.html` child,
  not only the container.
- **Git push guard.** `GitHttpService::with_push_guard` rejects, before
  anything is checked out, any push touching server-managed state, sidecars or
  disallowed dotfiles, and always refuses symlink, submodule and signed
  entries. Pushed symlinks are checked out as plain files
  (`core.symlinks=false`). The server's own `git` calls drop repo-local hooks,
  fsmonitor and global config.
- **Anchoring no longer swallows storage errors.** Only `NotFound` means
  absent; an unreadable trail or epoch file fails the anchor with a recorded
  `anchor_error`. Failed refunds are logged and queued in
  `/.well-known/prov/refunds-pending.json`.
- **Anchoring is serialised and durable.** Path-keyed locks cover trail and
  epoch advances. A durable intent file stores the expected txid and signed
  `rawHex` before each broadcast, is re-sent if the node has not indexed it,
  and is checked against its raw transaction. Mempool requests time out
  (5 s connect, 20 s total; `JSS_PAY_MEMPOOL_CONNECT_TIMEOUT_SECS`,
  `JSS_PAY_MEMPOOL_TIMEOUT_SECS`). `epoch.json` growth is capped.
- **Payment ledger race.** Anchor charges and refunds hold the payment lock
  for their read-modify-write; concurrent debits could previously lose updates.
- **Token-transfer txid** now excludes the witness (`decode_tx_info`). Payment
  intents written by earlier builds carry wrong txids: inspect `state.json`
  before deploying.

### Changed

- `GitmarkAnchorer<M>` requires `M: MempoolTxPresence` (implemented for
  `MempoolHttpClient`).
- `POST /_prov/anchor` returns 202 `{status:"pending"}` without refunding when
  a broadcast outcome is ambiguous; failures before broadcast still refund
  (502).
- `/pay/.withdraw` and `/pay/.buy` return 503 with `Retry-After` when a trail
  is busy for more than 2 s.
- Public or Write-only GET of `/.well-known/webledgers/*` now returns 401/403.
- `GIT_CONFIG_GLOBAL=/dev/null` for marks drops any operator `safe.directory`.
- Docs: removed the non-existent `standalone` example; use
  `cargo run -p solid-pod-rs-server`.

### Known gaps

Git push is not enabled over the server route (no auth provider); when it is,
authorisation is Write-on-root only. Trail and epoch locks are in-process and
held across network calls. Several `Command::new("git")` sites outside marks
are not yet hardened. Case-insensitive filesystems are not supported. Solid-OIDC
helpers do not check `aud` or issuer-to-WebID; the dev bearer token is a
non-standard format.

## [0.5.0-alpha.12] — 2026-10-03

### Added

- **Per-link trail verification, ported from blocktrails/verify 043e7af**
  (`solid_pod_rs::blocktrail`). `walk_blocktrail` recomputes every mark's
  output key from a trail's `pubkeyBase` and its states (a string state
  hashed as its text, an object as its JCS; a git-mark trail with no states
  reads them from its TXO URIs); `verify_blocktrail` then checks each mark's
  transaction exists, carries the recomputed key, spends the previous mark,
  is confirmed and matches its recorded amount, and gives the page's verdict:
  `verified`, `confirmed` (marks on-chain, commitments not checkable) or
  `partial`. `verify_anchor_chain` runs the same checks backwards from a
  single head outpoint, for trails that keep only their head. Every label and
  verdict is pinned against the page itself run under a stub DOM
  (`tests/fixtures/blocktrails/verify-trail-vectors.json`, generated by
  `gen-verify-trail-vectors.mjs` from blocktrails/verify 043e7af,
  blocktrails/git-mark b852d7d and sidestr/spec e8deb63 `keys.mjs`), including
  git-mark's live trail (three marks, captured from mempool.space testnet4)
  verified, and the same trail with two states swapped refused from the swap
  on. One deliberate difference: a mark that does not spend its predecessor is
  `broken link` here; the page shows "chain link ✗" but still labels it
  verified.
- **`Blocktrail`, the shared `blocktrails.json` type**, in the shape of
  blocktrails/spec's gitmark profile §5.2 (`@type`, `version`, `profile`,
  `pubkeyBase`, `chain`, `states`, `txo` as TXO URIs
  `txo:<chain>:<txid>:<vout>?amount=&commit=`), and `BlocktrailTxo` parsing and
  formatting TXO URIs as git-mark's `parseTxoUri` / `formatTxoUri` do.
  `provenance::BlocktrailEnvelope` is now an alias of it. Files in the earlier
  shape (`@id`, `genesis`, `txo` entries `{outpoint, blockheight}`) still parse
  and serialise back byte for byte as read.
- **Git-mark trails for new anchors.** `bitcoin_tx::gitmark_genesis` /
  `gitmark_advance` build marks whose state is the commit as 40-hex text with
  no MRC20 wrapper (40 or 64 lowercase hex accepted); `gitmark_advance`
  refuses to extend a trail whose newest mark is not the key its states
  derive. Server: `mempool::GitmarkAnchorer` (genesis, anchor, verify), trails
  kept at `/.well-known/gitmark/{name}.json` with the public
  `blocktrails.json` beside them; `build_anchorer` uses it whenever no MRC20
  trail is already issued under the name (default name `prov`).
- `bt_address(.., "gitmark")` encodes with the `gm` HRP (git-mark
  `NETWORK_HRP`); `bc` and `tb` are unchanged.
- `mrc20::TxIn` and `TxInfo::vin` (the outpoints a transaction spends; the
  server's mempool client now reads them), `BuiltTx::txid`, and
  `bitcoin_tx::decode_tx_info`.
- `scalar_mod_n` (already reducing `int(h) mod n` since 0.5.0-alpha.11) pinned
  against keys.mjs `taggedScalar`'s own reduction for hashes at and above n.
- `tests/doc_vocabulary.rs`: no crate's rustdoc or README says "single-use
  seal"; the provenance docs now speak of marks, trails and anchors.

### Changed

- **`verify_mrc20_anchor` and `MempoolBlockAnchorer::verify` walk every
  link** instead of checking only that a UTXO sits at the head address: from
  the head the walk follows each spend back to genesis, and every mark must be
  the key its prefix of states derives. Signatures are unchanged; a head still
  in the mempool is accepted as before. `Mrc20AnchorResult` gains `report`;
  `MempoolBlockAnchorer::verify_report` exposes the per-mark report. An anchor
  now stays verifiable after a later anchor spends it. Issued MRC20 trails,
  their addresses and `anchor_state`'s `urn:mono:op:anchor` states are
  untouched.
- Breaking for struct literals (pre-1.0): `TxInfo` gains `vin`, `BuiltTx`
  gains `txid`, `Mrc20AnchorResult` gains `report`; `BlocktrailTxo` is now the
  TXO URI type and `BlocktrailEnvelope::new_gitmark_profile` is replaced by
  `Blocktrail::gitmark`.

## [0.5.0-alpha.11] - 2026-10-02

### Added

- **Blocktrails "the rule as it is" (blocktrails/spec ef54a08), audited and
  pinned.** The `mrc20` chained-key derivation already follows it: the
  tweak is BIP 341's `TapTweak` hash of `x(P) || sha256(state)`, added to
  the full point (never its even-y lift; not BIP 341's derivation), the
  secret chains as `d + Σt`, and each output key is `x(P)` itself. A state
  string is hashed as its UTF-8 bytes, which is blocktrails/verify
  043e7af's `stateHash` (a string state as its text, an object as its JCS).
  No arithmetic changed, so **no issued MRC20 trail address changes**: the
  pinned `CHAINED_GOLDEN` / `CHAINED_GOLDEN_JCS` rows, stored trails
  (`pubkey_base` 66-hex, `state_strings` as stored) and the anchor flow are
  untouched. Added:
  - `tests/fixtures/blocktrails/keys-walk-vectors.json`, generated by the
    upstream JS (`gen-keys-walk-vectors.mjs` beside it: sidestr/spec e8deb63
    `keys.mjs` and `address.mjs` on bitcoin-desktop/schema b8cbf63), and
    `tests/blocktrails_keys_walk.rs` reproducing every point, x-only output,
    chained secret and `tb`/`bc` address: the `CHAINED_GOLDEN` inputs,
    object states as JCS, an `03` base with an odd-y intermediate, bare-x
    bases, mixed text and object states, and git-mark's live trail. With
    `SIDESTR_SIDING` and `SCHEMA` set the generator also runs live and must
    reproduce the file.
  - blocktrails/git-mark b852d7d's live-trail pin (base `0273c7f6…`, three
    commits as text, outputs `e403de73…`, `3ef39ed4…`, `d7abfea9…`) and its
    swapped-commit refusal, as unit tests.
  - `bt_base_point`: a base key read as keys.mjs `basePoint` reads it (a
    compressed point keeps its parity; a bare 64-hex x or `did:nostr:<x>`
    is the even-y `02` point; a did:nostr Multikey `fe701…`). The
    derivation functions and `bt_address` now accept those forms; 66-hex
    callers are unchanged. `verify_mrc20_anchor` still requires the 66-hex
    compressed point.
  - `bt_normalize_privkey` (keys.mjs `normalize`: the holder of a bare-x
    base normalises the secret once), `bt_trail_outputs` and
    `bt_verify_trail_outputs` (blocktrails/verify's per-mark walk: every
    link checked, `mismatch at index i`), and `bt_state_string` (text for a
    string state, JCS otherwise).
  - The git-mark pin proves the shared arithmetic, not the profile: git-mark
    trails are the gitmark profile on tbtc4, the trails kept here are MRC20
    on testnet4.

### Changed

- **The chaining scalar is `int(TapTweak hash) mod n`, zero refused**, as
  the spec and keys.mjs `taggedScalar` state. A hash at or above the group
  order used to fail the derivation and is now reduced mod n (by
  libsecp256k1); a zero tweak used to be added as a no-op and now refuses
  the state. Both happen with probability about 2^-128 or less, so no
  derived address can differ. An uncompressed (`04…`, 130-hex) base, which
  was returned as-is with no states and failed with any state, is now
  refused uniformly.

### Removed

- **The TXO stand-in deposit (ADR-2008 D6).** `POST /pay/.deposit` no
  longer has a branch that credited `(vout + 1) * 1000` sats for any
  parseable `txid:vout`. That free-money oracle is deleted, together with
  its gate (`AppState::deposit_txo_standin_enabled`, `--deposit-txo-standin`,
  `DEPOSIT_TXO_STANDIN_ENABLED`). Any non-MRC20 deposit body now gets 501
  and credits nothing. MRC20 deposits are unchanged. `payments::parse_txo_uri`
  stays as a pure parser (nostr-bbs-pod-worker uses it). This is breaking for
  `solid-pod-rs-server`: the public `AppState` field and the CLI flag are gone.

### Changed

- **Bitcoin primitives come from rust-bitcoin (ADR-2008 D1-D2).**
  `bitcoin_tx` and the `mrc20` anchor module no longer hand-roll any
  Bitcoin or secp256k1 primitive. Transaction and CompactSize
  serialisation, txid byte order, P2TR scripts, the BIP-341 `TapTweak` and
  `TapSighash`, the key-path secret tweak and BIP-340 signing and
  verification come from `bitcoin` 0.32.102 and its re-exported
  `secp256k1` 0.29 (libsecp256k1). Bech32m addresses come from
  `bitcoin::Address`. The hand-written mod-n arithmetic (`add_mod_n`,
  `neg_mod_n`, `sub`), both tagged-hash helpers and the bech32m encoder are
  deleted. The `mrc20` feature now enables `dep:bitcoin` instead of
  `dep:k256` (k256 stays for NIP-98, LWS-CID and did:nostr).
  Output is byte-identical: the three JSS golden cases, the published
  BIP-340/341/350 vectors and pinned chained-key derivations all pass
  unchanged.
- Behaviour differences, all on malformed input: `build_transaction`,
  `mint_token` and `bt_derive_chained_privkey` require an exactly 32-byte
  secret key (a 24-31-byte key used to be left-padded, and in
  `build_transaction` then panicked); `p2tr_script` and `bt_address` refuse
  an x-only key that is not a curve point (a P2TR output to it is
  unspendable); `verify_keypath_signature` refuses a sighash that is not 32
  bytes; amounts above 21 million BTC are refused; the old 65,535-byte cap
  on scripts and counts is gone.

- **Breaking (`solid-pod-rs`): `WebLedger` balances change only through
  receipts** (solidpayorg/teller 7c00cea `lib/teller.mjs:40-58`).
  `WebLedger::credit` and `WebLedger::debit`, and `credit_currency` /
  `debit_currency`, are now `pub(crate)`, and the `id` and `entries` fields
  are crate-private (read them with `id()` and `entries()`). The public
  mutators are `credit_by_outpoint(account, currency, txid, vout, value)`
  (the outpoint is the receipt; a second credit of it returns
  `ReceiptOutcome::AlreadyApplied`) and `debit_by_payout(account, amount,
  txid)` (the payout txid is the receipt). The pod's existing flows keep
  three receipt-bound helpers: `reverse_payout(txid)` restores a recorded
  payout whose broadcast definitely failed, and `charge` / `refund(Charge)`
  take and return an access fee (per-request `PaymentCondition` and the
  `_prov` anchor price). None of these can raise a balance beyond what a
  recorded deposit put there. Accounts are read as teller reads them
  (`did:nostr:<64 hex>`, a bare x, or a Multikey's x).
- **The ledger document carries teller's identity.** New `LedgerGenesis`
  (`operator`, `name`, `currency`, `created`, `confirmations`) and
  `WebLedger::with_genesis`: `hash = sha256(JCS(genesis))`, `id =
  urn:webledgers:<hash>`, checked by `check_genesis` (teller
  `checkLedger`). The document gains `hash`, `genesis`, `deposits`,
  `applied` and `payouts`; `description` and `created` become optional so a
  teller-written document loads. Documents without a genesis still load
  unchanged. The server stamps a genesis (operator = the issuer's x) only
  on a ledger that holds nothing yet, and refuses to read a ledger whose
  hash does not match its genesis. Verified against teller's own output
  (`tests/fixtures/teller/ledger-7c00cea.json`).
- **Breaking (`solid-pod-rs`): `TokenConfig` gains `accepted_issuers`**
  (`#[serde(default)]`, so stored configs still load; struct literals need
  the field) and `accepts_issuer`.
- `/pay/.buy`, `/pay/.withdraw` and `/pay/.withdraw-sats` debit through
  `debit_by_payout` keyed by the signed transaction's txid; broadcast
  recovery reverses that payout. An intent left by the old code, with no
  payout receipt, is kept for operator review instead of being compensated.
- The `/pay/.balance` and `/pay/.address` docs no longer claim an
  auto-detect scan: the balance is read from the ledger only.
- **Breaking (`solid-pod-rs-server`): the paying routes take a did:nostr
  account only.** `/pay/.deposit`, `/pay/.buy`, `/pay/.withdraw` and
  `/pay/.withdraw-sats` now answer 400 (`an account is a did:nostr
  identifier`) for a principal teller's `accountOf` rejects, which includes
  the https WebID a dev bearer token yields. NIP-98 callers are unaffected.
- CI runs doctests: `cargo test --doc` per core feature set and
  `cargo test --workspace --doc`. `--all-targets` skips doctests, so the
  `compile_fail` gate keeping `WebLedger::credit`/`debit` crate-private and
  the teller genesis-hash doctest were not running; `tests/ci_doctest_gate.rs`
  fails if the workflow drops them again.

### Security

- **MRC20 deposits are bound to this pod's token.** `POST /pay/.deposit`
  now refuses a trail whose `anchor.pubkey` is not the configured
  `pay_config.token.issuer` (or one of the new `accepted_issuers`) with 403,
  and a state whose ticker is not `pay_config.token.ticker` with 400, both
  before any mempool call. Previously anyone could mint their own trail
  under the pod's ticker, transfer it to the pod's address and be credited.
- **A deposit credits its ticker, never sats.** The verified amount lands in
  the caller's `ledger[ticker]` balance; the satoshi balance is untouched.
  Balances already credited as sats by earlier deposits are left as they
  are.
- **One coin pays once.** Besides the `mrc20:<sha256(JCS(state))>` replay
  key, a deposit is now refused (400, `Replay: … outpoint …`) when any UTXO
  at its derived anchor address is already a deposit receipt; the lowest
  outpoint is recorded as the receipt.

## [0.5.0-alpha.10] - 2026-10-01

Tracks the did:nostr parity model as reconciled upstream in
[nostrcg/did-nostr#145](https://github.com/nostrcg/did-nostr/pull/145)
(closing [#144](https://github.com/nostrcg/did-nostr/issues/144)): the
identifier is the x-only key; a resolver holding only the identifier emits
`0x02`; a document the controller publishes MAY carry `0x03` when it holds the
full key and y is odd; verifiers accept both. All eight workspace crates are
re-pinned to `0.5.0-alpha.10`.

### Added

- **Full-key Multikey encoding** (`did_nostr_types`, re-exported by
  `solid-pod-rs-nostr::did`): `format_multibase_public_key(&k256::PublicKey)`
  and `format_multibase_sec1(&[u8])` emit `fe70102…`/`fe70103…` by the key's
  actual parity; `render_did_document_published(&k256::PublicKey)` renders the
  controller-published document. `parse_multibase_sec1` decodes the full point
  a document carries, parity kept; `NostrPubkey::from_public_key` /
  `to_even_public_key` convert between the identifier and points (an
  identifier denotes the `0x02` point). Reading and encoding agree with
  `basePoint()` / `multikey()` in sidestr/spec PR #28, checked against its
  `keys-vectors.json` encoding fields. No key-arithmetic (tweak) API is added;
  that waits for PR #28 to merge.
- **Upstream conformance vectors.** `tests/fixtures/did-nostr/` vendors
  `test-vectors-generated.json` from nostrcg/did-nostr@`4ea80d8`;
  `tests/did_nostr_vectors.rs` runs `decode_even_parity`, `decode_odd_parity`,
  the key-transformation, minimal-document and error vectors, plus encode tests
  for odd-y full keys.

### Changed

- **`solid-pod-rs-git::write_agent_identity` publishes the controller's
  parity.** When the secret key is supplied, `agent.did.json` is rendered from
  the full key, so an odd-y key yields `fe70103…`. A secret that is malformed or
  whose public key does not match `pubkey_hex` is now refused (nothing is
  written) rather than silently git-configured beside a document for another
  key. Without a secret the document is unchanged (`fe70102…`).
- **Feature `did-nostr-types` now pulls `k256`** (pure Rust, wasm32-safe) for
  point validation and full-key encoding.
- **Docs no longer call `0x02` invariant.** `MULTIKEY_PREFIX`,
  `format_multibase_schnorr`, `render_did_document`, the interop/WebID notes
  and the git identity invariants now describe `0x02` as the identifier-only
  default and `0x03` as permitted for controller-published documents.

### Security

- **`rustls` 0.23.45.** RUSTSEC-2026-0285 (TLS 1.3 handshake messages accepted
  across encryption-level boundaries) turned the CI `cargo-audit` and
  `cargo-deny` jobs red on a docs-only commit, because the advisory database
  moves independently of the tree. The lockfile now resolves the patched
  in-semver release; both advisory gates pass again.

### Changed

- **Advisory exceptions re-verified and re-dated (2026-09-21).**
  `RUSTSEC-2026-0258` is patched only at `h2 >= 0.4.16`, a different major line
  from the `h2` 0.3 that `actix-http` 3.13.3 pulls unconditionally, so there is
  no in-semver fix to take; `actix-web` is taken with `default-features =
  false`, so no HTTP/2 listener is enabled. Rationale corrected and review moved
  to 2026-12-20 in both `deny.toml` and `.cargo/audit.toml`.
- **README told the truth about the audit gates.** The status section claimed
  `cargo audit --deny warnings` fails on `RUSTSEC-2026-0258`; that advisory has
  been a dated, justified exception in both gates since 2026-08-20 and the gates
  pass. The still-open *code* audit findings are unchanged and now stated
  separately from the supply-chain gates.

## [0.5.0-alpha.9] - 2026-09-06

A closeout and CI-hygiene release. The public surface gains the OIDC
compatibility matrix, WAC policy outcomes and provenance receipts; the
registry set is brought back into step (every sibling crate had stayed at
`0.5.0-alpha.7` on crates.io while the root crate moved to `alpha.8`). All
eight workspace crates are re-pinned to `0.5.0-alpha.9`; the superseded
registry versions are yanked.

### Added

- **OIDC compatibility matrix, WAC policy outcomes, provenance receipts.**
  Cache-control and mempool tests; the ADR pack and estate closeout records
  (`40f160c`).
- **`RateLimiter::check_at(key, now)`.** The LRU limiter's clock-parameterised
  check is public, with a runnable example; `check` is exactly
  `check_at(key, Instant::now())`. Tests drive virtual time and no longer
  sleep, which also fixed a wall-clock flake under tarpaulin (`62376e9`).

### Fixed

- **`chacha20` 0.10.2.** Both `0.10.0` and `0.10.1` were yanked upstream;
  the lockfile now resolves the clean patch, so `cargo deny` and
  `cargo audit` pass again (`62376e9`).
- **rustdoc intra-doc links.** Four links that only fail under
  `-D rustdoc::broken-intra-doc-links` on stable: a bare variant name in
  `wac/resolver.rs`, and three short names in the `auth::replay` module docs,
  which rustdoc resolves in the parent module's scope because `auth/mod.rs`
  also documents the `pub mod` declaration (`62376e9`).

### Documentation

- ADR corpus consolidated into a living ground truth with a thin ledger
  (`e093e88`, `d6ac7f5`); ADR-061 records the LAN Bitcoin node anchoring
  and dual-network posture (`f5a4d72`, `0ccad60`).
- Release CI gates use real action SHAs and the root `deny.toml`
  (`db96c3c`); the Codecov upload is non-fatal, tarpaulin `--fail-under`
  is the coverage gate (`75287ea`).

## [0.5.0-alpha.8] - 2026-08-20

A feature-parity and hardening bump. The public surface loses the unfinished
S3 backend and gains capability-sandboxed filesystem storage, an atomic quota
reservation path, and an observer-atomic payment ledger; the ActivityPub, git,
IdP and nostr siblings each pick up a targeted correctness or hardening fix.
All eight workspace crates are re-pinned to `0.5.0-alpha.8`.

### Removed

- **S3 storage backend dropped.** The `s3-backend` feature, the `aws-sdk-s3`
  dependency, the `StorageBackendConfig::S3` config variant, and the
  `JSS_S3_BUCKET` / `JSS_S3_REGION` / `JSS_S3_PREFIX` env vars are gone.
  Storage is now filesystem or memory only; downstream consumers needing an
  object store supply their own `Storage` implementation. An unsupported
  `JSS_STORAGE_TYPE` (including `s3`) is now preserved through the env layer
  so tagged-enum deserialisation fails loudly, rather than silently falling
  back to filesystem storage. The core / wasm dependency surface shrinks.

### Security

- **Filesystem backend is capability-sandboxed (`cap-std`).** `FsBackend`
  now holds a `cap_std::fs::Dir` handle rooted at the pod store, so path
  traversal is prevented at the OS-handle level rather than by string
  inspection alone. `fs-backend` pulls `cap-std`.
- **Atomic quota reservation.** `QuotaPolicy` gains a `reserve` method that
  performs check-and-commit under a per-pod async lock, so concurrent writers
  to the same pod can no longer each pass a pre-check and collectively
  overshoot the cap. The existing `check` + `record` pair is retained as the
  non-atomic cooperative discipline; `record` and `reconcile` also take the
  per-pod lock now. New `security.default_quota_bytes` config field.
- **Observer-atomic payment state.** The payment handlers now commit the Web
  Ledger, replay set, order book and exchange together as a single
  `state.json` document via one `Storage::put`; the legacy per-concern
  documents (`webledgers/ledger.json`, `replay.json`, `offers.json`,
  `pool.json`) are demoted to best-effort compatibility mirrors, consulted on
  read only as a first-run bootstrap fallback. This closes a crash window
  between the ledger and replay writes that could double-credit a deposit.
  Adds `base64` / `hex` / `hmac` / `sha2` to the server for TXO txid
  derivation and dev-bearer HMAC auth.
- **HTTP-signature covered-component validation (ActivityPub).** The verifier
  now rejects a well-formed `Signature` header that omits or duplicates a
  required covered component (`SigError::MalformedSignature`).
- **IdP: spoofable header path removed.** An `AuthenticatedUserId` extractor
  replaces the trust-the-`X-Authenticated-User`-header path, and the DPoP
  replay cache is wired into the provider.
- **Git CGI execution timeout.** A 120 s guard kills a hung
  `git-http-backend` child, surfaced as `GitError::BackendFailed` with
  `exit_code: None`.
- **Nostr relay limits.** `RelayLimits` / `dispatch_message_with_limits` bound
  per-connection relay message handling in the WebSocket path.

### Changed

- **`solid-pod-rs-forge`** enables `nip98-schnorr` + `nip98-replay` on its
  core dependency and makes agent resolution async with replay handling.
- **Server transport trimmed.** `actix-web` is taken at
  `default-features = false, features = ["macros"]`; `rustls-pemfile` is
  dropped from the `tls` feature. `lru` moves `0.16 → 0.18`.
- **CI / release hardening.** All workflow actions are pinned to commit SHAs;
  the core feature matrix is restructured (nested `features` object) and the
  now-removed `s3-backend` combination is gone; coverage (tarpaulin) is
  promoted to a required gate (`--fail-under 60`, `fail_ci_if_error: true`);
  `cargo-deny` runs against the workspace-root manifest. New security
  regression tests land for MCP/WAC, payment atomicity, quota enforcement and
  registration.

## [0.5.0-alpha.7] - 2026-07-26

did:nostr CG spec 0.1.1 alignment plus the JSS `0.0.204 → 0.0.219`
comparator sync. The upstream delta was audited commit-by-commit: most of it
is either already covered here (raw-bytes NIP-98 hashing, POST-sidecar
Control elevation, MCP `write_acl` accessTo, HEAD conneg — all structural or
closed by the alpha.4 closeout) or not applicable to a compiled server (the
entire 11-commit runtime-plugin cluster, node-oidc-provider/Fastify/n3.js
specific fixes). One genuine gap and one latent bug were found and fixed.

### Changed

- **did:nostr `@context` is now the CG spec 0.1.1 three-context form** —
  `["https://www.w3.org/ns/did/v1", "https://www.w3.org/ns/cid/v1",
  "https://w3id.org/nostr/context"]`, with the DID Core context first as
  DID Core requires (and as the DID 1.1 transition expects). Previously the
  documents carried only the two-entry `[cid/v1, nostr/context]` form.
  Applied at the single canonical renderer
  (`did_nostr_types::render_did_document`), the `interop` malformed-hex
  fallback, and across tests, conformance fixtures, and fixture schemas in
  the `nostr` and `didkey` crates. Both forms expand to the same terms under
  JSON-LD, so consumers that parse rather than byte-compare are unaffected.

### Fixed

- **Git smart-HTTP CORS on denied responses (JSS #548)** — the WAC gate's
  401/402/403 and the git service's error responses (e.g. 404
  `NotARepository`) now carry the git CORS trio, so browser-based git
  clients see the real status and `WWW-Authenticate` challenge instead of a
  generic CORS error. The trio is now a single source of truth
  (`service::GIT_CORS_HEADERS`) shared by the preflight, success, error,
  and WAC-denial paths, and `Access-Control-Allow-Headers` gains
  `Git-Protocol` (protocol-v2 clients send it). The server-wide CORS
  middleware now defers to handler-set `Access-Control-Allow-Origin`
  (git/forge surfaces are deliberately `*`-open), making git CORS identical
  in wildcard and allowlist deployments; the global preflight header list
  also gains `Git-Protocol`.
- **IdP issuer slash-normalisation (JSS #524 class)** — `ProviderConfig::new`
  now canonicalises the issuer to its trailing-slash form, so the discovery
  document's `issuer`, the RFC 9207 `iss` authorization-response parameter,
  and the access-token `iss` claim are byte-identical regardless of how the
  operator wrote the config. Previously discovery slash-normalised while
  token minting used the raw configured string — strict clients comparing
  the two byte-for-byte would reject the response.
- **IdP DPoP test helper minted HS256 proofs** — the alg-confusion gate
  (audit sprint) rightly rejects HS*/`kty=oct` DPoP proofs, which had left
  two provider unit tests failing on `main`. The helper now mints real
  ES256 proofs with an embedded P-256 JWK.

### Added

- **`JSS_BODY_LIMIT` env alias** for `JSS_MAX_REQUEST_BODY` (upstream
  #474/#543 config name), for drop-in config parity. The canonical name
  wins when both are set; the default stays 50 MiB (upstream raised theirs
  to 20 MB, still below ours).
- **Blank-node round-trip regression test (JSS #536 class)** — pins that
  blank-node subjects survive N-Triples re-parsing and stay `_:`-prefixed
  in JSON-LD `@id` (the n3.js bare-label bug is structurally absent here;
  the test keeps it that way).

### Not ported (audited, classified N/A)

- The JSS runtime plugin system (`createServer({plugins})`, `--plugin`,
  `appPaths`, `api.mountApp`/`serverInfo`/`reservePath`/`plugins`,
  0.0.213–0.0.219): architectural mismatch — this workspace extends via
  compile-time Cargo features. Revisit via ADR only if a downstream needs
  recompile-free app mounts; if ever built, copy upstream's two safety
  invariants (parameterised reserved paths are read-only by default;
  validate path shapes *after* normalisation).
- JWK Y-parity reconcile (#571), well-known profile-probe (#451),
  `lastSubmission` error transport (#514), hijack-then-throw sweeps
  (#412/#526), passkey WebView degradation (#556), tunnel credential
  passthrough (#530), port fallback (#477), Termux tmpdir (#518): fix
  JS-runtime constructs (JWK VM path, filesystem DID indexer, node
  oidc-provider, Fastify, inline browser JS, ops tunnel) that do not exist
  in this codebase.

## [0.5.0-alpha.5] - 2026-07-15

Ships the new **`solid-pod-rs-forge`** crate and clears the supply-chain audit
gate that was holding the release. All eight workspace crates are re-pinned to
`0.5.0-alpha.5`; the core / wasm surface is untouched (the forge is a default-off
sibling, absent from the core dependency tree), so this is a drop-in upgrade for
existing consumers.

### Added

- **`solid-pod-rs-forge` — a Solid-hosted git forge (Phases 0–3)**, a
  clean-room Rust reimplementation of the JSS forge plugin built entirely on
  solid-pod-rs's own primitives (git smart-HTTP, provenance, NIP-98, did:nostr,
  WAC). Wired into `solid-pod-rs-server` behind the default-off `forge` feature;
  the core and wasm surfaces gain zero new dependencies. Complete and
  test-green (95 tests): the XSS-by-content-type spine, Tier-1 git hosting +
  browse porcelain (tree/blob/raw/commits/branches/tags), Tier-2 issues over an
  atomic `FsSpineStore` with a two-phase pod-write coordinator, and the Tier-2.5
  `f1.*` HMAC push-token path for podless did:nostr identities. Phases 4–7
  (forks/PRs, polish, Bitcoin anchors, NIP-34) are feature-scaffolded and
  compiling, not yet implemented. The forge enforces its **own** namespace
  guard and own-area SSRF check rather than the pod WAC ACL evaluator — see the
  `/forge` route notes added to the `solid-pod-rs-server` crate `//!` docs.

### Fixed

- **Supply-chain: two yanked `spin` versions cleared (CI/audit gate)** — the
  transitive `spin` crate appeared twice in the lockfile (`0.9.8` via
  `flume`/`lazy_static`, `0.10.0` via `crc-fast`), and both were yanked from
  crates.io, which failed `cargo-deny` (`error[yanked]`) and `cargo-audit`
  (2 denied warnings) and blocked the release. Resolved per this repo's own
  audit policy — *in-semver fixes are applied by `cargo update`, not ignored* —
  by pinning the lockfile to the non-yanked in-semver successors `spin 0.9.9`
  and `spin 0.10.1`. No source or API change; lockfile only.

## [0.5.0-alpha.4] - 2026-07-03

The **closeout security release**. Four hardening fixes land on top of the
`0.5.0-alpha.3` interop-convergence surface; the public API is unchanged, so
this is a drop-in upgrade. All seven workspace crates are re-pinned to
`0.5.0-alpha.4` and published together.

### Security

- **NIP-98 single-use replay guard (native tier)** — the stateless NIP-98
  verifier accepts any token within its ±120s timestamp tolerance, so a
  captured `Authorization` header could be replayed inside that window. The
  new `auth::replay::Nip98ReplayCache` (feature `nip98-replay`, a bounded
  process-local LRU keyed on the canonical NIP-01 event id) closes the window:
  `Nip98Verified` now carries a signature-bound `event_id`, and
  `solid-pod-rs-server` records every accepted id in a shared
  `LazyLock<Nip98ReplayCache>` — a re-presented token is treated as
  unauthenticated and the WAC gate returns 401. TTL and size are tunable via
  `SOLID_POD_NIP98_REPLAY_TTL_SECS` / `SOLID_POD_NIP98_REPLAY_MAX_SIZE`. The
  cache is per-process; multi-replica deployments share no state.

- **Schnorr signature verification is now unconditional (fail-closed)** —
  previously BIP-340 signature verification ran only under the `nip98-schnorr`
  feature; a build that dropped the feature silently degraded to structural
  checks alone and would accept any forged pubkey. `verify_at_with_policy` now
  calls `verify_schnorr_signature` on every path: with `nip98-schnorr` it
  verifies for real, and without it the call is a fail-closed stub returning
  `PodError::Unsupported`, so a mis-configured build denies authentication
  rather than granting it. A new `const fn assert_schnorr_verification_enabled`
  (present only under `nip98-schnorr`) is referenced in const context by
  `solid-pod-rs-server`, turning any regression that removes signature
  verification — a resolver change, a dropped dependency, a feature-unification
  slip — into a compile error rather than a fail-open server.

- **WAC `acl:origin` enforcement wired into the request path (F4)** — the
  `acl-origin` evaluator support shipped previously but the server never fed it
  a request Origin, so origin-restricted ACLs were inert. The server now threads
  the HTTP `Origin` header through `enforce_read_ctx` / `enforce_write_ctx` into
  the evaluator's `RequestContext`, so an ACL bearing `acl:origin` triples gates
  cross-origin reads and writes (CSRF defence). Behaviour is conservative:
  plain ACLs with no `acl:origin` triple are unaffected, origin-less requests
  (server-to-server, git smart-HTTP, curl) are denied only where an ACL
  explicitly restricts origins, and `acl:Control` bypasses the origin gate by
  design so an owner can always repair a mis-configured ACL from any origin.
  Note: `acl:origin` is the only WAC 2.0 condition satisfiable end-to-end today
  — the `client_id` and `issuer` conditions remain unsatisfiable because the
  server does not yet surface an authenticated OIDC client_id / issuer into the
  `RequestContext`; those conditions therefore still evaluate deny.

### Added

- **`GET /api/exports/all` — JSON-LD time-chain pod export route (parity row
  198)** — `solid-pod-rs-server` now exposes the previously library-only
  `export::export_pod_jsonld` walker over HTTP under the `export-jsonld`
  feature (default-off, native-only). The route is owner-gated: the caller must
  hold `acl:Control` on the pod root, because the bundle can expose every
  resource (including `/private/*` when `?include_private=true`), bypassing
  per-resource ACLs. Emitted with the `export::EXPORT_CONTENT_TYPE` media type.

### Changed

- Documentation across the changed crates now reflects the hardened posture:
  the NIP-98 verifier module doc states verification is unconditional and
  fail-closed; the `provision.rs` / `solid-pod-rs-idp` key-provisioning docs
  drop the stale "scaffold / `todo!()`" wording (the bodies are implemented and
  tested); the core `lib.rs` export section notes the route is native-only.

## [0.5.0-alpha.3] - 2026-06-27

The **interop-convergence release**. Also the release that finishes shipping
the workspace: `0.5.0-alpha.2` was published for the `solid-pod-rs` core crate
only — the six sibling crates (`-server`, `-idp`, `-git`, `-nostr`,
`-activitypub`, `-didkey`) were version-bumped but never published and stayed
at `0.5.0-alpha.1` on crates.io. `alpha.3` publishes the whole workspace
together, so all seven crates now carry the canonical Multikey + CID work.

### Changed
- **W3C CID v1.0 context** — the did:nostr DID-document `@context[0]` migrates
  from `https://w3id.org/did` to the W3C Controlled Identifiers v1.0 IRI
  `https://www.w3.org/ns/cid/v1` (`render_did_document`, `did_nostr_document`,
  `did_nostr_types` docs). This matches the context already emitted by the
  downstream `dreamlab-ai-website` resolver, closing a live interop skew where
  the published pod crates trailed their own consumer. ADR-125 §2.

### Added
- **Odd-parity Multikey accept** — `parse_multibase_schnorr` now accepts the
  odd-y compressed prefix `fe70103` (`MULTIKEY_PREFIX_ODD`) on decode, per the
  CID guidance that implementations SHOULD handle both parities; at this
  release even-y `fe70102` was the only form produced on encode (superseded in
  0.5.0-alpha.10, which adds the controller-published `fe70103` form per
  nostrcg/did-nostr#145). New
  `parse_multibase_accepts_odd_parity` round-trip test.

## [0.5.0-alpha.2] - 2026-06-15

> Partial release: only `solid-pod-rs` (core) reached crates.io at this version;
> the sibling crates ship this content under `0.5.0-alpha.3`.

### Changed
- **Canonical Multikey convergence** (`did-nostr`) — DID-document emission
  converges on the canonical `Multikey` verification-method form
  (`publicKeyMultibase: "fe70102<hex>"`, `MULTIKEY_PREFIX`/`MULTIKEY_LEN`),
  superseding the 2019-suite + `publicKeyHex` shapes. Adds
  `solid-pod-rs-git::identity` write-side DID emission.

## [0.5.0-alpha.1] - 2026-06-13

### Documentation
- Complete in-crate Diataxis docs + crate-level rustdoc for the
  `0.5.0-alpha.0` provenance/economy release (the embedded `DOCS_DIR` and the
  `//!` overviews had no coverage of it). New `explanation/` docs for
  provenance & the trust ledger and for payments & the web ledger; the new
  `/pay/*` + `_prov` routes in `reference/http-endpoints.md`; the new env vars
  in `reference/env-vars.md`; a corrected feature-flag table and JSS-parity
  rows. **No code changes** — documentation only; `0.5.0-alpha.0` consumers
  need not bump.

## [0.5.0-alpha.0] - 2026-06-13

The **provenance release** (ADR-059). Two composable, cost-tiered provenance
primitives become first-class, and the JSS-derived payment economy is fully
routed. Full workspace: 1542 tests pass; the wasm32 `core` surface stays pure.

### Added
- **git-marks** (cheap, always-on): every LDP write to a git-backed pod becomes
  a git commit, captured as a `GitMark` and persisted as a PROV-O sidecar
  (`<resource>.prov.ttl`), emitted on the Updates-via notification stream.
  `provenance::GitMarker` trait + `solid-pod-rs-git::ShellGitMarker`.
- **block-trails** (expensive, opt-in): a Bitcoin taproot-anchored, hash-chained,
  tamper-evident provenance trail. `bitcoin_tx.rs` ports the JSS `token.js`
  taproot tx-builder **byte-for-byte** (P2TR, BIP-341 TapSighash, BIP-340 schnorr
  signing), validated against official BIP-340/341 vectors and a JSS cross-impl
  golden. `MempoolLookup`/`MempoolBroadcast` over the public mempool.space
  testnet4 API; `BlockAnchorer` (verify + write). MRC20 is one instance of the
  general trail.
- **ProvenanceLog** composition: git-mark always / Bitcoin anchor opt-in via
  `AnchorPolicy` {Never, Always, HighValue, Epoch}; the anchor's `state_hash`
  commits to the git commit SHA, binding the two tiers. **Epoch** batches commit
  SHAs into one Merkle root anchored by a single tx (one tx notarises many
  commits). `acl:ProvenanceAnchor` WAC condition flags anchor-worthy resources.
- **`_prov` API**: `GET /{pod}/_prov/{commit_sha}` resolves a git-mark to its
  resource + anchor; `POST /{pod}/_prov/anchor` (NIP-98, payment-gated) upgrades
  a git-mark to a Bitcoin anchor.
- Routed the previously-orphaned web-ledger / order-book / AMM **402 economy**:
  `/pay/.balance`, `/pay/.deposit` (TXO + MRC20), `/pay/.address`, `/pay/.offers`,
  `/pay/.sell`, `/pay/.swap`, `/pay/.pool`, `/pay/.buy`, `/pay/.withdraw`,
  `/pay/.withdraw-sats`. `StoragePaymentStore` is now the sole ledger I/O path.

### Fixed
- **Security**: git smart-HTTP routes are now WAC-gated — `handle_git` enforces
  Read for clone/fetch and Write for push against the pod ACL, closing the
  anonymous clone/push hole (a private pod's history was world-clonable).
- Payment **replay protection** (`check_replay`/`record_replay`) is now wired
  into the deposit path — a duplicate TXO/MRC20-state deposit can no longer
  double-credit.
- `verify_mrc20_anchor` composes the taproot crypto with a real mempool UTXO
  lookup (was: lookup left to the caller).

### Changed
- On-demand git auto-init on first push (replaces the prior 404-on-missing-repo).
- Workspace `0.4.0-alpha.17` → `0.5.0-alpha.0`.

## [0.4.0-alpha.17] - 2026-06-10

### Fixed
- `solid-pod-rs-server` could not be published to crates.io: its MCP docs
  tools embedded the documentation tree via
  `include_dir!("$CARGO_MANIFEST_DIR/../solid-pod-rs/docs")`, a path escape
  that does not exist in a packaged tarball, so `cargo publish` verification
  failed. The embedding now lives in the owning crate as
  `solid_pod_rs::DOCS_DIR` behind the new `embedded-docs` feature
  (re-exporting `include_dir`), and the server consumes that. Registry builds
  of every crate in the workspace are now self-contained.

### Added
- `solid-pod-rs`: `embedded-docs` feature — embeds the crate's Diataxis
  `docs/` tree as `pub static DOCS_DIR` (the tree already ships in the
  published package).

## [0.4.0-alpha.16] — 2026-06-09 — version-bump to disambiguate the alpha.15 alias

Version-only release. `0.4.0-alpha.15` had come to alias two distinct code
states: the crates.io publish (checksum `a53804d0…`, consumed by
nostr-rust-forum) and git HEAD, which had advanced past the publish without a
version bump or tag (the highest real git tag was `alpha.11`). Downstream
consumers pinned to the same version string were building different auth code.
This release cuts a real version and the first tag since `alpha.11` so every
consumer can pin a single, unambiguous code state.

### Changed

- Workspace version `0.4.0-alpha.15` → `0.4.0-alpha.16`; all seven member
  crates and their internal cross-crate `path` dependency pins advance with it.

### Included (post-publish commits now under a real version/tag)

- **WAC ancestor `accessTo` over-inheritance + git HTTP read-auth bypass fix**
  (`75946cf`).
- **`payments::debit` wired into the WAC grant path** (`f7785d7`, R-04) — the
  resource-cost-accounting fix. The published `alpha.15` crate predates this, so
  it served cost-gated reads without consuming the cost; consumers pinned to the
  git state get the corrected behaviour.

## [0.4.0-alpha.15] — 2026-05-30 — JSS v0.0.204 sync (MCP server, `install` CLI, NIP-98 minting)

Integrates the upstream JSS changes from `0.0.197` (`10bd60f`) through
`0.0.204` (`9d29167`): the Model Context Protocol agent surface (#490),
the `install` app-distribution CLI, and two content-type/listing fixes
(#531, #533). The JSS comparator pin advances accordingly across
`PARITY-CHECKLIST.md`, `GAP-ANALYSIS.md`, and the feature inventory.
alpha.12–alpha.14 are documented in `crates/solid-pod-rs/CHANGELOG.md`.

### Added

- **MCP server subsystem** (`solid-pod-rs-server/src/mcp/`, JSS #490) —
  `POST /mcp` exposes the pod as a Model Context Protocol 2025-03-26 tool
  surface over the Streamable HTTP transport (JSON-RPC 2.0, single-shot
  JSON with an SSE upgrade for the streaming `subscribe` tool). Sixteen
  tools spanning resource CRUD, ACL read/write, skills, docs, pod info,
  subscribe, and `call_remote_pod`. Identity reuses the pod's NIP-98
  verifier, so every tool call gets the same WAC treatment as a REST
  request. Off by default — enabled with `--mcp` / `JSS_MCP`, overridable
  by `--no-mcp`. `call_remote_pod` is gated to `/private/federation/` for
  `did:nostr` identities with a depth-3 recursion cap.
- **`install` operator subcommand** (`solid-pod-rs-server/src/cli/install.rs`,
  JSS `src/cli/install.js`) — clones a Solid app and pushes it into a pod
  over the git smart protocol. App-spec grammar mirrors JSS (bare name →
  `github.com/solid-apps/<name>`, `org/repo`, full git URLs, with `#<ref>`
  pin and `=<dest>` rename). Dual `HEAD:main` + `HEAD:gh-pages` push.
  Authenticates with a single NIP-98 token minted over the destination
  repo URL (method `*`) via git `http.extraHeader`, or a bearer `--token`
  fallback. NIP-98 signing requires the new `install` cargo feature.
- **NIP-98 token minting** (`auth::nip98::mint` / `mint_with_payload`,
  feature `nip98-schnorr`) — constructs a kind-27235 event, computes the
  canonical NIP-01 id, and signs it with a deterministic BIP-340 Schnorr
  signature matching the `verify_raw` path. `Nip98Event` now derives
  `Serialize`.
- **`auth::nip98::MatchPolicy`** — `Strict` (every REST/MCP endpoint) and
  `GitLenient` (the git push bridge: `*`-method wildcard + repo-URL-prefix
  binding, so one static `http.extraHeader` token covers the multi-request
  smart protocol). Schnorr is fully verified under both.
- **`ldp::guess_content_type`** (JSS #533 `getContentType`) — resolves a
  MIME type for sidecar-absent resources (dotfile rule → Solid RDF /
  playlist overrides → the `mime_guess` database → `application/octet-stream`),
  so git-extracted app files render inline instead of downloading.

### Fixed

- **Symlinked-directory container listing** (JSS #531) — `FsBackend`
  container listings now reclassify symlinks from their dereferenced stat,
  so a symlinked directory lists as a container, matching a direct GET.
- **Mashlib audio rendering** (JSS #533) — `mashlib::should_serve` now
  matches the whole `audio/*` family rather than enumerating exact
  spellings.

## [0.4.0-alpha.11] — 2026-05-16 — JSS Phase 1 port

Implements the three Phase 1 features shipped by JSS v0.0.190 (May
2026, issue #437). All three feature flags are default-off so existing
consumers see no surface change unless they opt in. Type shapes
declared in the alpha.10 scaffold (`KeyProvisioningOutcome`,
`KeyProvisioningPlan`, `PodExportBundle`, `PodExportEntry`,
`ExportOptions`) are preserved as ABI — downstream crates (NRF,
dreamlab-ai-website) can import unchanged.

### Added

- **`provision-keys` feature** (`solid-pod-rs-idp`, default-off,
  parity row 196). `key_provisioning::provision_pod_keys` generates a
  BIP-340 Schnorr secp256k1 keypair, NIP-19 bech32-encodes `npub` and
  `nsec` (hand-rolled bech32 encoder — no new dependency on `bech32`),
  writes `/private/privkey.jsonld` and an owner-only JSON-LD ACL
  sibling, and patches the WebID `/profile/card` JSON-LD island to
  include the `nostr:pubkey` triple. Accepts deterministic entropy
  for test reproducibility. Depends on `solid-pod-rs/did-nostr` +
  core's `nip98-schnorr` + `dep:k256`. 3 integration tests cover
  deterministic seeding, ACL evaluator round-trip, and WebID patching
  idempotency.
- **`nip05-endpoint` feature** (`solid-pod-rs` + `solid-pod-rs-server`,
  default-off, parity row 197). Wires `GET /.well-known/nostr.json?name=<local>`.
  Validates the NIP-05 local-part regex, resolves `_` → `/profile/card`
  and `<name>` → `/<name>/profile/card`, extracts `nostr:pubkey` from
  the JSON-LD data island via the new `webid::extract_nostr_pubkey`
  helper, returns `application/json` with `Access-Control-Allow-Origin: *`.
  5 actix-test integration tests in `solid-pod-rs-server`.
- **`export-jsonld` feature** (`solid-pod-rs`, default-off, parity row
  198). `export::export_pod_jsonld` walks the pod tree, excludes
  `/private/*` by default, opt-in via `ExportOptions::include_private`,
  base64-encodes each resource body (binary-safe), sorts entries
  ascending by `created` (mirrored from `modified` on backends that
  don't track creation separately). Bundle envelope carries
  `@context = "https://solid-pod-rs.dev/ns/export/v1"`. 3 integration
  tests cover default exclusion, opt-in inclusion, and time-chain
  ordering.
- **`webid::extract_nostr_pubkey`** helper (always available) — locates
  the `nostr:pubkey` triple inside a WebID's JSON-LD data island.
  Mirrors `extract_oidc_issuer` semantics; returns `Ok(None)` when
  absent.

### Changed

- **`PARITY-CHECKLIST.md`**: rows 196–198 promoted from `scheduled` to
  `present` (Phase 1 port). Tally restored to ~98% strict parity
  (129/135). Row 128 (NIP-05) updated — builder primitives still ship
  as `net-new`; the pod-resident server route lands via row 197.
- **`solid-pod-rs-idp/Cargo.toml`**: added `bytes` to direct
  dependencies (was transitive through `solid-pod-rs`); the
  `provision-keys` feature flag inherits `solid-pod-rs/did-nostr` plus
  `dep:k256`.

### Cross-repo consumer chain

- **NRF (nostr-bbs forum primitive)**: now upgradable to alpha.11 —
  the `KeyProvisioningOutcome` shape is stable; NRF can opt into the
  `provision-keys` feature for its registration flow.
- **dreamlab-ai-website**: can call `export_pod_jsonld` via the
  `export-jsonld` feature for "download my data" surfaces.

### Upgrade path (alpha.10 → alpha.11)

No breaking changes to default-feature builds. Consumers who pinned
`solid-pod-rs = "0.4.0-alpha.10"` bump the patch component; struct
literals constructing `ProvisionPlan` will gain a new optional
`provision_keys` field gated on the `provision-keys` feature — only
visible when the consumer enables that flag.

## [BIP-340 Schnorr Fix] - 2026-05-12

### Fixed

- **NIP-98 BIP-340 Schnorr pre-hashing mismatch (BREAKING).** The
  Schnorr signature verifier in `auth::nip98::verify_schnorr_signature`
  was calling `vk.verify()` (the k256 `Verifier` trait method, which
  applies an extra SHA-256 tagged hash per the k256 Verifier trait
  semantics) instead of `vk.verify_raw()` (BIP-340 correct, raw 32-byte
  message). This caused signature verification to fail against any
  standard Nostr client that signs per BIP-340 (raw event-id bytes),
  breaking SSO interoperability with the nostr-bbs relay and forum.
  The fix switches to `verify_raw()` for verification and `sign_raw()`
  for test fixture signing. The k256 `signature::Verifier` trait import
  is no longer used.
- Test and bench fixtures updated to use `sk.sign_raw(&id_bytes,
  &[0u8; 32])` instead of `sk.sign()`, matching the BIP-340 raw
  signing convention: `tests/cid_verifier_sprint11.rs`,
  `tests/nip98_extended.rs`, `tests/oidc_integration.rs`,
  `benches/nip98_verify_bench.rs`.

## [Security Audit Sprint] - 2026-05-11

DreamLab ecosystem-wide security audit. 8 fixes applied to solid-pod-rs
covering P0 critical, P1 high, P2 medium, and Round 2 P0 findings.

### Security

- **P0-07**: HTTP signature Date header freshness check enforced at +/-5
  minutes in http_sig.rs, rejecting replayed signatures with stale
  timestamps that previously passed verification indefinitely
- **P0-08**: SSRF guard added to actor key resolver in http_sig.rs and
  new ssrf.rs module, blocking requests to RFC-1918 private addresses,
  link-local, loopback, and metadata endpoints when resolving remote
  ActivityPub actor keys
- **P0-09**: SSRF guard added to ActivityPub delivery outbound POST in
  delivery.rs, applying the same private-address blocklist to prevent
  the server from being used as an HTTP proxy to internal services
- **R2-P0-04**: IPv4-compatible IPv6 SSRF bypass fixed in ssrf.rs;
  addresses like ::ffff:10.0.0.1 and ::ffff:127.0.0.1 now correctly
  resolve to their IPv4 equivalents before the private-range check
- **R2-P0-05**: Same IPv4-in-IPv6 fix applied in the ActivityPub SSRF
  module (activitypub ssrf.rs), plus 6to4 (2002::/16) address bypass
  blocked

### Fixed

- **P1-25**: WAC PATCH operations now require Write permission instead of
  Append in server lib.rs, matching the Solid Protocol specification
  where PATCH replaces resource content
- **P1-26**: Passkey credential counter updated on successful
  authentication in passkey.rs, enabling clone detection per the
  WebAuthn specification
- **P2-09**: Notification buffer bounded to 10,000 entries in
  notifications/mod.rs, preventing unbounded memory growth from
  slow or disconnected subscribers
