# solid-pod-rs-server

Binary distribution of [`solid-pod-rs`](../solid-pod-rs/) — a drop-in
JSS replacement that runs as a single static-ish Rust binary.

## Install

Once published to crates.io (target: v0.4.0):

```bash
cargo install solid-pod-rs-server
solid-pod-rs-server --config config.json
```

Until then, build from source:

```bash
cargo build --release -p solid-pod-rs-server
./target/release/solid-pod-rs-server --help
```

## Architecture

This crate is a thin binary shell over [`solid-pod-rs`](../solid-pod-rs/).
Per ADR-056 §D3 (F7 library-server split):

- [`solid-pod-rs`](../solid-pod-rs/) — pure library. No `#[tokio::main]`,
  no `actix-web::HttpServer`. Framework-agnostic.
- `solid-pod-rs-server` (this crate) — owns the actix-web HTTP server,
  the tokio runtime, clap CLI, the F6 layered config loader, and signal
  handling. Depends on the library and wires its `PodService`-style
  primitives into concrete HTTP routes.

## Configuration

Configuration is loaded by [`solid_pod_rs::config::ConfigLoader`]
(F6, PRD §F6). Precedence (later overrides earlier):

```text
Defaults  <  File  <  EnvVars  <  CLI flags
```

See [`crates/solid-pod-rs/src/config/sources.rs`](../solid-pod-rs/src/config/sources.rs)
for the full `JSS_*` environment variable table.

When the requested listen port is occupied, the binary retains the first
available listener from that port through the next ten ports and prints the
actual base URL. `--port 0` requests one operating-system-assigned port.

## Development compatibility helpers

`--live-reload` (or `JSS_LIVE_RELOAD=true`) injects the JSS-compatible
WebSocket reload client into served HTML. It is disabled by default and is
intended only for local development.

### Stored HTML is sandboxed by default

A stored document served over LDP (`GET`
and `HEAD`, including a container's `index.html` served to a browser) is sent
with `Content-Security-Policy: default-src 'none'; sandbox`. It still renders,
but it runs no script, loads no sub-resources and has an opaque origin, so
whatever a writer stores cannot act as the pod origin. Only a `Content-Type`
that is exactly one passive type (`text/plain`, `text/turtle`, JSON, JSON-LD,
N-Triples, `application/octet-stream`, PNG, JPEG, GIF, WebP, `audio/*`,
`video/*`) is served without it; HTML, SVG, XML, PDF, multi-valued, missing
and unlisted types are sandboxed.

`--serve-active-content` (or `JSS_SERVE_ACTIVE_CONTENT=true`), off by default,
serves them without that policy, as earlier releases did; use it only when you
host web apps from pod storage and every writer is trusted.
`--active-content-path <prefix>` (repeatable; `JSS_ACTIVE_CONTENT_PATHS` takes a
comma-separated list) does the same for the listed pod path prefixes only, for
example `--active-content-path /alice/public/apps/`; every other path stays
sandboxed. A prefix is checked at start-up (absolute, no `.` or `..` segment,
not under `/remotestorage/`) and matches whole segments. Neither flag can be set
by a pod's content or ACL. Both never apply
under `/remotestorage/`, whose documents are always sandboxed, `nosniff` and a
download. `--live-reload` injects a script, so it also needs this flag to take
effect. Apps deployed by a git push to `/public/apps/` are stored resources and
are sandboxed like any other, so they need the flag to run. Pages the binary generates (the Mashlib wrapper, the forge UI) are not
pod storage and are unchanged.

The write-path authenticator also accepts JSS's two-part development bearer
token when `TOKEN_SECRET` is explicitly set to at least 32 bytes. The token is
base64url payload plus HMAC-SHA256 signature; the payload must contain valid
`iat`, `exp`, and HTTP(S) WebID claims. An absent or short secret disables this
path, and expired or tampered tokens are rejected.

## External Solid conformance harness

Start a server with working Solid-OIDC discovery, then run:

```bash
CTH_BASE_URL=http://127.0.0.1:4000 scripts/test-cth.sh
```

The script checks discovery before starting the official Docker harness and
mounts `scripts/cth/test-subjects.ttl` read-only. Override `CTH_IMAGE` or
`CTH_TARGET` when pinning a harness image or selecting another report target.
The script supplies the integration path; it does not make an external CTH
pass part of the offline Rust test suite.

## Mashlib / SolidOS data browser

Enable the mashlib data browser to render RDF resources in the browser:

```bash
# CDN mode (zero config — loads from unpkg.com)
solid-pod-rs-server --mashlib

# CDN with a specific version
solid-pod-rs-server --mashlib --mashlib-cdn 2.1.0

# ES module mode (LOSOS shell)
solid-pod-rs-server --mashlib-module https://host/path/to/mashlib.js
```

When enabled, browser navigation (`Accept: text/html`) to RDF
resources returns an HTML wrapper that loads mashlib client-side.
The resource's JSON-LD is embedded inline as a data island (up to
256 KiB) for a zero-network-roundtrip render.  XHR / `fetch()`
requests (`Sec-Fetch-Dest: empty`) still receive raw RDF.

| Env var | CLI flag | Default |
|---|---|---|
| `JSS_MASHLIB` | `--mashlib` | off |
| `JSS_MASHLIB_CDN` | `--mashlib-cdn` | `2.0.0` |
| `JSS_MASHLIB_MODULE` | `--mashlib-module` | — |

## RDF content negotiation on GET

`GET` transcodes a stored RDF resource into the syntax the client names in
`Accept`. KG resources persist as N-Triples; agents and the elevation
extractor can read the same graph as Turtle or JSON-LD without a separate
conversion step. Recognised concrete media types:

| `Accept` value | Served as |
|---|---|
| `text/turtle` | Turtle (N-Triples is a syntactic subset, emitted verbatim) |
| `application/n-triples` | N-Triples |
| `application/ld+json` | JSON-LD (expanded form) |

Transcoded responses carry `Content-Type` of the negotiated format plus
`Vary: Accept`. The body is served verbatim when:

- the client names no concrete RDF type (`*/*`, `application/*`, empty);
- the requested format already equals the stored format;
- the stored body does not parse as N-Triples (fails soft, never destroys);
- the target is `application/rdf+xml` (no serialiser — declined, served as-is).

Non-RDF resources are always served verbatim. PATCH likewise seeds its
working graph from the existing N-Triples body, so an N3/SPARQL-Update
mutation is applied on top of pre-existing triples rather than replacing
them; a body that is neither empty nor parseable N-Triples is refused with
`409` rather than silently overwritten.

## Container ACL layout (`--acl-layout`)

Where a container's ACL document lives is a setting, `--acl-layout
sidecar|inner|both` (env `JSS_ACL_LAYOUT`). **The default is `sidecar`**, which
is exactly what earlier releases did: `<container>.acl`, and an inner
`<container>/.acl` is ignored. Nothing changes on upgrade except two hardenings
that apply in every layout (see the CHANGELOG): nothing can be created beneath
an ACL or meta document (`/docs.acl/x`, `/docs/.acl/x`: 400), and a directory
at an ACL key reads as absent instead of locking the subtree out.

| Layout | Container ACL read at | Written and advertised (`Link rel="acl"`) |
|---|---|---|
| `sidecar` (default) | `<container>.acl` | `<container>.acl` |
| `inner` | `<container>/.acl` only | `<container>/.acl` |
| `both` | `<container>.acl`, and `<container>/.acl` only if the sidecar is absent | `<container>.acl` |

`inner` is for a data root laid out like the reference JavaScript server's. It
**drops every sidecar ACL**, so each such container falls back to its parent's
grant and access widens; `both` is the upgrade path for a root that holds either
form. Under `both` an unreadable or malformed sidecar denies (it never falls
back to the inner file) and two present documents never deny merely because both
exist. Pods provisioned by v0.5.0-alpha.10 to .22 hold both copies.

In early releases an inner ACL could be created without `acl:Control`, so review
before opting in: `solid-pod-rs-server --acl-layout-report` (read-only) lists
every container holding an inner ACL, every container holding both forms and
whether they differ, every sidecar-only container (the ones `inner` would
drop), every directory sitting at an ACL key (its subtree now inherits the
parent's ACL), and every symlinked ACL file (not followed by the report; the
server reads a relative link that stays inside the data root and refuses an
absolute or outside one), skipping `.git`. A read failure or a tree deeper than
64 levels is listed as an `error` and the command exits non-zero. **`inner` and
`both` honour inner ACL files that early releases let agents create without
`acl:Control`, so review the report before opting in.**

Writing either form of a container's ACL needs `acl:Control` on the container,
whatever the layout and the method (PUT, PATCH, POST with Slug, COPY, DELETE).

## Notifications (`/.notifications`)

`GET /.notifications` upgrades to a WebSocket speaking the `solid-0.1` protocol
(`protocol solid-0.1`; the client sends `sub <url>` / `unsub <url>`, the server
answers `ack <url>`, `err <url> forbidden` or `pub <url>`). A subscription is
accepted only for a URL on this server's own origin that the caller may read,
and each `pub` is re-checked against WAC `acl:Read` on the changed resource;
a change the subscriber cannot read is never announced. The route, the
`Updates-Via` response header and the `/.well-known/solid` gateway are on
together and off together with `--no-notifications` (`JSS_NO_NOTIFICATIONS`).

Limits: 1024 sockets in total and 16 per remote (TCP peer) address (behind a
reverse proxy every client shares the proxy's address; raise the per-peer cap
with `NotifyHub::with_limits`), a ping every 30 s and a close after 90 s
without any inbound frame so dead sockets free their slot, 100 subscriptions
per socket, 2 KiB per URL and 4 KiB per inbound frame.

**Origin policy.** With `allowed_origins` set, a handshake whose `Origin`
header is not on the list is refused. With it **empty (the default) any origin
may connect.** That is safe only while the sole credential this route honours
is the NIP-98 `Authorization` header: a browser cannot attach one to a
`WebSocket` and a foreign page cannot obtain one, so a cross-site page connects
as an anonymous caller and sees only what the public may read. If a cookie or
other ambient credential is ever added, set `allowed_origins` first.

## WebRTC signalling (`--webrtc`)

Off by default. `GET /webrtc` (`--webrtc-path`) upgrades to a WebSocket for an
authenticated peer (NIP-98 `Authorization` header; native clients only).
Send `{"type":"offer|answer|candidate|hangup","to":"did:nostr:...","sdp":...}`;
the target receives it with `from` set to your authenticated identity. Bounded:
128 sockets (8 per client address, set with `--webrtc-max-per-ip` /
`JSS_WEBRTC_MAX_PER_IP`; the address is the socket peer, or with `--trust-proxy`
the one the reverse proxy forwarded, so behind nginx or Caddy set `--trust-proxy`
or every client shares one budget. With it set the counted address is the last
`X-Forwarded-For` entry, the one the proxy itself wrote, so a proxy that appends
(nginx `$proxy_add_x_forwarded_for`) or overwrites (`$remote_addr`) both work; a
proxy that sets only `Forwarded` (whose last `for=` is then read) must drop any
`X-Forwarded-For` the client sent), 64 KiB frames,
120 s idle, a 1 h session limit however active, 60 frames of any kind per 10 s, and
at most 8 queued messages per sender in one recipient's queue. The relay never says
whether a peer is online: a message to an absent or busy peer gets no reply. No
storage access.

## remoteStorage (`--remotestorage`)

Off by default. Serves `/storage/<user>/` (default user `me`) over the pod
subtree `/remotestorage/`. There is no OAuth page: the pod owner mints a scoped
bearer token with a NIP-98-signed `POST /remotestorage/tokens` body such as
`{"scope": "contacts:rw notes:r", "ttl_secs": 86400}` (the token is returned
once; `DELETE /remotestorage/tokens` revokes all). A token reaches only the
modules in its scopes, plus `/public/<module>/` for the same modules; documents
under `/public/` are readable by anyone, folder listings need a token. See the
module documentation of `remotestorage.rs` for the full authority statement.

- **Owner-only ACL at mount time.** Documents sit in the pod under
  `/remotestorage/`, where over LDP they would inherit the root ACL: a root that
  lets the public or any signed-in agent read would expose them. At start-up the
  server therefore writes an ACL for `/remotestorage/` granting Read, Write and
  Control to the agents the root ACL gives Control on `/` (and nobody else), in
  the form `--acl-layout` reads (`/remotestorage.acl`, or `/remotestorage/.acl`
  under `inner`). An ACL that already exists is never overwritten or merged (a
  warning is logged if it grants Read to the public or to authenticated agents). If
  the root ACL names no `acl:agent` with Control, an ACL with no authorisations is
  written instead: the container is denied over LDP, and tokens keep working. Under
  that ACL nobody can edit `/remotestorage.acl` over LDP, so the operator changes
  it on disk.
- **Served inert.** Every `/storage/` response carries
  `X-Content-Type-Options: nosniff` and
  `Content-Security-Policy: default-src 'none'; sandbox`, and HTML, XHTML, SVG,
  XML and JavaScript documents are sent `Content-Disposition: attachment`.
  Applications reading with `fetch` are unaffected; a stored PDF or media file
  cannot be viewed directly in a browser tab. LDP `GET`/`HEAD` under
  `/remotestorage/` carries the same headers, whatever the ACL says and whether or
  not the feature is on. Other LDP responses carry `nosniff`, and stored active
  documents (HTML, XHTML, SVG, XML, JavaScript) also carry the sandbox CSP unless
  `--serve-active-content` is set (see below), but are not forced to download. The names `remotestorage`, `storage` and
  the other paths this server serves cannot be registered as pod or account names.
- Deleting a document returns its bytes to the quota. Tokens can only be
  revoked all at once, and the `remotestorage` quota bucket is separate from
  the pod's own.

## ActivityPub federation (`--ap-federation`)

Off by default, behind the `activitypub` cargo feature. `--activitypub` alone
serves only the actor document at `/profile/card.jsonld`. `--ap-federation`
(`JSS_AP_FEDERATION`) also mounts `POST /inbox` and
`POST /profile/card.jsonld/inbox`, `GET`/`POST /profile/card.jsonld/outbox`, and
`GET /profile/card.jsonld/followers` and `/following`, adds the actor's `self`
link to WebFinger, and starts a delivery worker. It requires `--activitypub` and
`--public-base-url`: every id is minted from that origin.

- **Inbox**: a request is stored only when it is HTTP-signed (host, date, digest,
  request target), its digest matches the body, its `Date` is fresh, it is
  addressed to this host, its `actor` is the signer, and its `id` is on the
  actor's origin. Bodies are capped at 256 KiB and must arrive within 5 s (`408`
  otherwise; a client still sending holds no slot); 16 verifications run at once.
  A follower's `inbox` and `sharedInbox` must be on its actor's origin or the
  Follow is refused, and each remote host may hold at most 50 followers
  (`--ap-max-followers-per-host`, `JSS_AP_MAX_FOLLOWERS_PER_HOST`). A repeated
  Follow from an existing follower changes nothing and gets no second `Accept`.
  Stored rows are bounded: 200 inbox rows per sender, 10 000 in all (the sender
  holding the most is trimmed first), 5 000 `Accept`s, 20 000 queued deliveries.
  Remote keys are cached for 5 minutes (failures 30 s) and re-fetched once, at
  most once a minute, when a signature fails.
- **Outbox**: only the pod owner (a NIP-98 token bound to the body, signer holds
  `acl:Control` on `/`). `Note`, `Create`, `Follow`, `Update`, `Delete`,
  `Announce` and `Like` are accepted; a `Follow` target's inbox is read from the
  target's actor document, not from the request.
- **Outbound**: actor documents (256 KiB, 10 s) and deliveries (10 s connect,
  30 s total, no redirects, queue with backoff) go through a resolve-and-pin
  check that refuses any non-public address, and are `https` only. They never
  use an environment proxy (a proxy would bypass the pin). Deliveries run
  concurrently (8 at once, 2 per host) with a per-host circuit breaker, so a
  stalled host delays only its own queue.
- State is in `<data root>/.ap/` (`keys.json`, `ap.db`, all mode 0600); none is
  served.

## Nostr relay (`--nostr`)

Off by default. `--nostr` mounts the embedded relay (NIP-01/11/16) at
`--nostr-path` (default `/relay`, `JSS_NOSTR_PATH`), keeping at most
`--nostr-max-events` events in memory. `GET <path>` with `Accept:
application/nostr+json` returns the NIP-11 document; a WebSocket upgrade on the
same URL speaks NIP-01; a plain GET is `404`. Only `<path>` and `<path>/info`
belong to the relay (whole path segments, outside WAC); `/relayx` or
`/relay/other` remain ordinary pod paths under WAC, and a pod resource stored at
the relay path is shadowed. The relay is open: anyone may publish and subscribe.

## Agent write path (NIP-98)

Write verbs (`PUT` / `POST` / `PATCH` / `DELETE` / `COPY`) authenticate the
caller via NIP-98: `extract_pubkey` reconstructs the signed request URL from
actix `connection_info`, honouring `X-Forwarded-Proto` so a `did:nostr` agent
signing `https://` behind TLS or a reverse proxy is not rejected with a
spurious `401` URL mismatch. The authenticated pubkey resolves to a
`did:nostr:{pubkey}` WebID that WAC evaluates against the effective ACL.

NIP-98 signs the method, URL and body, but no header. A signed `COPY` therefore
names its source in the URL, percent-encoded as a query value, and the signed `u`
tag includes it:

```http
COPY /public/flyer.txt?source=%2Fnotes%2Fflyer.txt HTTP/1.1
Authorization: Nostr <event signed for that URL>
```

The `Source` header may be sent too, if it names the same resource. A signed
`COPY` with only the header answers `400`. An unsigned `COPY` may use either.

On an unauthenticated write the `WWW-Authenticate` challenge advertises
`Nostr realm="Solid"` (plus `Bearer realm="Solid"` in `dev-bearer` builds), so
an agent discovers only the schemes the write path actually accepts. OIDC/DPoP
access tokens are not dispatched by resource admission and are not advertised
(SP-OIDC-02, ADR-2003). WAC denial of an
authenticated caller returns `403`; a missing credential returns `401`.

Verification is hardened three ways (closeout 0.5.0-alpha.4):

- **Single-use replay guard** — every accepted NIP-98 token id is recorded in
  one shared process-local `Nip98ReplayGuard` (the pod routes, the forge and
  the git bridge use the same one) until its event can no longer be admitted;
  a re-presented token is treated as unauthenticated, so the WAC gate denies
  with `401`. A live id is never evicted, so no flood makes an admitted
  request replayable. The accounting is partitioned per signing key (1,024
  live ids), client address (2,048) and client network (8,192), with 65,536
  in all: a verified request whose partition is full, or that arrives while
  the guard holds its global bound, is answered `429` with `Retry-After`
  (scope `key`, `address`, `network` or `global`). For one minute after start,
  an event dated more than a second before the start is `429` with scope
  `restart` (sign a new event; logged at most once a minute with a count), so
  a restart grants no extra use of a captured one dated before it; one dated
  after, or within about a second before, the restart can be used once more.

  Who can refuse everyone's logins, against the store this replaced (10,000
  ids for 122 s: 82 future-dated events a second from one source, everywhere):

  | Deployment | Now, defaults | With the new settings |
  |---|---|---|
  | Directly exposed, or behind a proxy with `--trust-proxy` and real `X-Forwarded-For` | 542/s, needing ≥ 32 addresses in ≥ 8 networks; neighbours on one address or /24 lock each other out at 17/s or 68/s | same |
  | Loopback or private proxy, no `--trust-proxy` | 542/s from one source | `--nip98-proxy-peers` naming it: same; `--nip98-local-clients` alone: 17/s (worse) |
  | **Proxy on a public or 100.64.0.0/10 address, not trusted or named** | **17/s from one source: worse than before** | `--nip98-proxy-peers`: 542/s; `--trust-proxy`: as directly exposed |
  | **Trusted proxy writing `unknown` or obfuscated forwarded entries** | **17/s from one source: worse than before** | fix the proxy |
  | Clients on a private network, no proxy | 542/s from one internal host | `--nip98-local-clients`: as directly exposed |

  Behind a reverse proxy set `--trust-proxy` and have the proxy write
  `X-Forwarded-For`; if it cannot, name it with `--nip98-proxy-peers`
  (`JSS_NIP98_PROXY_PEERS`, addresses or prefixes of at least /16 for IPv4
  and /32 for IPv6; a wider prefix such as `0.0.0.0/0` stops the server at
  start-up, and the named peers are listed in one start-up warning). Set
  `--nip98-local-clients` (`JSS_NIP98_LOCAL_CLIENTS`) only when clients reach
  the pod from private addresses themselves. The server warns at start-up
  when the configuration suggests a proxy and neither `--trust-proxy` nor
  `--nip98-proxy-peers` is set. Tunable via
  `SOLID_POD_NIP98_REPLAY_MAX_ENTRIES` (never raised; above 1,048,576 the
  server refuses to start; the per-network cap is lowered to an eighth of it
  and the per-address cap to at most the per-network cap),
  `SOLID_POD_NIP98_REPLAY_MAX_PER_KEY`, `…_MAX_PER_ADDRESS`,
  `…_MAX_PER_NETWORK`, `…_MAX_UNADDRESSED` (10,000, library callers with no
  address), `…_SESSION_MAX_USES`, `…_REFUSE_BEFORE_START` (`true`) and the
  window (`SOLID_POD_NIP98_MAX_AGE_SECS`, `SOLID_POD_NIP98_MAX_FUTURE_SECS`,
  at most 60 each); `SOLID_POD_NIP98_REPLAY_MAX_SIZE` and `…_TTL_SECS` are
  retired and ignored with a warning. Memory at the default bound: about 53
  to 75 MiB under a flood. Per-process: every replica allows one use of a
  captured event within its window.

  Server clock: if the clock ran ahead by D seconds while NIP-98 requests
  succeeded and is then corrected, honest NIP-98 requests can be refused
  (unauthenticated) for up to about 120 seconds, whatever D is, and again,
  for no longer than the clock ran ahead, when the corrected clock reaches
  those times; **a restart clears it at once**. The guard logs these
  refusals at most once a minute with a count (`window_refusals` in its
  stats). See `solid_pod_rs::auth::replay_guard`
  and the CHANGELOG upgrade note for the residual risks.
- **Fail-open compile guard** — the binary references a `const fn` that exists
  only when BIP-340 Schnorr verification is compiled in, so a build that ever
  dropped signature verification fails to compile rather than silently
  accepting any forged pubkey.
- **`acl:origin` gate** — the request `Origin` header is threaded into the WAC
  evaluator, so ACLs declaring `acl:origin` triples gate cross-origin access.
  Plain ACLs are unaffected; `acl:Control` bypasses the origin gate so an owner
  can always repair a mis-configured ACL. `acl:origin` is the only WAC 2.0
  condition satisfiable end-to-end today — `client_id` / `issuer` conditions
  still evaluate deny (no authenticated OIDC client_id / issuer is surfaced
  yet).

The optional `export-jsonld` build adds `GET /api/exports/all`, an
`acl:Control`-gated JSON-LD time-chain export of the whole pod (native-only).

## Admin API and Native Pod Mesh (alpha.15+)

### Provision endpoint

`POST /_admin/provision/{pubkey}` creates a new pod for a Nostr pubkey in one
atomic step: pod directory, owner-only `.acl`, and a `git init` that sets
`receive.denyCurrentBranch=updateInstead`. The pod owner can clone it over HTTP;
pushing is not served (every push is refused with `403 push_not_served`).

```bash
curl -X POST https://pods.example.com/_admin/provision/<hex-pubkey> \
     -H "X-Pod-Admin-Key: $SOLID_ADMIN_KEY"
# → { "podUrl": "https://pods.example.com/<hex-pubkey>/", "ok": true }
```

This operator endpoint provisions a pod for a Nostr public key. The PSK (`SOLID_ADMIN_KEY` / `--admin-key`) must be set for the
endpoint to be active; it returns `403` unconditionally when unset.

Generate a key with:

```bash
openssl rand -hex 32
```

### CORS allowlist for the forum git client

The forum's Source Control panel (`components/git_panel.rs`) drives
`/_git/{pubkey}/` over HTTP from a cross-origin browser context.
`SOLID_ALLOWED_ORIGINS` / `--allowed-origins` is a comma-separated list of
origins that will receive `Access-Control-Allow-Origin` headers.

```bash
# Production — lock to known origins
SOLID_ALLOWED_ORIGINS=https://dreamlab-ai.com,https://pods.dreamlab-ai.com

# Development default — empty = wildcard (*)
```

OPTIONS preflights for `/_git/{pubkey}/**` are handled automatically
(feature `git` required, which is off by default).

### Deployment

> **Upgrading to 0.5.0-alpha.29: stored active content is sandboxed.** Every
> stored resource whose type is not exactly one of `text/plain`, `text/turtle`,
> `application/ld+json`, `application/json`, `application/n-triples`,
> `application/octet-stream`, `image/png`, `image/jpeg`, `image/gif`,
> `image/webp`, `audio/*` or `video/*` is now served with
> `Content-Security-Policy: default-src 'none'; sandbox`. In a browser:
> `text/html` and `application/xhtml+xml` (pages, a container's `index.html`)
> render without script, styles, images, fonts or form submission and with an
> opaque origin, so web apps and static sites hosted from pod storage (including
> `/public/apps/`) stop working; `text/javascript` and `application/javascript`
> run as a web or service worker lose `fetch`, `importScripts` and every other
> network access; SVG and XML opened directly run no script; a PDF opened directly
> is sandboxed and some browsers will not show it inline. Turtle, JSON-LD and
> JSON are unchanged, so data clients (Mashlib, SolidOS) loaded from elsewhere
> work as before. To opt out, use `--serve-active-content` for the whole server
> or `--active-content-path <prefix>` for chosen paths (see
> [Stored HTML is sandboxed by default](#stored-html-is-sandboxed-by-default));
> only where every writer under the path is trusted. `/remotestorage/` is never
> opted out.

[Stratum](https://github.com/DreamLab-AI/stratum) runs this server as each
node's pod store; its `deploy/` directory is a worked container deployment.

## MCP server (Model Context Protocol)

`POST /mcp` exposes the pod as a Model Context Protocol 2025-03-26 tool
surface over the Streamable HTTP transport. Requests are JSON-RPC 2.0;
responses are single-shot JSON, with an SSE upgrade for the streaming
`subscribe` tool. The endpoint is **off by default**:

```bash
solid-pod-rs-server --mcp          # enable
solid-pod-rs-server --no-mcp       # force off (overrides JSS_MCP)
JSS_MCP=1 solid-pod-rs-server      # enable via env
```

Identity reuses the pod's NIP-98 verifier, so every tool call receives
the same WAC treatment as the equivalent REST request; an unauthenticated
`/mcp` call runs as the anonymous principal. Sixteen tools are exposed:

| Group | Tools |
|---|---|
| Resources | `list_resources`, `read_resource`, `write_resource`, `create_resource`, `delete_resource`, `head_resource` |
| Access control | `read_acl`, `write_acl` |
| Skills & docs | `list_skills`, `get_skill`, `get_pod_skill`, `list_docs`, `read_docs` |
| Pod & federation | `pod_info`, `subscribe`, `call_remote_pod` |

`call_remote_pod` is gated to `/private/federation/` for `did:nostr`
identities with a depth-3 recursion cap, so an agent cannot fan out an
unbounded pod-to-pod call graph. Built-in docs and skills are embedded at
compile time via `include_dir`.

| Env var | CLI flag | Default |
|---|---|---|
| `JSS_MCP` | `--mcp` / `--no-mcp` | off |

## `install` subcommand — push a Solid app into a pod

`solid-pod-rs-server install <app-spec>...` clones one or more Solid apps
and pushes them into a pod over the git smart protocol (the same
`/_git/{pubkey}/` path the forum git client uses). The app-spec grammar
mirrors JSS `src/cli/install.js`:

> The pod git lane of **this** server refuses every push (`403
> push_not_served`), for every caller, so `install` cannot target a
> solid-pod-rs pod. It targets a pod served by JSS or by a deployment that adds
> its own pod-push route (which must require the pod owner).

```text
<name>                 → https://github.com/solid-apps/<name>
<org>/<repo>           → https://github.com/<org>/<repo>
<full-git-url>         → used verbatim (https / git@ / ssh://)
<spec>#<ref>           → clone a specific branch/tag/commit
<spec>=<dest>          → rename the destination directory
```

```bash
# Install the bundled mashlib browser into the default pod
NOSTR_PRIVKEY=<hex> solid-pod-rs-server install mashlib

# Pin a ref, rename the destination, target an explicit pod
solid-pod-rs-server install \
    solid/contacts#v2=address-book \
    --pod https://pods.example.com/<hex-pubkey>/ \
    --nostr-privkey <hex>

# Preview without pushing
solid-pod-rs-server install mashlib --dry-run
```

Each app is pushed to **both** `HEAD:main` and `HEAD:gh-pages` so apps
that publish from either branch land correctly. Authentication uses a
single NIP-98 token minted over the destination repo URL with a `*`
method wildcard, injected via git `http.extraHeader` so it covers the
multi-request smart protocol with one static header. A `--token` bearer
fallback is accepted when NIP-98 signing is unavailable.

The scratch clone is created under the platform temp directory
(`std::env::temp_dir()`, which honours `$TMPDIR`) and removed on both
success and failure, so `install` works on Linux/macOS/Windows and
sandboxed environments such as Termux without a hardcoded `/tmp` — the
Rust equivalent of JSS #518.

| Flag | Env var | Default |
|---|---|---|
| `--pod` | `JSS_POD` | `http://localhost:4443` |
| `--nostr-privkey` | `NOSTR_PRIVKEY` | — |
| `--token` | `JSS_BEARER_TOKEN` | — |
| `--branches` | — | `main,gh-pages` |
| `--dry-run` | — | off |

NIP-98 minting requires the `install` cargo feature (which pulls in
`solid-pod-rs/nip98-schnorr`):

```bash
cargo build --release -p solid-pod-rs-server --features install
```

Without that feature the subcommand still compiles, but only the
`--token` bearer path can authenticate; the NIP-98 path returns a clear
runtime error telling the operator to rebuild with `--features install`.

## Feature flags

This binary enables the following `solid-pod-rs` features by default:

| Feature | Purpose |
|---|---|
| `fs-backend` | Filesystem storage (JSS default) |
| `memory-backend` | In-memory storage (test / dev) |
| `config-loader` | F6 layered config loader |
| `legacy-notifications` | F3 `solid-0.1` WS notifications adapter |

Other feature flags (`oidc`, `dpop-replay-cache`, and `nip98-schnorr`) can be
opted into by the operator via a custom build. No stock object-store backend
ships; unknown storage types are rejected during configuration loading.

## Licence

**AGPL-3.0-only**. See [`LICENSE`](./LICENSE). Operating this binary as a
network service triggers AGPL §13 source-disclosure obligations.

## Sibling crates (all functional)

- [`solid-pod-rs-activitypub`](../solid-pod-rs-activitypub/) — ActivityPub federation (4,453 LOC)
- [`solid-pod-rs-git`](../solid-pod-rs-git/) — Git HTTP backend (1,685 LOC)
- [`solid-pod-rs-idp`](../solid-pod-rs-idp/) — Solid-OIDC identity provider (6,160 LOC)
- [`solid-pod-rs-nostr`](../solid-pod-rs-nostr/) — did:nostr + embedded Nostr relay (2,177 LOC)
- [`solid-pod-rs-didkey`](../solid-pod-rs-didkey/) — did:key (Ed25519/P-256/secp256k1) + JWT (1,167 LOC)

## Jev option (experimental, off by default)

An opt-in layer of typed decisions (TypeSafe System One: Choice / Score / Noul) beside two existing MCP surfaces. Compiled only with the `jev` cargo feature and active only with `SOLID_POD_JEV=1`. With either missing, no request is built, nothing leaves the process, and every response is byte-identical to the pre-change response. **No measured uplift:** these are proposed research candidates (SP-03-S1-01, SP-08-S1-01); wiring and fallback tests do not show benefit, and the confidence thresholds are unfitted.

| | |
|---|---|
| **What leaves** | Metadata only: the user's free-text query/request, and for each candidate its name, path and container flag, as opaque ids `c0..cN`. Never resource bodies, ACLs, tokens or identities. Candidates are WAC-filtered **before** the call. |
| **Destination** | An endpoint you declare (below). The consumer is **local-only** by default: the cloud is never used. `SOLID_POD_JEV_ALLOW_CLOUD=1` lifts that (cloud-backed proxy, and `api.typesafe.ai` with `TYPESAFE_API_KEY`). |
| **Flag** | `SOLID_POD_JEV=1` at run time, plus `--features jev` at build time. |
| **Default** | Off at both levels. |

**Endpoint resolution** (first match wins; otherwise Jev is unavailable and behaviour is unchanged): (1) `SOLID_POD_JEV_ENDPOINT` with `SOLID_POD_JEV_LOCAL=1`, optional `SOLID_POD_JEV_MODEL` (default `jev-latest`) and `SOLID_POD_JEV_KEY_ENV` (the *name* of the variable holding a bearer token); (2) the agentbox loopback proxy: `AGENTBOX_SYSTEM_ONE_PROXY=1`, `AGENTBOX_SYSTEM_ONE_ENDPOINT`, `AGENTBOX_SYSTEM_ONE_MODEL` and either `AGENTBOX_SYSTEM_ONE_BACKEND_LOCAL=1` or `SOLID_POD_JEV_ALLOW_CLOUD=1` (no Authorization header is sent); (3) with `SOLID_POD_JEV_ALLOW_CLOUD=1` only, `https://api.typesafe.ai/v1/systemone` using `TYPESAFE_API_KEY` as the bearer token. Without `SOLID_POD_JEV_ALLOW_CLOUD=1` steps (2, cloud-backed) and (3) are refused.

**SP-08-S1-01, `list_resources` rerank.** Pass an optional `query` argument. The already-readable children are scored for relevance (one Score per candidate, one Noul "nothing suitable"); readable entries are reordered among their own slots and unreadable entries keep their positions. The response gains a `jev` key. If the Noul says nothing suits the query the order is left alone. `SOLID_POD_JEV_RANK_MIN_CONFIDENCE` (default 0.25) is the mean-confidence floor. **SP-08-S1-01, forge repositories and issues** (needs `--features "jev forge"`). `GET /forge/api/repos`, `/forge/api/repos/<owner>` and `/forge/api/repos/<owner>/<repo>/issues` accept an extra `jev_query=<text>` parameter (the forge ignores unknown parameters). The forge answers first, applying its own authorisation (`private_repos`, namespace ownership); only that returned set is ever sent to Jev, so an item the caller cannot see never leaves the process. Repositories are judged by `owner/name` plus a description of at most 300 characters; issues by title only (issue bodies and comments are never sent). On acceptance the JSON array is reordered and a top-level `jev` key is added; every fallback serves the forge's bytes unchanged. Only the first 20 items are reranked (as a checked permutation); any remainder keeps the forge's order after them and is never sent.

**SP-03-S1-01, `propose_operation` tool.** Listed and callable only when the option is on (otherwise `tools/list` and `tools/call` behave exactly as before, including `unknown tool: propose_operation`). Arguments `request`, `container`. Jev chooses among the operations WAC allows the caller on that container (`read`, `create`, `append`, `patch_preview`, `copy`, plus `clarify`) and a grounded target. It **never executes anything**: the reply is `{proposal, executed:false, requiresConfirmation:true}` and the caller must still make the real, WAC-checked call. Because it changes an outcome, the default accepts nothing; set `SOLID_POD_JEV_OP_MIN_CONFIDENCE` (0 to 1, exclusive of 0) to accept. When Jev is unavailable the "pre-change" answer for this new tool is the deterministic baseline `{"operation":"clarify","target":null,"source":"baseline"}`.

**Fallback triggers** (all return the pre-change result, log one line `target: "jev"` with the reason and question-set version, never request content): `flag-off`, `no-endpoint`, `timeout` (hard 4 s deadline, no retries), `http-<code>` (including 429/529), `malformed` (bad body, missing/ill-typed answers, a key outside the offered set, a selection WAC does not permit), `low-confidence`, `over-cap` (more than 20 candidates).

Question sets: `sp08-rank-v1`, `sp03-op-v1`. Tests: `cargo test -p solid-pod-rs-server --features jev`.
