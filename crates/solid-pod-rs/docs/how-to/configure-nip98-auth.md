# How to configure NIP-98 authentication

**Goal:** verify a NIP-98 `Authorization: Nostr <base64>` header on
every request to your pod.

## When to use this

You want lightweight request-bound authentication with no OIDC
infrastructure. NIP-98 binds a signed Nostr event to a single HTTP
request; replay windows are ≤ 60 s.

See [explanation/security-model.md](../explanation/security-model.md)
for the threat model.

## Step 1 — Extract the token

Pull the header and pass its value verbatim to `verify` (async) or
`verify_at` (deterministic, for tests).

```rust
use actix_web::HttpRequest;
use solid_pod_rs::auth::nip98;

/// The origin clients use, from your configuration. Do not take it from
/// request headers: behind a TLS proxy the scheme would be wrong, and a
/// client controls `Host`.
const PUBLIC_ORIGIN: &str = "https://pod.example.com";

async fn extract_pubkey(req: &HttpRequest, body: Option<&[u8]>) -> Option<String> {
    let header = req.headers().get("authorization")?.to_str().ok()?;
    // `uri()` includes the query string, which the client also signs.
    let url = format!("{PUBLIC_ORIGIN}{}", req.uri());
    nip98::verify(header, &url, req.method().as_str(), body)
        .await
        .ok()
}
```

Pass `None` only for a request without a body (see Step 2).

`verify` does not remember event ids, so on its own it accepts the same token
again until the token's 60 s window ends. To refuse a second use, enable the
`nip98-replay` feature, keep one `auth::replay_guard::Nip98ReplayGuard` for the
process, verify with `nip98::verify_at` and pass the result to the guard's
`admit`, as the bundled server does. Answer `ReplayError::RateLimited` with
`429`, not `401`.

Rules the verifier enforces (all in
[`auth::nip98::verify_at`](../reference/api.md#authnip98)):

- Header begins with `Nostr ` (note the trailing space).
- Base64 token decodes to JSON ≤ 64 KB.
- Event `kind == 27235`.
- `pubkey`, `id` and `sig` are lower-case hex (64, 64 and 128 characters).
- `created_at` within 60 s of now.
- `u` tag matches the canonical URL (trailing slashes ignored).
- `method` tag matches the HTTP method (case-insensitive).
- If a body is passed, the `payload` tag must be SHA-256(body).
- When the `nip98-schnorr` feature is enabled, the event's BIP-340
  Schnorr signature is verified using `VerifyingKey::verify_raw()` —
  this operates on the raw 32-byte event-id hash with no additional
  pre-hashing, matching the BIP-340 specification. This is required
  for interoperability with standard Nostr clients and the nostr-bbs
  relay/forum ecosystem.

## Step 2 — Bind the body hash

For `PUT`, `POST`, `PATCH` — anything with a body — pass the body to
`verify`. Otherwise a token minted for an innocuous payload can be
replayed against a malicious one.

```rust
let pubkey = nip98::verify(header, &url, method, Some(&body_bytes)).await?;
```

The verifier rejects requests where:

- A `payload` tag is present but doesn't match `sha256(body)`.
- A body is supplied (even an empty one) but the token has no `payload` tag.

## Step 3 — Map pubkey to WebID

NIP-98 produces a Nostr pubkey, not a WebID. Map it consistently:

```rust
let agent_uri = format!("did:nostr:{pubkey}");
```

Pass `agent_uri` to `wac::evaluate_access` and other WAC APIs. This
convention matches the stock example server.

## Step 4 — Handle errors

```rust
match nip98::verify(header, &url, method, body.as_deref()).await {
    Ok(pk)  => { /* authenticated */ }
    Err(PodError::Nip98(msg)) => return HttpResponse::Unauthorized()
        .insert_header(("www-authenticate", "Nostr"))
        .body(msg),
    Err(_)  => return HttpResponse::InternalServerError().finish(),
}
```

Always return `401` with `WWW-Authenticate: Nostr` — the standard
challenge header. Never echo the token back to the client.

## Step 5 — Advanced: dev-mode bypass

solid-pod-rs intentionally does **not** ship a dev-mode bypass; see
[PARITY-CHECKLIST.md](../../PARITY-CHECKLIST.md#authentication). If
your testbed needs one, put it in a wrapper middleware that skips
`verify` on a dev host, not in the library.

## See also

- [reference/api.md §auth::nip98](../reference/api.md#authnip98)
- [explanation/security-model.md](../explanation/security-model.md)
- Tutorial: [Adding access control](../tutorials/03-adding-access-control.md)
