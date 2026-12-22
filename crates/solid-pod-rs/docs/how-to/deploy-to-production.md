# How to deploy to production

**Goal:** ship a solid-pod-rs pod behind a TLS-terminating reverse
proxy with monitoring, backup, and sensible defaults.

## Minimum viable deployment

- TLS: terminated at a reverse proxy (nginx, caddy, traefik). Never
  serve plaintext in production; NIP-98 and DPoP both assume an
  authenticated channel.
- Pod process: your binary built around `solid-pod-rs` + an HTTP
  framework (actix-web, axum). Run as a non-root user.
- Storage: the bundled server currently offers filesystem or ephemeral memory
  storage only. The filesystem backend uses capability-confined paths and
  atomic replacement writes (AUD-013 and AUD-014, fixed), and is for a single
  instance. Implement a transactional custom `Storage` backend for
  multi-instance deployments; no S3 backend ships yet.
- Auth: NIP-98 only, or NIP-98 + Solid-OIDC (feature `oidc`).

## systemd unit

```ini
[Unit]
Description=solid-pod-rs pod
After=network.target

[Service]
Type=simple
User=pod
Group=pod
WorkingDirectory=/var/lib/mypod
Environment=RUST_LOG=solid_pod_rs=info,tower_http=info
ExecStart=/usr/local/bin/my-pod
Restart=on-failure
RestartSec=3s
LimitNOFILE=65535
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/mypod
PrivateTmp=true
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
```

## nginx in front

```nginx
server {
  listen 443 ssl http2;
  server_name pod.example.com;

  ssl_certificate     /etc/letsencrypt/live/pod.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/pod.example.com/privkey.pem;

  # Solid WebSocket notifications
  location ~ ^/\.notifications/(websocket|subscription/) {
    proxy_pass http://127.0.0.1:8765;
    proxy_http_version 1.1;
    proxy_set_header Upgrade     $http_upgrade;
    proxy_set_header Connection  "upgrade";
    proxy_set_header Host        $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    proxy_read_timeout 86400s;
  }

  location / {
    proxy_pass http://127.0.0.1:8765;
    proxy_set_header Host        $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
  }
}
```

### Telling `solid-pod-rs-server` about the proxy

If the upstream is the bundled server, start it with:

- `--public-base-url https://pod.example.com` (`JSS_PUBLIC_BASE_URL`), which
  fixes the origin NIP-98 URLs are checked against, whatever `Host` or
  `X-Forwarded-Host` a client sends; and
- `--trust-proxy` (`JSS_TRUST_PROXY`), so clients are counted by the address
  the proxy wrote, the last `X-Forwarded-For` entry. Use it only when every
  request arrives through the proxy.

Without `--trust-proxy` every client shares the proxy's address: one WebRTC
connection budget, and in the NIP-98 replay guard either no per-address limit
(a loopback or private proxy, as above) or one shared limit that answers `429`
early (a proxy on any other address). If the proxy cannot write
`X-Forwarded-For`, name it with `--nip98-proxy-peers`
(`JSS_NIP98_PROXY_PEERS`) instead.

### Host header correctness

NIP-98 URL matching is byte-level (after trailing-slash
normalisation). Make sure `proxy_set_header Host $host` is set so the
`u` tag in the Nostr event resolves to the same URL the pod sees.

## TLS inside the pod

If you must terminate TLS in-process, let your HTTP framework handle
it; solid-pod-rs itself has no TLS knowledge. See actix-web's
`rustls` feature.

## Tracing

```rust
use tracing_subscriber::{fmt, EnvFilter};

fmt()
    .with_env_filter(EnvFilter::from_default_env())
    .with_target(false)
    .json()
    .init();
```

Recommended log levels in production:

- `solid_pod_rs=info`
- Your HTTP framework: `warn` (info if debugging)
- `tower_http=info` for request logging

## Metrics

solid-pod-rs does not ship a metrics feature. Export from your HTTP
framework:

- Request count + latency histogram (per method / per status class).
- `wac_allow` deny count (hook into your WAC evaluator).
- Storage backend GET/PUT/DELETE counts.
- `WebhookChannelManager::active_subscriptions()` and
  `WebSocketChannelManager::active_subscriptions()`.

## Backups

### FS backend

Rsync the root directory. `.meta.json` sidecars **must** go with their
bodies or the pod will 404 on content-type discovery.

```bash
rsync -av --delete /var/lib/mypod/ backup:/backups/mypod-$(date +%F)/
```

### Custom object-store backend

No stock S3 backend exists. If your deployment supplies a custom object-store
implementation, document and test its versioning, replication, key-prefix
isolation, atomicity, and point-in-time restore procedure.

## Rotating the NIP-98 clock tolerance

The verifier accepts an event up to 60 s old and up to 60 s ahead of the
server's clock (`Nip98Window`). The server reads
`SOLID_POD_NIP98_MAX_AGE_SECS` and `SOLID_POD_NIP98_MAX_FUTURE_SECS` to
shorten either side; neither can exceed 60 s, which is what NIP-98 suggests
and what every peer verifier in the estate accepts (the conformance corpus
needs the age side at exactly 60 s). If your clients drift further, sync
their clocks with NTP. The replay guard keeps each event id only until the
event stops verifying, so shortening the window also shortens what it
remembers.

## Hardening checklist

- [ ] Run as non-root with minimal file-system access.
- [ ] `POST`/`PUT`/`PATCH` rate-limited at the proxy.
- [ ] Request bodies capped (64 KB NIP-98, realistic cap on resources).
- [ ] `/.acl` on the pod root **installed** — deny-by-default is
      easy to lock yourself out with.
- [ ] Backups tested with a restore drill.
- [ ] CSP / CORS headers on the proxy (pod itself is framework
      neutral).

## See also

- [how-to/configure-nip98-auth.md](configure-nip98-auth.md)
- [how-to/enable-solid-oidc.md](enable-solid-oidc.md)
- [Object-store backend status](scale-with-s3-backend.md)
- [explanation/security-model.md](../explanation/security-model.md)
