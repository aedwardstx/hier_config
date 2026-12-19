# Security & Deployment Guide (`hier-config-server` / `hier-config-ui`)

`hier-config-server` and `hier-config-ui` expose a single Axum HTTP listener
covering the interactive Studio UI (`/`), REST / OpenAPI 3.1 / SSE / SARIF API
(`/api/v1/*`), and optional MCP Streamable HTTP endpoint (`/mcp`, opt-in via
`--enable-mcp`).

## Security Baselines

1. **Loopback by default:** The server binds to `127.0.0.1:8080` (`--auth none`)
   and refuses to bind to non-loopback addresses (`0.0.0.0`, `::`, etc.) unless
   `--auth proxy-headers`, `--auth bearer-token`, or `--allow-insecure-bind` is
   explicitly configured.
2. **Unified 3-tier `Principal`:** Every HTTP, UI, and MCP request resolves to
   a `Principal` with `Capability::{ReadOnly, Mutate, Admin}`. Passing
   `--read-only` caps all principals to `ReadOnly`, blocks mutating REST/UI
   endpoints with `403 Forbidden`, hides What-If Sandbox controls in the UI,
   and omits write tools from MCP `tools/list`.
3. **`SecretValue` redaction guarantee:** Modeled credentials (`SecretValue`)
   always serialize as `"<REDACTED>"`, and raw CLI / residual lines are scrubbed
   via `redact_secret_line()` before leaving the process.
4. **Canonicalized path sandboxing:** Dataset loaders (`--examples-dir`,
   `--scenarios-dir`, `config_file`) canonicalize and verify every path remains
   strictly under its configured root, rejecting `..` traversal and symlink
   escapes with `403 Forbidden`.
5. **CORS & body limits:** CORS is disabled by default (`--cors-allow-origin`
   to enable), and request bodies are bounded (4 MiB default).
6. **Structured audit logging:** Every request emits a structured `tracing`
   event (`target: "hier_config_server::audit"`) recording `subject`,
   `capability`, `surface`, `action`, `snapshot`, `duration_ms`, and `status`.

---

## Reverse-Proxy Deployment Snippets

### 1. `oauth2-proxy` + `hier-config-ui`

Run `hier-config-ui` bound to loopback with `--trust-proxy-headers`:

```bash
hier-config-ui \
  --bind 127.0.0.1:8080 \
  --trust-proxy-headers \
  --examples-dir ./examples \
  --scenarios-dir ./testdata/scenarios/native \
  --enable-mcp
```

Configure `oauth2-proxy` to forward `X-Forwarded-User` and `X-Forwarded-Groups`:

```ini
http_address = "0.0.0.0:4180"
upstreams = ["http://127.0.0.1:8080"]
set_xauthrequest = true
pass_user_headers = true
```

### 2. Caddy (TLS + Identity Headers)

```caddyfile
netverify.example.com {
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-User {http.auth.user.id}
        header_up X-Forwarded-Groups {http.auth.user.groups}
    }
}
```

### 3. Nginx (TLS + `auth_request` / mTLS)

```nginx
server {
    listen 443 ssl http2;
    server_name netverify.example.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-User $remote_user;
        proxy_set_header X-Forwarded-Groups $http_x_auth_request_groups;
        proxy_buffering off; # required for SSE (/api/v1/snapshots/{id}/events)
    }
}
```

### 4. Custom Enterprise Auth Wrapper (Zero-Fork)

Downstream teams with corporate OIDC, mTLS, or OPA/Cedar can import
`hier_config_server::build_router` (or `hier_config_ui::build_app_router`) and
wrap the returned `axum::Router` in their own `tower::Layer` in a ~50-line
binary without forking `hier_config`.
