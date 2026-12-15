# Proxies

The gate fits in front of an application in two ways besides Go middleware ([deployment modes](../how-it-works/deployment-modes.md)):
as an **external authorizer** for proxies whose auth hook shows it the request body, and as an **in-path proxy**
behind anything else.

| Proxy | Mode | How | Status |
| --- | --- | --- | --- |
| **Envoy** | authorizer | `ext_authz` HTTP service with `with_request_body` | integration tests against real Envoy 1.32.13 |
| **Traefik 3.3 or later** | authorizer | ForwardAuth with `forwardBody` | integration tests against real Traefik 3.3.7, 3.4.5, 3.5.6, 3.6.13, 3.7.22, 3.8.0 and 3.8.2 |
| **nginx** | in-path | `proxy_pass` everything to `wetsign proxy` | nginx 1.27.4 checked once by hand, not by a test in the repository |
| **Caddy** | in-path | `reverse_proxy` everything to `wetsign proxy` | **experimental**: not run |
| Anything else | in-path | route everything to `wetsign proxy` | |

nginx's `auth_request` is not documented to carry the body and does not pass the problem body on a denial, and
Caddy's `forward_auth` is always a `GET` without the body. Without the body the gate has nothing to bind an approval
to, so these proxies use the in-path mode. Traefik before 3.3 has no `forwardBody` (3.2.5 refuses the
configuration).

## Rules for every proxy

- **Route everything through the gate**, not only the gated paths. The gate refuses case, trailing-slash and encoded
  variants of a gated path (`400 ambiguous_path`); a proxy rule for the gated paths only would send them around it.
- **The gate's own endpoints** (`/.wetsign/` by default) go to the gate's public listener, without the check.
- **A body limit no larger than the gate's** `max_body` (1 MiB by default).
- **The application reachable only through the proxy and the gate.** Then make that a check: in proxy mode, set
  `hop_key_file` and verify the signature and receipt with `release.Verify`; in authorizer mode, verify the receipt
  against the request ([receipts](receipts.md#checking-a-released-request)).

## Envoy

Files: [examples/envoy](https://github.com/cB-Sigma/wetsign/tree/main/examples/envoy) (`envoy.yaml`, and the
matching `wetsign.yaml` for `wetsign authorizer`).

```yaml
mode: authorizer
listen: ":8080"            # the gate's own endpoints; Envoy routes /.wetsign/ here without the check
authorizer:
  dialect: envoy
  path_prefix: /authz      # the same as http_service.path_prefix in envoy.yaml
  listen: ":9090"          # the check endpoint: reachable by Envoy only
```

Settings that must stay as they are:

- `failure_mode_allow: false`. With `true`, requests pass when wetsign cannot be reached.
- `with_request_body.allow_partial_message: false`, and `max_request_bytes` no larger than `max_body`.
- The check on every route except `/.wetsign/`. Do not turn off body buffering on a checked route.
- `allowed_headers` includes the session cookie (or your identity header), `content-type`, `content-encoding`,
  `wetsign-approval`, and for routes with `when: suspected` also `wetsign-evidence` and `wetsign-captcha`; `allowed_upstream_headers` includes `wetsign-receipt`; `allowed_client_headers` includes
  `www-authenticate`, `content-type` and `cache-control`, so the page receives the challenge.
- A `header_mutation` filter removes a client-supplied `wetsign-receipt` before the check, and the route removes the
  spent `wetsign-approval` (and `wetsign-evidence` and `wetsign-captcha`, which are for wetsign only). Envoy does
  neither by default.

What the test showed: an over-limit body gets Envoy's own `413`; with the check endpoint down, every request gets
`403` with an empty body and nothing passes; path variants reach the check unchanged and are refused. Details in the
[Envoy README](https://github.com/cB-Sigma/wetsign/blob/main/examples/envoy/README.md).

## Traefik

Files: [examples/traefik](https://github.com/cB-Sigma/wetsign/tree/main/examples/traefik) (`traefik.yml`,
`dynamic.yml`, `wetsign.yaml`).

```yaml
mode: authorizer
listen: ":8080"
authorizer:
  dialect: traefik
  listen: ":9090"          # the check endpoint: reachable by Traefik only
```

The ForwardAuth middleware's `address` is the check endpoint (for example `http://wetsign:9090/authz`). The gate
reads the original request from `X-Forwarded-Method`, `X-Forwarded-Host` and `X-Forwarded-Uri`.

Settings that must stay as they are:

- `forwardBody: true`, and `maxBodySize` set (the default is no limit) and no larger than `max_body`.
- `trustForwardHeader: false`.
- The middleware on every router except the one for `/.wetsign/`.
- `authRequestHeaders` includes the session cookie, `Content-Type`, `Content-Encoding` and `Wetsign-Approval`, and
  for routes with `when: suspected` also `Wetsign-Evidence` and `Wetsign-Captcha`;
  `authResponseHeaders` includes `Wetsign-Receipt`, which also removes a client's own copy on routers that use the
  middleware.
- A headers middleware (`wetsign-strip` in the example) removes the spent `Wetsign-Approval`, and
  `Wetsign-Evidence` and `Wetsign-Captcha`. Traefik forwards them otherwise.

What the test showed: an over-limit body gets a bare `401` with no body, which the page does not treat as a
challenge; with the check endpoint down, every request gets `500` and nothing passes. Traefik cleans some paths
(`//`, `/./`, and on 3.4 and later some encodings) before it asks, and forwards the cleaned path, so the gate and the
application saw the same path in every case. Details, per version, in the
[Traefik README](https://github.com/cB-Sigma/wetsign/blob/main/examples/traefik/README.md).

## The limits of authorizer mode

- **The guarantee rests on the proxy sending the gate the same bytes it forwards.** The gate compares digests; it
  cannot forward its own copy. The tests showed the same bytes for a JSON body sent with a length and chunked. A
  filter or middleware that changes the body after the check would break it.
- The application receives no RFC 9421 signature, only the receipt.
- Over-limit and outage answers come from the proxy, with no wetsign problem body.

## nginx

Files: [examples/nginx](https://github.com/cB-Sigma/wetsign/tree/main/examples/nginx) (`nginx.conf`); the wetsign
side is [examples/config/proxy.yaml](https://github.com/cB-Sigma/wetsign/blob/main/examples/config/proxy.yaml).

```nginx
location / {
    proxy_pass http://wetsign;                  # no URI part: the request target passes unchanged
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;           # wetsign binds the site's host and checks the Origin against it
}
```

- `location /` sends everything to wetsign.
- `proxy_pass` with no URI after the upstream name, so nginx passes the request target as the client sent it.
- `client_max_body_size` no larger than `max_body`. Leave request buffering on.

The hand check with nginx 1.27.4 showed the challenge, the approve calls, the release with a verified receipt,
replay and changed-body refusals, nginx's own `413`, and every path variant refused or challenged; nothing reached the
application unchecked. It ran the `proxy` package with a test approver, not the `wetsign proxy` command with a YAML
file. Details in the [nginx README](https://github.com/cB-Sigma/wetsign/blob/main/examples/nginx/README.md).

## Caddy

**Experimental: no Caddy was run against wetsign.** Files:
[examples/caddy](https://github.com/cB-Sigma/wetsign/tree/main/examples/caddy) (`Caddyfile`).

```text
portal.example {
	request_body {
		max_size 1MB
	}
	reverse_proxy wetsign:8080
}
```

Not checked: whether Caddy passes the request path exactly as the client sent it, and how an over-limit body is
answered. Before relying on it, send the path variants from the nginx README through Caddy and confirm that none
reaches the application unchecked.

## Not covered

HTTP/2 and HTTP/3 between the client and the proxy, TLS, gRPC `ext_authz`, configuration delivered by xDS,
multipart bodies, streaming bodies and WebSocket upgrades.
