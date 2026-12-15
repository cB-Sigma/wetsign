# wetsign behind nginx (in-path mode)

nginx's `auth_request` cannot be used for wetsign's authorizer mode. Its documentation does not say that the
subrequest carries the request body (the module's own example switches the body off), and on a denial it returns
only the status, with `WWW-Authenticate` on a 401, not the problem body the page needs. wetsign has nothing to bind
an approval to without the body.

So nginx sends the site's traffic to `wetsign proxy`, which gates the configured routes and forwards everything else
to the application. After approval wetsign forwards **its own stored copy** of the action, not what the browser
re-sent, so this arrangement does not rest on any proxy sending the same bytes twice.

```
client ──> nginx ──> wetsign proxy ──> application
```

Files:

- `nginx.conf`: the server block.
- The wetsign side is the in-path configuration in [`../config/proxy.yaml`](../config/proxy.yaml) (`mode: proxy`,
  `upstream:` the application, `listen: ":8080"`).

## What was checked

nginx **1.27.4** (`ghcr.io/nginxinc/nginx-unprivileged:1.27-alpine`), checked once by hand, not by a test in this
repository: a throwaway driver ran wetsign's `proxy` package (the code behind `wetsign proxy`) with a test approver
and a recording application, and put this `nginx.conf` in front of it with loopback addresses and an 8 KiB
`client_max_body_size`. It showed:

- An ungated `GET` reached the application; a client-supplied `Wetsign-Receipt` was removed by wetsign.
- The first gated `POST /api/pay?x=1`: 401 with `Content-Type: application/problem+json`, `WWW-Authenticate` with
  `wetsign_approval` and the problem body, through nginx. The application received nothing.
- The approve calls went through nginx to wetsign with the site's `Origin`.
- The retry reached the application once with the same body and a verified receipt (`mode: proxy`, host as the
  client sent it, digest matching), without `Wetsign-Approval`.
- A replayed token: 403 `invalid_approval`. A changed body: 403 `action_changed`. Nothing reached the application.
- A body over `client_max_body_size`: nginx's 413 (`text/html`); nothing forwarded.
- nginx passed the request target unchanged (`proxy_pass` without a URI part), so wetsign saw the variants as sent:
  `/API/pay`, `/api//pay`, `/api/pay/`, `/api/./pay`, `/api/%2e/pay`, `/api/pay;x` and `/api%2fpay` were refused with
  400 `ambiguous_path`; `/api/%70ay` was challenged and, after approval, forwarded as `/api/%70ay`. Nothing reached
  the application unchecked.

The `wetsign proxy` command with a YAML configuration, TLS, HTTP/2 and the approvers other than the test one were not
part of this check.

## Settings that matter

- `location /` sends **everything** to wetsign. A location for the gated paths only would let variants of them
  (`/API/pay`, `/api/pay/`) go to the application directly.
- `proxy_pass http://wetsign;` with no URI after the upstream name: nginx then passes the request target as the client
  sent it. With a URI part nginx's documentation says it replaces the matched part of its own normalised copy of
  the path (not tested here), and wetsign would match a different path from the one the client sent.
- `proxy_set_header Host $http_host;` so that wetsign binds the site's host into the action and accepts the page's
  `Origin`.
- `client_max_body_size` no larger than wetsign's `max_body`.
- The application reachable only through wetsign. Set `hop_key_file` in wetsign and verify the RFC 9421 signature
  and the receipt in the application to make that a check rather than a network promise.

## Limits

- Multipart bodies work only if the page re-sends the same bytes; a fresh boundary is refused as `action_changed`.
- Streaming bodies and WebSocket upgrades on gated paths are not covered.
