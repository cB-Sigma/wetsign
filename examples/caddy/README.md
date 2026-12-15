# wetsign behind Caddy (in-path mode)

**Experimental: configuration not exercised by a test.** No Caddy was run against wetsign.

Caddy's `forward_auth` cannot be used for wetsign's authorizer mode: its documentation says the check is "always
GET, so that the incoming request's body is not consumed". wetsign has nothing to bind an approval to without the
body.

So Caddy sends the site's traffic to `wetsign proxy`, which gates the configured routes and forwards everything else
to the application. After approval wetsign forwards **its own stored copy** of the action, not what the browser
re-sent, so this arrangement does not rest on any proxy sending the same bytes twice.

```
client ──> Caddy ──> wetsign proxy ──> application
```

Files:

- `Caddyfile`: the site block.
- The wetsign side is the in-path configuration in [`../config/proxy.yaml`](../config/proxy.yaml) (`mode: proxy`,
  `upstream:` the application, `listen: ":8080"`).

## Settings that matter

- `reverse_proxy` for **everything**, not a matcher for the gated paths only: variants of a gated path
  (`/API/pay`, `/api/pay/`) would otherwise go to the application directly.
- The site's host passed on, so that wetsign binds it into the action and accepts the page's `Origin`.
- `request_body max_size` no larger than wetsign's `max_body`.
- The application reachable only through wetsign. Set `hop_key_file` in wetsign and verify the RFC 9421 signature
  and the receipt in the application to make that a check rather than a network promise.

Not checked: whether Caddy passes the request path to wetsign exactly as the client sent it, and how a body over
`max_size` is answered. Before relying on this arrangement, send the path variants listed in
[`../nginx/README.md`](../nginx/README.md) through Caddy and confirm that none reaches the application unchecked.

## Limits

- Multipart bodies work only if the page re-sends the same bytes; a fresh boundary is refused as `action_changed`.
- Streaming bodies and WebSocket upgrades on gated paths are not covered.
