# Deployment modes

No reverse proxy holds a request while a person decides: every authorization hook is a synchronous allow or deny.
So the first attempt at a gated action is always refused, and the page sends the request again after approval.
Where the gate sits decides how far its guarantee reaches. Every receipt says which mode it was (`mode`).

| Mode | The gate | On release | Guarantee |
| --- | --- | --- | --- |
| **Go middleware** (`middleware`) | runs inside the application, after the body is read | the handler is invoked with the gate's stored request | strongest: the handler never sees what the browser re-sent |
| **In-path proxy** (`proxy`) | is the reverse proxy in front of the gated routes | it forwards its own stored bytes, signed (RFC 9421) with the receipt | the application receives exactly what was approved |
| **Authorizer** (`authorizer`) | is consulted by Envoy or Traefik, which show it the body | it compares digests; the proxy forwards its own bytes with the receipt | weakest: rests on the proxy sending the authorizer the same bytes it forwards |

## Go middleware

`g.Guard(route)` wraps an `http.Handler`. It reads the body up to `MaxBody`, runs the gate, and on release calls the
handler with `Release.Request(r)`: the stored method, target, content headers and body, the receipt in
`Wetsign-Receipt`, and the retry's other headers (the session cookie). `gate.Released(ctx)` returns the release to a
handler that wants to check it ran under one.

Mount `g.Handler()` at the gate's prefix (`/.wetsign/` by default): it serves the approval endpoints, the web
component at `{prefix}wetsign.js`, the keys at `{prefix}keys`, and the built-in approver's enrolment and phone page.

For a framework that is not `net/http`, `g.ReadBody`, `g.Check(r, route, body)` and `Release.Request` are the same
steps one at a time. See the [Go API](../reference/go-api.md). Middleware for other languages is not done.

There is no path-spelling gap in this mode: the application's own router decided the handler.

## In-path proxy

```text
client ──> (nginx, Caddy, a load balancer) ──> wetsign proxy ──> application
```

`wetsign proxy -config FILE` gates the routes the YAML lists and passes everything else to `upstream`. After
approval it builds the request from its stored copy and takes from the retry only headers the action does not cover.

- **Signed hop.** With `hop_key_file` set (or the key generated at start), every released request carries an RFC 9421
  signature (tag `wetsign-release`) over `@method`, `@authority`, `@path`, `@query`, `content-digest`,
  `wetsign-receipt` and `content-type`, with the receipt ID as nonce. The application checks it with
  `release.Verify` ([receipts](../integrations/receipts.md#checking-a-released-request)).
- **Reserved headers.** `Wetsign-Receipt`, `Wetsign-Approval`, `Signature`, `Signature-Input` and `Content-Digest`
  are removed from every client request it passes on, and so are the method-override headers
  (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`).
- **Host.** By default the application receives the upstream's host; `preserve_host: true` sends the original.
  `X-Forwarded-Host` and `X-Forwarded-Proto` are set.
- **An application that does not answer** after release gets `502 upstream_unavailable`. The approval is spent; the
  gate never retries on its own.

Use it behind nginx and Caddy, whose auth hooks do not show the body. See [Proxies](../integrations/proxies.md).

## Authorizer

```text
client ──> Envoy or Traefik ──(check, with the body)──> wetsign authorizer
                 └──────────────(forwards itself)────────> application
```

`wetsign authorizer -config FILE` serves two listeners: the gate's own endpoints on `listen`, which the proxy routes
`/.wetsign/` to, and the check endpoint on `authorizer.listen`, which only the proxy may reach. It believes what the
check request says about the original request.

- Envoy: `ext_authz` HTTP service with `with_request_body`, `allow_partial_message: false` and a `path_prefix`.
  A check flagged as a partial body is refused.
- Traefik 3.3 or later: ForwardAuth with `forwardBody: true`; the original request is read from
  `X-Forwarded-Method`, `X-Forwarded-Host` and `X-Forwarded-Uri`.

On the retry the gate compares digests. It cannot forward its copy, so the application receives no RFC 9421
signature, only the receipt in `Wetsign-Receipt`, which the proxy copies from the check response. The proxy must
remove a client-supplied `Wetsign-Receipt` and the spent `Wetsign-Approval`; neither Envoy nor Traefik does by
default, and the examples carry the settings that do. The application should still verify the receipt against the
request in front of it.

## Path spellings

In proxy and authorizer mode the gate matches requests to routes, and a path that the gate and the application read
differently is a bypass. Both modes refuse with `400 ambiguous_path`, and never pass on:

- encoded slashes, backslashes, dots, semicolons, NUL or percent (`%2f`, `%5c`, `%2e`, `%3b`, `%00`, `%25`);
- `//`, `\`, `;`, and `.` or `..` segments;
- a case or trailing-slash variant of a gated path (`/API/pay`, `/api/pay/`), for any method.

Route **everything** through the gate, not only the gated paths, so that it sees the variants.

## Bodies that cannot be re-sent

A body with a random part, such as `multipart/form-data` with a fresh boundary, cannot be sent byte for byte twice.
It is refused as `action_changed` unless the page re-sends the same bytes. The web component refuses `FormData` and
streams for this reason. Authorizer mode cannot handle such bodies at all.

## Not covered

WebSockets and other streamed actions, request smuggling between a proxy and the gate, and differences in how HTTP/2
and HTTP/3 intermediaries normalise requests. These need their own analysis before any claim is made.
