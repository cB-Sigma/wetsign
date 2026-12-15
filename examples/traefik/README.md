# wetsign with Traefik (authorizer mode)

Traefik asks wetsign about every request through the ForwardAuth middleware and shows it the request body
(`forwardBody`). The first attempt at a gated action is refused with the wetsign challenge; after a person approves,
the page sends the same request again with `Wetsign-Approval`, wetsign compares digests, and Traefik forwards the
request with the signed receipt in `Wetsign-Receipt`.

**Traefik 3.3 or later is needed.** Traefik 3.2.5 refuses the configuration (`field not found, node: forwardBody`),
and without the body wetsign has nothing to bind the approval to.

Files:

- `traefik.yml`: static configuration (entry point and file provider).
- `dynamic.yml`: routers, the ForwardAuth middleware and services.
- `wetsign.yaml`: the matching wetsign configuration (`wetsign authorizer -config wetsign.yaml`).

## What was tested

`TestIntegrationTraefik` in [`authorizer/integration_test.go`](../../authorizer/integration_test.go) ran against
Traefik **3.3.7** (the test's default image, `ghcr.io/traefik/traefik:v3.3`), and with `WETSIGN_TRAEFIK_IMAGE` set,
against **3.4.5, 3.5.6, 3.6.13, 3.7.22, 3.8.0 and 3.8.2**, all passing. It also passed with the 3.3.7 release binary
run as a process (`WETSIGN_TRAEFIK_BIN`).

```sh
WETSIGN_INTEGRATION=1 go test -count=1 -run IntegrationTraefik -v ./authorizer/
WETSIGN_INTEGRATION=1 WETSIGN_TRAEFIK_IMAGE=ghcr.io/traefik/traefik:v3.8 go test -count=1 -run IntegrationTraefik -v ./authorizer/
```

The test generates `dynamic.yml` with loopback addresses and passes the static settings as flags. Two things differ
from the files here: the test's identity is an `X-User` header (so `X-User` is in `authRequestHeaders` there)
instead of the identity endpoint, and its body limit is 8 KiB instead of 1 MiB. The test also starts Traefik once
without the `wetsign-strip` middleware to record what Traefik does without it.

What the test showed, the same on every version listed unless noted:

1. An ungated `GET /home?q=1` reaches the application unchanged.
2. The first `POST /api/pay?x=1` with a JSON body: the client receives 401, `Content-Type: application/problem+json`,
   `Cache-Control: no-store`, `WWW-Authenticate` with `wetsign_approval="<id>"` and the problem body. The application
   receives nothing.
3. After approval, the retry with `Wetsign-Approval` reaches the application exactly once with the same bytes. The
   request carries one `Wetsign-Receipt`; it verifies against the gate's keys, its `mode` is `authorizer`, and its
   `action.content_digest`, method, path, query and host match what the application received. The same holds for a
   chunked request body.
4. A retry with a different body: 403 `action_changed`, nothing reaches the application, and the honest retry with
   the same token afterwards gets 403 `invalid_approval`.
5. A replayed token: 403 `invalid_approval`.
6. A `Wetsign-Receipt` sent by the client, on an ungated request or with an approved retry: Traefik removed it from
   the forwarded request, because the header is listed in `authResponseHeaders`. This happens on routers that use
   the middleware only. `Wetsign-Approval` is forwarded to the application unless removed, which is what the
   `wetsign-strip` middleware does.
7. A gated body over `maxBodySize`: Traefik answers **401 with an empty body and no `Content-Type`**; wetsign is not
   asked and the application receives nothing. The limit applies to every request through the middleware, ungated
   ones included. The page does not treat this bare 401 as a challenge, since it has no wetsign problem body.
8. With wetsign's check endpoint down: 500 with an empty body, for gated and ungated requests alike. Nothing is
   passed.
9. Path variants. Traefik cleans some paths before it asks wetsign and forwards the cleaned path, so wetsign and the
   application saw the same path in every case; in each case that was allowed after approval, the receipt's
   `action.path` equalled the path the application received. Nothing reached the application unchecked.

   | Client sends | `X-Forwarded-Uri` on 3.3.7 | `X-Forwarded-Uri` on 3.4.5 to 3.8.2 | Client gets | After approval the application received |
   |---|---|---|---|---|
   | `POST /API/pay` | `/API/pay` | `/API/pay` | 400 `ambiguous_path` | nothing |
   | `POST /api//pay` | `/api/pay` | `/api/pay` | 401 challenge | `/api/pay` |
   | `POST /api/pay/` | `/api/pay/` | `/api/pay/` | 400 `ambiguous_path` | nothing |
   | `POST /api/./pay` | `/api/pay` | `/api/pay` | 401 challenge | `/api/pay` |
   | `POST /api/%70ay` | `/api/%70ay` | `/api/pay` | 401 challenge | 3.3.7: `/api/%70ay`; later: `/api/pay` |
   | `POST /api/%2e/pay` | `/api/%2e/pay` | `/api/pay` | 3.3.7: 400 `ambiguous_path`; later: 401 challenge | later: `/api/pay` |
   | `POST /api/pay;x` | `/api/pay;x` | `/api/pay;x` | 400 `ambiguous_path` | nothing |
   | `POST /api%2fpay` | `/api%2fpay` | `/api%2Fpay` | 400 `ambiguous_path` | nothing |

10. The approve calls (`/.wetsign/approvals/{id}/start` and `/complete`) went through Traefik with the site's `Origin`
    and succeeded, and none of them reached the check endpoint.

The check request, as Traefik sent it: method **GET** by default, to the middleware's `address` (the original path
is not in the request line), with the body, `X-Forwarded-Method`, `X-Forwarded-Host`, `X-Forwarded-Uri` (path and
query), `X-Forwarded-Proto`, `X-Forwarded-For` (and `X-Forwarded-Port` on 3.8.0; not on 3.3.7), and the headers listed in
`authRequestHeaders`. With `preserveRequestMethod: true` (3.4 and later; 3.3.7 refuses the option) the check used the
original method; wetsign reads `X-Forwarded-Method` either way, and the test passed with the option on 3.4.5, 3.5.6
and 3.8.0 (a one-off run; the test's configuration leaves it off). When the client sent
`X-Forwarded-Method: GET`, `X-Forwarded-Uri: /home` and `X-Forwarded-Host` on a gated POST, the check request still
described the real request and the client was challenged. wetsign's reading of the check request in
`authorizer.go` matched without changes.

The test does not cover HTTP/2 or HTTP/3 between client and Traefik, TLS, `forwardedHeaders.trustedIPs` or
`insecure` on the entry point, or other providers than the file provider.

## Settings that must stay as they are

- `forwardBody: true`.
- `maxBodySize` set (the default is no limit), and no larger than wetsign's `max_body`.
- `trustForwardHeader: false`.
- The middleware on every router except the one for `/.wetsign/`. Do not attach it only to routers for the gated
  paths: variants of a gated path would then reach the application without being checked.
- `Wetsign-Receipt` in `authResponseHeaders`: it carries the receipt, and it is what removes a client's own copy.
- The check endpoint (`authorizer.listen`) reachable by Traefik only.

## Limits

- **The guarantee rests on Traefik sending wetsign the same bytes it forwards.** wetsign compares digests; it cannot
  forward its own copy as it does in proxy mode. The test showed the same bytes for a JSON body sent with a length and
  chunked; it does not show it for every encoding or middleware chain. A middleware after ForwardAuth that changes
  the body would break it.
- In authorizer mode the application receives no RFC 9421 signature, only the receipt. An application that must not
  run an action without approval verifies `Wetsign-Receipt` against `/.wetsign/keys` and checks that it describes the
  request in front of it (method, path, query, `content_digest`). Traefik's path cleaning makes the forwarded path
  the one in the receipt; compare against the path as received, not as the application's router rewrites it.
- `forwardBody` reads the whole body before the check, so streaming uploads are buffered; WebSocket upgrades are not
  covered.
- Multipart bodies with a fresh boundary cannot be re-sent byte for byte; use proxy or middleware mode for them.
- The 401 for an oversized body and the 500 for an unreachable wetsign come from Traefik with no wetsign problem body.
