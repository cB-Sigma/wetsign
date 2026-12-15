# wetsign with Envoy (authorizer mode)

Envoy asks wetsign about every request through the `ext_authz` HTTP filter and shows it the request body
(`with_request_body`). The first attempt at a gated action is refused with the wetsign challenge; after a person
approves, the page sends the same request again with `Wetsign-Approval`, wetsign compares digests, and Envoy forwards
the request with the signed receipt in `Wetsign-Receipt`.

Files:

- `envoy.yaml`: the Envoy configuration.
- `wetsign.yaml`: the matching wetsign configuration (`wetsign authorizer -config wetsign.yaml`).

## What was tested

Envoy **1.32.13** (`envoyproxy/envoy:v1.32-latest`), by `TestIntegrationEnvoy` in
[`authorizer/integration_test.go`](../../authorizer/integration_test.go):

```sh
WETSIGN_INTEGRATION=1 go test -count=1 -run IntegrationEnvoy -v ./authorizer/
```

The test runs the real Envoy in Docker with this configuration, generated with loopback addresses, and drives it
with plain HTTP. Two things differ from the files here: the test's identity is an `X-User` header (so `x-user` is in
`allowed_headers` there) instead of the identity endpoint, and its body limit is 8 KiB instead of 1 MiB. The test
also starts Envoy once without the two header rules (`header_mutation` and `request_headers_to_remove`) to record
what Envoy does without them.

What the test showed:

1. An ungated `GET /home?q=1` reaches the application unchanged.
2. The first `POST /api/pay?x=1` with a JSON body: the client receives 401, `Content-Type: application/problem+json`,
   `Cache-Control: no-store`, `WWW-Authenticate` with `wetsign_approval="<id>"` and the problem body. The application
   receives nothing.
3. After approval, the retry with `Wetsign-Approval` reaches the application exactly once with the same bytes. The
   request carries one `Wetsign-Receipt`; it verifies against the gate's keys, its `mode` is `authorizer`, and its
   `action.content_digest`, method, path, query and host match what the application received. The same holds when
   the client sends the body chunked: Envoy sent the check with a `Content-Length` and the application received the
   same bytes chunked.
4. A retry with a different body: 403 `action_changed`, nothing reaches the application, and the honest retry with
   the same token afterwards gets 403 `invalid_approval`.
5. A replayed token: 403 `invalid_approval`.
6. A `Wetsign-Receipt` sent by the client on an ungated request: **without** the `header_mutation` filter Envoy
   forwards it to the application. On an allowed gated request Envoy replaced the client's value with the gate's (the
   application saw one, valid, receipt). With the filter in `envoy.yaml` nothing the client sends under that name
   reaches the application.
7. A gated body over `max_request_bytes`: Envoy answers 413 `Payload Too Large` (`text/plain`) itself; wetsign is not
   asked and the application receives nothing. The limit applies to every request through the filter, ungated ones
   included.
8. With wetsign's check endpoint down: 403 with an empty body, for gated and ungated requests alike. Nothing is
   passed.
9. Path variants: Envoy passes the path to the check unchanged, and wetsign refuses the variants. Nothing reached the
   application.

   | Client sends | Check request path | Client gets |
   |---|---|---|
   | `POST /API/pay` | `/authz/API/pay` | 400 `ambiguous_path` |
   | `POST /api//pay` | `/authz/api//pay` | 400 `ambiguous_path` |
   | `POST /api/pay/` | `/authz/api/pay/` | 400 `ambiguous_path` |
   | `POST /api/./pay` | `/authz/api/./pay` | 400 `ambiguous_path` |
   | `POST /api/%2e/pay` | `/authz/api/%2e/pay` | 400 `ambiguous_path` |
   | `POST /api/pay;x` | `/authz/api/pay;x` | 400 `ambiguous_path` |
   | `POST /api%2fpay` | `/authz/api%2fpay` | 400 `ambiguous_path` |
   | `POST /api/%70ay` | `/authz/api/%70ay` | 401 challenge; after approval the application received `/api/%70ay` and the receipt says `/api/%70ay` |

10. The approve calls (`/.wetsign/approvals/{id}/start` and `/complete`) went through Envoy with the site's `Origin`
    and succeeded, and none of them reached the check endpoint.

The check request, as Envoy sent it: the **original method** (GET for a GET, POST for a POST), the path
`path_prefix` + original path and query, the original `Host`, the body with its `Content-Length`, the headers listed
in `allowed_headers`, and Envoy's own `x-envoy-auth-partial-body: false` (when a body was buffered),
`x-envoy-internal` and `x-envoy-expected-rq-timeout-ms`. wetsign's reading of it in `authorizer.go` matched without
changes.

The test does not cover HTTP/2 or HTTP/3 between client and Envoy, TLS, gRPC `ext_authz`, or a configuration
delivered by xDS.

## Settings that must stay as they are

- `failure_mode_allow: false`. With `true` Envoy passes requests when wetsign cannot be reached.
- `with_request_body.allow_partial_message: false`. With `true` wetsign is shown a truncated body; it refuses one it
  is told is partial, but the protection rests on Envoy saying so.
- The check applies to every route except `/.wetsign/`. Do not disable it per route elsewhere, and do not attach it
  only to the gated paths: variants of a gated path would then reach the application without being checked.
- Do not turn off body buffering for a route under the check (`check_settings.disable_request_body_buffering`).
  Not tested; wetsign would then be shown no body, and could not tell that from a request without one.
- `max_request_bytes` no larger than wetsign's `max_body`.
- The check endpoint (`authorizer.listen`) reachable by Envoy only.

## Limits

- **The guarantee rests on Envoy sending wetsign the same bytes it forwards.** wetsign compares digests; it cannot
  forward its own copy as it does in proxy mode. The test showed the same bytes for a JSON body sent with a length and
  chunked; it does not show it for every encoding or filter chain. A filter between `ext_authz` and the router that
  changes the body would break it.
- In authorizer mode the application receives no RFC 9421 signature, only the receipt. An application that must not
  run an action without approval verifies `Wetsign-Receipt` against `/.wetsign/keys` and checks that it describes the
  request in front of it (method, path, query, `content_digest`). Do that even with the `header_mutation` filter in
  place: it is what turns "only reachable through Envoy" from a network promise into a check.
- Multipart bodies with a fresh boundary cannot be re-sent byte for byte; use proxy or middleware mode for them.
- Streaming bodies and WebSocket upgrades are not covered.
- 413 and the 403 for an unreachable wetsign come from Envoy with no wetsign problem body. The page treats only a
  response with the wetsign problem type as a challenge.
