# The wetsign wire contract

**Version 1. Published 15 December 2026.**

This document specifies how a web server refuses a high-risk request until a human has approved that exact
request, and how the request is then retried. It is an open specification: anyone may implement it, in any
language, without permission. It is published early and dated on purpose, so that the construction is on the
public record.

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. What this is, and what it is not

A site has endpoints that do things that are hard to undo: submit a filing, pay, delete, sign. AI computer-use
agents now drive the user's own logged-in desktop browser, so the server sees a normal session and cannot tell an
agent from the person. This contract does not try to detect anything. It makes the action impossible to complete
without a fresh approval that is bound to the one action being approved.

The principle is not new. Dynamic linking for payments (Regulation (EU) 2018/389, Article 5) has required since
2019 that an authentication code be specific to the amount and the payee and that any change voids it, and
national eID schemes sign server-held text on a second device. This contract applies the same idea to ordinary
HTTP requests, with no dependence on a payment rail, a native app or an agent's cooperation.

Nothing in this contract proves that a human understood what they approved, and nothing here has been tested
against any particular agent product. What each kind of approval does prove is stated in section 6 and is written
into every receipt.

## 2. Roles

- **Gate.** The verifier. It stores actions, issues challenges, checks approvals and releases actions. It may be
  a library inside the application, a reverse proxy in front of it, or an external authorizer consulted by a
  proxy.
- **Application.** The thing that carries out the action.
- **Page.** Whatever in the browser sends the request: a script, a form, a web component. The page is not
  trusted. An agent may drive it, repaint it or skip it.
- **Approver.** A mechanism that asks a human and answers one question: was this challenge approved. It never
  sees a request to execute and never returns one.
- **Subject.** The signed-in user, as told to the gate by the identity system the site already runs. The gate has
  no users of its own.

## 3. The four duties of the gate

A conforming gate MUST do all four itself and MUST NOT delegate any of them to an approver, a policy engine, the
page or the application.

1. **Store the action.** On a gated request without a valid retry token, compute the canonical action
   (section 4) and store it server-side with a fresh random nonce, an expiry and a pending state.
2. **Derive the challenge** from the nonce and the action digest (section 4.3).
3. **Consume once.** A retry token and the approval behind it are consumed atomically before any other check on
   the retry. Of any number of concurrent retries at most one succeeds. Any check that fails after consumption
   leaves the approval void.
4. **Execute only the stored action.** After approval the gate releases its stored copy. What the browser sends
   on the retry is compared with the stored action and is never itself executed where the gate is able to
   forward (section 8).

Any difference between the retried request and the stored action voids the approval.

## 4. The canonical action

### 4.1 Fields

| Field | Value |
|---|---|
| `method` | The request method, upper case. |
| `host` | The `Host` (or `:authority`) of the request, lower case. |
| `path` | The escaped path exactly as received. |
| `query` | The raw query string exactly as received, without the `?`. |
| `content_type` | The `Content-Type` header value exactly as received, or empty. |
| `content_encoding` | The `Content-Encoding` header value exactly as received, or empty. |
| `body_sha256` | SHA-256 of the raw body bytes as received. |
| `body_length` | The number of body bytes. |
| `subject` | The subject the session belongs to. |
| `summary` | What the human is shown (section 4.4). |
| `headers` | The request headers the route binds, in the route's order: lower-case name, values joined by `, `. A header that decides what the handler acts on (an account, a tenant) MUST be bound; headers that are not bound come from the retry and are not part of what was approved. |

The gate MUST hash the raw bytes it received and MUST NOT hash a re-serialisation of them. If it canonicalised
JSON before hashing and forwarded the original, duplicate keys or a tolerant parser could make what was approved
differ from what was executed. A request with more than one `Content-Type` or `Content-Encoding` header, or with
a body larger than the gate's limit, MUST be refused, never passed on ungated.

### 4.2 Action digest

Let `LP(x)` be the unsigned LEB128 (varint) encoding of the byte length of `x` followed by the bytes of `x`, and
`V(n)` the unsigned LEB128 encoding of the integer `n`. Strings are UTF-8.

```
action_digest = SHA-256(
    LP("wetsign-action-v1")
 || LP(method) || LP(host) || LP(path) || LP(query)
 || LP(content_type) || LP(content_encoding)
 || LP(body_sha256) || V(body_length)
 || LP(subject)
 || LP(summary.message) || LP(summary.risk) || LP(summary.site)
 || V(number of summary fields)
 || for each field in order: LP(label) || LP(value)
 || V(number of bound headers)
 || for each bound header in order: LP(name) || LP(value)
)
```

Every variable-length field is length-prefixed, so no two different actions share an encoding.

### 4.3 Challenge

```
challenge = SHA-256( "wetsign-challenge-v1" || 0x00 || nonce || action_digest )
```

`nonce` is 32 bytes from a cryptographically secure random source, generated per approval. `action_digest` is 32
bytes. The challenge is 32 bytes. The labels `wetsign-action-v1` and `wetsign-challenge-v1` identify this version
of the contract; a change to either construction requires new labels.

An approver that produces a signature (a WebAuthn authenticator, a signing service) MUST sign this challenge
value, so that its signature covers the action.

### 4.4 Summary

The summary is built by the gate from the stored request. The page never supplies it. It is covered by the
action digest, so the text that was approved cannot be exchanged for other text.

| Member | Meaning |
|---|---|
| `message` | The action in plain, risk-worded language: "Pay ₹5,000 to Acme Ltd", "Delete account permanently". Never "Submit" or "Continue". At most 120 characters. |
| `risk` | One of `payment`, `delete`, `sign`, `submit`, `change`, `other`. |
| `site` | The name of the requester. Always shown. |
| `fields` | Up to 12 pairs of `label` (at most 40 characters) and `value` (at most 200). Structured values with fixed meanings, not free text. |

Before storing, the gate MUST remove control and format characters (Unicode categories Cc, Cf, Co, Cs),
including bidirectional overrides and zero-width characters, and collapse whitespace. Whoever displays a summary
MUST render it as plain text and never as markup.

Where the gate builds a summary by parsing the request, the parse MUST be strict, because two parsers may read
the same bytes differently, and then the human would approve one thing and the application would do another.
The gate MUST refuse:

- a `Content-Type` with any parameter other than `charset=utf-8`;
- member or parameter names that are equal, or equal without regard to case;
- parameter names with characters outside `A-Z a-z 0-9 _ -`;
- a name that appears both in the query and at the top level of the body;
- a body on a route whose summary shows nothing from the body, unless the route says such a body is allowed;
- a value that is not one plain value where the summary prints it: an array, an object, a boolean, null, or a
  number that is not a plain decimal.

Even so, a summary shows only what its template names. Parameters it does not name are bound by the digest but
not shown; a route's summary SHOULD name every parameter that changes what the action does.

## 5. The exchange

### 5.1 The challenge

A gated request without a retry token is answered:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication",
    error_description="A fresh human approval bound to this action is required",
    acr_values="urn:wetsign:tier:2", max_age=0, wetsign_approval="kX3v...Q"
Content-Type: application/problem+json
Cache-Control: no-store

{
  "type": "urn:wetsign:problem:approval-required",
  "title": "Approval required",
  "status": 401,
  "wetsign": {
    "version": "1",
    "code": "approval_required",
    "endpoint": "/.wetsign/",
    "retry_header": "Wetsign-Approval",
    "approval": {
      "id": "kX3v...Q",
      "state": "pending",
      "challenge": "base64url(challenge)",
      "action_digest": "base64url(action_digest)",
      "required": { "tier": 2, "verified_separation": true },
      "summary": { "message": "Delete account permanently", "risk": "delete", "site": "Example portal", "fields": [] },
      "expires_at": 1797346980,
      "approvers": [ { "id": "security-key", "kind": "webauthn-key", "label": "Security key", "tier": 2, "usable": true } ]
    }
  }
}
```

The response follows the shape of RFC 9470 (OAuth 2.0 Step Up Authentication Challenge): status 401, the
`Bearer` scheme, `error="insufficient_user_authentication"`, `acr_values` and `max_age`. RFC 9470 defines none of
the gate's own fields, so they travel in the extension parameter `wetsign_approval` and in an RFC 9457 problem
body. The status is 401 and not 403 because some proxies pass `WWW-Authenticate` to the client only on 401.

A page MUST treat a response as a wetsign challenge only if its body has the type
`urn:wetsign:problem:approval-required` and an approval ID. A bare 401 is not a challenge; a proxy may return
one for unrelated reasons.

The gate MUST NOT list an approver that cannot reach the required tier. If no configured approver can reach it,
the gate refuses with `no_approver` and does not fall back to a weaker one.

### 5.2 The approval endpoints

Relative to `endpoint`. All are same-origin, carry the session's credentials, and belong to the subject of the
approval: any other subject gets the same answer as for an approval that does not exist. State-changing calls
MUST carry an `Origin` header naming an origin of the site, and MUST be refused otherwise.

| Request | Purpose |
|---|---|
| `GET approvals/{id}` | The approval as in 5.1, with its current `state`: `pending`, `approved`, `denied`, `cancelled`, `consumed` or `expired`. |
| `POST approvals/{id}/start` with `{"approver": id}` | Starts one approver. Returns `{"approver": id, "client": {...}}`; `client` is what the page needs to continue (section 6). |
| `POST approvals/{id}/complete` with `{"approver": id, "response": {...}}` | Hands the gate a response the browser obtained. Returns `{"state": "approved", "retry_token": "..."}` on success. |
| `DELETE approvals/{id}` | Cancels. |
| `GET keys` | The gate's public keys as a JWK set: `use: "sig"` signs receipts, `use: "hop"` signs server-to-server requests. |

When an approval is completed elsewhere (on a phone, at an identity provider, in an approver's own app) the
`GET` response carries `retry_token` once, to the session the action belongs to. No other party receives it: not
the phone, not the approver.

States only move forward: `pending` to `approved` to `consumed`, or `pending` to `denied` or `cancelled`. A gate
MUST bound failed attempts per approval and deny the approval when the bound is reached.

### 5.3 The retry

The page sends the same request again, byte for byte, with one added header:

```http
Wetsign-Approval: <retry_token>
```

The retry token is an opaque random value of at least 256 bits, single-use, bound server-side to the stored
approval, and valid for a short window after approval (default 60 seconds). The gate stores only a hash of it.

This contract deliberately does not ask the browser to hold a signing key. In the threat it addresses, anything
the browser holds is within reach of whatever drives the browser; a browser-held key would add nothing to the
server-side binding.

On a retry the gate MUST, in this order:

1. consume the token atomically; an unknown, used or expired token is refused;
2. move the approval from `approved` to `consumed` atomically; any other state is refused;
3. check that the redeem window has not passed and that the subject is the approval's subject;
4. recompute the canonical action from the retried request, including the summary, and compare its digest with
   the stored digest;
5. where a policy engine is configured, ask it again with the approval evidence;
6. sign the receipt (section 7); without a receipt nothing is released;
7. record the release in the audit stream; if that fails nothing is released;
8. release the stored action.

Because steps 1 and 2 come first, any later failure leaves the approval void. A page that has sent a changed
retry cannot then send the honest one.

### 5.4 Refusals

Every other refusal is a problem response with `type` `urn:wetsign:problem:refused` and a stable
`wetsign.code`:

| Code | Meaning |
|---|---|
| `no_identity` | The gate cannot tell who is asking. |
| `no_approver` | No configured approver can reach the required tier. |
| `tier_too_low` | The named approver cannot reach the required tier. |
| `not_enrolled`, `cooling_down` | The subject has no usable credential for this approver yet. |
| `attempt_rejected`, `denied` | An approval attempt was not accepted; the approval was denied. |
| `not_pending`, `not_started`, `not_redeemable` | The approval is not in the state the call needs. |
| `invalid_approval` | Unknown, used, expired or mismatched retry token. |
| `action_changed` | The retried request differs from the approved action. |
| `policy_denied`, `policy_unavailable` | Policy said no, or did not answer. |
| `not_a_phone`, `bad_mode`, `fresh_sign_in_required`, `enrolment_failed` | Built-in approver: wrong place or time for this step. |
| `upstream_unavailable` | In `proxy` mode the application did not answer. The approval is consumed; the application's state is unknown. |
| `rate_limited`, `too_large`, `unreadable_action`, `ambiguous_path`, `bad_origin`, `misconfigured`, `unavailable` | As named. |

A gate fails closed: a failure of its store, its key, its audit sink, its policy engine or an approver is a
refusal.

## 6. Approvers and what they prove

An approval is graded. A grade has a **tier** and three properties, each of which is `verified` (checked
cryptographically by the gate itself), `asserted` (rests on configuration or on what another system says) or
`none`.

| Tier | Name | Proves |
|---|---|---|
| 1 | friction | The approval is fresh and bound to this action. An agent driving the same desktop can plausibly finish it. |
| 2 | presence | A physical act the desktop cannot perform, with no trusted display of the action. |
| 3 | presence and display | The act happens on hardware that also shows the action. |

| Property | Meaning |
|---|---|
| `binding` | How the approval is tied to this challenge. |
| `separation` | How the gate knows the act happened on hardware the desktop cannot operate. |
| `display` | How the gate knows the human was shown the action off the desktop. Never `verified`: the web gives a site no way to prove what a screen showed. |

Rules a conforming gate MUST enforce:

- Every approver has a maximum grade fixed in its implementation. Configuration MAY lower it and MUST NOT be
  able to raise it.
- An approver's result MUST state the challenge it actually verified. The gate compares that with its stored
  challenge and refuses on any difference or omission.
- A result is lowered to the approver's maximum before it is compared with the requirement, and a result below
  the requirement is refused.
- A requirement MAY demand `verified` separation. Today only an attested hardware security key can meet that.

`client` payloads by approver `kind`:

| Kind | `client` | Then |
|---|---|---|
| `webauthn`, `webauthn-key` | `{"publicKey": {...}}`: WebAuthn request options whose `challenge` is the gate's challenge. | The page calls `navigator.credentials.get` and posts the credential to `complete`. |
| `phone` | `{"url", "qr_svg", "expires_at"}` | The page shows the QR code and polls `GET`. The phone opens the URL, fetches the stored action from the gate, shows it, and is its own WebAuthn client. |
| `oidc` | `{"url"}` | The page opens the URL and polls `GET`. |
| `duo`, `http` | optionally `{"message", "code"}` | The page shows them and polls `GET`. |
| `otp` | `{"message", "input": "code", "digits", "ref"}` | The page collects the code and posts `{"code": "..."}` to `complete`. |
| `upi` | `{"message", "qr_svg", "reference"}` | The page shows the QR code and polls `GET`. |

A page that meets a `client` with `"input": "code"` collects a code; one with `qr_svg` shows it as an image and
polls. A page MUST NOT insert `qr_svg` or any other server text as markup.

The reference implementation's built-in approver, and what it claims:

| Mode | Maximum grade | Claim |
|---|---|---|
| Same-device passkey | tier 1; binding verified | Stops replay and action swapping. Friction, not proof of a human. |
| Hardware security key, attestation verified at enrolment against configured roots and a model allow-list | tier 2; binding and separation verified | Cannot be completed without the key. Shows no action: the human approves "something". |
| Phone page opened by QR code | tier 3; binding verified, separation and display asserted | Removes silent completion by something that controls only the desktop. A synced passkey also exists on the desktop, and the web gives a site no attested way to tell. |

A gate SHOULD NOT deliver approval requests by push notification, email or SMS link by default: all of them are
visible on the desktop the agent watches.

Enrolment of an approver's credential is the highest-value target. A gate with its own credentials MUST require
a fresh interactive sign-in to add or remove one, SHOULD hold a new credential for a cool-down (default 24
hours) before it can approve, and MUST verify attestation before treating a credential as a hardware key.

## 7. Receipts

Every release produces one receipt: a JWS in compact serialisation, `typ` `wetsign-receipt+jws`, signed with
EdDSA (Ed25519) or ES256. Its payload:

```json
{
  "jti": "receipt id", "iss": "gate", "iat": 1797346900, "sub": "subject",
  "action": {
    "method": "POST", "host": "portal.example", "path": "/api/delete-account", "query": "",
    "content_type": "application/json", "content_encoding": "",
    "content_digest": "sha-256=:...:", "content_length": 2,
    "summary": { "message": "Delete account permanently", "risk": "delete", "site": "Example portal" },
    "digest": "base64url(action_digest)", "digest_alg": "wetsign-action-v1"
  },
  "challenge": { "id": "approval id", "nonce": "base64url", "value": "base64url", "alg": "wetsign-challenge-v1" },
  "approval": {
    "approver": "security-key", "kind": "webauthn-key",
    "grade": { "tier": 2, "binding": "verified", "separation": "verified", "display": "none" },
    "required": { "tier": 2, "verified_separation": true },
    "evidence": { }
  },
  "times": { "requested": 1797346800, "approved": 1797346890, "released": 1797346900 },
  "policy": "decision reference, when a policy engine was asked",
  "mode": "middleware | proxy | authorizer"
}
```

`content_digest` uses the RFC 9530 form. For a WebAuthn approval, `evidence` carries the credential's public
key, the authenticator data, the client data JSON and the signature, so that anyone can check the assertion
again, and that the client data carries `challenge.value`, without trusting the gate's key. A gate MUST verify
its own signature on a receipt before releasing; a receipt nobody can verify is not a receipt.

`mode` says how far the gate's guarantee reached (section 8).

## 8. Deployment modes

No reverse proxy holds a request while a human decides: every authorization hook is a synchronous allow or
deny. So the first attempt is always refused and the browser sends the request again.

| Mode | The gate | Guarantee on release |
|---|---|---|
| `middleware` | runs inside the application, after the body is read | The handler is invoked with the stored action. |
| `proxy` | is the reverse proxy in front of the gated routes | The gate forwards its stored bytes, signed (section 9). |
| `authorizer` | is consulted by a proxy that shows it the body | The gate compares digests; the proxy forwards the bytes itself. The guarantee rests on the proxy sending the authorizer the same bytes it forwards. |

Authorizer mode is only possible where the hook shows the authorizer the request body (Envoy `ext_authz` with
`with_request_body`; Traefik ForwardAuth with `forwardBody`, which exists from Traefik 3.3). The authorizer MUST refuse a body it was shown
only in part. Hooks that do not send the body cannot be used; such proxies route gated paths to a gate in
`proxy` mode.

In `proxy` and `authorizer` mode the gate matches requests to routes, and a path that the gate and the
application could read differently is a bypass. A gate MUST refuse, not pass on, a request whose path contains
encoded slashes, backslashes or dots, dot segments, empty segments or path parameters, and a request whose path
is a case, trailing-slash or format-suffix variant of a gated path, and a request whose method is not in upper
case. It MUST remove method- and URL-override headers (`X-HTTP-Method-Override`, `X-Original-URL` and their
kin, under any spelling including underscores) from everything it passes on.

A body with a random part, such as `multipart/form-data` with a fresh boundary, cannot be re-sent byte for byte.
Such requests work in `middleware` and `proxy` mode only if the page re-sends the same bytes; otherwise they are
refused as `action_changed`.

## 9. Signed hops

Three server-to-server hops are signed with RFC 9421 HTTP Message Signatures, Ed25519, with the body covered
through an RFC 9530 `Content-Digest` (`sha-256`). A verifier MUST check the digest against the bytes it
received, MUST require the listed components to be covered, MUST check the `tag`, and MUST trust only what was
signed.

| Hop | `tag` | Covered components |
|---|---|---|
| Gate to application (`proxy` mode) | `wetsign-release` | `@method`, `@authority`, `@path`, `@query`, `content-digest`, `wetsign-receipt`, and `content-type`, `content-encoding` and each bound header when present. `nonce` is the receipt ID. |
| Gate to a bring-your-own approver | `wetsign-approver` | `@method`, `@authority`, `@path`, `@query`, and `content-digest`, `content-type` when there is a body. |
| Audit webhook | `wetsign-audit` | `@method`, `@authority`, `@path`, `content-digest`, `content-type`, `wetsign-event`, `wetsign-delivery`. |

The released request carries the receipt in the `Wetsign-Receipt` header. An application that verifies the
signature, verifies the receipt, and checks that the receipt describes the request in front of it (method, path,
query, body digest) refuses anything that went around the gate. Without that check, "the application is only
reachable through the gate" is a promise made by the network.

A gate MUST remove `Wetsign-Receipt`, `Wetsign-Approval`, `Signature`, `Signature-Input` and `Content-Digest`
from every client request it passes on. In `authorizer` mode the gate forwards nothing itself, so the proxy MUST
be configured to remove `Wetsign-Receipt` from client requests and `Wetsign-Approval` from what it forwards;
tested proxies do neither by default.

## 10. Bring-your-own approver

A system with no adapter implements four operations. The OpenAPI document is `docs/byo/approver.openapi.yaml`.

| Operation | Purpose |
|---|---|
| `GET /capabilities` | What the approver shows and where the act happens. The operator's configured tier is the ceiling whatever this says. |
| `POST /approvals` | The gate sends the challenge, the action digest, the summary, the subject and the expiry. |
| `GET /approvals/{id}` | `pending`, `approved`, `denied` or `expired`. `approved` counts only if the response echoes the exact challenge. A signature over the challenge that the gate can check raises binding from asserted to verified. |
| `DELETE /approvals/{id}` | Cancel. Best effort; the gate has already voided the challenge. |

A timeout, an HTTP error, a malformed body or an unknown status is a refusal.

## 11. Policy

A policy engine is optional. It is asked twice: before the challenge, and again just before release with the
approval evidence. It can deny, or raise the required tier. It has no means to lower a requirement or to allow
what the route table refuses. An error or a timeout is a refusal.

## 12. Security considerations

- **The page is not a control.** Everything in sections 3 to 5 holds if the page is skipped, scripted or
  repainted. A web component that renders the summary and words its buttons plainly is a courtesy to people and
  to cooperative agents.
- **Direct access to the origin.** If the application can be reached around the gate, the gate is advisory.
  Use network policy, mutual TLS, or the signed hop of section 9.
- **Display.** The in-page summary is drawn on the screen an agent watches. Only a display on separate hardware
  informs the human independently, and no property of it can be verified by the site.
- **Synced passkeys.** A site can know that a credential is bound to one device only through verified
  attestation. Tier 2 with verified separation is therefore the only tier a site can enforce cryptographically.
- **Habituation.** A correct display does not stop a careless approver. Gate few actions, and make the summary
  short and specific.
- **Batches.** An endpoint that carries many operations in one request needs a summary that shows every one of
  them, or must be refused.
- **Not covered.** WebSocket and other streamed actions; request smuggling between a proxy and the gate;
  differences in how HTTP/2 and HTTP/3 intermediaries normalise requests. These need their own analysis before
  any claim is made.

## 13. References

RFC 9470 (step-up authentication challenge), RFC 9421 (HTTP message signatures), RFC 9530 (digest fields),
RFC 9457 (problem details), RFC 7515 (JWS), RFC 8037 (EdDSA in JOSE), W3C Web Authentication Level 3,
Regulation (EU) 2018/389 Article 5 (dynamic linking).

## 14. Extension: asking only when a request looks automated

!!! note "Optional extension, added 15 December 2026, after the publication of version 1"
    This section was added after version 1 was published. It is **optional**. Sections 1 to 13 are unchanged, and
    a gate that does not implement this section still conforms to version 1. Where this section allows something
    that sections 3 and 5 forbid, it does so only for routes that opt in, and it says so below.

A route MAY be set to ask a person only when the request looks automated. Such a route lets some requests through
without any approval. That is a weaker guarantee than sections 3 to 5 give, chosen per route by the site.

### 14.1 The route setting

| Setting | Values | Meaning |
|---|---|---|
| `when` | `always` (default) or `suspected` | `always`: every request is challenged, as in section 5. `suspected`: a request is challenged only when its score (14.4) is at or above `threshold`. |
| `threshold` | an integer from 1 to 100; default 50 | The score at or above which a `suspected` route challenges. |

A gate MUST treat any other value of `when`, or a `threshold` outside 0 to 100, as a misconfigured route and refuse
its requests (`misconfigured`); a misspelt setting MUST NOT weaken `always`. A `threshold` of 0 means the default.

On a `suspected` route, a request without `Wetsign-Approval` is scored. At or above the threshold it is challenged
exactly as in section 5.1. Below it, the gate passes the request on without an approval (14.5). This is the one
exception to the first duty of section 3 and to section 5.1, and it applies only to `suspected` routes. A request
that carries `Wetsign-Approval` is a retry, is handled exactly as in section 5.3, and is not scored.

### 14.2 The page token

```http
POST {prefix}evidence/token
Origin: https://portal.example
Cookie: <the session>
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{"token": "base64url(24 random bytes)"}
```

- The request needs no body. It MUST carry an `Origin` header naming an origin of the site, and MUST NOT carry
  `Sec-Fetch-Site: cross-site`; otherwise the gate refuses it with `403 bad_origin`.
- It MUST come from a signed-in subject; otherwise `403 no_identity`.
- The gate MAY rate-limit it per subject (`429 rate_limited`). The reference implementation allows ten times the
  per-subject challenge limit per minute (200 by default), per replica.
- A store failure is `503 unavailable`.
- Refusals are problem responses as in section 5.4.

The token SHOULD carry at least 192 bits from a cryptographically secure random source (the reference
implementation uses 24 bytes), encoded base64url without padding.
The gate stores it, keyed by its hash, with the subject it was issued to and the time of issue. It lives 30
minutes.

**Who may spend it.** A token is spent by exactly one request, and only by a request from the subject it was issued
to. The gate MUST check the subject before it consumes the token, so that one subject cannot use up another's
token, and MUST then consume it atomically, so that of any number of concurrent requests at most one is scored
with it.

### 14.3 The `Wetsign-Evidence` header

The page sends what it observed on the request it protects:

```http
Wetsign-Evidence: base64url(UTF-8 JSON)
```

```json
{
  "v": 1,
  "token": "the page token of 14.2",
  "signals": { "click_without_pointer": true },
  "counts": { "pointer_moves": 31, "key_downs": 0, "touches": 0 }
}
```

| Member | Meaning |
|---|---|
| `v` | `1`. |
| `token` | The page token. Required. |
| `signals` | Observations that are true, by name; at most 64 members. Names the reference implementation uses: `webdriver`, `untrusted_event`, `agent_marker`, `trap_instruction`, `decoy_pressed`, `self_identified`, `click_without_pointer`, `text_without_keys`, `pointer_teleport`, `multi_char_key`, `hold_skipped`. |
| `counts` | How much ordinary interaction the page saw; at most 64 members: `pointer_moves`, `key_downs`, `touches`. |

The header carries observations, never a verdict, and never anything a person typed. The header MUST occur once,
with a value of 1 to 8192 characters, base64url without padding. Anything else (no header, more than one, too
long, not base64url, not JSON, `v` not 1, no token, too many members, an unknown, used, expired or foreign token,
a store failure) MUST score 100.

### 14.4 The score

The gate computes a score from 0 (nothing unusual) to 100 (automated). The page never supplies it.

1. **Page evidence**, from 14.3, unless the site switched it off.
2. **A self-declared agent** MAY score 100: the reference implementation does so for a `Signature-Agent` header, or
   a user agent containing a name AI services publish for their fetchers. Such claims are not checked: believing
   them can only lead to a challenge.
3. **Outside sources** the site already runs (a CAPTCHA service), each giving 0 to 100. A source that fails,
   cannot be reached or answers above 100 MUST score 100.

The highest score stands. When page evidence is switched off and no outside source is configured, the score MUST
be 100.

How evidence becomes a score is the gate's own choice. The reference implementation's default (informative):

| Observation | Adds |
|---|---|
| each of `webdriver`, `untrusted_event`, `agent_marker`, `trap_instruction`, `decoy_pressed`, `self_identified` | 100 |
| each of `click_without_pointer`, `text_without_keys`, `pointer_teleport`, `multi_char_key`, `hold_skipped` | 40 |
| each signal name it does not know | 20 |
| the request came less than one second after the token was issued (`too_fast`) | 40 |
| `pointer_moves`, `key_downs` and `touches` are all zero or missing (`no_interaction`) | 40 |

The sum is capped at 100.

### 14.5 Passing without an approval

When the score is below the threshold:

- the gate MUST record the pass in its audit stream before passing the request on, with the subject, the method,
  host and path, the score and the reasons (the reference implementation's event is `wetsign.passed`). If it
  cannot record it, it MUST challenge instead;
- there is no approval, no retry token and no receipt. In `proxy` mode the gate MUST NOT sign the request as a
  release (section 9), so the application cannot mistake it for an approved action;
- the gate passes on the request as received, minus the headers of 14.7.

### 14.6 The `Wetsign-Captcha` header

When the site uses a CAPTCHA service as an outside source, the page sends the token the service's widget gave it:

```http
Wetsign-Captcha: <the widget's token>
```

The header MUST occur once, with a non-empty value of at most 4096 bytes; otherwise the source scores 100 without
asking the service. A page SHOULD send it on the first request only (not on the retry of section 5.3) and only to
the site's own origin. The service's answer MUST be checked for the site's host names and for freshness; any
failure scores 100.

### 14.7 Both headers are for the gate only

`Wetsign-Evidence` and `Wetsign-Captcha` are read by the gate and by nothing else.

- They are not part of the canonical action (section 4).
- A route MUST NOT bind either of them (section 4.1, `headers`). A gate MUST treat a route that tries as
  misconfigured and refuse its requests.
- The gate MUST remove both from everything it passes on to the application, whether the request was approved
  or passed. In `authorizer` mode the gate forwards nothing itself, so the proxy MUST be configured to send both
  to the authorizer and to remove both from what it forwards.

### 14.8 Security considerations

- **A pass is not an approval.** On a `suspected` route an automated request can run with no person involved.
  Sites SHOULD keep `always` for anything that cannot be undone.
- **Evidence can be forged.** Anything that runs its own code in the page, or calls the server directly with a
  page token it fetched, can send observations that look like a person's. The token only stops evidence from
  being invented without a signed-in session, or replayed.
- **Hidden traps are invisible to screenshots.** An agent that acts only on what the screen shows never meets
  them.
- **Real input looks real.** An agent that moves the operating system's real
  pointer and keyboard produces the same events a person does.
- **Failures challenge.** Every missing, malformed, unverifiable or unreachable input scores 100, so failure leads
  to a challenge, never to a pass.

## Change log

- **1, 15 December 2026.** First publication.
- **15 December 2026, after publication.** Section 14 added: an optional extension for routes that ask only when
  a request looks automated (the page token, the `Wetsign-Evidence` and `Wetsign-Captcha` headers). Sections 1 to
  13 are unchanged. The labels `wetsign-action-v1` and `wetsign-challenge-v1` are unchanged.
