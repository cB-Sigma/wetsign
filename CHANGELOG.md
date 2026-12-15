# Changelog

Each release is published as the container image `ghcr.io/cb-sigma/wetsign:<version>` (linux/amd64 and
linux/arm64), as the `wetsign` binary for Linux, macOS and Windows on amd64 and arm64, with a `checksums.txt`, on the
[GitHub releases](https://github.com/cB-Sigma/wetsign/releases) page, and on npm as the web component
`@cb-sigma/wetsign`, the Node module `@cb-sigma/wetsign-node`, the React module `@cb-sigma/wetsign-react`, and the six
platform packages that carry the `wetsign` program for the Node module (`@cb-sigma/wetsign-linux-x64`,
`-linux-arm64`, `-darwin-x64`, `-darwin-arm64`, `-win32-x64`, `-win32-arm64`). How to install:
[docs/getting-started/install.md](docs/getting-started/install.md).

## 0.1.0

First pre-release. Everything is new. **Nothing in wetsign has been tested against OpenAI Skydive or any other real
computer-use agent.** The one enforceable claim is that an action requiring an attested hardware security key
cannot be completed without the key. The phone page and the same-device passkey remove silent completion (strong
friction), pending the hands-on tests in [docs/security/agent-test-plan.md](docs/security/agent-test-plan.md).

### Added

**Core and wire contract**

- The gate (`gate`): it stores the canonical action (method, host, path, query, content headers, SHA-256 of the raw
  body, subject, summary), derives the challenge as SHA-256("wetsign-challenge-v1" || 0x00 || nonce || action
  digest), consumes the retry token and the approval once, atomically (`Store.Take`), and releases only its stored
  copy. Any change voids the approval.
- The [wire contract](docs/spec/wire-contract.md), version 1, published 15 December 2026: an RFC 9470-shaped 401
  challenge with an RFC 9457 problem body, the approval endpoints, the `Wetsign-Approval` retry, stable refusal
  codes, receipts and RFC 9421 signed hops.
- Graded approvals: tier 1 (friction), 2 (presence), 3 (presence and display), each with binding, separation and
  display marked verified, asserted or none. Each adapter's maximum is fixed in code; `caps` can only lower it. No
  downward fallback.
- Signed receipts: a compact JWS (`wetsign-receipt+jws`, EdDSA or ES256) per release, with the action, the
  challenge, the grade, the evidence and the deployment mode. `wetsign verify-receipt` checks one.
- Fails closed everywhere: an identity, store, key, policy, approver or audit failure is a refusal. Rate limits per
  subject and bounded attempts per approval.

**Built-in approver** (`approver/builtin`)

- WebAuthn whose challenge is the gate's challenge, in three modes: passkey on this device (tier 1), hardware
  security key with attestation verified against configured roots and an AAGUID allow-list (tier 2, separation
  verified), and a phone page opened by QR code that shows the server's copy of the action (tier 3, separation and
  display asserted).
- Enrolment needs a sign-in from the last 5 minutes; a new credential waits 24 hours before it can approve
  (configurable). Optional refusal of the phone page in a browser that carries the site's session.
- Credentials in memory, in an owner-only JSON file, or in Postgres.

**Deployment modes**

- Go middleware (`gate.Guard`), the strongest mode.
- In-path reverse proxy (`wetsign proxy`), which forwards its stored bytes signed with RFC 9421, and `release.Verify`
  for the application to check that signature and the receipt.
- External authorizer (`wetsign authorizer`) for Envoy `ext_authz` and Traefik ForwardAuth (3.3 or later), shown the
  request body. Path variants of a gated route are refused in both proxy modes.
- YAML configuration with unknown keys refused, `-check`, and route summaries built by strict templates over the
  form, JSON body, query and path.

**Integrations** (each optional, only narrows, fails closed)

- Identity: a trusted header from an authenticating proxy, or a "who am I" endpoint called with the session's
  cookies; `gate.Config.Identity` in Go.
- Approvers: OpenID Connect step-up (`approver/oidc`) with PAR, PKCE, the challenge as nonce, `max_age=0`,
  `prompt=login` and an exact `acr` check; Duo push with Verified Duo Push (`approver/duo`); the bring-your-own
  approver contract (`approver/byo`, [OpenAPI](docs/byo/approver.openapi.yaml), and `examples/byo-approver`); a
  one-time code with purpose text (`approver/otp`) and UPI callback binding (`approver/upi`), Go library only.
- State: Redis or Valkey (`store/redis`) and Postgres (`store/postgres`).
- Receipts: Vault or OpenBao Transit (`receipt/transit`), Ed25519 or ECDSA P-256.
- Audit: JSON lines on standard output, and signed webhooks (`audit/webhook`).
- Policy: Open Policy Agent (`policy/opa`) and AuthZEN 1.0 (`policy/authzen`, with the
  [context schema](docs/policy/authzen-context.md)): raise the tier or deny, never lower or allow.
- Examples for Keycloak, Entra ID, OPA, Envoy, Traefik, nginx and Caddy in `examples/`.

**Web component and demo**

- `@cb-sigma/wetsign`: `wetsignFetch`, `<wetsign-action>`, `<wetsign-dialog>` and `<wetsign-enroll>`, with no runtime
  dependencies. It re-sends the same bytes, refuses multipart and streamed bodies, words buttons with the action,
  shows server text as text only, and has views for passkeys, keys, the phone QR code, an identity provider window,
  code entry and out-of-band approvals. The gate embeds it at `{prefix}wetsign.js`.
- `wetsign demo`: Driftwood, a pretend project-settings product, with deleting a project (tier 1), adding an admin
  (tier 3) and transferring ownership of the workspace (tier 2, verified separation).
- `wetsign keygen` for receipt and hop keys; the install script, container image and release workflow.

**Node and React**

- `@cb-sigma/wetsign-node`: Express 4 and 5 middleware. `createWetsign({ site, origin, identify })`,
  `wetsign.handler()` for the approval endpoints, `wetsign.guard({ tier, message, ... })` per route, and
  `wetsign.json()` / `wetsign.urlencoded()` parsers that keep the exact bytes. The handler runs with the stored
  request and gets the receipt in `req.wetsign`. `owns`, `forward` and `check` for other frameworks. Node 20 or
  later.
- `@cb-sigma/wetsign-react`: `useWetsign()` (a `fetch` that handles the approval), `WetsignProvider`,
  `WetsignButton`, `WetsignEnroll`, `WetsignGuard` and `useWetsignAction`, for React 18 and 19, safe in server
  components.
- Engine mode (`wetsign engine`, `mode: engine`): the gate as a local helper process that the Node module starts
  next to the application. Loopback only, a secret on every call, stops with the application. Not run by hand.
- [Getting started with Node and React](docs/getting-started/node-react.md), and an example app in
  `examples/node-react`.

**Ask only when it looks automated**

- A route can ask every time (`when: always`, the default) or only when the request looks automated
  (`when: suspected`, with a `threshold`, 50 by default). The server scores each request from 0 to 100 from what
  the page observed (the `Wetsign-Evidence` header, tied to a one-time page token from `{prefix}evidence/token`),
  from a request that names itself an AI agent, and from optional outside sources. The highest score stands;
  anything missing, malformed, unverifiable or unreachable counts as 100. Every request let through is recorded
  (`wetsign.passed`, with its score) and has no receipt. Described in
  [docs/how-it-works/when-to-ask.md](docs/how-it-works/when-to-ask.md) and, as an optional extension added after
  the publication of version 1, in section 14 of the [wire contract](docs/spec/wire-contract.md).
- `<wetsign-guard>` and `<WetsignGuard>`: a page-side watcher with traps people never meet: a stop notice, a hidden
  instruction (replaceable with your own `trap-prompt` and `trap-href`, and `trap-reach` for who can find it), an
  invisible decoy button, an optional press-and-hold, and an optional "Are you an AI assistant?" link.
- CAPTCHA score sources (**experimental**): reCAPTCHA v3, Cloudflare Turnstile and hCaptcha can count towards the
  score (`score.sources`, the `Wetsign-Captcha` header). Tested against stand-ins of each service only.

**Docs**

- The documentation site, the threat model, the security model, the agent test plan, approver notes for Indian
  deployments, and the research reports that came before the code.

### Changed

- The sentence a person approves is called `message` everywhere: in the summary on the wire, in receipts, in the
  audit stream, in the Go API and in the YAML. It was called `verb` in early drafts. In the YAML it sits directly
  on the route (`message`, `risk`, `fields`, `allow_unshown_body`), not under a `summary:` key.
- `no_cool_down` can be set in the YAML (`approvers.builtin.no_cool_down`), for demos and local trials only.

### Security review

The verification paths were reviewed independently before this release, by attacking each property with
concrete request sequences. The core held: single use under concurrency, "any change voids", the tier rules,
fail-closed behaviour, WebAuthn and OIDC verification. Ten defects were found around it and fixed, each with a
regression test. The serious ones:

- In proxy and authorizer mode, the summary a person approves could differ from what the application used:
  JSON member names differing only in case, a `charset` parameter, the same name in the query and the body, and
  arrays or booleans where a value is shown. The summary parser now refuses all of these.
- The signed-in page could complete the phone approver through the gate's ordinary endpoint. A phone approval
  is now accepted from the phone endpoint only.
- A request with its method in lower case passed a gated route ungated. It is now refused, as are format
  suffixes on gated paths, and override headers are removed under every spelling.

Request headers can now be bound to the action (`bind_headers`), approver starts are bounded per approval, and
attempts are reserved before an approver is asked.

### Verified against

- Unit tests for everything.
- End-to-end tests in Chromium with virtual authenticators for the passkey and phone flows, tampering, replay and
  cancel (8 scenarios).
- The hardware-key mode by Go tests with a software authenticator and a test attestation CA only, because
  Chromium's virtual authenticator cannot stand in for an attested key. **Not tested with a physical security key.**
- Real Redis 7.0.15, Valkey 8.1.13 and Postgres 16.15.
- Real Vault 1.18.5 Transit and OpenBao 2.7.3 Transit.
- Real OPA 1.23.2. AuthZEN against real Cerbos 0.58.0 for allow and deny; the tier-raise loop against a fake only.
- OIDC step-up against real Keycloak 26.0: PAR, nonce echo, forced re-login, and an `acr` downgrade refused.
- Authorizer mode against real Envoy 1.32.13 and Traefik 3.3.7, 3.4.5, 3.5.6, 3.6.13, 3.7.22, 3.8.0 and 3.8.2.
  Neither proxy strips a client-supplied `Wetsign-Receipt` or the spent `Wetsign-Approval` by default; the example
  configurations add the settings that do. Over-limit bodies: Envoy answers 413, Traefik a bare 401 (not a
  challenge). Authorizer down: Envoy 403, Traefik 500; nothing passes.
- In-path mode behind nginx 1.27.4, checked once by hand, not by a test in the repository.
- Duo, the bring-your-own approver, the audit webhook, OTP and UPI against in-process fakes only.
- The Node and React modules by their own tests, against the real `wetsign` program, on Linux only.
- Asking only when a request looks automated, and the traps: browser automation (Playwright, in real Chromium)
  only. That shows what the page observes for each shape of input, not that it can tell a person from an agent.
  **Not tested against any real AI agent.**

### Experimental

- AuthZEN tier raise (tested against a fake only).
- The Keycloak step-up flow, WebAuthn policy and AAGUID parts of the recipe, and the whole Entra ID recipe.
- Duo.
- OTP and UPI (Go library only; no YAML section).
- Caddy in front of `wetsign proxy` (not run).
- Asking only when a request looks automated (`when: suspected`), the guard and its traps: the signs are hints,
  not proof, and page observations can be forged by anything that runs its own code in the page.
- CAPTCHA score sources (stand-ins only).
- The Node module on macOS and Windows (not tested there).
- Not covered by any test: HTTP/2, HTTP/3, TLS, gRPC `ext_authz`, multipart bodies, streaming and WebSockets.

### Not done

- Aadhaar eSign, a DSC signer helper, Auth0, Okta and privacyIDEA adapters, Secure Payment Confirmation for
  payments, and libraries for languages other than Go and Node. Fastify, Koa and Next.js adapters for the Node
module.

No part of this release has been tested against any real computer-use agent.
