# AGENTS.md

Guidance for coding agents and people working in this repository.

## Read first

The specification in `docs/spec/` (the wire contract: what is hashed, what is signed, what goes over the wire), then
`gate/gate.go` (the middleware), `gate/action.go` (the canonical action and its digest), `gate/store.go` (`Store`,
`Take`), `gate/tier.go` and `gate/approver.go` (tiers and the approver interface), and `cmd/wetsign` (the proxy,
the authorizer and the demo). `docs/research/` explains why the design is what it is.

## Positioning

How wetsign is presented in the README, docs, demos, images and posts. **A human signature on every high-risk action,
wired into what you already run**: a submit, a payment, a delete or a signature on a website cannot complete without a
fresh human approval bound to that exact action. It plugs into what a company already runs: their sign-in for who the
person is, their identity provider, Duo or passkeys for the approval, their Redis, Valkey or Postgres for state, their
proxy (Envoy, Traefik) or their Go code for where it sits, their policy engine for which actions need it, and their
logs for the trail. No new user directory, no audit store of its own, no vendor. Name products as examples of "the one
you already have", never as the only choice. The web component, receipts and the demo are supporting features: they
do not lead.

## Rules

- The core's four duties are never delegated, made optional or loosened: store the canonical action; issue the
  challenge as SHA-256(label || 0x00 || nonce || action digest); consume the approval once, atomically
  (`Store.Take`); execute only the stored action (`Release.Request`), never what the browser sends again. Any change
  to the action voids the approval.
- Hash the raw bytes, never a re-serialisation. The domain labels `wetsign-action-v1` and `wetsign-challenge-v1` are
  part of the published specification in `docs/spec/`; they do not change without a new version of it.
- Approvers are graded. Each adapter's maximum tier is fixed in code (`Info().Max`); configuration (`Config.Caps`) can
  lower it, never raise it. A weaker approver never satisfies a higher tier, and there is no fallback downwards: when
  the approver a tier needs is unavailable, the action is refused.
- Every integration is optional, switched on by its own settings, only narrows, and fails closed: an error, a timeout,
  a missing claim, an unknown status or a malformed body is a refusal. Policy can only raise the tier or deny, never
  lower or allow.
- wetsign brings no users and no audit store. Who the person is comes from the adopter (`Config.Identity`). The only
  state of its own is the built-in approver's credential table.
- No push notifications, email or SMS links by default: they show up on the desktop the agent is watching.
- Enrolment needs a fresh sign-in, and a new credential cannot approve until a cool-down has passed (24 hours by
  default). Attestation is checked for hardware keys.
- Be honest about what is proven. Never write "Skydive-proof" or "agent-proof". Nothing has been tested against
  Skydive or any real computer-use agent. The claims allowed: an attested hardware key cannot be completed without the
  key; the phone page and the same-device passkey remove silent completion (strong friction), pending tests. Anything
  not tested against the real product is labelled experimental in the docs.
- Do not copy the credential-freeze mechanics of Benny Labs' "Human Stamp" (patents pending).
- Tests never contact real third-party services: use in-process fakes. The one exception is the opt-in
  `make test-integration`, which starts real Redis or Valkey, Postgres, Vault, Keycloak, Envoy, Traefik and OPA in
  local containers where Docker is available; `make test` skips it.
- Log with `log/slog` key/value pairs. Never log secrets, tokens, retry tokens or key material.
- No binary files in the repository: text only. `gate/assets/wetsign.js` is generated from `web/` and committed, as
  text, because the Go library embeds it; `make check-assets` (and CI) fails when it is out of date with `web/`.
- No AI or model names and no tool attribution anywhere in the repository, in commit messages or in pull requests.
  Commits are authored by Abhinav Gautam.

## Done means

`make lint`, `make test`, `make vuln` and `make check-assets` pass, and `make e2e` where Playwright and Chromium are
available. Where Docker exists, `make test-integration` passes too for any change to an adapter (state, approvers,
receipts, audit, policy or proxies).
