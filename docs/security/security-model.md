# Security model

This page says where each guarantee is enforced in the code, so that it can be reviewed and so that a change
that weakens one is easy to see.

## The core never delegates

| Duty | Where | How |
|---|---|---|
| Store the canonical action | `gate/action.go`, `gate/gate.go` `challenge` | Raw bytes are hashed, never a re-serialisation. Every field is length-prefixed under the label `wetsign-action-v1`. |
| Derive the challenge | `gate/action.go` `deriveChallenge` | `SHA-256("wetsign-challenge-v1" ‖ 0x00 ‖ nonce ‖ action digest)`, with a 32-byte random nonce per approval. |
| Consume once | `gate/gate.go` `redeem` | `Store.Take` on the token, then a compare-and-swap of the approval from `approved` to `consumed`, both before any other check. |
| Execute only the stored action | `gate/api.go` `Release.Request`, `proxy/proxy.go` `forward` | The handler or upstream receives the gate's copy of the method, target, content headers and body. |

An approver is given a `Session` with the challenge and the summary. It never receives the body and has no way
to change the action. Its `Outcome` must name the challenge it verified; `settle` compares that with the stored
one.

## Fail closed

A refusal is the result of: an identity source error; a body over the limit; a summary that cannot be built; a
policy error or timeout; no approver able to reach the tier; a store error anywhere; an approver error; a wrong
or missing challenge in an outcome; a grade below the requirement; an expired challenge or redeem window; a
receipt that cannot be signed or does not verify against the key's own public half; an audit sink that refuses
the release event.

Start-up does not depend on integrations being reachable. A configuration file with an unknown key or a
half-configured integration is an error at start-up.

## Tiers

`gate/tier.go` holds the model. Each adapter returns its maximum from `Info().Max`, a literal in its own source.
`Config.Caps` goes through `capTo`, which can only lower. `Grade.Satisfies` is the single comparison, and a grade
with no binding satisfies nothing. `challenge` refuses with `no_approver` when no approver's maximum meets the
requirement.

## Identity

wetsign has no users. `Config.Identity` is the adopter's function; in proxy and authorizer mode it is a trusted
header from the authenticating proxy, or a "who am I" request to the application carrying the session's
cookies. The subject is inside the action digest and is checked again on the retry.

The trusted-header source is safe only if the proxy in front removes that header from client requests and
nothing else can reach the gate.

## The built-in approver

- The WebAuthn challenge is the gate's challenge, passed to the library unchanged; the library checks origin,
  relying party, signature, flags and the signature counter.
- Assertions are accepted only from the subject's own credentials, of the mode the approver accepts, after the
  cool-down.
- A counter that goes backwards refuses. A hardware key that later reports itself as syncable refuses.
- Enrolment: `signedIn(..., fresh)` demands an `AuthTime` within five minutes; the enrolment state is taken
  from the store, so a response is used once; hardware keys go through `verifyAttestation` (chain to configured
  roots, model allow-list, not backup-eligible, user present).
- The credential table holds public keys and flags. Attestation objects are dropped after verification.
- The phone page takes its token from the URL fragment, which is not sent in requests or written to server
  logs, and removes it from the address bar. The gate stores only the token's hash. The phone endpoints accept
  the token and nothing else, and return the action's summary from the server's stored copy.

## Keys

| Key | Default | Alternative | Used for |
|---|---|---|---|
| Receipt key | Ed25519, generated at start, in memory | A file; Vault or OpenBao Transit | Signing receipts. A Transit outage means no receipt and no release. |
| Hop key | Ed25519, generated at start, in memory | A file | RFC 9421 signatures to the application, to a bring-your-own approver and on audit webhooks. |

Public halves are served at `{prefix}keys`. Retry tokens and phone tokens are random 256-bit values kept only
as SHA-256 hashes.

## What is logged

The audit stream carries one JSON object per event: who, which action (method, host, path, digest, message), which
approver, which tier, why something was refused, and on release the signed receipt. It never carries a retry
token, a phone token, a secret or a request body.

## Reporting

See `SECURITY.md` in the repository.
