# Overview

wetsign exists for one situation: something other than the account's owner drives the owner's own logged-in
browser. An AI computer-use agent sees the whole desktop and acts through the pointer and keyboard. The server sees
an ordinary session. wetsign does not rely on detecting the agent. It makes a protected action impossible to
complete without a fresh approval bound to that one action, and it grades each approval by what the approval
proves.

The grade is the **tier**: how the person must approve. **1** is a passkey on this computer, **2** a security key,
**3** their phone. See [Tiers](tiers.md).

By default every protected request is asked. A route can instead ask only when the request looks automated; that
is a weaker guarantee, described in [when to ask](when-to-ask.md). The steps below are those of a request that is
asked.

!!! warning "Nothing here has been tested against a real agent"
    The tier assignments rest on documented properties of authenticators and on reasoning, not on observation.
    See the [agent test plan](../security/agent-test-plan.md).

## The roles

| Role | What it is |
| --- | --- |
| **Gate** | The verifier: wetsign. It stores actions, issues challenges, checks approvals and releases actions. It runs inside a Go application, as a reverse proxy, or as an authorizer a proxy consults. |
| **Application** | What carries out the action. |
| **Page** | Whatever in the browser sends the request. It is not trusted: an agent may drive it, repaint it or skip it. |
| **Approver** | A way of asking a person. It answers one question: was this challenge approved. It never sees the request body and never returns a request. |
| **Subject** | The signed-in user, as your existing sign-in tells the gate. wetsign has no users. |

## One action, step by step

1. **A protected request arrives** without a retry token. The gate asks your identity source who it belongs to, reads
   the body up to its limit (1 MiB by default), and builds the summary on the server.
2. **The gate stores the canonical action**: method, host, path and query exactly as received, `Content-Type`,
   `Content-Encoding`, the SHA-256 of the raw body bytes and their length, the subject and the summary. It hashes
   them, each length-prefixed, under the label `wetsign-action-v1`, into the *action digest*. It never hashes a
   re-serialisation of the body.
3. **It derives the challenge** from a fresh 32-byte random nonce: `SHA-256("wetsign-challenge-v1" || 0x00 || nonce
   || action digest)`.
4. **If a policy engine is configured, it is asked.** It can deny, or raise the tier. Then the gate answers `401`
   with `WWW-Authenticate: Bearer error="insufficient_user_authentication"` and a problem body that carries the
   approval: its ID, the challenge, the summary, the requirement, the expiry (3 minutes by default) and the
   approvers that can reach the tier. Nothing runs.
5. **The page starts one approver** (`POST {prefix}approvals/{id}/start`) and completes it: a WebAuthn assertion
   over the challenge posted to `complete`, or a phone, an identity provider, Duo or your own service answering on
   its own channel while the page polls.
6. **The gate settles the approval.** The approver's answer must name the exact challenge it verified. Its grade is
   lowered to the approver's fixed maximum and any configured cap, then compared with the requirement. On success
   the approval is `approved` and a single-use retry token of 256 random bits is issued, only to the session the
   action belongs to. The gate keeps only its hash.
7. **The page sends the same request again** with `Wetsign-Approval: <token>`, within the redeem window (60 seconds
   by default).
8. **The gate releases, in this order:** take the token (once), move the approval from `approved` to `consumed`,
   check the window and the subject, recompute the action and compare the digest, ask the policy engine again with
   the approval, sign the receipt, write the audit event, and release **its own stored copy**. Steps one and two
   come first, so any later failure leaves the approval spent.

Any difference between the retried request and the stored action voids the approval. States only move forward:
`pending` to `approved` to `consumed`, or `pending` to `denied` or `cancelled`.

## The four duties

The gate does these itself and never delegates them to an approver, a policy engine, the page or the application:

1. Store the canonical action.
2. Derive the challenge from the nonce and the action digest.
3. Consume the approval once, atomically (`Store.Take`).
4. Execute only the stored action (`Release.Request`), never what the browser sends again.

The [security model](../security/security-model.md) says where each one is enforced in the code.

## Everything else plugs in, and only narrows

Who the person is, how they are asked, where state, keys, policy and logs live: each is plugged in around the core
and can only narrow. An integration can refuse or demand more; it can never allow more.

- **Optional.** Each integration is off until its settings are present. A half-configured one is an error at
  start-up, never half on.
- **Only narrows.** Policy raises the tier or denies; it cannot lower or allow. A cap lowers an approver's tier;
  nothing raises it.
- **Fails closed.** An error, a timeout, a missing claim, an unknown status or a malformed body is a refusal. A
  store outage, a receipt key that cannot sign, or an audit sink that refuses the release event means the action
  does not run.

## What the page is for

The page is a courtesy to people and to cooperative software, not a control. The web component shows the
server's summary as text, words the button with the action ("Delete project Apollo permanently", never "Submit"), and re-sends
the same bytes. Everything above holds if the page is skipped, scripted or repainted.

## Further reading

- [Tiers](tiers.md): what each approval proves.
- [When to ask](when-to-ask.md): always, or only when the request looks automated.
- [Deployment modes](deployment-modes.md): where the gate sits, and what that costs.
- [Wire contract](../spec/wire-contract.md): the exact bytes, headers and codes.
- [Threat model](../security/threat-model.md): the adversary, the attacks and what stops them.

## The whole exchange

The same steps as a diagram, for the two approvers that happen off the desktop.

```mermaid
sequenceDiagram
    autonumber
    actor H as Person
    participant D as Desktop browser (an agent may drive it)
    participant G as wetsign gate
    participant K as Security key
    participant P as Phone
    participant A as Application

    D->>G: DELETE /api/projects/apollo (the action)
    G->>G: Store the action, a random nonce, an expiry
    G-->>D: 401 with the challenge = hash(nonce + action digest) and the summary
    alt Security key: tier 2, separation verified
        D-->>H: Shows the summary, asks for a touch
        H->>K: Touches the key
        K-->>D: Signature over the challenge
        D->>G: Hands the signature to the gate
    else Phone page: tier 3, separation and display asserted
        D-->>H: Shows a QR code for this approval
        H->>P: Scans it
        P->>G: Fetches the stored action
        G-->>P: The summary, from the server's copy
        H->>P: Fingerprint or face on the phone
        P->>G: Signature over the challenge
    end
    G-->>D: Single-use retry token, to the session that asked
    D->>G: The same request again, with Wetsign-Approval
    G->>G: Take the token once, recompute and compare, sign the receipt, audit
    alt The same action
        G->>A: The stored action, with its receipt
    else Anything changed, expired or reused
        G-->>D: Refused, start again
    end
```
