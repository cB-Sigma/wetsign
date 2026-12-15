# Bring your own approver

A system with no adapter (a citizen app, a bank's signing app, a ticketing or workflow tool) can approve actions by
implementing four HTTP operations. The gate is the client; your service is the server. Package `approver/byo`.

The contract is the OpenAPI document [approver.openapi.yaml](../byo/approver.openapi.yaml). A reference service, which
prints each action in its terminal and approves on "y", is
[examples/byo-approver](https://github.com/cB-Sigma/wetsign/tree/main/examples/byo-approver).

Status: tested against in-process fakes and the reference service only.

## The four operations

| Operation | Purpose |
| --- | --- |
| `GET {base}/capabilities` | What the service shows and where the act happens: `name`, `shows_action`, `separate_device`, optional `max_tier`. Read once, at start-up. |
| `POST {base}/approvals` | The gate sends the challenge, the action digest, the summary, the subject, the required tier, the expiry and the requester (site and host). The service answers with its own approval ID, and optionally a `message`, a `code` or a `url` for the page. |
| `GET {base}/approvals/{id}` | `pending`, `approved`, `denied` or `expired`. `approved` counts only if the response echoes the exact challenge. |
| `DELETE {base}/approvals/{id}` | Cancel. Best effort: the gate has already voided the challenge. |

A timeout, an HTTP error, a malformed body or an unknown status is a refusal. A service that cannot be read at
start-up does not stop the gate; the approver then refuses every approval.

## Every request is signed

The gate signs every request with an RFC 9421 HTTP Message Signature, Ed25519, label `wetsign`, tag
`wetsign-approver`, covering `@method`, `@authority`, `@path`, `@query`, and on requests with a body `content-digest`
and `content-type`. The key is the gate's hop key, published at `{prefix}keys` with `use: "hop"`. Your service must
verify the signature, the tag, the covered components, the age (under 60 seconds) and the body digest before acting.
Go services can use `httpsig.Verify` from the wetsign module.

Set `hop_key_file` so the key survives a restart; without it a new key is generated at every start.

## Grading

You configure the most the service can prove, `tier` 1, 2 or 3. That is the ceiling, fixed when the approver is
built.

| | Binding | Separation | Display |
| --- | --- | --- | --- |
| tier 1 | asserted | none | none |
| tier 2 | asserted | asserted | none |
| tier 3 | asserted | asserted | asserted |
| with `verify_key` | **verified** | as above | as above |

- **What the service declares can lower a grade, never raise it.** `separate_device: false` limits an approval to
  tier 1, `shows_action: false` to tier 2, and `max_tier` to that tier.
- **A signature makes the binding verified.** With `verify_key` set, every approval must carry an Ed25519 signature,
  base64url, over the bytes `"wetsign-approver-v1" || 0x00 || challenge` (the 32 raw bytes). The gate checks it
  against that key.
- **A different approver.** `require_different_approver: true` demands `approver_subject` on every approval, and
  refuses one equal to the requester. It narrows the risk for workflow tools where anyone in a team can approve.

A service whose approvals can be given from the requester's own browser is tier 1, whatever you configure.

## Set it up

```yaml
hop_key_file: /etc/wetsign/hop-key.pem          # wetsign keygen -out /etc/wetsign/hop-key.pem
approvers:
  byo:
    - id: signing-app
      label: Approve in the signing app
      url: https://approver.example/wetsign
      tier: 3
      verify_key: "<the service's Ed25519 public key, base64url>"
      # require_different_approver: true
      # timeout: 10s
```

`url` must use https unless the host is `localhost` or a loopback address. `approvers.byo` is a list. Every key is in
[Configuration](../reference/configuration.md#approversbyo).

## What the service must show

`summary.message`, `summary.site` and every field, as plain text, never as HTML. A short fingerprint of the challenge
(its first eight hex digits, for example) makes an approval of the wrong request noticeable.
