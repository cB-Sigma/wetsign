# Audit

wetsign keeps no audit store of its own. It sends its events to where you already keep logs: one JSON object per
line on standard output by default, and optionally signed webhooks to any HTTPS receiver (a log collector, a SIEM's
HTTP input).

**Nothing runs unrecorded.** The `wetsign.released` event is written before the action is released; if any sink
refuses it, the action is refused. The same holds for `wetsign.passed`: if it cannot be written, the request is not
let through, and the person is asked instead.

## Events

| Event | When |
| --- | --- |
| `wetsign.challenged` | a gated request was refused with a challenge; the action is stored |
| `wetsign.started` | an approver was started for a challenge |
| `wetsign.approved` | an approver reported an approval that met the requirement |
| `wetsign.rejected` | an approval attempt was refused (wrong signature, weak tier, denied by the person) |
| `wetsign.released` | the stored action was released; carries the signed receipt |
| `wetsign.passed` | on a route with `when: suspected`, a request looked ordinary and ran without anyone being asked; carries the score ([when to ask](../how-it-works/when-to-ask.md)) |
| `wetsign.refused` | a retry was refused (unknown, used or expired token, changed action, outage) |
| `wetsign.cancelled` | an approval was cancelled |
| `wetsign.enrolled` | a credential was added to the built-in approver |
| `wetsign.removed` | a credential was removed |

## Fields

```json
{"time":"2026-12-15T10:00:00Z","event":"wetsign.released","approval":"kX3v...Q","subject":"alice",
 "method":"DELETE","host":"portal.example","path":"/api/projects/harbor","action_digest":"base64url",
 "message":"Delete project Harbor permanently","approver":"passkey","tier":1,"required_tier":1,
 "receipt_id":"...","receipt":"eyJ..."}
```

| Field | Meaning |
| --- | --- |
| `time`, `event` | always present |
| `approval` | the approval ID |
| `subject` | who, as your identity source said |
| `method`, `host`, `path`, `message` | which action |
| `action_digest` | base64url action digest: it joins every event of one action |
| `approver`, `tier`, `required_tier` | which approver, what it proved, what was required |
| `reason` | why something was refused; on `wetsign.passed` and on a scored `wetsign.challenged`, the reasons behind the score, comma-separated |
| `score` | on `wetsign.passed`, and on `wetsign.challenged` for a route with `when: suspected`: the score, 0 to 100 |
| `receipt_id`, `receipt` | on `wetsign.released`: the signed receipt ([receipts](receipts.md)) |
| `credential` | on enrolment events: the credential's ID, never key material |

Empty fields are left out. The stream never carries a retry token, a phone token, a code, a secret or a request
body.

## Standard output

On unless switched off:

```yaml
audit:
  stdout: false        # only with a webhook: at least one sink is required
```

The server's own logs (start-up, warnings) go to standard error as JSON, so standard output holds only audit
events.

## Signed webhooks

```yaml
hop_key_file: /etc/wetsign/hop-key.pem      # so receivers can pin the key across restarts
audit:
  webhook:
    url: https://siem.example/hooks/wetsign
    timeout: 5s                             # the default
```

Each event is one `POST` with the event as JSON, and:

- `Wetsign-Event`: the event name;
- `Wetsign-Delivery`: a random ID that stays the same across retries, so a receiver can drop duplicates;
- `Content-Digest` (RFC 9530, `sha-256`) and an RFC 9421 signature by the gate's hop key, tag `wetsign-audit`,
  covering `@method`, `@authority`, `@path`, `content-digest`, `content-type`, `wetsign-event` and
  `wetsign-delivery`.

The receiver verifies the signature against the gate's hop key (`use: "hop"` at `{prefix}keys`) and the body digest.
Go receivers can use `httpsig.Verify`.

Delivery:

- `wetsign.released` is sent at once and its delivery error is returned: if it cannot be delivered (after up to
  `timeout`), the action is refused.
- Every other event is queued (1024 by default) and sent in the background with up to 5 retries and exponential
  backoff. A full queue is an error, never a silent drop.
- Events still failing after the last retry are logged (name and delivery ID only) and dropped. The queue is not
  durable, so keep the standard-output sink as well where losing a non-release event matters.

`url` must use https unless the host is `localhost` or a loopback address. Tested against an in-process receiver
only.
