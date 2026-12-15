# AuthZEN context for wetsign

wetsign can ask a policy decision point that speaks the
[OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html) whether a gated action
may go ahead (Go package `policy/authzen`). AuthZEN standardises only a boolean `decision`; what a `context`
means is left to the two sides. This page is wetsign's half of that agreement: the `context.wetsign` object in
the request and in the response. The JSON Schema is
[`authzen-context.schema.json`](authzen-context.schema.json).

The policy is optional. It can only deny an action or raise the approval tier the route already demands. It can
never lower a tier or allow what the gate refuses, and every failure is a refusal.

Status: experimental. Allow and deny have been tested against a real decision point (Cerbos 0.58.0). The raise
below has been tested against an in-process fake only.

## The two asks

The gate posts to `<URL>/access/v1/evaluation` twice for each gated action.

1. **Challenge** (`phase: "challenge"`), before any approval is requested.
    - `{"decision": true}`: the route's own tier stands.
    - `{"decision": false, "context": {"wetsign": {"required_tier": N}}}`: not a refusal. The gate asks the person
      for an approval at tier N (and with verified separation if `verified_separation` is true), then asks again.
    - `{"decision": false}` with no `required_tier` and no `verified_separation: true`: the action is refused.
2. **Release** (`phase: "release"`), after the person approved, just before the stored action runs. The request
   carries the approval in `context.wetsign.approval`.
    - `{"decision": true}`: the action runs.
    - `{"decision": false}`: the action is refused and the approval is spent, whatever the response context says.
      A decision point that wants more at this point has to deny; the person starts again.

The gate also checks the approval against the raised tier itself: a decision point cannot be talked into
releasing an approval weaker than the one it demanded.

## Request

```json
{
  "subject":  {"type": "user", "id": "alice@example.com"},
  "action":   {"name": "post", "properties": {"risk": "payment"}},
  "resource": {
    "type": "wetsign_action",
    "id": "portal.example/payments",
    "properties": {
      "host": "portal.example",
      "path": "/payments",
      "query": "",
      "content_type": "application/json",
      "action_digest": "q1pWv6bR2b4Yw3d5kq9cX0n4m8Zt1a7sE2uP6hJ3cLk",
      "message": "Pay 25000 to Acme Ltd",
      "fields": {"amount": "25000", "payee": "Acme Ltd"}
    }
  },
  "context": {
    "wetsign": {
      "version": "1",
      "phase": "challenge",
      "baseline_tier": 1,
      "baseline_verified_separation": false
    }
  }
}
```

- `subject.id` is the signed-in user, as the adopter's identity source tells the gate.
- `action.name` is the HTTP method in lower case. `action.properties.risk` is the summary's risk class:
  `payment`, `delete`, `sign`, `submit`, `change` or `other`.
- `resource.type` is `wetsign_action` unless configured otherwise. `resource.id` is host and path.
- `action_digest` is the action digest of the specification (base64url, no padding). It identifies the exact
  action; any change to the request changes it.
- `message` and `fields` are the summary the person is shown. Fields are an object keyed by label; a summary with two
  fields of the same label is refused rather than sent ambiguously.
- `baseline_tier` (1 to 3) and `baseline_verified_separation` are the route's own requirement.

In the release phase `context.wetsign` also has `phase: "release"` and:

```json
"approval": {
  "approver": "phone",
  "kind": "phone",
  "tier": 3,
  "binding": "verified",
  "separation": "asserted",
  "display": "asserted",
  "approved_at": "2026-12-15T09:00:00Z"
}
```

`tier` is what the approval proved, after the gate capped it to the approver's maximum. `binding`, `separation` and
`display` are `verified`, `asserted` or `none`: how the gate knows each property. `approved_at` is RFC 3339, UTC.

The adapter sends an `X-Request-ID` header. The decision's reference, written into the receipt, is the response's
`X-Request-ID`, else a string `context.id`, else the request ID that was sent.

## Response `context.wetsign`

| Key                   | Type            | Meaning                                                                 |
|-----------------------|-----------------|-------------------------------------------------------------------------|
| `required_tier`       | integer 1 to 3  | With `false` in the challenge phase: obtain an approval at this tier.   |
| `verified_separation` | boolean         | With `false` in the challenge phase: true demands verified separation.  |
| `reason`              | string          | Kept with the decision (up to 200 characters).                          |

All keys are optional. No other key is allowed. Other keys of `context` (`id`, `reason_admin`, a product's own
data) are ignored.

## Failures

Each of these is an error, and the gate refuses the action (`policy_unavailable` before the challenge, a refusal
that spends the approval before release):

- no answer within the timeout (2 seconds by default), a connection error, any HTTP status but 200, a redirect
  (never followed), a response that is not `application/json` or is larger than 1 MiB;
- a body that is not one JSON object, a top-level key other than `decision` and `context`;
- `decision` missing, `null` or not a boolean;
- `context` or `context.wetsign` that is not an object;
- a key in `context.wetsign` not in the table above;
- `required_tier` that is not an integer from 1 to 3, `verified_separation` that is not a boolean;
- `decision: true` together with `required_tier` or `verified_separation: true` (a raise is answered with `false`);
- an unreadable token file.

## Example exchange

A payment above the decision point's limit. The route needs tier 1.

Challenge ask, response:

```json
{"decision": false, "context": {"wetsign": {"required_tier": 3, "reason": "payments above 10000"}}}
```

The gate answers the browser with a challenge at tier 3 and offers only approvers that can reach it. The person
approves on their phone. Release ask, `context.wetsign`:

```json
{"version": "1", "phase": "release", "baseline_tier": 1, "baseline_verified_separation": false,
 "approval": {"approver": "phone", "kind": "phone", "tier": 3, "binding": "verified",
              "separation": "asserted", "display": "asserted", "approved_at": "2026-12-15T09:00:00Z"}}
```

Response:

```json
{"decision": true}
```

The stored action runs, and the receipt names the decision by its reference.

`baseline_tier` in the release ask is the route's own tier, not the raised one: the decision point decides again
from the approval it sees.
