# Policy

Keep the rules for which actions need more in a policy engine you already run, and have the gate ask it. wetsign
speaks Open Policy Agent's Data API and the OpenID AuthZEN Authorization API 1.0.

A policy is optional. It can **only deny an action or raise the tier** the route already demands. It has no means
to lower a requirement or to allow what the route table refuses. Every failure is a refusal.

| Engine | Package | Status |
| --- | --- | --- |
| Open Policy Agent | `policy/opa` | tested against real OPA 1.23.2 (raise, deny, allow, undefined document, stopped server) |
| AuthZEN decision point (Cerbos and others) | `policy/authzen` | **experimental**: allow and deny tested against real Cerbos 0.58.0; the tier raise against a fake only |

## The two asks

The gate asks twice for each gated action:

1. **Challenge**, before any approval is requested. The answer can let the route's tier stand, raise it (and demand
   verified separation), or deny.
2. **Release**, after the person approved, just before the stored action runs, with the approval's evidence: the
   approver, its kind, its grade and when it was given. Only an allow lets the action run. A raise at this point is
   checked against the approval the person gave, and an approval below it is refused.

The decision's reference (OPA's `decision_id`) is written into the receipt as `policy`.

## Open Policy Agent

```yaml
policy:
  opa:
    url: http://opa:8181
    path: wetsign/decision                 # the default: package wetsign, rule decision
    # token_file: /run/secrets/opa-token   # OPA's --authentication=token
    # timeout: 2s
```

The gate posts to `{url}/v1/data/{path}` with this `input`:

```text
input.phase      "challenge" or "release"
input.subject    the signed-in user
input.action     method, host, path, query, content_type, risk, message, fields (an object by label), digest
input.baseline   tier and verified_separation the route demands
input.approval   release only: approver, kind, tier, binding, separation, display, approved_at
```

`data.wetsign.decision` must be an object:

```text
allow                boolean, required        false denies
required_tier        1, 2 or 3, optional      raises the tier
verified_separation  boolean, optional        true demands verified separation
reason               string, optional         kept with the decision
```

An undefined document (OPA answers `{}` for a path no rule defines), a missing or non-boolean `allow`, a tier
outside 1 to 3 or any other key is a refusal, never an allow. Use `default decision := ...` so the document is always
defined.

A worked policy that raises large payments to tier 3, demands a hardware key for deletes and blocks listed subjects
is in [examples/policy](https://github.com/cB-Sigma/wetsign/tree/main/examples/policy), with how to run it.

## AuthZEN

```yaml
policy:
  authzen:
    url: https://pdp.example
    # token_file: /run/secrets/pdp-token
    # timeout: 2s
```

The gate posts to `{url}/access/v1/evaluation`. The subject is `{"type": "user", "id": <the signed-in user>}`, the
action's name is the request method in lower case with the summary's `risk` as a property, and the resource is of
type `wetsign_action` with the host and path as its ID and the action's details as properties. What wetsign puts in
`context.wetsign` and what it accepts back is defined in [AuthZEN context](../policy/authzen-context.md), with a JSON
Schema.

- Challenge: `{"decision": true}` lets the route's tier stand. `{"decision": false, "context": {"wetsign":
  {"required_tier": N}}}` is not a refusal: the gate asks for an approval at tier N, then asks again. A bare
  `{"decision": false}` denies.
- Release: only `{"decision": true}` runs the action. `false` denies, whatever the context says.

No decision point tested so far can put a `required_tier` in its response by itself, which is why the raise is
experimental.

## Fails closed

A timeout, an HTTP error, a redirect, a body that is not JSON, a missing or non-boolean decision, an out-of-range
tier, and a key this adapter does not know are all refusals (`policy_unavailable` or `policy_denied`). `url` must
use https unless the host is `localhost` or a loopback address. Token files are read on every call, so a rotated
token is picked up.

`policy` takes exactly one of `opa` or `authzen`.
