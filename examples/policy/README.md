# Example policy for Open Policy Agent

`wetsign.rego` is a small policy for the `policy/opa` adapter. It shows the three things a policy can do:

- **raise**: payments above 10000 (or whose amount cannot be read) need tier 3, an approval on hardware that
  also shows the action; deletes need tier 2 with verified separation (an attested hardware key);
- **deny**: subjects on a blocked list cannot run any gated action;
- **nothing**: everything else keeps the route's own tier.

A policy can never lower a route's tier or allow what the gate refuses. The adapter refuses the action when OPA
does not answer, answers an HTTP error, or returns a document it does not understand.

## Run it

With the `opa` binary:

```sh
opa run --server --addr localhost:8181 examples/policy/wetsign.rego
```

Or in a container:

```sh
docker run --rm -p 127.0.0.1:8181:8181 -v "$PWD/examples/policy:/policy:ro" \
  openpolicyagent/opa:latest run --server --addr :8181 /policy/wetsign.rego
```

Ask it what the gate would ask:

```sh
curl -s -X POST 'http://localhost:8181/v1/data/wetsign/decision?provenance=false' -d '{
  "input": {
    "phase": "challenge",
    "subject": "alice@example.com",
    "action": {"method": "POST", "host": "portal.example", "path": "/payments", "query": "",
               "content_type": "application/json", "risk": "payment", "message": "Pay 25000 to Acme Ltd",
               "fields": {"amount": "25000", "payee": "Acme Ltd"}, "digest": "..."},
    "baseline": {"tier": 1, "verified_separation": false}
  }
}'
# {"result":{"allow":true,"reason":"large payment","required_tier":3}}
```

Then point the gate at it (Go):

```go
p, err := opa.New(opa.Config{URL: "http://localhost:8181"}) // Path defaults to wetsign/decision
// gate.Config{Policy: p, ...}
```

https is required unless OPA runs on localhost. To protect OPA's API with a token, start it with
`--authentication=token` and set `Token` or `TokenFile`. To get a decision ID in every receipt, turn on decision
logging (for example `--set decision_logs.console=true`): the adapter uses OPA's `decision_id` as the decision's
reference.

## Input

```text
input.phase                 "challenge" before approval, "release" just before the action runs
input.subject               the signed-in user
input.action                method, host, path, query, content_type, risk, message, fields (object by label), digest
input.baseline              tier and verified_separation the route demands
input.approval              release only: approver, kind, tier, binding, separation, display, approved_at
```

The same rules serve both phases. In the release phase the gate checks the approval the person gave against the
tier the policy asks for, so a raise that appears only at release refuses an approval below it.

## Result

`data.wetsign.decision` must be an object:

```text
allow                boolean, required        false denies
required_tier        1, 2 or 3, optional      raises the tier
verified_separation  boolean, optional        true demands verified separation
reason               string, optional         kept with the decision
```

An undefined document (OPA answers `{}`, for example when the package is not loaded or the path is wrong), a
missing `allow`, a tier outside 1 to 3 or any other key is a refusal, never an allow. Use `default decision := ...`
as the example does so that the document is always defined.

The payment rule reads the amount from a summary field labelled `amount` holding a plain number. The routes that
gate payments must label it so; a payment without a readable amount is treated as large.

## Tested

`TestIntegrationOPA` in `policy/opa` loads this file into OPA 1.23.2 (`openpolicyagent/opa:latest`) in a local
container and checks the raise, deny and allow cases, an undefined document and a stopped server. Run it with
`WETSIGN_INTEGRATION=1 go test -count=1 -run Integration ./policy/...`.

## The field the policy reads

The example policy reads the payment amount from a summary field labelled `amount` that holds a plain number.
`examples/config/proxy.yaml` labels its field `Amount` and prefixes the value with "₹", for people to read. Used
together as they are, the policy cannot read the amount and treats every payment as large. Add a field for the
policy to the route, for example `{label: amount, value: "{{.form.amount}}"}`.
