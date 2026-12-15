## What and why

<!-- What does this change, and what problem does it solve? Link the issue if there is one. -->

## How it was tested

<!-- Unit tests, `make e2e`, `make test-integration` (which services), a real deployment (which proxy, approver, store)? -->

## Checklist

- [ ] `make lint`, `make test`, `make vuln` and `make check-assets` pass
- [ ] `make e2e` passes for changes to the web component, the demo or the gate's flow
- [ ] `make test-integration` passes for changes to an adapter (state, approvers, receipts, audit, policy, proxies)
- [ ] New behaviour has tests, including a test for each refusal, not only the successful path
- [ ] The core's four duties are unchanged: the stored action, the challenge, `Store.Take` once, and only `Release.Request` executed
- [ ] No approver's maximum tier is raised, and nothing falls back to a weaker approver
- [ ] Every new integration is optional, only narrows, and fails closed
- [ ] No secret, token, retry token or key material is logged
- [ ] The docs claim nothing that has not been tested; untested behaviour against real agents is labelled experimental
- [ ] `docs/spec/` is updated, with a new version, if anything hashed or sent over the wire changed
