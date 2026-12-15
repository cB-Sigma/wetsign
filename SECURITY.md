# Security Policy

## Supported versions

Security fixes are made on the latest release line. Please upgrade to the newest version before reporting.

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Report privately through GitHub: on the repository page, open **Security**, then **Report a vulnerability**, or go straight to <https://github.com/cB-Sigma/wetsign/security/advisories/new>.

Include what you found, how to reproduce it, the version (`wetsign version`, the Go module version or the npm package version), how wetsign was set up (the library or the proxy, which approvers and integrations were switched on, never secret values), and the impact you expect. You can expect an acknowledgement within a few working days. Once a fix is ready, a release and an advisory are published, with credit to you unless you prefer otherwise.

## Scope and design notes

wetsign makes a high-risk action on a website (submit, pay, delete, sign) impossible to complete without a fresh human approval bound to that exact action. Its core is the product's security ([the specification](docs/spec/wire-contract.md)):

- The server stores the canonical action when it is first requested, and hashes its raw bytes.
- The approval answers a challenge derived from a fresh nonce and that action's digest, under a fixed domain label.
- An approval is consumed once, atomically, and only the stored action is executed, never what the browser sends again. Any change to the action voids the approval.
- Approvers are graded: a weaker approver never satisfies a higher tier, configuration can only lower an approver's maximum, and nothing falls back downwards.
- Every integration (state, approvers, receipts, audit, policy, proxies) is optional and fails closed.

**What has and has not been tested.** Nothing in wetsign has been tested against a real computer-use agent yet. The design aims to stop an agent that drives the person's browser from completing a gated action on its own; whether it does so against any particular agent is not established. The claims we make are narrow: an attested hardware key cannot be completed without the key, and the phone page and the same-device passkey remove silent completion, pending tests. Anything not yet tested against a real agent is labelled experimental in the documentation.

Things that are particularly interesting to hear about:

- any way to complete a gated action without a fresh approval, or with an approval made for a different action,
- replaying or reusing an approval, or racing `Store.Take`,
- executing anything other than the stored action,
- a weaker approver satisfying a higher tier, or a configuration that raises an approver's maximum,
- an integration that, on an error, a timeout or an unexpected answer, allows instead of refusing,
- an agent completing an approval silently, with or without the person present,
- any secret, token, retry token or key material that is logged, stored or sent where it should not be.

Out of scope: the security of your identity provider, approver service, state store or proxy themselves, and findings that need wetsign to be configured against the documentation's advice.
