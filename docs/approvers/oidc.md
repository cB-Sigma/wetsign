# OpenID Connect step-up

Use the identity provider you already run (Keycloak, Microsoft Entra ID or another OpenID Connect provider) as an
approver. The gate asks it for a fresh sign-in bound to the gate's challenge: a "step-up". Package `approver/oidc`.

| Status | |
| --- | --- |
| Keycloak 26.0 | **Tested** against a real instance: PAR, the nonce echo, forced re-login, and an `acr` downgrade refused |
| Keycloak step-up flow, WebAuthn policy, AAGUID allow-list | **Experimental**: not tested |
| Microsoft Entra ID | **Experimental**: not tested against a real tenant |
| Other providers | the adapter follows OpenID Connect; untested |

## What the gate sends, and what it accepts

- The challenge travels as the `nonce`. The sign-in is forced with `max_age=0` and `prompt=login`, with PKCE (S256)
  always, and with a pushed authorization request when the provider advertises one (`par: auto`).
- With `acr_values` set, they are requested as `acr_values` and as an essential claim, and they are the exact set
  accepted back.
- The returned ID token must echo the nonce, carry an `auth_time` later than the challenge, name the gate's subject
  in `subject_claim`, and, when configured, carry one of the `acr_values` and one of `accept_amr`. Anything missing
  or unexpected is a refusal.
- The provider redirects to `{origin}{prefix}x/oidc-{id}/callback`, where `origin` is the first of `origins`.
  Register that URI at the provider. A callback for one approval cannot complete another.

The page opens the provider in a window and polls; the retry token goes to the session that asked.

## Its tier

| Configuration | Maximum | Binding | Separation |
| --- | --- | --- | --- |
| default | tier 1 | asserted | none |
| `acr_values` and `pinned: true` | tier 2 | asserted | **asserted** |

By default it is tier 1: an agent driving the desktop browser can start and plausibly finish a sign-in, and the
token proves neither which authenticator was used nor that anyone saw the action. `pinned: true` is **your
assertion** that the `acr_values` mean a hardware key or a phone factor at the provider; only then, and only with
`acr_values`, is the maximum tier 2, and the receipt says "asserted". It is never tier 3: a sign-in page does not
show the action.

The binding is asserted, not verified: the provider echoes the nonce in a token it signs, but the authenticator
signed the provider's own challenge, not the gate's. For a verified tier 2, use the built-in
[security-key mode](builtin.md#hardware-security-keys).

## Set it up

```yaml
origins: ["https://portal.example"]
approvers:
  oidc:
    - id: keycloak
      label: Approve with your security key
      issuer: https://sso.example/realms/staff
      client_id: portal
      client_secret_file: /run/secrets/oidc-client-secret   # omit for a public client
      acr_values: [hardware-key]
      subject_claim: preferred_username                     # whatever equals the gate's subject
      par: required
      pinned: true
```

`approvers.oidc` is a list: several providers can be configured, each with its own `id`. The provider's discovery
document is read at start-up, so a provider that is down at start is an error at start. Every key is in
[Configuration](../reference/configuration.md#approversoidc).

| Key | Default | Notes |
| --- | --- | --- |
| `scopes` | `openid` | `openid` is always included |
| `acr_claim` | `acr` | `acrs` reads an array, as Entra uses for authentication contexts |
| `subject_claim` | `sub` | in Go, `SubjectMap` can map claims to the subject instead |
| `par` | `auto` | `required` fails `start` when the provider has no PAR endpoint; `off` never uses it |
| `timeout` | `10s` | each call to the provider |

## Recipes

- **Keycloak**: [examples/keycloak](https://github.com/cB-Sigma/wetsign/tree/main/examples/keycloak). The client,
  the ACR-to-LoA mapping, a step-up flow and the WebAuthn policy. The test showed that Keycloak 26.0, asked for an
  essential `acr` a password-only flow cannot reach, **issues a token with the lower `acr` without an error**; the
  adapter refuses it. The step-up flow and WebAuthn parts are not tested.
- **Microsoft Entra ID**: [examples/entra](https://github.com/cB-Sigma/wetsign/tree/main/examples/entra). An
  authentication context, a custom authentication strength pinned to the AAGUIDs of your keys, and a Conditional
  Access policy with sign-in frequency "Every time". Untested: whether Entra emits `auth_time` and `acrs` in the ID
  token, and whether it honours `max_age=0`. If it does not emit them, every approval is refused rather than accepted.

## What it cannot prove

That the person who signed in agreed to this action, which authenticator was used (unless your promise behind
`pinned` holds), or that the sign-in happened off the desktop.
