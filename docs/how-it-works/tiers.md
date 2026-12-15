# Tiers

A tier is how the person must approve: **1** a passkey on this computer, **2** a security key, **3** their phone.
Each protected route says which tier it needs (`tier` in the configuration). A higher tier counts for a lower one,
unless the route demands [verified separation](#verified-separation).

Behind that short version, an approval is graded. A grade has a **tier** and three properties, each `verified` (checked cryptographically by
the gate itself), `asserted` (rests on configuration or on what another system says) or `none`. The grade is
written into every receipt as it is, so an approval through a phone page or an identity provider carries an honest
label.

| Tier | Name | Proves |
| --- | --- | --- |
| 1 | friction | The approval is fresh and bound to this action. An agent driving the same desktop can plausibly finish it. |
| 2 | presence | A physical act the desktop cannot perform, with no trusted display of the action. |
| 3 | presence and display | The act happens on hardware that also shows the action. |

| Property | Meaning |
| --- | --- |
| `binding` | How the approval is tied to this challenge. `verified` when the gate checked a signature over its own challenge. |
| `separation` | How the gate knows the act happened on hardware the desktop cannot operate. |
| `display` | How the gate knows the person was shown the action off the desktop. Never `verified`: the web gives a site no way to prove what a screen showed. |

!!! warning "Read the tiers with the threat model"
    Nothing has been tested against a real computer-use agent. Until the [agent test plan](../security/agent-test-plan.md)
    is run, read tier 1 and tier 3 as friction, and only an attested hardware key as something the site can enforce.

## Each approver's maximum

The maximum is a literal in each adapter's code (`Info().Max`). `caps` in the configuration can lower it, never
raise it.

| Approver | Package | Maximum | Binding | Separation | Display | Status |
| --- | --- | --- | --- | --- | --- | --- |
| Passkey on this device | `approver/builtin` | 1 | verified | none | none | |
| Hardware security key, attested | `approver/builtin` | 2 | verified | **verified** | none | Go tests with a software authenticator only |
| Phone page by QR code | `approver/builtin` | 3 | verified | asserted | asserted | |
| OpenID Connect step-up | `approver/oidc` | 1; 2 with `acr_values` and `pinned` | asserted | none; asserted when pinned | none | Keycloak tested; Entra experimental |
| Duo push | `approver/duo` | 3 | asserted | asserted | asserted | experimental |
| Bring your own | `approver/byo` | the tier you configure, 1 to 3 | asserted; verified with `verify_key` | asserted at tier 2 and up | asserted at tier 3 | fakes only |
| One-time code | `approver/otp` | 1 | asserted | none | none | experimental, Go only |
| UPI callback | `approver/upi` | 3 | asserted | asserted | asserted | experimental, Go only |

## The rules the gate enforces

- **A result is lowered before it is compared.** The approver's answer is capped to its maximum and to any
  configured cap, then compared with the requirement. A result below the requirement is refused.
- **A tier is only as good as the properties under it.** A tier 2 grade without separation is lowered to tier 1; a
  tier 3 grade without display is lowered to tier 2. A grade with no binding satisfies nothing.
- **The answer names its challenge.** An approver's outcome must state the challenge it verified. The gate compares
  it with the stored one and refuses on any difference or omission.
- **No downward fallback.** The gate never offers an approver that cannot reach the requirement. When none can, the
  action is refused with `no_approver`.
- **Policy only raises.** A policy engine can raise the tier or demand verified separation, or deny. It has no way
  to lower a requirement.

## Verified separation

A route can demand that separation was **verified** by the gate (`verified_separation: true`). Today only an
attested hardware security key meets it.

Tier numbers describe what an approval claims, and the claims are not all equally checkable. A phone page is tier 3
with separation **asserted**: it satisfies a plain tier 2 route. A synced passkey also exists on the desktop, and a
phone mirrored to the desktop is on the desktop; the web gives a site no attested way to rule either out.

So, for an action that must not be approved from the desktop, require:

```yaml
routes:
  - match: DELETE /api/account
    tier: 2
    verified_separation: true
    message: Delete account permanently
    risk: delete
```

## Choosing a tier

| The action | Suggested requirement | Why |
| --- | --- | --- |
| Low value, reversible, but should not happen silently | tier 1 | Stops replay and swapping the action; adds a prompt. |
| A person should see the action on a second device | tier 3 | The phone shows the server's copy. Strong friction, asserted. |
| Must not complete without a person's hardware | tier 2, `verified_separation: true` | The one tier a site can enforce cryptographically. The key shows no action. |

Gate few actions. A correct display does not stop a careless or coached person, and every prompt teaches people to
click through the next one.
