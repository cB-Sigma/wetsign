# Built-in approver

The built-in approver (`approver/builtin`) is wetsign's own WebAuthn ceremony. Its challenge **is** the gate's
challenge, passed to the WebAuthn library unchanged, so the authenticator's signature covers the action digest
directly. It is what makes the gate work with nothing else configured.

It runs in three modes, graded differently. The grades are fixed in code: configuration can switch a mode off or
lower it with `caps`, never raise it.

| Mode (approver ID) | Kind | Maximum | Claim |
| --- | --- | --- | --- |
| `passkey`: a passkey on this device | `webauthn` | tier 1; binding verified | Stops replay and action swapping. Friction, not proof of a person. |
| `security-key`: an attested hardware key | `webauthn-key` | tier 2; binding and separation verified | **Cannot be completed without the key.** Shows no action: the person approves "something". |
| `phone`: a phone page opened by QR code | `phone` | tier 3; binding verified, separation and display asserted | Removes silent completion by something that controls only the desktop. A synced passkey also exists on the desktop, and the site cannot tell. |

The security-key mode is tested by Go tests with a software authenticator and a test attestation CA only. It has
**not** been tested with a physical key: Chromium's virtual authenticator cannot stand in for an attested one. The
passkey and phone flows are tested end to end in Chromium with virtual authenticators.

## Set it up

```yaml
origins: ["https://portal.example"]
approvers:
  builtin:
    rp_id: portal.example              # the WebAuthn relying party ID: your domain
    credentials: postgres              # memory (default), file, or postgres
    # passkey: false                   # switch a mode off
    # phone: false
    # cool_down: 24h
    # fresh_sign_in: 5m
    # phone_origin: https://m.portal.example
    # refuse_phone_in_signed_in_browser: true
    # hardware_keys:
    #   roots_file: /etc/wetsign/key-roots.pem
    #   aaguids: ["2fc0579f-8113-47ea-b116-bb5a8db9202a"]
```

In Go, `builtin.New(builtin.Config{...})` and pass `b.Approvers()` to `gate.Config.Approvers`. Every key is in
[Configuration](../reference/configuration.md#approversbuiltin).

A mode that is not fully configured is off, never half on. Passkey and phone are on unless switched off; the
security-key mode is off until `hardware_keys` is set.

## Credentials

The credential table is the only state of its own wetsign keeps. It holds public keys and flags; attestation
objects are dropped after verification. The WebAuthn user handle is a hash of the subject, so the subject never
reaches an authenticator.

| `credentials` | Where | Use it for |
| --- | --- | --- |
| `memory` (default) | the process | trying it out. Lost on restart: people must enrol again. A warning is logged. |
| `file` | `credentials_file`, written owner-only | one replica |
| `postgres` | the `{table_prefix}credentials` table of `state.postgres` | several replicas |

Each subject may hold 10 credentials (`MaxCredentials` in Go).

## Enrolment

Adding a credential is the highest-value target: an agent riding a long-lived session would add its own. So:

- **A fresh sign-in.** Adding or removing a credential needs an interactive sign-in from the last 5 minutes
  (`fresh_sign_in`). The gate reads it from your identity source's `AuthTime` (`auth_time` from a header or the
  "who am I" URL). No sign-in time means no enrolment.
- **A cool-down.** A new credential cannot approve anything for 24 hours (`cool_down`). Until then the gate
  answers `cooling_down`. The demo turns this off, and says so; never do that in production.
- **Single use.** The enrolment state is taken from the store when the response arrives, so a response is used
  once. It expires after 5 minutes.
- **The mode is fixed at enrolment.** A passkey credential serves only the passkey mode; a hardware key serves the
  security-key mode and the passkey mode; a phone credential serves only the phone mode, and is created on the phone,
  never on the desktop.

The endpoints are under `{prefix}x/builtin/`: `GET credentials`, `POST credentials/begin`, `POST credentials/finish`,
`DELETE credentials/{id}`, and for phones `POST phone/enrol/begin`. The `<wetsign-enroll>` element drives them
([web component](../reference/web-component.md#wetsign-enroll)). Enrolment and removal are audited (`wetsign.enrolled`,
`wetsign.removed`).

## Approval

- The assertion request lists only the subject's own credentials of the mode, past their cool-down.
- The WebAuthn library checks the origin (one of `origins`), the relying party, the signature, the flags and the
  signature counter. User verification is required for passkeys and phones.
- A counter that goes backwards refuses. A hardware key that later reports itself as syncable refuses.
- The evidence in the receipt carries the credential's public key, the authenticator data, the client data JSON and
  the signature, so anyone can check the assertion again without trusting the gate's key.

## Hardware security keys

The security-key mode needs both a trust anchor and a model list. Without them nothing can be verified, and the
mode stays off.

```yaml
approvers:
  builtin:
    rp_id: portal.example
    hardware_keys:
      roots_file: /etc/wetsign/key-roots.pem      # attestation roots of the key makers you accept, PEM
      aaguids:                                    # the models you accept
        - 2fc0579f-8113-47ea-b116-bb5a8db9202a
      require_user_verification: false            # true also asks for the key's PIN or fingerprint
```

1. **Roots.** Get the attestation root certificates from each maker you accept (for example from the FIDO Alliance
   Metadata Service, or the maker's own documentation) and put them, PEM-encoded, in one file.
2. **AAGUIDs.** List the authenticator models you issue. The AAGUID is in the maker's metadata statement.
3. **Enrol.** At enrolment the gate asks for direct attestation and accepts a credential only if:
    - the format is `packed`, `tpm` or `android-key`, with a full (basic or attestation CA) attestation;
    - the certificate chain verifies against your roots;
    - the AAGUID is on your list;
    - the credential is not backup-eligible (a syncable credential is not bound to a key);
    - the user was present.
4. **Require it.** On the routes that must not be approved from the desktop, set `tier: 2` and
   `verified_separation: true`.

Keys enrolled before you changed the roots or the list are not re-checked: remove and enrol them again.

## The phone page

The phone mode shows the action on a second device. The page on the desktop shows a QR code; the phone opens it and
is its own WebAuthn client.

- The QR code points to `{phone_origin}{prefix}x/builtin/phone#...`. `phone_origin` defaults to the first of
  `origins`; set it when phones reach the gate on another origin, and list it in `origins` too.
- The token is in the URL **fragment**, which is not sent in requests or written to server logs, and the page
  removes it from the address bar. The gate stores only its hash.
- The phone fetches the action's summary from the **server's stored copy**, never from the desktop page, shows it,
  and signs the challenge with a credential enrolled as a phone credential.
- The phone learns only "approved". The retry token goes to the desktop session that asked.
- The receipt records whether the browser that opened the phone page carried a signed-in session of the site
  (`same_browser_session` in the evidence). `refuse_phone_in_signed_in_browser: true` refuses the page in such a
  browser. It is off by default because people are also signed in on their phones.

Why "asserted": a phone credential synced to the desktop (the same passkey provider account) would complete the
page on the desktop, and a phone mirrored onto the desktop is on the desktop. The web gives a site no attested way
to rule either out. Test 5 and 6 of the [agent test plan](../security/agent-test-plan.md) decide how much this
matters.

## What it does not do

- No push notifications, email or SMS links: all of them show up on the desktop the agent is watching.
- The passkey mode cannot prove the approving act happened off the desktop. Whether an agent can finish the
  platform's passkey prompt is untested and varies by platform and passkey provider.
- No mode proves the person understood the action.
