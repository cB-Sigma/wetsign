# Duo

Use the Duo you already run as an approver. The gate's server sends a push to the person's phone through the Duo
Auth API, with the action's summary as push info, and polls the result of that one transaction over Duo's
authenticated server-to-server channel. The desktop browser is not in the path. Package `approver/duo`.

!!! warning "Experimental"
    Tested against an in-process fake Duo server only, never against a real Duo account.

## What it sends, and what it accepts

- **The push.** `POST /auth/v2/auth` with `factor=push`, `device=auto`, `async=1`, and `pushinfo` built only from
  the stored summary: `Action` (the message), `Site`, each field, and `Check`, a short fingerprint of the challenge.
  Requests are signed with Duo's v5 scheme (HMAC-SHA512) under your secret key.
- **Verified Duo Push**, on by default: the page shows a code that the person types into Duo Mobile, so a
  desktop-only agent cannot approve silently. If Duo does not issue a code, `start` fails rather than fall back to a
  plain push.
- **The result.** `GET /auth/v2/auth_status` for that transaction. Only `result: allow` with `status: allow`
  counts. Bypass users, remembered devices and anything the adapter does not recognise are refused.
- **The user.** The Duo username is the gate's subject as it is (in Go, `Username` can map it).

The page shows Duo's message and the code, and polls. The retry token goes to the session that asked.

## Its tier

| Maximum | Binding | Separation | Display |
| --- | --- | --- | --- |
| tier 3 | asserted | asserted | asserted |

All three rest on Duo: that the push went to the enrolled phone, that Duo Mobile showed the push info, and that the
allow came from a person tapping Approve. Nothing is signed over the gate's challenge, so the binding is to Duo's
transaction. Lower it with `caps` if your Duo setup does not deserve tier 3:

```yaml
caps:
  duo: 1
```

## Set it up

In the Duo Admin Panel, protect an **Auth API** application. Note its API hostname, integration key and secret key.

```yaml
approvers:
  duo:
    api_host: api-XXXXXXXX.duosecurity.com
    integration_key: DIXXXXXXXXXXXXXXXXXX
    secret_key_file: /run/secrets/duo-secret-key
    # id: duo
    # timeout: 10s
```

`secret_key_file` is required; the key is never logged or returned. Every key is in
[Configuration](../reference/configuration.md#approversduo). The label and the Verified Duo Push switch are
settable in Go only (`duo.Config.Label`, `duo.Config.VerifiedPush`).

## What it cannot prove

That the person read the push info, or that the phone is not mirrored onto the desktop. Duo's own enrolment,
bypass and remembered-device policies are Duo's: the adapter refuses what it can see, and trusts the rest.
