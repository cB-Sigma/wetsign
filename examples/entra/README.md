# Microsoft Entra ID step-up as a wetsign approver

> **Experimental: not tested against a real tenant.** The adapter (`approver/oidc`) is tested against an
> in-process fake provider and against Keycloak; nothing below has been run against Entra. Several Entra
> behaviours the adapter depends on are unverified and are marked as such.

The gate sends a fresh-login request with its challenge as the `nonce`, `max_age=0`, `prompt=login`, PKCE, and
an essential `acrs` claim naming an authentication context. It accepts the result only if the ID token echoes
the nonce, carries an `auth_time` after the challenge was created, and lists the expected context in `acrs`. A
token without `auth_time` is refused.

## 1. Authentication context

Entra admin center, Protection, Conditional Access, Authentication contexts: create one, for example `c1`
"wetsign approval", and publish it to apps.

## 2. Custom authentication strength pinned to security keys

Protection, Authentication methods, Authentication strengths, New authentication strength:

- Allow only **Passkeys (FIDO2)**.
- Advanced options: restrict the allowed FIDO2 keys to the **AAGUIDs of the security-key models you issue**.

Do **not** use the built-in "Phishing-resistant MFA" strength. It also accepts Windows Hello for Business and
platform credentials, which live on the same desktop an agent drives; a "hardware key" requirement met by
Windows Hello proves nothing off the desktop. Exclude passkeys held in Microsoft Authenticator or another app on
the same machine for the same reason, unless your AAGUID list already does.

## 3. Conditional Access policy

New policy:

- Users: the people who approve.
- Target resources: Authentication context `c1`.
- Grant: Require authentication strength, the custom strength from step 2.
- Session: Sign-in frequency **Every time**.

Caveat: Entra documents that "Every time" factors in five minutes of clock skew, so two approvals within five
minutes can ride on one sign-in. The adapter guards against this only through `auth_time`: it refuses a token
whose `auth_time` is earlier than the challenge. Whether Entra emits `auth_time` in v2.0 ID tokens (as an
optional claim or otherwise) is **unverified**; if it does not, every approval is refused rather than accepted on
an old sign-in. Whether Entra honours `max_age=0` is also unverified; `prompt=login` is sent as well.

## 4. App registration

- Platform Web, redirect URI `{gate origin}{gate prefix}x/oidc-{ID}/callback`, for example
  `https://portal.example/.wetsign/x/oidc-entra/callback`.
- A client secret (the adapter authenticates with `client_secret_basic`).
- Token configuration: add the optional claims your setup needs (`auth_time` if offered; see step 3).

Entra puts authentication contexts in the `acrs` claim, an array. Whether it appears in ID tokens as well as
access tokens for this request is **unverified**; without it, every approval is refused.

Pushed authorization requests: the adapter uses them only if discovery advertises them (`UsePAR: "auto"`).

## 5. wetsign

```go
a, err := oidc.New(ctx, oidc.Config{
	ID:             "entra",
	Label:          "Approve with your security key",
	Issuer:         "https://login.microsoftonline.com/<tenant-id>/v2.0",
	ClientID:       "<application-id>",
	ClientSecret:   os.Getenv("PORTAL_ENTRA_SECRET"),
	RedirectOrigin: "https://portal.example",
	ACRClaim:       "acrs",
	ACRValues:      []string{"c1"},
	SubjectClaim:   "oid", // or preferred_username: whatever equals your Identity function's subject
	Pinned:         true, // your assertion: c1 means the custom security-key strength of step 2
})
```

The adapter sends `claims={"id_token":{"auth_time":{"essential":true},"acrs":{"essential":true,"value":"c1"}}}`.
Entra adds a context "opportunistically" when its policy is already satisfied, which is why the `auth_time` check
matters.

With `Pinned` the approver is tier 2, separation **asserted**: the token names a policy, never the
authenticator. It is never tier 3: the sign-in page does not show the action.
