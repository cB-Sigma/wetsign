# Keycloak step-up as a wetsign approver

Use the Keycloak you already run as an approver through the OIDC adapter (`approver/oidc`). The gate sends a
fresh-login request carrying its challenge as the `nonce`, with `max_age=0`, `prompt=login`, PKCE and, where
configured, an essential `acr`; it accepts the result only if the ID token echoes that nonce, carries an
`auth_time` after the challenge was created and, when configured, one of the expected `acr` values.

## What has been tested

`TestIntegrationKeycloak` (`approver/oidc`, run with `WETSIGN_INTEGRATION=1`) runs against
`quay.io/keycloak/keycloak:26.0` in `start-dev` mode with a confidential client and a password-only user. It
proved, on that version:

- Keycloak advertises a pushed authorization request endpoint, and the adapter uses it: the browser URL carries
  only `client_id` and `request_uri`.
- The challenge sent as `nonce` comes back in the ID token, and the adapter approves.
- `max_age=0` with `prompt=login` forces a new login on the same Keycloak browser session: a second approval
  showed the login form again, and its `auth_time` was later than the second challenge.
- A callback for one approval cannot complete another.
- With the client's ACR-to-LoA mapping `{"silver":"1","gold":"2"}`, requesting `silver` is approved. Requesting
  `gold` as an essential claim, which a password-only flow cannot reach, makes Keycloak **issue a token with
  `acr` = `silver` anyway, without an error**; the adapter refuses it. This is the silent downgrade the adapter
  exists to catch.

**Not tested** (experimental, follow at your own judgement): a step-up flow with level-of-authentication
conditions, WebAuthn as the second level, and the WebAuthn AAGUID allow-list. The adapter never sees which
authenticator was used either way; those settings are what you assert when you set `Pinned`.

## 1. Client

Clients, Create client, OpenID Connect:

- Client authentication **on** (confidential; the adapter authenticates with `client_secret_basic`). A public
  client also works; PKCE is used either way.
- Standard flow on; direct access grants, implicit flow and device grant off.
- Valid redirect URI: `{gate origin}{gate prefix}x/oidc-{ID}/callback`, for example
  `https://portal.example/.wetsign/x/oidc-keycloak/callback`.
- Advanced, Proof Key for Code Exchange Code Challenge Method: **S256**.
- Advanced, Pushed authorization request required: **on** (and set `UsePAR: "required"` in wetsign, so the
  gate refuses to start if PAR ever disappears).

## 2. ACR to LoA mapping

Realm settings, General (or the client's Advanced tab), ACR to LoA Mapping, for example:

| ACR value | LoA |
|---|---|
| `password` | 1 |
| `hardware-key` | 2 |

Configure wetsign with `ACRValues: ["hardware-key"]`. The adapter requests it in `acr_values` and as an
essential claim, and accepts only a token whose `acr` is exactly one of `ACRValues`.

## 3. Step-up flow (experimental: not tested)

Authentication, Flows: duplicate `browser` as `browser-stepup`. In its forms sub-flow, replace the single
password step with two conditional sub-flows:

- **Level 1** (Conditional): Condition - Level of Authentication, level `1`, Max Age as you like; Username
  Password Form (required).
- **Level 2** (Conditional): Condition - Level of Authentication, level `2`, **Max Age `0`** so that the second
  factor is asked every time; WebAuthn Authenticator (required).

Bind it to the client (Client, Advanced, Authentication flow overrides, Browser flow: `browser-stepup`) rather
than to the whole realm.

## 4. WebAuthn policy (experimental: not tested)

Authentication, Policies, Webauthn Policy (the one the WebAuthn Authenticator uses):

- Authenticator attachment: **cross-platform** (a roaming security key, not the laptop's platform
  authenticator).
- Attestation conveyance preference: **direct**.
- Acceptable AAGUIDs: the security-key models you issue. Check in your Keycloak version's documentation how it
  validates attestation statements; where it does not verify the chain against a trust store, the AAGUID is what
  the authenticator claims about itself.
- User verification requirement: as your policy needs.

Keys registered before you set the allow-list are not re-checked: re-register them.

## 5. wetsign

```go
a, err := oidc.New(ctx, oidc.Config{
	ID:             "keycloak",
	Label:          "Approve with your security key",
	Issuer:         "https://sso.example/realms/staff",
	ClientID:       "portal",
	ClientSecret:   os.Getenv("PORTAL_OIDC_SECRET"),
	RedirectOrigin: "https://portal.example",
	ACRValues:      []string{"hardware-key"},
	SubjectClaim:   "preferred_username", // whatever equals the subject your Identity function returns
	UsePAR:         "required",
	Pinned:         true, // your assertion: "hardware-key" means steps 3 and 4 are in place
})
```

Without `Pinned` (or without `ACRValues`) the approver is tier 1. With both it is tier 2, separation
**asserted**: the receipt says the gate relied on your configuration, not on anything it verified. It is never
tier 3: Keycloak's login page does not show the action. For a verified tier 2, use the built-in security-key
approver, whose key signs the gate's own challenge.
