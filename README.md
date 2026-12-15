# wetsign

**A human signature on every high-risk action, wired into what you already run.**

[![CI](https://github.com/cB-Sigma/wetsign/actions/workflows/ci.yml/badge.svg)](https://github.com/cB-Sigma/wetsign/actions/workflows/ci.yml)
[![Docs](https://github.com/cB-Sigma/wetsign/actions/workflows/docs.yml/badge.svg)](https://cb-sigma.github.io/wetsign/)
[![Go version](https://img.shields.io/github/go-mod/go-version/cB-Sigma/wetsign)](go.mod)
[![License](https://img.shields.io/github/license/cB-Sigma/wetsign)](LICENSE)

A submit, a payment, a delete or a signature on your website cannot complete without a fresh approval by a person,
bound to that exact action. wetsign plugs into what you already run: your sign-in for who the person is, passkeys,
your identity provider or Duo for the approval, Redis, Valkey or Postgres for state, Envoy, Traefik or your Go code
for where it sits, your policy engine for which actions need it, and your logs for the trail. No new user
directory, no audit store of its own, no vendor.

AI computer-use agents now drive the user's own logged-in browser. They see the whole desktop and act through the
pointer and keyboard, so the server sees an ordinary session with the right cookies. Telling the agent from the
person is not something wetsign attempts. It gates the action instead: the first request for a gated action is
always refused, the server keeps its own copy of the action, and only that copy runs, once, after a person approved
exactly it.

The principle is old. Dynamic linking for payments (EU PSD2) has required since 2019 that an authentication code be
bound to the amount and the payee, and that any change voids it. wetsign applies the same idea to ordinary HTTP
requests, with an open [wire contract](docs/spec/wire-contract.md), no native app and no cooperation from the agent.

> **What has been proven, and what has not.** Nothing in wetsign has been tested against OpenAI Skydive or any other
> real computer-use agent. One claim is enforceable: an action that requires an **attested hardware security key**
> cannot be completed without the key. That is the only tier a site can enforce cryptographically. The **phone
> page** and the **same-device passkey** remove silent completion: they are strong friction, pending the hands-on
> tests in the [agent test plan](docs/security/agent-test-plan.md). Read the
> [threat model](docs/security/threat-model.md) before you rely on any tier.

## How it works

1. **The first request is refused.** The gate computes the canonical action (method, host, path, query, content
   headers, a SHA-256 of the raw body bytes, the signed-in subject and a summary built on the server), stores it with
   a random nonce, and answers `401` with a challenge: `SHA-256("wetsign-challenge-v1" || 0x00 || nonce || action
   digest)`.
2. **The page shows what is being approved.** The web component (or your own page) shows the server's summary,
   "Pay ₹5,000 to Acme Ltd", and the ways of approving that can reach the tier the route requires. Nothing weaker is
   offered.
3. **A person approves that challenge.** A passkey or security key signs the challenge itself; a phone opened by
   QR code fetches the stored action from the server, shows it, and signs; an identity provider, Duo or your own
   service answers for its own channel. The gate checks the answer names its exact challenge.
4. **The same request is sent again** with a single-use retry token in the `Wetsign-Approval` header. The token goes
   only to the session that asked, never to the phone or the approver.
5. **Only the stored action runs.** The gate consumes the token atomically, recomputes the action and compares it,
   signs a receipt, writes the audit event, and releases its own stored copy. Any change voids the approval. A
   failure anywhere refuses.

```mermaid
sequenceDiagram
    autonumber
    actor H as Person
    participant D as Desktop browser (an agent may drive it)
    participant G as wetsign gate
    participant K as Security key
    participant P as Phone
    participant A as Application

    D->>G: POST /api/pay (the action)
    G->>G: Store the action, a random nonce, an expiry
    G-->>D: 401 with the challenge = hash(nonce + action digest) and the summary
    alt Security key: tier 2, separation verified
        D-->>H: Shows the summary, asks for a touch
        H->>K: Touches the key
        K-->>D: Signature over the challenge
        D->>G: Hands the signature to the gate
    else Phone page: tier 3, separation and display asserted
        D-->>H: Shows a QR code for this approval
        H->>P: Scans it
        P->>G: Fetches the stored action
        G-->>P: The summary, from the server's copy
        H->>P: Fingerprint or face on the phone
        P->>G: Signature over the challenge
    end
    G-->>D: Single-use retry token, to the session that asked
    D->>G: The same request again, with Wetsign-Approval
    G->>G: Take the token once, recompute and compare, sign the receipt, audit
    alt The same action
        G->>A: The stored action, with its receipt
    else Anything changed, expired or reused
        G-->>D: Refused, start again
    end
```

## Tiers

Every approval is graded by what the gate itself can check. Each approver's maximum is fixed in its code;
configuration can lower it, never raise it. A weaker approver never satisfies a higher tier, and there is no
fallback downwards: when no configured approver can reach a route's tier, the action is refused.

| Tier | Name | Built-in approver | What it proves |
| --- | --- | --- | --- |
| 1 | friction | Passkey on the same device | The approval is fresh and bound to this exact action. Stops replay and action swapping. Not proof of a person. |
| 2 | presence | Hardware security key, attestation verified at enrolment | **Cannot be completed without the key.** Separation verified. The key shows no action. |
| 3 | presence and display | Phone page opened by QR code | Removes silent completion by something that controls only the desktop. Separation and display **asserted**: a synced passkey or a mirrored phone would pass. |

A route can also demand *verified separation*. Today only an attested hardware key meets it, so use
`tier: 2` with `verified_separation: true` for anything that must not be approved from the desktop. See
[Tiers](docs/how-it-works/tiers.md).

## Integrations

Each one is optional, switched on by its own settings, only narrows, and fails closed: an error, a timeout, a
missing claim or an unknown answer is a refusal. Products are named as examples of the one you already have.

| What you already run | What wetsign does with it |
| --- | --- |
| **Sign-in**: your application's session, or an authenticating proxy (oauth2-proxy, an ingress with OIDC) | tells the gate who is asking: a Go function, a trusted header, or a "who am I" URL the gate calls with the session's cookies. wetsign has no users of its own |
| **Passkeys and security keys** (WebAuthn) | the built-in approver: a passkey on this device (tier 1), an attested security key (tier 2, verified), a phone page by QR code (tier 3, asserted) |
| **Identity provider**: Keycloak, Microsoft Entra ID or another OpenID Connect provider | a forced fresh sign-in whose `nonce` is the challenge, with an exact `acr` check. Tier 1, or tier 2 asserted when you pin the `acr` to a hardware factor. Tested against Keycloak 26.0; the Entra recipe is **experimental** |
| **Duo** | a push to the enrolled phone with the action as push info, and Verified Duo Push by default. Tier 3, asserted. **Experimental** |
| **Your own approval app** (a citizen app, a bank's signing app, a workflow tool) | four signed HTTP operations ([OpenAPI](docs/byo/approver.openapi.yaml)); an Ed25519 signature over the challenge makes the binding verified |
| **Redis, Valkey or Postgres** | pending approvals shared between replicas; Postgres can also hold the built-in approver's credential table |
| **Vault or OpenBao Transit** | signs receipts; the private key never leaves the vault |
| **Open Policy Agent** or an **AuthZEN** decision point (Cerbos and others) | decides which actions need more: it can raise the tier or deny, never lower or allow. AuthZEN is **experimental** |
| **Logs and SIEM** | one JSON line per event on standard output, and optionally signed webhooks (RFC 9421) to any HTTPS receiver |
| **Envoy, Traefik** (3.3 or later) | consult the gate as an external authorizer that is shown the request body (`ext_authz`, ForwardAuth with `forwardBody`). Tested against real Envoy 1.32.13 and Traefik 3.3.7 to 3.8.2 |
| **nginx, Caddy**, anything else in front | send the traffic through `wetsign proxy` (their auth hooks do not show the body). nginx checked by hand; Caddy **experimental** |
| **SMS or messaging service**, **UPI payment gateway** | a one-time code with the action's words (tier 1) and UPI callback binding (tier 3, asserted). Go library only, **experimental**: see [India](docs/approvers/india.md) |

## Deployment modes

No proxy can hold a request while a person decides, so the first attempt is always refused and the page sends the
request again. Where the gate sits decides how far its guarantee reaches, and every receipt says which mode it was.

| Mode | The gate | On release | Use it with |
| --- | --- | --- | --- |
| **Go middleware** (`gate.Guard`) | runs inside your Go application | your handler runs with the gate's stored request | Go applications. The strongest mode |
| **In-path proxy** (`wetsign proxy`) | is the reverse proxy in front of the gated routes | forwards its own stored bytes, signed (RFC 9421) with the receipt | any application; nginx, Caddy and others in front of it |
| **Authorizer** (`wetsign authorizer`) | is consulted by Envoy `ext_authz` or Traefik ForwardAuth, shown the body | compares digests; the proxy forwards its own bytes with the receipt | Envoy, Traefik. The guarantee rests on the proxy sending the same bytes it forwards |

## Quick start

### Run the demo

The demo is a small fake portal with three gated actions: a payment (tier 1), a tax filing (tier 3) and an account
deletion (tier 2, verified separation). Install the `wetsign` binary from a release (Linux and macOS; it checks the
download against the release's `checksums.txt`):

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wetsign/main/scripts/install.sh | sh
wetsign demo
```

or run it from a checkout with Go 1.26:

```sh
go run ./cmd/wetsign demo
```

Open <http://localhost:8080> (passkeys need `localhost` or HTTPS), then:

1. Sign in with any user name. There is no password: the demo's sign-in stands in for yours.
2. Open **Security** and add a passkey on this device. The demo lets a new credential approve at once; the
   production default is a 24-hour wait.
3. On the **Dashboard**, click **Pay ₹5,000 to Acme Ltd**. The first request is refused, the dialog shows the
   server's summary, and you approve with your passkey. The same request is sent again and runs once. **What just
   happened** explains the signed receipt; the terminal shows the audit events.
4. Click **Delete account permanently**. It is refused: the demo has no hardware-key roots configured
   (`-key-roots`, `-key-aaguids`), so no approver can reach tier 2 with verified separation, and there is no weaker
   fallback.

The filing needs a phone that can reach the demo over HTTPS: see the [quick start](docs/getting-started/quickstart.md).

### Gate a route in Go

```go
b, err := builtin.New(builtin.Config{RPID: "portal.example", Origins: []string{"https://portal.example"}})
if err != nil {
	log.Fatal(err)
}
g, err := gate.New(gate.Config{Site: "Example portal", Identity: currentUser, Approvers: b.Approvers()})
if err != nil {
	log.Fatal(err)
}
mux := http.NewServeMux()
mux.Handle("/.wetsign/", g.Handler()) // the approval endpoints, the script and enrolment
mux.Handle("POST /api/pay", g.Guard(gate.Route{
	Require: gate.Requirement{Tier: gate.TierFriction},
	Summarize: func(r *http.Request, body []byte) (gate.Summary, error) {
		f, err := url.ParseQuery(string(body)) // the same bytes your handler will read
		if err != nil {
			return gate.Summary{}, err
		}
		return gate.Summary{Verb: "Pay ₹" + f.Get("amount") + " to " + f.Get("payee"), Risk: "payment"}, nil
	},
})(http.HandlerFunc(pay)))
log.Fatal(http.ListenAndServe(":8080", mux))
```

`currentUser` is your own sign-in: a `func(*http.Request) (gate.Identity, error)`. The packages are
`github.com/cB-Sigma/wetsign/gate` and `github.com/cB-Sigma/wetsign/approver/builtin`. Not using Go? Put
`wetsign proxy` in front of your application with a YAML file such as
[examples/config/proxy.yaml](examples/config/proxy.yaml).

### Add the page side

The gate serves the web component at `{prefix}wetsign.js`; it is also on npm as `@cb-sigma/wetsign`.

```html
<script src="/.wetsign/wetsign.js"></script>

<wetsign-action label="Pay ₹5,000 to Acme Ltd" risk="payment" enroll-url="/security">
  <form action="/api/pay" method="post">
    <input name="payee" value="Acme Ltd">
    <input name="amount" value="5000">
    <button type="submit"></button>
  </form>
</wetsign-action>

<!-- on your security page: list, add and remove ways of approving -->
<wetsign-enroll endpoint="/.wetsign/" sign-in-url="/login"></wetsign-enroll>
```

The page is a courtesy, not a control: everything holds if it is skipped, scripted or repainted.

## What it does not do

- **It does not detect agents**, and it does not prove that a person understood what they approved.
- **The in-page summary is not a trusted display.** It is drawn on the screen an agent watches.
- **Synced passkeys and mirrored phones** defeat the phone tier's separation. It is strong friction, not proof of
  a second device.
- **A coached or careless person** still approves. Gate few actions, and word them plainly.
- **It does not protect the session**, the account, or actions that are not gated. An application reachable around
  the gate is unprotected: use the network, or verify the gate's signature and receipt
  ([`release.Verify`](https://pkg.go.dev/github.com/cB-Sigma/wetsign/release)).
- **Not analysed:** WebSockets and streamed actions, request smuggling between a proxy and the gate, HTTP/2 and
  HTTP/3 normalisation. Batch endpoints need a summary that shows every operation.

## Status

**0.1.0, a first pre-release.** What was verified, and against what:

| Area | Verified against |
| --- | --- |
| Core, wire contract, every adapter | Unit tests |
| Passkey and phone flows in a browser | End-to-end tests in Chromium with virtual authenticators: 8 scenarios, including tampering, replay and cancel |
| Hardware security key | Go tests with a software authenticator and a test attestation CA only. **Not tested with a physical key** (Chromium's virtual authenticator cannot stand in for an attested one) |
| State | Real Redis 7.0.15, Valkey 8.1.13 and Postgres 16.15 |
| Receipts | Real Vault 1.18.5 Transit and OpenBao 2.7.3 Transit |
| Policy | Real OPA 1.23.2. AuthZEN allow and deny against real Cerbos 0.58.0; the tier raise against a fake only (**experimental**) |
| OIDC step-up | Real Keycloak 26.0: PAR, nonce echo, forced re-login, an `acr` downgrade refused. The Keycloak step-up, WebAuthn and AAGUID parts of the recipe, and the whole Entra recipe, are untested (**experimental**) |
| Authorizer mode | Integration tests against real Envoy 1.32.13 and Traefik 3.3.7, 3.4.5, 3.5.6, 3.6.13, 3.7.22, 3.8.0 and 3.8.2 ([Envoy](examples/envoy/README.md), [Traefik](examples/traefik/README.md)) |
| In-path proxy behind nginx, Caddy | nginx 1.27.4 checked once by hand, not by a test in the repository ([nginx](examples/nginx/README.md)). Caddy not run (**experimental**, [Caddy](examples/caddy/README.md)) |
| Duo (**experimental**), bring-your-own approver, audit webhook | In-process fakes only |
| OTP and UPI (**experimental**) | In-process fakes only |
| Any real computer-use agent | **Nothing.** See the [agent test plan](docs/security/agent-test-plan.md) |

Not done yet: Aadhaar eSign, a DSC signer helper, Auth0, Okta and privacyIDEA adapters, Secure Payment
Confirmation, and middleware for languages other than Go.

## Documentation

**Docs site: <https://cb-sigma.github.io/wetsign/>**. The same pages are in [docs/](docs/).

- [Quick start](docs/getting-started/quickstart.md) and [Install](docs/getting-started/install.md)
- [How it works](docs/how-it-works/overview.md), [Tiers](docs/how-it-works/tiers.md),
  [Deployment modes](docs/how-it-works/deployment-modes.md)
- [Threat model](docs/security/threat-model.md), [Security model](docs/security/security-model.md),
  [Agent test plan](docs/security/agent-test-plan.md)
- [Wire contract](docs/spec/wire-contract.md): the open, dated specification any language can implement
- [Configuration](docs/reference/configuration.md): every YAML key
- [CHANGELOG.md](CHANGELOG.md)

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

wetsign is licensed under the [Apache License 2.0](LICENSE). Third-party notices are in [NOTICE](NOTICE).
