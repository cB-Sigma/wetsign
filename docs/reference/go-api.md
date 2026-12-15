# Go API

The module is `github.com/cB-Sigma/wetsign` (Go 1.26). Full documentation of every package:
[pkg.go.dev/github.com/cB-Sigma/wetsign](https://pkg.go.dev/github.com/cB-Sigma/wetsign).

```sh
go get github.com/cB-Sigma/wetsign@v0.1.0
```

## The core: `gate`

| Name | What it is |
| --- | --- |
| `gate.New(gate.Config) (*Gate, error)` | Builds a gate. Only `Identity` is required; everything else has a safe standalone default. |
| `gate.Config` | `Site`, `Issuer`, `Identity`, `Approvers`, `Caps`, `Store`, `ReceiptKey`, `Audit`, `Policy`, `Prefix` (`/.wetsign/`), `Origins`, `ChallengeTTL` (3 min, at most 15), `RedeemWindow` (60 s), `MaxBody` (1 MiB), `MaxPerMinute` (20), `MaxAttempts` (5), `Scorer`, `RiskSources`, `NoBuiltinEvidence`, `HopKey`, `Mode`. |
| `(*Gate).Guard(Route) func(http.Handler) http.Handler` | The middleware. The wrapped handler runs only with the stored action. |
| `(*Gate).Handler() http.Handler` | The gate's own endpoints: approvals, `wetsign.js`, `keys`, and approvers' extensions under `x/`. Mount it at the prefix. |
| `(*Gate).ReadBody`, `(*Gate).Check(r, route, body) (*Release, *Denial)` | The middleware's two steps, for other routers. Exactly one result is non-nil. |
| `Release`, `(*Release).Request(retry)` | The stored action and its receipt; `Request` rebuilds it as an `*http.Request` to execute. `Passed` is true when a `WhenSuspected` route let the request through without asking (no receipt); `Score` and `Reasons` say why. |
| `gate.Released(ctx) *Release` | The release a handler is running under, or nil when it was not reached through the gate. |
| `Route` | `Require` (a `Requirement`), `Summarize(r, body) (Summary, error)` (run on every attempt), `BindHeaders`, `When` (`WhenAlways`, the default, or `WhenSuspected`) and `Threshold` (1 to 100, default `DefaultThreshold`, 50). |
| `Evidence`, `Scorer`, `DefaultScorer`, `RiskSource`, `Verdict` | Asking only when a request looks automated: the page's observations, the function that scores them (0 to 100), and outside score sources. See [when to ask](../how-it-works/when-to-ask.md). |
| `HeaderEvidence`, `HeaderCaptcha`, `HeaderApproval`, `HeaderReceipt` | The wire contract's header names. |
| `Requirement` | `Tier` and `VerifiedSeparation`. |
| `Summary`, `Field` | `Message`, `Risk`, `Site`, `Fields`: what the person sees, built on the server. |
| `Tier` | `TierFriction` (1), `TierPresence` (2), `TierPresenceDisplay` (3). |
| `Grade`, `Assurance` | `Tier` with `Binding`, `Separation`, `Display`: `Verified`, `Asserted` or `AssuranceNone`. |
| `Identity`, `IdentityFunc` | `Subject`, `DisplayName`, `AuthTime`: your sign-in tells the gate who is asking. |
| `Approver`, `ApproverInfo`, `Session`, `Outcome` | The interface every approver implements: `Info`, `Usable`, `Start`, `Complete`, `Poll`, `Cancel`. `Info().Max` is the fixed maximum. |
| `Extension`, `Host` | For approvers that need HTTP routes of their own under `{prefix}x/{name}/`. |
| `Store`, `MemoryStore` | The five-operation state contract (`Create`, `Get`, `Swap`, `Take`, `Delete`) and the in-memory default. |
| `Policy`, `PolicyInput`, `PolicyDecision` | An optional decision point that can deny or raise, never lower. |
| `Refusal(status, code, detail)` | Lets an approver refuse `Start` with a wire-contract code. |

## Approvers

| Package | Constructor | Notes |
| --- | --- | --- |
| `approver/builtin` | `builtin.New(builtin.Config) (*Builtin, error)`; pass `b.Approvers()` to the gate | Passkey, security key (`HardwareKeys`), phone. `CredentialStore`, `NewMemoryCredentials`, `OpenFileCredentials`. [Built-in](../approvers/builtin.md) |
| `approver/oidc` | `oidc.New(ctx, oidc.Config)` | Reads discovery at construction. [OIDC](../approvers/oidc.md) |
| `approver/duo` | `duo.New(duo.Config)` | Experimental. [Duo](../approvers/duo.md) |
| `approver/byo` | `byo.New(ctx, byo.Config)` | Reads `/capabilities` at construction. [Bring your own](../approvers/byo.md) |
| `approver/otp` | `otp.New(otp.Config)` | One-time code with purpose text; `HTTPSender` is the signed message-provider contract. Experimental, Go only. [India](../approvers/india.md) |
| `approver/upi` | `upi.New(upi.Config)` | UPI callback binding; `Gateway` driver interface, `HMACWebhook` template driver, `FromSummaryFields`. Experimental, Go only. [India](../approvers/india.md) |

## Integrations

| Package | Constructor | Implements |
| --- | --- | --- |
| `identity` | `identity.Header(subject, authTime)`, `identity.Endpoint(identity.EndpointConfig)` | `gate.IdentityFunc` |
| `store/redis` | `redis.New(redis.Options)` | `gate.Store` (Redis 6.2 or later, Valkey; single, cluster or Sentinel) |
| `store/postgres` | `postgres.New(ctx, pool, postgres.Options)`, `postgres.NewCredentials(...)`; call `Migrate` | `gate.Store`, `builtin.CredentialStore` |
| `receipt` | `receipt.NewLocalKey()`, `receipt.LoadLocalKey(path)`; `receipt.Sign`, `receipt.Verify` | `receipt.Key`; the `Receipt` payload and `JWK` |
| `receipt/transit` | `transit.New(transit.Options)` | `receipt.Key` in Vault or OpenBao Transit |
| `audit` | `audit.JSONLines(w)`, `audit.Multi(...)` | `audit.Sink`; the `Event` type and event names |
| `audit/webhook` | `webhook.New(webhook.Config)` | `audit.Sink` with signed delivery |
| `policy/opa` | `opa.New(opa.Config)` | `gate.Policy` |
| `policy/authzen` | `authzen.New(authzen.Config)` | `gate.Policy` (experimental) |

## Deployment and verification

| Package | What it is |
| --- | --- |
| `proxy` | `proxy.New(proxy.Config)`: the in-path reverse proxy. `Route` (`Pattern`, `Require`, `Summary`), `NewTable`, `Unclean`. The gate must be built with `Mode: gate.ModeProxy`. |
| `authorizer` | `authorizer.New(authorizer.Config)`: the check endpoint for Envoy or Traefik. The gate must be built with `Mode: gate.ModeAuthorizer`. |
| `summary` | `summary.Compile(Template, wildcards...)`: the strict template summaries the YAML routes use; `StrictJSON`. |
| `score/recaptcha`, `score/turnstile`, `score/hcaptcha` | `gate.RiskSource` implementations for the CAPTCHA services. Experimental ([CAPTCHA scores](../integrations/captcha-scores.md)). |
| `engine` | The gate as a local service for libraries in other languages (the Node module). Not for direct use. |
| `release` | `release.Verify(r, body, release.Options)`: for the application behind `wetsign proxy`, checks the gate's signature and that the receipt describes this request. |
| `httpsig` | RFC 9421 signing and verification in wetsign's narrow profile (Ed25519, RFC 9530 `Content-Digest`). `NewKey`, `LoadKey`, `Sign`, `Verify`. For receivers of the bring-your-own, OTP sender and audit webhook calls. |

`internal/` packages (the YAML configuration, the demo) are not part of the API.

## A middleware example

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
mux.Handle("/.wetsign/", g.Handler())
mux.Handle("DELETE /api/projects/{id}", g.Guard(gate.Route{
	Require: gate.Requirement{Tier: gate.TierFriction},
	Summarize: func(r *http.Request, body []byte) (gate.Summary, error) {
		return gate.Summary{Message: "Delete project " + r.PathValue("id") + " permanently", Risk: "delete"}, nil
	},
})(http.HandlerFunc(deleteProject)))
mux.Handle("POST /api/admins", g.Guard(gate.Route{
	Require: gate.Requirement{Tier: gate.TierFriction},
	When:    gate.WhenSuspected, // ask only when the request looks automated
	Summarize: func(r *http.Request, body []byte) (gate.Summary, error) {
		var in struct{ Email string `json:"email"` }
		if err := json.Unmarshal(body, &in); err != nil { // the same bytes your handler will read
			return gate.Summary{}, err
		}
		return gate.Summary{Message: "Add " + in.Email + " as an admin", Risk: "change"}, nil
	},
})(http.HandlerFunc(addAdmin)))
```

With more than one replica, add a shared `Store` (and Postgres credentials for the built-in approver), a stable
`ReceiptKey` and `HopKey`, and an `Audit` sink that reaches your logs.
