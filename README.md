# wetsign

**A human signature on every high-risk action, wired into what you already run.**

[![CI](https://github.com/cB-Sigma/wetsign/actions/workflows/ci.yml/badge.svg)](https://github.com/cB-Sigma/wetsign/actions/workflows/ci.yml)
[![Docs](https://github.com/cB-Sigma/wetsign/actions/workflows/docs.yml/badge.svg)](https://cb-sigma.github.io/wetsign/)
[![Go version](https://img.shields.io/github/go-mod/go-version/cB-Sigma/wetsign)](go.mod)
[![License](https://img.shields.io/github/license/cB-Sigma/wetsign)](LICENSE)

wetsign makes sure a person approved the important things your website does: submitting a filing, deleting an
account, signing a document, changing who gets paid. Without that approval, the action does not happen.

Payments usually have this already: your bank or UPI app asks you to approve each one. wetsign brings the same
idea to everything else.

```mermaid
flowchart TB
    subgraph before["Without wetsign"]
        direction LR
        a1["🤖 AI agent<br/>using your browser"] -- "clicks Submit" --> s1["Website"] --> d1["❌ Filing submitted.<br/>Nobody asked you."]
    end
    subgraph after["With wetsign"]
        direction LR
        a2["🤖 AI agent<br/>using your browser"] -- "clicks Submit" --> s2["Website<br/>waits"] -- "asks you" --> p2["🧑 You, on your phone<br/>or security key:<br/><i>Submit GSTR-3B for Nov 2026?</i>"]
        p2 -- "Approve" --> d2["✅ Filing submitted"]
        p2 -- "Ignore or refuse" --> x2["🚫 Nothing happens"]
    end
    before ~~~ after
```

## Why you might need it

AI agents can now use a person's computer for them. They click and type in the person's own browser, already
signed in to your site. To your server, the agent looks exactly like the person.

So an agent can submit, delete or sign on someone's behalf, and neither you nor they may have meant it to. It
might have misunderstood, or a web page might have told it to.

wetsign does not try to spot the agent. It asks for something an agent on the desktop cannot easily give: a
touch on a security key, or an approval on the person's phone, for **this one action**.

## What it does

1. **It puts the action on hold.** When a protected request arrives, nothing happens yet.
2. **It asks the person.** In plain words, taken from the request itself: "Submit GSTR-3B for November 2026?"
3. **The person approves** with a passkey, a security key, or their phone.
4. **Exactly what they approved goes through, once.**

wetsign remembers the request it showed the person, and that is the one it lets through. So nothing can be
swapped in after the approval.

If the request changes after the approval (the form, the period, the figures), the approval is void and nothing
happens. An approval cannot be used twice.

## How sure can you be?

That depends on how the person approves. wetsign labels every approval honestly, and you choose what each action
needs.

| The person approves with | How strong it is |
| --- | --- |
| **A security key** (a small USB or NFC key they touch) | **Strong.** The action cannot complete without a touch on that physical key. This is the only level a website can truly enforce. |
| **Their phone** (they scan a QR code; the phone shows the action and asks for a fingerprint or face) | **Good, with limits.** It stops anything that only controls the desktop. It can be fooled if the phone's passkey is also synced to the computer, or the phone is mirrored to it. |
| **A passkey on the same computer** | **Basic.** It stops an approval being reused or switched to another action. An agent on that computer may still be able to complete it. |

If no strong enough way to approve is set up, wetsign refuses the action. It never quietly accepts a weaker one.

> **Be clear about what is proven.** wetsign has not been tested against any real AI agent, including OpenAI
> Skydive, and the security-key level has not been tested with a physical key. The security-key claim rests on
> how such keys work; the other two levels are strong friction, not proof. The tests that would settle it are
> listed in the [agent test plan](docs/security/agent-test-plan.md). Read the
> [threat model](docs/security/threat-model.md) before you rely on it.

## Try it in two minutes

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wetsign/main/scripts/install.sh | sh
wetsign demo
```

Or, from a checkout with Go 1.26: `go run ./cmd/wetsign demo`

Open <http://localhost:8080>. It is a small pretend portal.

1. Sign in with any name. There is no password.
2. Open **Security** and add a passkey.
3. On the **Dashboard**, try the first action (the demo uses a pretend payment, because it is the one that works
   with a passkey on your own computer). You are asked to approve; then it goes through, once.
4. Click **Delete account permanently**. It is refused, because the demo has no security key set up and wetsign
   will not settle for less.

## Add it to your site

You choose which parts of your site need an approval. Everything else is left alone.

```mermaid
flowchart LR
    B["Browser"] --> W{"wetsign:<br/>is this route<br/>on your list?"}
    W -- "No<br/>/home, /search, /profile,<br/>everything else" --> A["Your application,<br/>unchanged"]
    W -- "Yes<br/>POST /filings<br/>DELETE /account" --> P["Ask the person first"]
    P -- "approved" --> A
```

"Your list" is a few lines. With the proxy, it is a YAML file:

```yaml
routes:
  - match: POST /filings
    tier: 3                          # approve on the phone
    summary:
      verb: "Submit {{.json.form}} for {{.json.period}}"
  - match: DELETE /account
    tier: 2                          # touch a security key
    verified_separation: true
    summary:
      verb: Delete account permanently
```

`verb` is the sentence the person sees. Your application's own code does not change.

There are three ways to put wetsign in place. Pick the one that matches what you run.

| You run | Use | How |
| --- | --- | --- |
| A Go application | The Go library | Wrap the routes you want protected. This is the strongest option. |
| Anything else | `wetsign proxy` | Put it in front of your application and list the routes in a YAML file. nginx and Caddy can sit in front of it. |
| Envoy or Traefik (3.3 or later) | `wetsign authorizer` | Your proxy asks wetsign about each request. |

**In Go:**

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
mux.Handle("POST /api/filing", g.Guard(gate.Route{
	Require: gate.Requirement{Tier: gate.TierFriction},
	Summarize: func(r *http.Request, body []byte) (gate.Summary, error) {
		var f struct{ Form, Period string }
		if err := json.Unmarshal(body, &f); err != nil { // the same bytes your handler will read
			return gate.Summary{}, err
		}
		return gate.Summary{Verb: "Submit " + f.Form + " for " + f.Period, Risk: "submit"}, nil
	},
})(http.HandlerFunc(submitFiling)))
log.Fatal(http.ListenAndServe(":8080", mux))
```

`currentUser` is your own sign-in: a function that says who the request belongs to. wetsign has no users of its
own.

**With the proxy:** start from [examples/config/proxy.yaml](examples/config/proxy.yaml).

**On the page:** one script and one element. It shows the approval dialog and sends the request again afterwards.

```html
<script src="/.wetsign/wetsign.js"></script>

<wetsign-action label="Submit GSTR-3B for November 2026" risk="submit" json>
  <form action="/api/filing" method="post">
    <input name="form" value="GSTR-3B">
    <input name="period" value="November 2026">
    <button type="submit"></button>
  </form>
</wetsign-action>
```

The page part is a convenience. The protection is on the server, and holds even if the page is skipped.

Full steps are in the [quick start](docs/getting-started/quickstart.md).

## It uses what you already have

wetsign brings no user accounts and no log store. Every connection below is optional.

| You already have | wetsign uses it for |
| --- | --- |
| Your sign-in | Knowing who is asking |
| Passkeys and security keys | Approving, with nothing else to set up |
| Keycloak, Microsoft Entra ID or another OpenID Connect provider | Approving through a fresh sign-in |
| Duo | Approving on the phone, with the action shown in the Duo app |
| Your own approval app | Approving through four small HTTP calls |
| Redis, Valkey or Postgres | Remembering pending approvals across servers |
| Vault or OpenBao | Signing the receipts |
| Open Policy Agent or an AuthZEN service | Deciding which actions need a stronger approval |
| Your logs | A record of every approval, as JSON lines or signed webhooks |

Each one can only make wetsign stricter, never looser. If one of them fails, the action is refused.

Every action that runs gets a signed receipt: who approved what, when, and how.

## What it does not do

- It does not detect AI agents.
- It does not prove the person understood what they approved. A careless or tricked person still approves.
- It only protects the actions you list. Everything else on your site works as before.
- If your application can be reached without going through wetsign, it is not protected.

## How much of it is tested

| Part | Tested against |
| --- | --- |
| The core, in a real browser | 8 browser tests: approving, tampering, replay, the phone flow |
| Redis, Valkey, Postgres, Vault, OpenBao, Open Policy Agent, Keycloak, Envoy, Traefik | The real products, in CI |
| Security key | A software stand-in only. **Not a physical key.** |
| Duo, your-own-approval-app, SMS codes, UPI | Stand-ins only. Treat as **experimental**. |
| Microsoft Entra ID, Caddy | Not run. **Experimental.** |
| Any real AI agent | **Nothing yet.** |

The exact versions, and everything that is experimental, are in the [changelog](CHANGELOG.md). The code was
reviewed for security before release; what the review found and fixed is listed there too.

Not built yet: Aadhaar eSign, DSC signing, adapters for Auth0, Okta and privacyIDEA, and libraries for languages
other than Go.

## Learn more

Documentation: **<https://cb-sigma.github.io/wetsign/>**

- [How it works](docs/how-it-works/overview.md), step by step, with the full diagram
- [The approval levels](docs/how-it-works/tiers.md) in detail
- [Where to put it](docs/how-it-works/deployment-modes.md): library, proxy or authorizer
- [Threat model](docs/security/threat-model.md): what it defends against, and what it does not
- [Configuration](docs/reference/configuration.md): every setting
- [The specification](docs/spec/wire-contract.md), for building it in another language

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). Third-party notices are in [NOTICE](NOTICE).
