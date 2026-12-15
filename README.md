# wetsign

**A human signature on every high-risk action, wired into what you already run.**

[![CI](https://github.com/cB-Sigma/wetsign/actions/workflows/ci.yml/badge.svg)](https://github.com/cB-Sigma/wetsign/actions/workflows/ci.yml)
[![Docs](https://github.com/cB-Sigma/wetsign/actions/workflows/docs.yml/badge.svg)](https://cb-sigma.github.io/wetsign/)
[![Go version](https://img.shields.io/github/go-mod/go-version/cB-Sigma/wetsign)](go.mod)
[![License](https://img.shields.io/github/license/cB-Sigma/wetsign)](LICENSE)

wetsign makes sure a person really meant the important things done on your website: deleting a project for good,
adding an admin, signing a document, changing who gets paid. Without their approval, the action does not happen.

Payments usually have this already: your bank or UPI app asks you to approve each one. wetsign brings the same
idea to everything else.

```mermaid
flowchart TB
    subgraph before["Without wetsign"]
        direction LR
        a1["🤖 AI agent<br/>using your browser"] -- "clicks Delete" --> s1["Website"] --> d1["❌ Project deleted.<br/>Nobody asked you."]
    end
    subgraph after["With wetsign"]
        direction LR
        a2["🤖 AI agent<br/>using your browser"] -- "clicks Delete" --> s2["Website<br/>waits"] -- "asks you" --> p2["🧑 You, with your passkey,<br/>security key or phone:<br/><i>Delete project Apollo permanently?</i>"]
        p2 -- "Approve" --> d2["✅ Project deleted"]
        p2 -- "Ignore or refuse" --> x2["🚫 Nothing happens"]
    end
    before ~~~ after
```

## Why you might need it

AI agents can now use a person's computer for them. They click and type in the person's own browser, already
signed in to your site. To your server, the agent looks exactly like the person.

So an agent can delete, sign or change things on someone's behalf, and neither you nor they may have meant it to.
It might have misunderstood, or a web page might have told it to.

## Add it to your site

Two small pieces: a wrapper around the part of your page you care about, and one line on the server route behind
it. Everything else on your site is left alone.

```mermaid
flowchart LR
    subgraph page["Your page"]
        G["&lt;WetsignGuard&gt;<br/>around the Delete button"]
    end
    subgraph server["Your server"]
        R["wetsign.guard(...)<br/>on DELETE /api/projects/:id"]
    end
    G -- "the request, plus<br/>what the page noticed" --> R
    R -- "looks like a person" --> OK["✅ Runs"]
    R -- "looks automated,<br/>or you said always ask" --> ASK["🧑 Asks the person first"]
    ASK -- "approved" --> OK
```

**On the server** (Node and Express):

```sh
npm install @cb-sigma/wetsign-node
```

```js
import { createWetsign } from '@cb-sigma/wetsign-node';

const wetsign = createWetsign({
  site: 'Example',
  origin: 'https://app.example',
  identify: (req) => (req.session.user ? { subject: req.session.user, authTime: req.session.signedInAt } : null),
});
app.use(wetsign.handler());

app.delete(
  '/api/projects/:id',
  wetsign.guard({ tier: 1, message: (req) => `Delete project ${req.params.id} permanently` }),
  deleteProject, // your own handler, unchanged
);
```

`identify` is your own sign-in telling wetsign who is asking. `message` is the sentence the person sees.
`tier` is how the person must approve: 1 is a passkey on their computer, 2 a security key, 3 their phone.

**On the page** (React):

```sh
npm install @cb-sigma/wetsign-react
```

```tsx
import { WetsignGuard, useWetsign } from '@cb-sigma/wetsign-react';

function DeleteProject({ id }) {
  const { fetch, waiting } = useWetsign();
  return (
    <WetsignGuard>
      <button onClick={() => fetch(`/api/projects/${id}`, { method: 'DELETE' })}>
        {waiting ? 'Waiting for your approval…' : 'Delete project permanently'}
      </button>
    </WetsignGuard>
  );
}
```

That is all. The approval window, the passkey prompt and the retry are handled for you.

A complete small app, with tests, is in [examples/node-react](examples/node-react). The packages:
[Node](sdk/node/README.md), [React](sdk/react/README.md), and [plain browser](web/README.md) for pages without
React.

## Ask every time, or only when it looks automated

You choose per action.

| Setting | What happens | Use it for |
| --- | --- | --- |
| `when: 'always'` (the default) | The person approves every time. | Anything you cannot undo: deleting, signing, paying. |
| `when: 'suspected'` | People are left alone. An approval is asked only when the request looks automated. | Everyday actions, such as adding an admin. |

How does it know? The guard on the page watches how the action was done and sends what it noticed. The server
turns that into a score from 0 to 100, and asks when the score is 50 or more.

- **Signs it looks for:** clicks with no mouse movement behind them, text that appears without key presses,
  browser automation, a request that names itself an AI agent, a request that arrives with no page behind it.
- **Traps people never meet:** a hidden instruction and an invisible button that only software reading the page
  would follow. You can write your own instruction, for example one that sends the agent off to play a game.
- **The CAPTCHA you already run:** scores from reCAPTCHA, Turnstile or hCaptcha can be added
  ([how](docs/integrations/captcha-scores.md)).

The score is worked out on the server, and a request with no evidence, or with evidence that does not check out,
counts as automated. So skipping the page does not skip the question.

> **These signs are hints, not proof.** A careful agent can look like a person, and none of this has been tested
> against a real AI agent product. Use `when: 'always'` wherever a miss would hurt.

## What an approval is

1. **The action is put on hold.** Nothing happens yet.
2. **The person is asked**, in plain words taken from the request itself: "Delete project Apollo permanently?"
3. **The person approves** with a passkey, a security key, or their phone.
4. **Exactly what they approved goes through, once.**

wetsign remembers the request it showed the person, and that is the one it lets through. If anything about it
changes after the approval, the approval is void. An approval cannot be used twice.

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

## Not on Node?

| You run | Use | How |
| --- | --- | --- |
| A Go application | The Go library | Wrap the routes you want protected. [Quick start](docs/getting-started/quickstart.md) |
| Envoy or Traefik (3.3 or later) | `wetsign authorizer` | Your proxy asks wetsign about each request. [Guide](docs/integrations/proxies.md) |
| Anything else | `wetsign proxy` | Put it in front of your application and list the routes in a [YAML file](examples/config/proxy.yaml). |

Pages without React use one script and the `<wetsign-guard>` element; see the [browser package](web/README.md).

To look around first, there is Driftwood, a small pretend project-settings product:

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wetsign/main/scripts/install.sh | sh
wetsign demo
```

Open <http://localhost:8080>, sign in with any name, add a passkey under **Security**, then on the **Dashboard**
delete a project, add an admin or try to transfer ownership of the workspace.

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

- It does not reliably detect AI agents. The signs it looks for are hints; the approval is the protection.
- It does not prove the person understood what they approved. A careless or tricked person still approves.
- It only protects the actions you list. Everything else on your site works as before.
- If your application can be reached without going through wetsign, it is not protected.

## How much of it is tested

| Part | Tested against |
| --- | --- |
| The core, in a real browser | 8 browser tests: approving, tampering, replay, the phone flow |
| The Node and React packages | Their own tests, against the real wetsign program; Linux only so far |
| Spotting automation, and the traps | Browser automation (Playwright) only. **No real AI agent.** |
| reCAPTCHA, Turnstile, hCaptcha scores | Stand-ins only. **Experimental.** |
| Redis, Valkey, Postgres, Vault, OpenBao, Open Policy Agent, Keycloak, Envoy, Traefik | The real products, in CI |
| Security key | A software stand-in only. **Not a physical key.** |
| Duo, your-own-approval-app, SMS codes, UPI | Stand-ins only. Treat as **experimental**. |
| Microsoft Entra ID, Caddy | Not run. **Experimental.** |
| Any real AI agent | **Nothing yet.** |

The exact versions, and everything that is experimental, are in the [changelog](CHANGELOG.md). The code was
reviewed for security before release; what the review found and fixed is listed there too.

Not built yet: Aadhaar eSign, DSC signing, adapters for Auth0, Okta and privacyIDEA, and libraries for languages
other than Go and Node.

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
