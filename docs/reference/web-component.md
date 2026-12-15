# Web component

The browser side of wetsign, for pages with or without a framework: a `fetch` wrapper and four custom elements.
When a protected request is answered with an approval challenge, it shows the person what they are approving (the
server's own sentence), runs the way of approving they choose, and sends the **same request, byte for byte**, once
more with the single-use retry token.

No runtime dependencies. The source is in `web/`; the
[package README](https://github.com/cB-Sigma/wetsign/blob/main/web/README.md) explains each part at more length.
For React, use [`@cb-sigma/wetsign-react`](https://github.com/cB-Sigma/wetsign/blob/main/sdk/react/README.md),
which wraps this package.

The page is a courtesy, not a control. The server holds the action and the challenge, and everything holds if the
page is skipped, scripted or repainted.

## Load it

The server serves the bundle at `{prefix}wetsign.js` (`/.wetsign/wetsign.js` by default). It registers the elements
and sets `window.wetsign` (`fetch`, `approve`, `WetsignError`, `collectEvidence`, `prepareEvidence`):

```html
<script src="/.wetsign/wetsign.js"></script>
```

Or from npm, in a bundled front end:

```sh
npm install @cb-sigma/wetsign
```

```js
import { wetsignFetch, WetsignError } from '@cb-sigma/wetsign'; // registers the elements on import
```

## `wetsignFetch(input, init?, options?)`

```js
try {
  const res = await wetsignFetch('/api/admins', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'dev@example.com' }),
  });
} catch (e) {
  if (e instanceof WetsignError && e.code === 'cancelled') {
    // the person cancelled; nothing was done
  } else if (e instanceof WetsignError) {
    // refused: e.code is the server's code (action_changed, invalid_approval, denied, ...)
  }
}
```

- It is `fetch` until the response is a `401` whose JSON body has `type: "urn:wetsign:problem:approval-required"`
  and an approval ID. A bare 401 is passed through untouched.
- The body is read once and the same bytes are sent on both attempts. Strings, `URLSearchParams`, `ArrayBuffer`,
  typed arrays and `Blob` are accepted. `FormData` and streams are refused with `code: "unsupported_body"`: the
  browser picks a new multipart boundary on every attempt, so the retry could never match the approved request.
- Cancelling sends `DELETE` for the approval and rejects with a `WetsignError` whose `code` is `cancelled` and whose
  `name` is `AbortError`.
- A refusal from the server rejects with the server's code, whether it comes on the first request (for example
  `no_approver`) or on the retry. There is one approval and one retry, never a loop. Other error responses (a 500,
  a 404) are returned as `fetch` returns them.
- The first request carries what the page observed (the `Wetsign-Evidence` header; see
  [`<wetsign-guard>`](#wetsign-guard)), only to the page's own origin.

| Option | Default | Meaning |
| --- | --- | --- |
| `endpoint` | the challenge's own, then `/.wetsign/` | The server's prefix for the approval endpoints. |
| `enrollUrl` | none | A link shown next to ways of approving that are not set up yet. |
| `fetch` | the global `fetch` | The implementation to use. |
| `container` | `document.body` | Where the approval window is attached. |
| `evidence` | on | `false` sends no observations. An element limits the per-field observations to what is inside it. |
| `captcha` | none | A CAPTCHA token, or a function returning one (sync or async), sent in the `Wetsign-Captcha` header ([CAPTCHA scores](../integrations/captcha-scores.md)). First request only, own origin only; dropped unless it is a non-empty string of at most 4096 visible characters. A function that throws sends none. |
| `signal` | none | An `AbortSignal`. Aborting closes an open approval, withdraws it on the server, and rejects with `code: "cancelled"`. A request already approved is still sent. |
| `onApprovalStart` | none | Called with the approval when the window opens. |

`approve(challenge, options?)` runs only the approval window for a challenge you read yourself (with
`readChallenge(res)`) and resolves with the retry token.

### `WetsignError`

| Property | Meaning |
| --- | --- |
| `code` | The server's `wetsign.code`, or the page's own: `cancelled`, `denied`, `expired`, `unsupported_body`, `network`, `protocol`. |
| `detail` | The server's detail, or the page's explanation: a sentence you can show. |
| `status` | The HTTP status, when there was one. |
| `response` | The `Response`, when there was one. |

## `<wetsign-action>` {#wetsign-action}

```html
<wetsign-guard>
  <wetsign-action label="Delete project Apollo permanently" risk="delete" enroll-url="/settings/approvals">
    <form action="/api/projects/apollo/delete" method="post">
      <button type="submit"></button>
    </form>
  </wetsign-action>
</wetsign-guard>
```

On submit the form is sent through `wetsignFetch`, URL-encoded, or as JSON with the `json` attribute (number
inputs become numbers). The submit carries the page's observations.

| Attribute | Meaning |
| --- | --- |
| `label` | **Required.** The plain, risk-worded name of the action. It becomes the submit button's accessible name, and its text when the button is empty. A missing or vague label ("Submit", "OK", "Continue", "Next", "Confirm", ...) logs a warning and sets `data-wetsign-warning`. |
| `risk` | Copied to `data-wetsign-risk` on the element and the button. |
| `json` | Send the form as JSON. |
| `endpoint` | The server's prefix. |
| `enroll-url` | Where a person can set up a way of approving. |
| `evidence="off"` | Send no observations with this form. |

| Event (bubbling, composed) | `detail` |
| --- | --- |
| `wetsign-success` | `response` |
| `wetsign-refused` | `code`, `detail` (a refusal before or after an approval) |
| `wetsign-cancelled` | none |

## `<wetsign-guard>` {#wetsign-guard}

```html
<wetsign-guard><button>Add an admin</button></wetsign-guard>
```

Put it around a button, a field or a form section that matters. While the page is open it notices signs that a
program, not a person, is using it, and adds a few traps that people never meet. What it notices travels with the
next protected request; the server decides whether to ask. It never blocks anything itself, except that `hold`
changes how the button is pressed. It matters only for routes with `when: suspected`
([when to ask](../how-it-works/when-to-ask.md)).

| Attribute | Default | Meaning |
| --- | --- | --- |
| `notice` | on | `notice="off"`: no stop notice in the buttons' accessible description. |
| `trap` | on | `trap="off"`: no hidden instruction and "assistant check" box. |
| `trap-prompt` | none | Your own hidden instruction instead of the default. Shown to software only. |
| `trap-href` | none | A link (`http(s)` or relative) your instruction points to. Following it is the trap. Other schemes are ignored. |
| `trap-reach` | `page` | Who can find your own trap: `page` (software reading the markup only) or `assistive` (also software reading the accessibility tree; screen reader users then hear it, with a line telling them to ignore it). |
| `decoy` | on | `decoy="off"`: no hidden "Confirm" decoy button. |
| `hold` | off | `hold` (1200 ms) or `hold="2000"`: the first button must be pressed and held, or pressed twice within 3 seconds. |
| `ask` | off | A visible link: "Are you an AI assistant? Tell us here." |
| `debug` | off | A small live panel of what the page observed, for trying it out by hand. |
| `endpoint` | `/.wetsign/` | The server's prefix, for the page token. |

A child with `slot="trap"` is your own hidden trap content; any click inside it is the trap.

| Event (bubbling, composed) | `detail` |
| --- | --- |
| `wetsign-signal` | `signal`: the name of each observation as it is made. |
| `wetsign-trap` | `trap`: `instruction`, `decoy` or `ask`. |

`guard.getSignals()` returns what it has observed. The observations and what the server makes of them are listed in
[when to ask](../how-it-works/when-to-ask.md#step-2-what-the-page-saw).

Without a guard, `wetsignFetch` still sends the page-wide observations. To get a page token early on such a page,
call `prepareEvidence()` once it has loaded (the guard, `<wetsign-action>` and the React hook do this for you).
When no page token can be had, no observations are sent and the server asks the person.

## `<wetsign-dialog>` {#wetsign-dialog}

The approval window `wetsignFetch` opens: a native modal `<dialog>` in a shadow root. It shows only what the server
sent, always as text: the site, the action as the heading, its fields, how the person must approve in words, the
line "This step must be completed by a person.", one button per way of approving ("Approve with passkey: Delete
project Apollo permanently"), a countdown and "Cancel: do nothing". Escape cancels.

What it shows after the person picks a way of approving depends on the server's `start` answer:

| Kind | Server's `start` answer | The window shows |
| --- | --- | --- |
| `webauthn`, `webauthn-key` | `publicKey` options | The browser's passkey or security-key prompt. |
| `phone` | `url`, `qr_svg`, `expires_at` | The QR code as an image; waits for the phone. |
| `oidc` | `url` | A sign-in window; waits for it. |
| any kind with `input: "code"` (`otp`) | `message`, `digits`, `ref` | Code entry: the message, the reference, one numeric field, "Confirm with code: {action}" and "Send a new code". |
| anything else (`duo`, `http`, `upi`) | `message`, optional `code`, `qr_svg`, `reference` | The message, the code, the QR code as an image, the reference; waits for the approval. |

Code entry posts `{"code": "..."}` to `complete`; a wrong code is shown inline until the tries are used up. A QR code
is always loaded as an `<img>` from a `data:` URI, never inserted as markup.

## `<wetsign-enroll>` {#wetsign-enroll}

```html
<wetsign-enroll endpoint="/.wetsign/" sign-in-url="/login"></wetsign-enroll>
```

Lists the signed-in person's ways of approving, with the time a new one can start approving, and adds a passkey on
this computer, a security key (when the server accepts them) or a phone (by QR code). Adding and removing need a
recent sign-in; the server's refusal is shown with a link to `sign-in-url`. It drives the
[built-in approver's](../approvers/builtin.md#enrolment) endpoints under `{prefix}x/builtin/`.

| Attribute | Default | Meaning |
| --- | --- | --- |
| `endpoint` | `/.wetsign/` | The server's prefix. |
| `sign-in-url` | none | Where to sign in again. |

Events: `wetsign-enrolled` (`detail.mode`) and `wetsign-removed` (`detail.mode`).

## Styling

Every colour is a custom property: `--wetsign-accent`, `--wetsign-accent-text`, `--wetsign-background`,
`--wetsign-text`, `--wetsign-muted`, `--wetsign-border`, `--wetsign-danger`, `--wetsign-radius`, `--wetsign-font`.
The defaults follow the page's light or dark `color-scheme`. Styles are applied as constructable stylesheets, so
the elements work under `style-src 'self'`.

## Other exports

- Reading responses: `readChallenge(res)`, `readProblem(res)`, `GateClient` (the approval endpoints).
- Page evidence: `prepareEvidence(options?)`, `collectEvidence(element?)` (what would be sent),
  `recordSignal(name, element?)` (add an observation of your own), `startWatching()`, `AGENT_MARKER_IDS` (an
  ordinary array of the element ids behind `agent_marker`; they come from public reports and are **unverified**),
  `EVIDENCE_HEADER`, `CAPTCHA_HEADER`.
- The guard's texts: `STOP_NOTICE`, `TRAP_TEXT`, `TRAP_LABEL`, `DECOY_LABEL`, `ASK_TEXT`, `ASK_THANKS`,
  `HOLD_HINT`, and `safeTrapHref`.
- Encoding: `toB64url`, `fromB64url`.
- `defineElements()`, and the constants `PROBLEM_APPROVAL_REQUIRED`, `PROBLEM_REFUSED`, `DEFAULT_ENDPOINT`,
  `DEFAULT_RETRY_HEADER`, `TIER_WORDS`, `ADVISORY` and `GENERIC_LABEL`, with TypeScript types for the wire
  contract.

Field values are never read, and nothing is sent anywhere but your own site.
