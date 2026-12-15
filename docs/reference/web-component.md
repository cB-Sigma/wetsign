# Web component

The page side of wetsign: a `fetch` wrapper and three custom elements. When a gated endpoint answers with an
approval challenge, it shows the person what they are approving (the server's own summary), runs the way of
approving they choose, and sends the **same request, byte for byte**, once more with the single-use retry token.

No runtime dependencies, no framework. The source is in `web/`; the [package README](https://github.com/cB-Sigma/wetsign/blob/main/web/README.md)
has the same reference.

The page is a courtesy, not a control. The gate holds the action and the challenge; everything holds if the page is
skipped, scripted or repainted. What the component adds is a plain summary for people and accessible, risk-worded
buttons for cooperative software.

## Load it

The gate serves the bundle at `{prefix}wetsign.js`. It registers the elements and sets `window.wetsign` (`fetch`,
`approve`, `WetsignError`):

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
  const res = await wetsignFetch('/api/pay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ payee: 'Acme Ltd', amount: '5000' }),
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
  typed arrays and `Blob` are accepted. `FormData`, multipart bodies and streams are refused with
  `code: "unsupported_body"`: the browser picks a new multipart boundary on every attempt, so the retry could never
  match the approved request.
- Cancelling sends `DELETE` for the approval and rejects with a `WetsignError` whose `code` is `cancelled` and whose
  `name` is `AbortError`.
- A refused retry rejects with the server's code. There is one approval and one retry, never a loop.

| Option | Default | Meaning |
| --- | --- | --- |
| `endpoint` | the challenge's own, then `/.wetsign/` | the gate's prefix |
| `enrollUrl` | none | a link shown next to ways of approving that are not set up yet |
| `fetch` | the global `fetch` | the implementation to use |
| `container` | `document.body` | where the dialog is attached |

`approve(challenge, options?)` runs only the dialog for a challenge you read yourself (with `readChallenge(res)`)
and resolves with the retry token.

### `WetsignError`

| Property | Meaning |
| --- | --- |
| `code` | the server's `wetsign.code`, or the page's own: `cancelled`, `denied`, `expired`, `unsupported_body`, `network`, `protocol` |
| `detail` | the server's detail, or the page's explanation |
| `status` | the HTTP status, when there was one |
| `response` | the `Response`, when there was one |

## `<wetsign-action>` {#wetsign-action}

```html
<wetsign-action label="Pay ₹5,000 to Acme Ltd" risk="payment" enroll-url="/security">
  <form action="/api/pay" method="post">
    <input name="payee" value="Acme Ltd">
    <input name="amount" value="5000">
    <button type="submit"></button>
  </form>
</wetsign-action>
```

On submit the form is sent through `wetsignFetch`, urlencoded, or as JSON with the `json` attribute (number inputs
become numbers).

| Attribute | Meaning |
| --- | --- |
| `label` | **Required.** The plain, risk-worded name of the action. It becomes the submit button's accessible name, and its text when the button is empty. A missing or generic label ("Submit", "OK", "Continue", "Next", "Confirm", ...) logs a warning and sets `data-wetsign-warning`. |
| `risk` | Copied to `data-wetsign-risk` on the element and the button. |
| `json` | Send the form as JSON. |
| `endpoint` | The gate's prefix. |
| `enroll-url` | Where a person can set up a way of approving. |

| Event (bubbling, composed) | `detail` |
| --- | --- |
| `wetsign-success` | `response` |
| `wetsign-refused` | `code`, `detail` |
| `wetsign-cancelled` | none |

## `<wetsign-dialog>` {#wetsign-dialog}

The approval dialog `wetsignFetch` opens: a native modal `<dialog>` in a shadow root. It shows only what the server
sent, always as text: the site, the action as the heading, its fields, the tier required in words, the line "This
step must be completed by a person.", one button per way of approving ("Approve with passkey: Pay ₹5,000 to Acme
Ltd"), a countdown and "Cancel: do nothing". Escape cancels.

What it shows after the person picks a way of approving depends on the server's `start` answer:

| Kind | Server's `start` answer | The dialog shows |
| --- | --- | --- |
| `webauthn`, `webauthn-key` | `publicKey` options | the browser's passkey or security-key prompt |
| `phone` | `url`, `qr_svg`, `expires_at` | the QR code as an image; waits for the phone |
| `oidc` | `url` | a sign-in window; waits for it |
| any kind with `input: "code"` (`otp`) | `message`, `digits`, `ref` | code entry: the message, the reference, one numeric field, "Confirm with code: {action}" and "Send a new code" |
| anything else (`duo`, `http`, `upi`) | `message`, optional `code`, `qr_svg`, `reference` | the message, the code, the QR code as an image, the reference; waits for the approval |

Code entry posts `{"code": "..."}` to `complete`; a wrong code is shown inline until the tries are used up. A QR code
is always loaded as an `<img>` from a `data:` URI, never inserted as markup.

## `<wetsign-enroll>` {#wetsign-enroll}

```html
<wetsign-enroll endpoint="/.wetsign/" sign-in-url="/login?again=1"></wetsign-enroll>
```

Lists the signed-in person's ways of approving, with the time a new one can start approving, and adds a passkey on
this device, a security key (when the server accepts them) or a phone (by QR code). Adding and removing need a fresh
sign-in; the server's refusal is shown with a link to `sign-in-url`. It drives the
[built-in approver's](../approvers/builtin.md#enrolment) endpoints under `{prefix}x/builtin/`.

| Attribute | Default | Meaning |
| --- | --- | --- |
| `endpoint` | `/.wetsign/` | the gate's prefix |
| `sign-in-url` | none | where to sign in again |

Events: `wetsign-enrolled` (`detail.mode`) and `wetsign-removed` (`detail.mode`).

## Styling

Every colour is a custom property: `--wetsign-accent`, `--wetsign-accent-text`, `--wetsign-background`,
`--wetsign-text`, `--wetsign-muted`, `--wetsign-border`, `--wetsign-danger`, `--wetsign-radius`, `--wetsign-font`.
The defaults follow the page's light or dark `color-scheme`. Styles are applied as constructable stylesheets, so
the elements work under `style-src 'self'`.

## Other exports

`readChallenge(res)`, `readProblem(res)`, `GateClient` (the approval endpoints), `toB64url`, `fromB64url`,
`defineElements()`, and the constants `PROBLEM_APPROVAL_REQUIRED`, `PROBLEM_REFUSED`, `DEFAULT_ENDPOINT`,
`DEFAULT_RETRY_HEADER`, `TIER_WORDS`, `ADVISORY` and `GENERIC_LABEL`, with TypeScript types for the wire contract.
