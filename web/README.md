# @cb-sigma/wetsign

The browser side of [wetsign](https://github.com/cB-Sigma/wetsign): a human signature on every high-risk action. When
a gated endpoint answers with an approval challenge, this package shows the person what they are approving (the
server's own summary of the action), runs the way of approving they choose, and sends the **same request, byte for
byte**, once more with the single-use retry token.

No runtime dependencies, no framework. The same code is embedded in the Go gate and served at `{prefix}wetsign.js`,
so a plain `<script src="/.wetsign/wetsign.js"></script>` also works.

```sh
npm install @cb-sigma/wetsign
```

## `wetsignFetch(input, init?, options?)`

```js
import { wetsignFetch, WetsignError } from '@cb-sigma/wetsign';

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
    // refused by the gate: e.code is the server's code (action_changed, invalid_approval, denied, ...)
  }
}
```

- It is `fetch` until the response is a `401` whose JSON body has `type: "urn:wetsign:problem:approval-required"` and
  an approval ID. A bare 401 is passed through untouched.
- The body is read once and the same bytes are sent on both attempts. Strings, `URLSearchParams`, `ArrayBuffer`,
  typed arrays and `Blob` are accepted. `FormData` and streams are refused with `code: "unsupported_body"`: the
  browser picks a new multipart boundary on every attempt, so the retry could never match the approved request.
- Cancelling sends `DELETE` for the approval and rejects with a `WetsignError` whose `code` is `"cancelled"` and whose
  `name` is `"AbortError"`.
- A refused retry rejects with the server's code. There is one approval and one retry, never a loop.
- `options`: `endpoint` (the gate's prefix; default from the challenge, then `/.wetsign/`), `enrollUrl` (a link shown
  next to ways of approving that are not set up yet), `fetch`, `container`.

## `<wetsign-action>`

```html
<wetsign-action label="Pay ₹5,000 to Acme Ltd" risk="payment" enroll-url="/security">
  <form action="/api/pay" method="post">
    <input name="payee" value="Acme Ltd">
    <input name="amount" value="5000">
    <button type="submit"></button>
  </form>
</wetsign-action>
```

On submit the form is sent through `wetsignFetch` (urlencoded; JSON with the `json` attribute, where number inputs
become numbers). The element dispatches bubbling `wetsign-success` (`detail.response`), `wetsign-refused`
(`detail.code`, `detail.detail`) and `wetsign-cancelled` events.

`label` is required: the plain, risk-worded name of the action ("Delete account permanently", "Submit GST filing").
It becomes the submit button's accessible name (and its text when the button is empty), so that anyone reading the
page, or software acting for someone, sees what the button really does. A missing or generic label ("Submit",
"OK", "Continue", ...) logs a warning and sets `data-wetsign-warning`. `risk` is copied to `data-wetsign-risk`.

## `<wetsign-dialog>`

The approval dialog `wetsignFetch` opens: a native modal `<dialog>` in a shadow root. It shows only what the server
sent, always as text: the site, the action as the heading, its fields, the tier required in words, the line "This
step must be completed by a person.", one button per way of approving ("Approve with passkey: Pay ₹5,000 to Acme
Ltd"), a countdown and "Cancel: do nothing". Escape cancels.

What the dialog shows after the person picks a way of approving depends on what the server's `start` answer asks
for, not only on the approver's kind:

| Kind | Server's `start` answer | The dialog shows |
| --- | --- | --- |
| `webauthn`, `webauthn-key` | `publicKey` options | The browser's passkey or security-key prompt. |
| `phone` | `qr_svg` | The QR code as an image; waits for the phone. |
| `oidc` | `url` | A sign-in window; waits for it. |
| `otp` (or any kind) | `input: "code"`, `digits`, `message`, `ref` | Code entry: the message, "Reference in the message", one numeric field labelled "Code from your phone", "Confirm with code: {action}" and "Send a new code". |
| `upi` (or any other kind) | `message`, optional `qr_svg`, `reference`, `code` | The message, the QR code as an image when sent, the reference; waits for the approval. |

Code entry posts `{"code": "..."}` to `complete`. A wrong code is shown inline and the person can try again; once
the tries are used up (`denied`) the dialog ends with a refusal. "Send a new code" calls `start` again; the server
may refuse it for a short while (`rate_limited`), and its reason is shown. The length is checked in the page only
for convenience: the gate decides. A QR code is always loaded as an `<img>` from a `data:` URI, never inserted as
markup, and every other string from the server is shown as text.

## `<wetsign-enroll>`

```html
<wetsign-enroll endpoint="/.wetsign/" sign-in-url="/login"></wetsign-enroll>
```

Lists the signed-in person's ways of approving (with the time a new one can start approving), and adds a passkey on
this device, a security key (when the server accepts them) or a phone (by QR code). Adding and removing need a fresh
sign-in; the server's refusal is shown with a link to `sign-in-url`.

## How strong is each way of approving?

Honestly: a passkey on the same device and the phone page are **strong friction**: they stop silent completion and
bind the approval to the exact action, but they do not prove a separate device. Only an attested hardware security
key, checked by the server at enrolment, makes an action impossible to complete without the key.

## Styling

Every colour is a custom property: `--wetsign-accent`, `--wetsign-accent-text`, `--wetsign-background`,
`--wetsign-text`, `--wetsign-muted`, `--wetsign-border`, `--wetsign-danger`, `--wetsign-radius`, `--wetsign-font`. The
defaults follow the page's light or dark `color-scheme`. Styles are applied as constructable stylesheets, so the
elements work under `style-src 'self'`.

## License

Apache-2.0
