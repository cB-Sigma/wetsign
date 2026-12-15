# @cb-sigma/wetsign-react

Some actions on your site should only happen when a person really meant them: submitting a filing, deleting an
account, changing who gets paid. This package lets your React app ask that person to approve the action (with a
passkey, a security key or their phone) and then sends it, without you building any of the approval screens.

It is the React side of [wetsign](https://github.com/cB-Sigma/wetsign). Your server decides which actions need an
approval; this package handles the browser part.

## Install

```sh
npm install @cb-sigma/wetsign-react
```

React 18 or 19. It brings in `@cb-sigma/wetsign`, the plain-browser package that draws the approval window.

## A complete example

Wrap your app once. Then, for an action that needs an approval, use `fetch` from `useWetsign()` instead of the
global `fetch`. Everything else about the request stays the same.

```tsx
import { useState } from 'react';
import { WetsignProvider, useWetsign } from '@cb-sigma/wetsign-react';

export function App() {
  return (
    <WetsignProvider enrollUrl="/settings/approvals">
      <FileReturn />
    </WetsignProvider>
  );
}

function FileReturn() {
  const { fetch, pending, waiting, error } = useWetsign();
  const [result, setResult] = useState('');

  async function submit() {
    setResult('');
    try {
      const res = await fetch('/api/filings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ form: 'GSTR-3B', period: 'November 2026' }),
      });
      setResult(res.ok ? 'Submitted.' : `The server said no (${res.status}).`);
    } catch {
      // Not submitted: `error` says why.
    }
  }

  return (
    <div>
      <button onClick={submit} disabled={pending}>
        {waiting ? 'Waiting for your approval…' : pending ? 'Sending…' : 'Submit GSTR-3B for November 2026'}
      </button>
      {error?.code === 'cancelled' && <p>You cancelled. Nothing was submitted.</p>}
      {error && error.code !== 'cancelled' && <p role="alert">Not submitted: {error.detail}</p>}
      {result && <p>{result}</p>}
    </div>
  );
}
```

What happens when the person clicks:

1. The request goes to your server. If the server does not need an approval for it, you get the response straight
   away, as with `fetch`.
2. If it does, the approval window opens over your page and shows, in the server's own words, what is about to
   happen ("Submit GSTR-3B for November 2026"). `waiting` is `true` meanwhile.
3. The person approves. The same request is sent once more, with the approval attached, and `fetch` resolves with
   the server's answer.
4. If they cancel, or the server refuses, nothing happens: `fetch` rejects and `error` tells you why
   (`error.code` is `"cancelled"` when the person cancelled).

## Even shorter: `WetsignButton`

One button, one protected request:

```tsx
<WetsignButton action="/api/account" method="DELETE" label="Delete account permanently" risk="delete" />
```

```tsx
<WetsignButton
  action="/api/filings"
  json={{ form: 'GSTR-3B', period: 'November 2026' }}
  label="Submit GSTR-3B for November 2026"
  onSuccess={(res) => navigate('/filings')}
  onError={(err) => setMessage(err.code === 'cancelled' ? 'Nothing was submitted.' : err.detail)}
/>
```

`label` is required. Write what the button does and how serious it is, as you would say it to the person: "Delete
account permanently", not "Submit" or "OK". It is the button's text (unless you give it children) and always its
accessible name, which screen readers announce and which software acting for a person reads to decide how careful
to be. In development, a vague label such as "Submit", "OK" or "Continue" logs a warning.

While the action is waiting, the button is disabled, marked busy, and reads "Waiting for your approval…".

## The page where people set up their approvals

People need to add a passkey on this computer, a security key, or their phone before they can approve anything.
Give them a page for it (the `enrollUrl` above points there):

```tsx
import { WetsignEnroll } from '@cb-sigma/wetsign-react';

export function ApprovalSettings() {
  return (
    <section>
      <h1>How you approve important actions</h1>
      <WetsignEnroll signInUrl="/login" onEnrolled={({ mode }) => toast(`Added your ${mode}.`)} />
    </section>
  );
}
```

It lists what is set up and lets the person add or remove a passkey, a security key or a phone. Adding or removing
needs a recent sign-in; when theirs is too old it says so and links to `signInUrl`.

## The server side

This package only handles the browser. Your server decides which requests need an approval and checks it. Use one
of:

- **Node.js (Express):** [`@cb-sigma/wetsign-node`](../node), middleware you put on the routes to protect.
- **Go:** the [wetsign Go library](https://github.com/cB-Sigma/wetsign#add-it-to-your-site).
- **Anything else:** the `wetsign proxy`, in front of your application, with the routes listed in a YAML file.

All of them serve the approval endpoints at `/.wetsign/` by default, which is what this package expects. If yours
live elsewhere, set `endpoint` on `WetsignProvider`.

## Next.js and server rendering

Every file in this package starts with `"use client"`, so you can import `WetsignButton` or `WetsignEnroll` straight
into a server component page. Nothing runs during server rendering: the approval window and the custom elements are
loaded in the browser, the first time they are needed. Hooks (`useWetsign`, `useWetsignAction`) are used in your
own client components, as with any hook.

## API

| Export | What it is |
| --- | --- |
| `<WetsignProvider endpoint? enrollUrl? onApproved? onRefused? fetch?>` | Settings for everything inside it. Optional. `endpoint`: where the server's approval endpoints are (default: what the server says, then `/.wetsign/`). `enrollUrl`: your set-up page, linked from the approval window. `onApproved(response, { url, method })`: after an approved action went through. `onRefused(error)`: after an action did not happen. `fetch`: use this instead of the global `fetch`. |
| `useWetsign()` | `{ fetch, pending, waiting, error, reset }`. `fetch` works like `fetch` and keeps the same identity across renders. `pending`: the request is under way. `waiting`: the person is being asked. `error`: why the last request did not go through, or `null`. `reset()` clears `error`. One request at a time per hook: a second call while one is open rejects at once with `code: "busy"`. |
| `useWetsignAction(fn)` | Wraps `async (fetch, ...args) => result`. Returns `{ run, pending, waiting, error, data, reset }`. `run(...args)` never rejects (it resolves `undefined` when the action failed, and `error` says why), so it can be an event handler directly. Calls while running are ignored. |
| `<WetsignButton action label method? json? body? headers? risk? pendingLabel? onSuccess? onError? ...>` | A `<button>` that sends one request. `method` defaults to `POST`. `json` sends a value as JSON; `body` sends a string, `URLSearchParams` or bytes as they are. Other props go to the `<button>`. `onError` also receives a non-2xx answer, as `code: "http_<status>"`. |
| `<WetsignEnroll endpoint? signInUrl? className? style? id? onEnrolled? onRemoved?>` | The set-up page's list and buttons. `onEnrolled` / `onRemoved` receive `{ mode }`: `"passkey"`, `"key"` (security key) or `"phone"`. A `ref` gives you the element. |
| `WetsignError`, `isWetsignError(e)` | What `fetch` rejects with: `code`, `detail` (a sentence you can show), `status`, `response`. `instanceof WetsignError` works for errors from either package. |
| `preloadWetsign()` | Loads the approval window ahead of time. Optional. |
| Types | `ApprovalView`, `ApproverView`, `Challenge`, `CredentialView`, `Problem`, `Summary`, `SummaryField`, `WetsignOptions`, and the props of each component. |

Error codes you will see most: `cancelled` (the person closed the window), `denied` (they refused, or ran out of
tries), `expired` (they took too long), `action_changed` (the request changed after it was approved),
`unsupported_body` (see below), `network` (the request could not be sent), `busy` (another request from the same
hook is still open). Anything else is the server's reason; `detail` explains it in words.

## Honest limits

- **File uploads cannot be protected.** A `FormData` (multipart) body is refused with `code: "unsupported_body"`:
  the browser builds it differently each time it is sent, so the request sent after the approval could never match
  the one approved. Send JSON, URL-encoded text or raw bytes, and upload files in a separate step.
- **The approval window is a convenience. The protection is on your server.** Someone who skips your page and calls
  your server directly still has to approve; if your server does not check, nothing here protects you.
- **One approval at a time per hook.** Use a separate `useWetsign()` (or button) for each action that can be pending
  on its own.
- **Leaving the page does not close the approval window.** If the component unmounts while the person is being
  asked, the window stays open; if they approve, the action goes through. Your component just does not hear about it
  (use `onApproved` on the provider to find out).
- **Approval needs a browser.** During server rendering, `fetch` rejects with `code: "unavailable"`.

## License

Apache-2.0
