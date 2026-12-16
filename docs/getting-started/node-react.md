# Node and React

This page adds wetsign to an Express server and a React page. When you are done, deleting a project needs the
person's approval every time, and adding an admin needs it only when the request looks automated.

You need Node 20 or later, Express 4 or 5, and React 18 or 19. Linux, macOS and Windows (x64 or arm64) work.

## 1. Install

```sh
npm install wetsign-node     # on the server
npm install wetsign-react    # in the React app
```

The server package brings the `wetsign` program for your computer with it. There is nothing else to download or
run.

## 2. The server

```js
import { createWetsign } from 'wetsign-node';

const wetsign = createWetsign({
  site: 'Example',
  origin: 'https://app.example',
  identify: (req) => (req.session.user ? { subject: req.session.user, authTime: req.session.signedInAt } : null),
});
app.use(wetsign.handler()); // after your session middleware, before your body parsers
app.use(wetsign.json()); // like express.json(), but keeps the exact bytes

app.delete(
  '/api/projects/:id',
  wetsign.guard({ tier: 1, risk: 'delete', message: (req) => `Delete project ${req.params.id} permanently` }),
  deleteProject, // your own handler, unchanged
);

app.post(
  '/api/admins',
  wetsign.guard({ tier: 1, risk: 'change', when: 'suspected', message: (req) => `Add ${req.body.email} as an admin` }),
  addAdmin,
);
```

What each part is:

- `site` is your site's name. The person sees it in every approval.
- `origin` is where your pages are served from.
- `identify` is your own sign-in. It tells wetsign who is asking (`subject`) and when they last signed in
  (`authTime`, a `Date` or seconds). Return `null` when nobody is signed in.
- `wetsign.handler()` serves the approval endpoints, under `/.wetsign/`.
- `wetsign.json()` parses JSON like `express.json()`, and keeps the exact bytes. wetsign checks those bytes, so
  `express.json()` on its own is not enough. See the
  [Node package README](https://github.com/cB-Sigma/wetsign/blob/main/sdk/node/README.md) for the alternatives.
- `wetsign.guard(...)` protects one route:
    - `message` is the sentence the person approves. Write what happens, in plain words.
    - `tier` is how the person must approve: **1** a passkey on this computer, **2** a security key, **3** their
      phone. See [Tiers](../how-it-works/tiers.md).
    - `risk` is what kind of action it is: `delete`, `change`, `sign`, `submit`, `payment` or `other`.
    - `when: 'suspected'` asks only when the request looks automated. Leave it out to ask every time. See
      [Ask always, or only when it looks automated](../how-it-works/when-to-ask.md).

Your handler runs only after the approval, and it sees the request the person approved. `req.wetsign` holds the
signed receipt (`receipt`, `receiptId`), or `passed: true` when nobody was asked.

## 3. The page

```tsx
import { WetsignGuard, useWetsign } from 'wetsign-react';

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

- `fetch` from `useWetsign()` works like the browser's `fetch`. When the server asks for an approval, it opens the
  approval window, and after the approval it sends the same request again.
- `waiting` is `true` while the person is being asked.
- `<WetsignGuard>` watches how the button is used, and sends what it noticed with the request. The server uses it
  for routes with `when: 'suspected'`. On routes that always ask, it changes nothing.

If `fetch` does not go through, it rejects, and `error` from `useWetsign()` says why. `error.code` is `cancelled`
when the person closed the window.

## 4. A page to add a passkey

Nobody can approve until they have added a way of approving. Give them a settings page:

```tsx
import { WetsignEnroll } from 'wetsign-react';

export function ApprovalSettings() {
  return <WetsignEnroll signInUrl="/login" />;
}
```

It lists what the person has set up, and adds a passkey on this computer, a phone (by QR code) or a security key.

Two rules protect this page, because adding a passkey is exactly what a program riding a signed-in session would
try:

- **Adding or removing needs a recent sign-in**: `authTime` must be less than 5 minutes old.
- **A new passkey waits 24 hours before it can approve.** For a local trial, pass `noCoolDown: true` to
  `createWetsign`. Never in production: it lets a hijacked session add a passkey and approve with it at once.

## What the person sees

1. They click **Delete project permanently**.
2. A window opens over the page. It shows your site's name, the sentence **"Delete project Apollo permanently"**,
   how they must approve, and one button for each way they can approve.
3. They approve with their passkey (or security key, or phone).
4. The project is deleted, once. If they press **Cancel: do nothing**, or wait too long (3 minutes by default),
   nothing happens.

For **Add an admin** with `when: 'suspected'`, a person using the page normally sees no window at all. The window
opens only when the request looks automated.

## Try it

A small working app, with tests, is in
[examples/node-react](https://github.com/cB-Sigma/wetsign/tree/main/examples/node-react) on GitHub. Its README
says how to run it.

To see what the browser side notices without running anything, open [Try it](../playground/index.html): the same
`<wetsign-guard>` on a pretend settings page, with the server's score and the approval simulated in your browser.

## Next

- [Ask always, or only when it looks automated](../how-it-works/when-to-ask.md): how the score works, and its
  limits.
- [Node package README](https://github.com/cB-Sigma/wetsign/blob/main/sdk/node/README.md): every option, running
  in production, and frameworks other than Express.
- [React package README](https://github.com/cB-Sigma/wetsign/blob/main/sdk/react/README.md): every component and
  hook.
- [Threat model](../security/threat-model.md): what wetsign defends against, and what it does not.
