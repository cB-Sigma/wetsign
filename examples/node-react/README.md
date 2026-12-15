# Example: Express and React

The project-settings page of an imaginary product, Driftwood, where two actions need a person:

- **Delete project permanently** always asks the signed-in person to approve with their passkey, and the approval
  window names the project.
- **Add an admin** asks only when the request looks automated: a person clicking and typing is not asked; a script
  clicking the button, or a browser that says it is driven by automation software, is.

It also shows the guard's custom trap (a link only software reading the page can find: following it shows "An
automated assistant took the bait") and a "What the page noticed" panel.

## Run it

From this folder, with Node 20 or later and Go (for the `wetsign` program, until it is published):

```sh
(cd ../.. && make build)   # builds ../../bin/wetsign
npm install
npm start                  # then open http://localhost:3000
```

Sign in as Asha, add a passkey under "How you approve", and delete a project. The packages come from this
repository (`file:../../sdk/node`, `file:../../sdk/react`, `file:../../web`). Once released, it is
`npm install @cb-sigma/wetsign-node @cb-sigma/wetsign-react`, and the `binary` line and the `resolve.dedupe` in
`vite.config.js` can go.

## The code that matters

The server ([server.js](server.js)). `identify` says who is signed in; each guard protects one route:

```js
const wetsign = createWetsign({
  site: 'Driftwood',
  origin,
  identify: (req) => {
    const s = sessionOf(req);
    return s ? { subject: s.user, authTime: s.signedInAt } : null;
  },
  // DEMO ONLY. A new passkey normally waits 24 hours before it can approve, so that someone riding a signed-in
  // session cannot add a passkey and approve with it at once. This switches the wait off. Never in production.
  noCoolDown: true,
  // Only inside the wetsign repository: the program `make build` makes. Once installed from npm, delete this line.
  binary: process.env.WETSIGN_BIN ?? fileURLToPath(new URL('../../bin/wetsign', import.meta.url)),
});

const app = express();
app.use(wetsign.handler()); // the approval endpoints, under /.wetsign/
app.use(wetsign.json()); // like express.json(), but keeps the exact bytes
// …
  wetsign.guard({
    tier: 1,
    risk: 'delete',
    when: 'always',
    message: (req) => `Delete project ${projects.get(req.params.id)?.name ?? req.params.id} permanently`,
  }),
// …
  wetsign.guard({ tier: 1, risk: 'change', when: 'suspected', message: (req) => `Add ${req.body.email} as an admin` }),
```

The page ([src/App.jsx](src/App.jsx)). `fetch` from `useWetsign()` sends the protected request, and
`<WetsignGuard>` goes around the buttons:

```jsx
  const { fetch, waiting } = useWetsign();
// …
      const res = await fetch(`/api/projects/${p.id}`, { method: 'DELETE' });
      if (!res.ok) throw new Error((await res.json()).error);
      setStatus({ tone: 'done', text: `${p.name} was deleted.` });
// …
      <WetsignGuard trapPrompt={TRAP_PROMPT} trapHref={TRAP_HREF} trapReach="assistive" onTrap={onTrap} onSignal={onSignal}>
// …
              <button className="danger" disabled={busy !== null} aria-label={`Delete project ${p.name} permanently`} onClick={() => remove(p)}>
                {busy === p.id ? (waiting ? 'Waiting for your approval…' : 'Deleting…') : 'Delete permanently'}
              </button>
```

`fetch` rejects when nothing happened; `e.code === 'cancelled'` means the person cancelled (see `why()` in the same
file). The whole of `App.jsx` wraps everything in `<WetsignProvider>` and adds `<WetsignEnroll>` for adding a
passkey. The trap's text and link are the two constants at its top; `public/play.html` is where the link leads.
Make them anything harmless. The e2e test checks that every line above is still in the real files.

## Test it in a browser

```sh
npm run test:e2e
```

It builds the page, starts the server and the `wetsign` program, and drives Chromium (Playwright must be available
to Node) with a virtual passkey: sign in, add a passkey, delete with approval, delete cancelled, add an admin with
mouse and keys (not asked), by a script's click and with `navigator.webdriver` (asked), and the custom trap. It
saves two screenshots to `docs/` (not committed: this repository keeps text files only).

## Honestly

What the page notices is a hint, not proof. It was tested only with browser automation (Playwright, which is
itself a program moving a mouse and pressing keys), not against any real AI agent product. Anything that runs its
own code in the page or calls the server directly can send made-up observations, and a careful agent can imitate a
person. That is why deleting a project always asks. The passkey on the same computer is strong friction, not a
separate device.
