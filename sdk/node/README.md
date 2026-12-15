# @cb-sigma/wetsign-node

Some requests to your app should only go through when a person really meant them: submitting a filing, deleting
an account, changing who gets paid. This package holds such a request until the signed-in person approves it with
a passkey, a security key or their phone, and then runs exactly the request they approved, once.

It is the Node side of [wetsign](https://github.com/cB-Sigma/wetsign). It works with Express 4 and 5, and has no
other dependencies.

```sh
npm install @cb-sigma/wetsign-node
```

Node 20 or later, on Linux, macOS or Windows (x64 or arm64). The install brings the `wetsign` program for your
computer with it; there is nothing else to download, configure or run.

## Example

The server. `identify` is the only part that is yours: it says who is signed in.

```js
import express from 'express';
import session from 'express-session';
import { createWetsign } from '@cb-sigma/wetsign-node';

const app = express();
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));

const wetsign = createWetsign({
  site: 'Example portal',
  origin: 'http://localhost:3000',
  // Your own sign-in says who is asking. null = signed out.
  identify: (req) => (req.session.user ? { subject: req.session.user, authTime: req.session.signedInAt } : null),
});

app.use(wetsign.handler()); // the approval endpoints, under /.wetsign/
app.use(wetsign.json()); // like express.json(), but keeps the exact bytes
app.use(wetsign.urlencoded()); // like express.urlencoded(), same

app.post('/login', (req, res) => {
  req.session.user = req.body.name; // a real app checks a password here
  req.session.signedInAt = Math.floor(Date.now() / 1000);
  res.redirect('/');
});

app.post(
  '/api/filing',
  wetsign.guard({ tier: 1, risk: 'submit', message: (req) => `Submit ${req.body.form} for ${req.body.period}` }),
  (req, res) => res.json({ filed: req.body.form, receipt: req.wetsign.receiptId }),
);

app.use(express.static('public')); // your pages
app.listen(3000);
```

The page. Send the protected request with `wetsignFetch` from the browser package
[`@cb-sigma/wetsign`](https://www.npmjs.com/package/@cb-sigma/wetsign) instead of `fetch`. When the server asks for
an approval, it shows the person what they are approving, lets them approve, and sends the same request again.

```js
import { wetsignFetch } from '@cb-sigma/wetsign';

const res = await wetsignFetch('/api/filing', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ form: 'GSTR-3B', period: 'November 2026' }),
});
```

Without a bundler, add `<script src="/.wetsign/wetsign.js"></script>` (served by `wetsign.handler()`) and call
`wetsign.fetch(...)` the same way. With React, use
[`@cb-sigma/wetsign-react`](https://www.npmjs.com/package/@cb-sigma/wetsign-react): `useWetsign()` gives you the same
`fetch`, plus a button and the set-up screen as components.

That is all. The person approving sees **"Example portal: Submit GSTR-3B for November 2026"**, and your handler runs
only after they approve, with the body they approved.

## How people set up their passkey or phone

Before anyone can approve, they add a way of approving once, from a settings page of your site. Put this element on
that page; it lists what they have set up and adds a passkey on this computer, a phone (by QR code) or a security
key:

```html
<script src="/.wetsign/wetsign.js"></script>
<wetsign-enroll sign-in-url="/login"></wetsign-enroll>
```

(`<WetsignEnroll />` in the React package does the same.)

Two rules protect this step, because adding a passkey is exactly what someone (or some program) riding a signed-in
session would try:

- **Adding or removing needs a fresh sign-in**: `authTime` from `identify` must be less than 5 minutes old.
  Otherwise the element shows "sign in again" with a link to `sign-in-url`.
- **A new passkey, key or phone must wait before it can approve anything**: 24 hours by default (`coolDown`). For
  trying things out locally, set `coolDown: '1m'`.

## Protecting a route

```js
app.post('/api/pay', wetsign.guard({
  tier: 3,
  risk: 'payment',
  message: (req) => `Pay ₹${req.body.amount} to ${req.body.payee}`,
  fields: (req) => ({ 'From account': req.body.account }),
}), payHandler);
```

| Option | What it is |
| --- | --- |
| `tier` | The approval level the action needs. **1 = a passkey on this computer, 2 = a security key, 3 = the person's phone.** A stronger way always counts for a weaker level. |
| `message` | The sentence the person approves, in plain words. A string, or a function of `req` (sync or async), which by then has its parsed `req.body`. |
| `risk` | What kind of action it is: `payment`, `delete`, `sign`, `submit`, `change` or `other` (the default). |
| `fields` | Extra lines shown under the sentence: `{ Label: 'value' }` or `[{ label, value }]`, or a function of `req`. |
| `bindHeaders` | Headers your handler reads to decide what to do (an account ID header, say). They may not change between the approval and the retry. |
| `verifiedSeparation` | With level 2: only a security key the server has checked is a genuine hardware key will do. |

What happens:

1. The first request does not reach your handler. The browser gets a `401` asking for an approval; `wetsignFetch`
   shows it to the person.
2. The person approves. `wetsignFetch` sends the same request again, with a one-time token.
3. Your handler runs, once. It sees the **stored** request (the one the person approved): `req.body` is parsed from
   the stored bytes, `req.rawBody` holds them, and `req.wetsign` holds the signed receipt (`receipt`, `receiptId`)
   saying who approved what, when and how.

If the request changed in any way (body, path, query, content type, a bound header), or the token was already used,
or it comes from someone else, it is refused with `403` and your handler does not run. Signed-out requests are
refused with `403` too.

### Why `wetsign.json()` instead of `express.json()`

wetsign checks the exact bytes of the request, so it needs them, not just the parsed object. `express.json()` reads
the bytes and throws them away. Use one of these:

- `app.use(wetsign.json())` and `app.use(wetsign.urlencoded())`: the same as Express's parsers, but they keep the
  bytes in `req.rawBody`. Limit: `wetsign.json({ limit: '100kb' })`.
- Keep Express's parsers and keep the bytes: `express.json({ verify: keepRawBody })` (import `keepRawBody` from this
  package).
- No body parser in front of a protected route: `wetsign.guard()` reads the body itself and sets `req.body`.

If a parser has thrown the bytes away, the guard refuses the request with a `500` that says how to fix it. It never
guesses.

Mount `wetsign.handler()` after your session middleware (it calls `identify`) and before your body parsers.

## Options

```js
createWetsign({ site, origin, identify, ...options })
```

| Option | Default | What it is |
| --- | --- | --- |
| `site` | required | Your site's name, shown in every approval. |
| `origin` | required | Where your pages are served from, such as `https://portal.example`. A list is allowed; the first one is the main one. |
| `identify` | required | `(req) => ({ subject, authTime }) \| null`, sync or async. `subject` is your user ID. `authTime` (a `Date` or seconds) is when they last signed in; it is only needed for adding or removing a passkey. |
| `coolDown` | `'24h'` | How long a newly added passkey, key or phone waits before it can approve. |
| `freshSignIn` | `'5m'` | How recent the sign-in must be to add or remove one. |
| `credentialsFile` | none (memory) | A file to keep people's passkeys in, so they survive a restart. |
| `credentials` | `'memory'` | Or `'file'` (with `credentialsFile`) or `'postgres'` (with `state.postgres`). |
| `state` | memory | Where approvals in progress are kept: `{ redis: { address, passwordFile } }` or `{ postgres: { dsnFile } }`. |
| `hardwareKeys` | off | Turns on security keys: `{ rootsFile, aaguids }`, the key makers' certificates and the key models you accept. |
| `phone`, `passkey` | `true` | Set `false` to turn approving on the phone, or with a passkey on the computer, off. |
| `phoneOrigin` | the first origin | Where phones open the approval page, if it differs. |
| `rpId` | host of `origin` | The domain passkeys are made for. |
| `rpName` | `site` | The name passkey prompts show. |
| `prefix` | `'/.wetsign/'` | Where the approval endpoints are. |
| `challengeTtl` | `'3m'` | How long the person has to approve (at most `'15m'`). |
| `maxBody` | 1 MiB | The largest protected request body. |
| `receipts` | a new key per start | How receipts are signed: `{ issuer, keyFile }`. |
| `approvers` | none | Other ways to approve: `{ oidc: [...], duo: {...}, byo: [...] }`. |
| `engineConfig` | none | Anything else, in the [configuration file's format](https://cb-sigma.github.io/wetsign/reference/configuration/) (snake_case). Applied last. |
| `onAudit` | print to stdout | `(event) => {}`: one record per challenge, approval, refusal and release. |
| `onLog` | print to stderr | `(line) => {}`: the engine's own log lines. |
| `binary` | found for you | The path of the `wetsign` program, if you need to choose it. |
| `timeout` | `10000` | Milliseconds to wait for an answer from the engine. |

Durations are strings such as `'90s'`, `'5m'`, `'24h'`, or numbers of milliseconds. Settings in camelCase are passed to
the engine in its own snake_case format (`passwordFile` becomes `password_file`).

## Running in production

- **Keep people's passkeys across restarts.** By default they are kept in memory, and everyone has to add theirs
  again after a restart. Set `credentialsFile: '/var/lib/myapp/wetsign-credentials.json'`, or keep them in Postgres
  with `credentials: 'postgres'` and `state: { postgres: { dsnFile: '/run/secrets/pg-dsn' } }`.
- **More than one server?** Approvals in progress must be shared, or an approval made through one server is unknown
  to the next. Use `state: { redis: { address: 'redis:6379' } }` (or Postgres).
- **Sign receipts with a key you keep**, so they can be checked later: `receipts: { issuer: 'https://portal.example',
  keyFile: '/run/secrets/receipt-key.pem' }` (make one with `wetsign keygen -out key.pem`).
- **Audit records** go to standard output as one JSON line each. Send them to your logs, or handle them with
  `onAudit`.
- **The engine.** `createWetsign` runs the `wetsign` program as a child process of your app. It listens on
  `127.0.0.1` only, on a random port, and accepts calls only with a random secret your process creates at start.
  It stops when your app stops. If it crashes, it is restarted after a short wait; meanwhile protected routes answer
  `503` (nothing runs), and approvals in progress are lost unless you use Redis or Postgres. Call
  `await wetsign.ready()` at start to fail early if it cannot start, `wetsign.status()` for a health check, and
  `await wetsign.close()` to stop it.
- **Where the program comes from.** npm installs `@cb-sigma/wetsign-<platform>-<arch>` with this package (an
  optional dependency, like esbuild's). If your install leaves optional dependencies out, set `WETSIGN_BIN` to the
  program's path or pass `binary`. The error message says the same.
- **In Docker**, install with optional dependencies inside the image (not copied from a Mac), so the Linux program
  is the one installed.

## Other frameworks, or Node's own `http`

The Express middleware is a thin layer over three methods you can call from anything:

- `wetsign.owns(req)`: is this request for the approval endpoints?
- `wetsign.forward(req, res)`: serve an approval endpoint request.
- `wetsign.check(req, rawBody, route)`: ask about a protected request. The answer is `{ decision: 'release',
  release }` (run `release.body`, the stored bytes) or `{ decision: 'deny', response }` (send it with
  `sendDenial(res, response)`). It never throws: if something goes wrong the answer is a denial.

```js
import http from 'node:http';
import { createWetsign, readRawBody, sendDenial } from '@cb-sigma/wetsign-node';

const wetsign = createWetsign({ site: 'Example portal', origin: 'http://localhost:3000', identify: mySignIn });

http.createServer(async (req, res) => {
  if (wetsign.owns(req)) return wetsign.forward(req, res);
  if (req.method === 'POST' && req.url === '/api/filing') {
    const body = await readRawBody(req, wetsign.maxBody);
    const filing = JSON.parse(body.toString() || '{}');
    const result = await wetsign.check(req, body, { tier: 1, risk: 'submit', message: `Submit ${filing.form}` });
    if (result.decision === 'deny') return sendDenial(res, result.response);
    const approved = JSON.parse(result.release.body.toString()); // the stored request, not the retry
    res.end(`filed ${approved.form}`);
  }
}).listen(3000);
```

Fastify, Koa and Next.js adapters are not written yet; the three methods above are what they would use.

## Limits, honestly

- **File uploads (multipart forms) cannot be protected.** The browser builds a new multipart body every time, so the
  retry can never match the approved request. Send files as a JSON or binary body instead.
- **Serverless and edge runtimes are not supported** when they cannot start a child process (Vercel Edge,
  Cloudflare Workers, most function platforms). It needs a normal Node server.
- **A passkey on the same computer is friction, not proof.** It stops an approval being reused or swapped for
  another action, but a program controlling that computer may still complete it. Level 2 (a security key) is the
  only level a website can truly enforce; level 3 (the phone) stops anything that only controls the computer.
- **wetsign has not been tested against any real AI agent**, and the security-key level has not been tested with a
  physical key. See the [threat model](https://cb-sigma.github.io/wetsign/security/threat-model/).
- **It only protects the routes you guard.** If the same action can be reached another way, that way is not
  protected.

## License

Apache-2.0
