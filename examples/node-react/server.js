// Driftwood, an imaginary product: its project-settings API, with two actions a person must approve.
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { createWetsign } from '@cb-sigma/wetsign-node';

const port = Number(process.env.PORT ?? 3000);
const origin = process.env.ORIGIN ?? `http://localhost:${port}`;

// In-memory data: a restart puts everything back.
const projects = new Map([
  ['atlas', { id: 'atlas', name: 'Atlas', updated: '2 hours ago' }],
  ['harbor', { id: 'harbor', name: 'Harbor', updated: 'yesterday' }],
  ['juniper', { id: 'juniper', name: 'Juniper', updated: 'last week' }],
]);
const members = [
  { email: 'asha@driftwood.example', name: 'Asha', role: 'Owner' },
  { email: 'ben@driftwood.example', name: 'Ben', role: 'Member' },
];

// A pretend sign-in for the demo: one cookie, no password. Your app has a real one.
const sessions = new Map();
const sessionOf = (req) => sessions.get(/(?:^|;\s*)demo_session=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1]);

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

app.post('/sign-in', (req, res) => {
  const id = randomBytes(18).toString('base64url');
  sessions.set(id, { user: 'asha', signedInAt: Math.floor(Date.now() / 1000) });
  res.cookie('demo_session', id, { httpOnly: true, sameSite: 'lax' }).redirect(303, '/');
});
app.get('/sign-out', (req, res) => res.clearCookie('demo_session').redirect('/'));

app.get('/api/state', (req, res) => {
  if (!sessionOf(req)) return res.status(401).json({ error: 'Signed out.' });
  res.json({ user: 'Asha', projects: [...projects.values()], members });
});

// Always asks: nobody can undo this.
app.delete(
  '/api/projects/:id',
  wetsign.guard({
    tier: 1,
    risk: 'delete',
    when: 'always',
    message: (req) => `Delete project ${projects.get(req.params.id)?.name ?? req.params.id} permanently`,
  }),
  (req, res) => {
    if (!projects.delete(req.params.id)) return res.status(404).json({ error: 'There is no such project.' });
    res.json({ deleted: req.params.id });
  },
);

// Asks only when the request looks automated.
app.post(
  '/api/members',
  (req, res, next) => (/^[^\s@]+@[^\s@]+$/.test(req.body?.email ?? '') ? next() : res.status(400).json({ error: 'Enter an email address.' })),
  wetsign.guard({ tier: 1, risk: 'change', when: 'suspected', message: (req) => `Add ${req.body.email} as an admin` }),
  (req, res) => {
    const member = { email: req.body.email, name: req.body.email.split('@')[0], role: 'Admin' };
    members.push(member);
    res.json({ member, asked: !req.wetsign.passed, score: req.wetsign.score, reasons: req.wetsign.reasons });
  },
);

app.use(express.static(fileURLToPath(new URL('dist', import.meta.url))));

await wetsign.ready();
app.listen(port, () => console.log(`Driftwood is on ${origin}`));
