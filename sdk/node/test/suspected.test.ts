// Routes that ask only when a request looks automated (when: 'suspected'), against the real engine.
import express, { type Request } from 'express';
import { connect } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createWetsign } from '../src/index.js';
import { approve, call, codeOf, enrol, HAVE_BIN, SoftAuthenticator, startApp, type Reply, type TestApp } from './helpers.js';

interface Run {
  user: unknown;
  body: unknown;
  passed: boolean | undefined;
  score: number | undefined;
  reasons: string[] | undefined;
  receipt: string | undefined;
  receiptId: string | undefined;
  receiptHeader: unknown;
  evidenceHeader: unknown;
  evidenceInRaw: boolean;
  evidenceDistinct: unknown;
}

/** What a page of the site sends after the person moved the mouse and typed: raw observations, no verdict. */
function evidence(token: string, signals: Record<string, boolean> = {}, counts: Record<string, number> = { pointer_moves: 12, key_downs: 9 }): string {
  return Buffer.from(JSON.stringify({ v: 1, token, signals, counts })).toString('base64url');
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe('guard() options for asking only when it looks automated', () => {
  const w = createWetsign({ site: 'A', origin: 'https://a.example', identify: () => null });

  it('accepts always, suspected and a threshold from 1 to 100', () => {
    expect(() => w.guard({ tier: 1, message: 'x', when: 'always' })).not.toThrow();
    expect(() => w.guard({ tier: 1, message: 'x', when: 'suspected' })).not.toThrow();
    expect(() => w.guard({ tier: 1, message: 'x', when: 'suspected', threshold: 1 })).not.toThrow();
    expect(() => w.guard({ tier: 1, message: 'x', when: 'suspected', threshold: 100 })).not.toThrow();
  });

  it('refuses a misspelt when at once, rather than falling back to anything', () => {
    // @ts-expect-error when is 'always' or 'suspected'
    expect(() => w.guard({ tier: 1, message: 'x', when: 'sometimes' })).toThrow(/when must be 'always'/);
    // @ts-expect-error when is 'always' or 'suspected'
    expect(() => w.guard({ tier: 1, message: 'x', when: 'Suspected' })).toThrow(/when must be/);
  });

  it('refuses a threshold out of range, not whole, or without when: suspected', () => {
    for (const threshold of [0, -1, 101, 50.5, Number.NaN]) {
      expect(() => w.guard({ tier: 1, message: 'x', when: 'suspected', threshold })).toThrow(/threshold must be a whole number from 1 to 100/);
    }
    // @ts-expect-error threshold is a number
    expect(() => w.guard({ tier: 1, message: 'x', when: 'suspected', threshold: '50' })).toThrow(/threshold must be/);
    expect(() => w.guard({ tier: 1, message: 'x', threshold: 50 })).toThrow(/only with when: 'suspected'/);
  });

  it('refuses binding a header wetsign reads itself', () => {
    expect(() => w.guard({ tier: 1, message: 'x', bindHeaders: ['Wetsign-Evidence'] })).toThrow(/cannot include/);
  });
});

describe.skipIf(!HAVE_BIN)('when: suspected, against the engine', () => {
  let app: TestApp<Request>;
  let runs: Run[];
  let alice: SoftAuthenticator;

  beforeAll(async () => {
    app = await startApp<Request>((wetsign) => {
      const a = express();
      const handler = (req: Request, res: express.Response) => {
        runs.push({
          user: req.headers['x-user'],
          body: req.body,
          passed: req.wetsign?.passed,
          score: req.wetsign?.score,
          reasons: req.wetsign?.reasons,
          receipt: req.wetsign?.receipt,
          receiptId: req.wetsign?.receiptId,
          receiptHeader: req.headers['wetsign-receipt'],
          evidenceHeader: req.headers['wetsign-evidence'],
          evidenceInRaw: req.rawHeaders.some((h) => h.toLowerCase() === 'wetsign-evidence'),
          evidenceDistinct: req.headersDistinct['wetsign-evidence'],
        });
        res.json({ ok: true });
      };
      a.use(wetsign.handler());
      a.use(wetsign.json());
      a.post('/api/admins', wetsign.guard({ tier: 1, risk: 'change', when: 'suspected', message: (req) => `Add ${req.body.email} as an admin` }), handler);
      a.delete('/api/projects/:id', wetsign.guard({ tier: 1, risk: 'delete', message: (req) => `Delete project ${req.params.id} permanently` }), handler);
      return a;
    });
    alice = new SoftAuthenticator(app.origin);
    await app.wetsign.ready();
    await enrol(app, 'alice', alice);
  });
  afterAll(async () => app?.close());
  beforeEach(() => {
    runs = [];
  });

  const admin = { email: 'dev@example.com' };

  async function pageToken(user: string, headers?: Record<string, string>): Promise<string> {
    const r = await call(app, 'POST', '/.wetsign/evidence/token', { user, headers });
    if (r.status !== 200 || typeof r.json.token !== 'string') throw new Error(`page token: ${r.status} ${r.text}`);
    return r.json.token as string;
  }

  const addAdmin = (user: string, ev?: string | string[], extra: Record<string, string> = {}): Promise<Reply> =>
    call(app, 'POST', '/api/admins', { user, body: admin, headers: { ...extra, ...(ev === undefined ? {} : { 'wetsign-evidence': ev as string }) } });

  it('issues a page token, through the forwarder, only to a signed-in page of the site, for the person signed in', async () => {
    const ok = await call(app, 'POST', '/.wetsign/evidence/token', { user: 'alice' });
    expect(ok.status).toBe(200);
    expect(ok.json.token).toMatch(/^[\w-]{20,}$/);

    const signedOut = await call(app, 'POST', '/.wetsign/evidence/token', {});
    expect(signedOut.status).toBe(403);
    expect(codeOf(signedOut)).toBe('no_identity');

    const forgedOut = await call(app, 'POST', '/.wetsign/evidence/token', { headers: { 'wetsign-engine-subject': 'alice' } });
    expect(forgedOut.status).toBe(403);
    expect(codeOf(forgedOut)).toBe('no_identity');

    const noOrigin = await call(app, 'POST', '/.wetsign/evidence/token', { user: 'alice', origin: null });
    expect(noOrigin.status).toBe(403);
    expect(codeOf(noOrigin)).toBe('bad_origin');
  });

  it('runs an ordinary-looking request without asking, and asks for everything else', async () => {
    // Page tokens, as pages that have been open a little while would hold them.
    const tAlice = await pageToken('alice');
    const tAlice2 = await pageToken('alice');
    const tWebdriver = await pageToken('alice');
    const tAlways = await pageToken('alice');
    const tBob = await pageToken('bob');
    // Mallory, signed in, claims to be alice: the token is still mallory's.
    const tForged = await pageToken('mallory', { 'wetsign-engine-subject': 'alice', wetsign_engine_subject: 'alice' });
    const tForged2 = await pageToken('mallory', { 'wetsign-engine-subject': 'alice' });
    await sleep(1100);

    const ev = evidence(tAlice);

    // (a) The evidence header twice, or too long, is left out by the library: no evidence, so the person is asked.
    // The engine never saw the token, so it is still good afterwards.
    const twice = await addAdmin('alice', [ev, ev]);
    expect(twice.status).toBe(401);
    const padded = Buffer.from(JSON.stringify({ v: 1, token: tAlice, signals: {}, counts: { pointer_moves: 12, key_downs: 9 } }) + ' '.repeat(7000)).toString('base64url');
    expect(padded.length).toBeGreaterThan(8192);
    expect((await addAdmin('alice', padded)).status).toBe(401);
    expect(runs).toHaveLength(0);

    // (a) One fresh token, human-looking counts, no signals, a page open for over a second: runs, nobody asked.
    const ok = await addAdmin('alice', ev, { 'wetsign-receipt': 'forged' });
    expect(ok.status).toBe(200);
    expect(runs).toHaveLength(1);
    expect(runs[0]).toEqual({
      user: 'alice',
      body: admin,
      passed: true,
      score: 0,
      reasons: [],
      receipt: undefined,
      receiptId: undefined,
      receiptHeader: undefined,
      evidenceHeader: undefined,
      evidenceInRaw: false,
      evidenceDistinct: undefined,
    });
    expect(app.audits.some((e) => e.event === 'wetsign.passed' && e.subject === 'alice' && e.score === 0)).toBe(true);

    // (d) The same evidence again: the token was used up.
    const replay = await addAdmin('alice', ev);
    expect(replay.status).toBe(401);
    expect(codeOf(replay)).toBe('approval_required');

    // (e) Another person's page token.
    expect((await addAdmin('alice', evidence(tBob))).status).toBe(401);

    // (c) A decisive signal: the browser is driven by automation.
    expect((await addAdmin('alice', evidence(tWebdriver, { webdriver: true }))).status).toBe(401);

    // A forged identity header did not get mallory a token for alice: it is mallory's own.
    expect((await addAdmin('alice', evidence(tForged))).status).toBe(401);
    const asMallory = await addAdmin('mallory', evidence(tForged2));
    expect(asMallory.status).toBe(200);
    expect(runs).toHaveLength(2);
    expect(runs[1].user).toBe('mallory');
    expect(runs[1].passed).toBe(true);

    // (g) An always-ask route ignores even perfect evidence.
    const del = await call(app, 'DELETE', '/api/projects/p-7', { user: 'alice', headers: { 'wetsign-evidence': evidence(tAlways) } });
    expect(del.status).toBe(401);
    expect(del.json.wetsign.approval.summary.message).toBe('Delete project p-7 permanently');
    expect(runs).toHaveLength(2);

    // A second good token still passes on its own: one token vouches for one request.
    expect((await addAdmin('alice', evidence(tAlice2))).status).toBe(200);
    expect(runs).toHaveLength(3);
  });

  it('(b) asks when there is no evidence, and (f) the approve-and-retry flow still works', async () => {
    const first = await addAdmin('alice');
    expect(first.status).toBe(401);
    expect(codeOf(first)).toBe('approval_required');
    expect(first.json.wetsign.approval.summary.message).toBe('Add dev@example.com as an admin');
    expect(runs).toHaveLength(0);

    const token = await approve(app, first, 'alice', alice);
    const ok = await call(app, 'POST', '/api/admins', { user: 'alice', body: admin, headers: { 'wetsign-approval': token } });
    expect(ok.status).toBe(200);
    expect(runs).toHaveLength(1);
    expect(runs[0].passed).toBe(false);
    expect(runs[0].receipt).toMatch(/^[\w-]+\.[\w-]+\.[\w-]+$/);
    expect(runs[0].receiptId).toMatch(/.+/);
    expect(runs[0].receiptHeader).toBe(runs[0].receipt);
    expect(runs[0].body).toEqual(admin);
  });

  it('answers a request the engine cannot read with 400 unreadable_action, not 503', async () => {
    // HTTP/1.0 without a Host header: Node accepts it, but the action cannot be rebuilt without a host.
    const raw = await new Promise<string>((resolve, reject) => {
      const s = connect(app.port, '127.0.0.1', () => {
        s.write('DELETE /api/projects/p-1 HTTP/1.0\r\nX-User: alice\r\nContent-Length: 0\r\n\r\n');
      });
      let out = '';
      s.on('data', (c: Buffer) => (out += c.toString('utf8')));
      s.on('end', () => resolve(out));
      s.on('error', reject);
    });
    expect(raw).toMatch(/^HTTP\/1\.[01] 400 /);
    expect(raw).toContain('application/problem+json');
    expect(raw).toContain('"code":"unreadable_action"');
    expect(app.logs.some((l) => l.includes('the engine could not read the request'))).toBe(true);
    expect(runs).toHaveLength(0);
  });
});
