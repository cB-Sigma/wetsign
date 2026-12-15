import express, { type Request } from 'express';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { keepRawBody } from '../src/index.js';
import { approve, call, codeOf, enrol, HAVE_BIN, SoftAuthenticator, startApp, type TestApp } from './helpers.js';

interface Run {
  path: string;
  method: string;
  body: unknown;
  raw: string | undefined;
  receipt: string | undefined;
  receiptId: string | undefined;
  receiptHeader: unknown;
  account: unknown;
}

describe.skipIf(!HAVE_BIN)('Express 5', () => {
  let app: TestApp<Request>;
  let runs: Run[];
  let alice: SoftAuthenticator;

  beforeAll(async () => {
    app = await startApp<Request>((wetsign) => {
      const a = express();
      const handler = (req: Request, res: express.Response) => {
        runs.push({
          path: req.originalUrl,
          method: req.method,
          body: Buffer.isBuffer(req.body) ? req.body.toString('utf8') : req.body,
          raw: req.rawBody?.toString('utf8'),
          receipt: req.wetsign?.receipt,
          receiptId: req.wetsign?.receiptId,
          receiptHeader: req.headers['wetsign-receipt'],
          account: req.headers['x-account'],
        });
        res.json({ ok: true });
      };
      a.use(wetsign.handler());

      // Express's own JSON parser, keeping the bytes (and a router mounted under /v).
      const v = express.Router();
      v.use(express.json({ verify: keepRawBody }));
      v.post('/filing', wetsign.guard({ tier: 1, risk: 'submit', message: (req) => `Submit ${req.body.form} (verify)` }), handler);
      a.use('/v', v);

      // Express's own parser without the bytes: wetsign must refuse, not guess.
      const c = express.Router();
      c.use(express.json());
      c.post('/filing', wetsign.guard({ tier: 1, message: 'never shown' }), handler);
      a.use('/c', c);

      // No parser at all: the guard reads the stream itself.
      a.post('/raw', wetsign.guard({ tier: 1, risk: 'sign', message: 'Sign the uploaded document' }), handler);

      a.use(wetsign.json());
      a.use(wetsign.urlencoded());
      a.post(
        '/api/filing',
        wetsign.guard({
          tier: 1,
          risk: 'submit',
          message: async (req) => `Submit ${req.body.form} for ${req.body.period}`,
          fields: (req) => ({ Form: req.body.form, Period: req.body.period }),
        }),
        handler,
      );
      a.post('/api/pay', wetsign.guard({ tier: 1, risk: 'payment', message: (req) => `Pay ${req.body.amount} to ${req.body.payee}` }), handler);
      a.post('/api/payee', wetsign.guard({ tier: 1, risk: 'change', message: 'Change who gets paid', bindHeaders: ['X-Account'] }), handler);
      a.post('/api/strong', wetsign.guard({ tier: 2, verifiedSeparation: true, risk: 'delete', message: 'Delete account permanently' }), handler);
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

  const filing = { form: 'GSTR-3B', period: 'November 2026' };

  it('relays the challenge on the first request, worded from the parsed body', async () => {
    const r = await call(app, 'POST', '/api/filing', { user: 'alice', body: filing });
    expect(r.status).toBe(401);
    expect(r.headers['content-type']).toBe('application/problem+json');
    expect(r.headers['cache-control']).toBe('no-store');
    const id = r.json.wetsign.approval.id as string;
    expect(r.headers['www-authenticate']).toContain(`wetsign_approval="${id}"`);
    expect(r.headers['www-authenticate']).toContain('urn:wetsign:tier:1');
    expect(r.json.type).toBe('urn:wetsign:problem:approval-required');
    expect(r.json.wetsign.endpoint).toBe('/.wetsign/');
    expect(r.json.wetsign.approval.summary).toEqual({
      message: 'Submit GSTR-3B for November 2026',
      risk: 'submit',
      site: 'Test portal',
      fields: [
        { label: 'Form', value: 'GSTR-3B' },
        { label: 'Period', value: 'November 2026' },
      ],
    });
    expect(runs).toHaveLength(0);
    expect(app.audits.some((e) => e.event === 'wetsign.challenged')).toBe(true);
  });

  it('runs the handler once, with the stored body and a receipt, after approval; a replay is refused', async () => {
    const bytes = JSON.stringify(filing);
    const first = await call(app, 'POST', '/api/filing', { user: 'alice', body: bytes, contentType: 'application/json' });
    const token = await approve(app, first, 'alice', alice);
    const ok = await call(app, 'POST', '/api/filing', { user: 'alice', body: bytes, contentType: 'application/json', headers: { 'wetsign-approval': token } });
    expect(ok.status).toBe(200);
    expect(runs).toHaveLength(1);
    expect(runs[0].body).toEqual(filing);
    expect(runs[0].raw).toBe(bytes);
    expect(runs[0].method).toBe('POST');
    expect(runs[0].receipt).toMatch(/^[\w-]+\.[\w-]+\.[\w-]+$/);
    expect(runs[0].receiptHeader).toBe(runs[0].receipt);
    expect(runs[0].receiptId).toMatch(/.+/);
    expect(app.audits.some((e) => e.event === 'wetsign.released' && e.receipt === runs[0].receipt)).toBe(true);

    const again = await call(app, 'POST', '/api/filing', { user: 'alice', body: bytes, contentType: 'application/json', headers: { 'wetsign-approval': token } });
    expect(again.status).toBe(403);
    expect(codeOf(again)).toBe('invalid_approval');
    expect(runs).toHaveLength(1);
  });

  it('refuses a retry whose body changed, and does not run the handler', async () => {
    const first = await call(app, 'POST', '/api/filing', { user: 'alice', body: filing });
    const token = await approve(app, first, 'alice', alice);
    const r = await call(app, 'POST', '/api/filing', { user: 'alice', body: { ...filing, period: 'October 2026' }, headers: { 'wetsign-approval': token } });
    expect(r.status).toBe(403);
    expect(codeOf(r)).toBe('action_changed');
    // The approval is used up: the original body does not go through with it either.
    const orig = await call(app, 'POST', '/api/filing', { user: 'alice', body: filing, headers: { 'wetsign-approval': token } });
    expect(orig.status).toBe(403);
    expect(runs).toHaveLength(0);
  });

  it('refuses a token approved by someone else', async () => {
    const bob = new SoftAuthenticator(app.origin);
    await enrol(app, 'bob', bob);
    const first = await call(app, 'POST', '/api/filing', { user: 'bob', body: filing });
    const token = await approve(app, first, 'bob', bob);
    const r = await call(app, 'POST', '/api/filing', { user: 'alice', body: filing, headers: { 'wetsign-approval': token } });
    expect(r.status).toBe(403);
    expect(runs).toHaveLength(0);
  });

  it('refuses a signed-out visitor, whatever identity headers they send', async () => {
    const r = await call(app, 'POST', '/api/filing', { body: filing });
    expect(r.status).toBe(403);
    expect(codeOf(r)).toBe('no_identity');
    const forged = await call(app, 'POST', '/api/filing', {
      body: filing,
      headers: { 'wetsign-engine-subject': 'alice', 'wetsign-engine-auth-time': String(Math.floor(Date.now() / 1000)), authorization: 'Bearer x' },
    });
    expect(forged.status).toBe(403);
    expect(codeOf(forged)).toBe('no_identity');
    expect(runs).toHaveLength(0);
  });

  it('does not let identity headers sent by a browser through to the approval endpoints', async () => {
    const first = await call(app, 'POST', '/api/filing', { user: 'alice', body: filing });
    const id = first.json.wetsign.approval.id as string;
    // Signed out, claiming to be alice.
    const anon = await call(app, 'GET', `/.wetsign/approvals/${id}`, { headers: { 'wetsign-engine-subject': 'alice' } });
    expect(anon.status).toBe(403);
    expect(codeOf(anon)).toBe('no_identity');
    // Signed in as mallory, claiming to be alice (also with an underscore spelling and an Authorization header).
    const mallory = await call(app, 'POST', `/.wetsign/approvals/${id}/start`, {
      user: 'mallory',
      body: { approver: 'passkey' },
      headers: { 'wetsign-engine-subject': 'alice', wetsign_engine_subject: 'alice', authorization: 'Bearer nothing' },
    });
    expect(mallory.status).not.toBe(200);
    expect(mallory.text).not.toContain('publicKey');
    // Alice herself can see it.
    const own = await call(app, 'GET', `/.wetsign/approvals/${id}`, { user: 'alice' });
    expect(own.status).toBe(200);
    expect(own.json.summary.message).toBe('Submit GSTR-3B for November 2026');
    // Enrolling for alice while signed out is refused too.
    const enrolAnon = await call(app, 'POST', '/.wetsign/x/builtin/credentials/begin', { body: { mode: 'passkey' }, headers: { 'wetsign-engine-subject': 'alice' } });
    expect(enrolAnon.status).toBe(403);
  });

  it('serves the browser script and the phone page without a session', async () => {
    const js = await call(app, 'GET', '/.wetsign/wetsign.js', { headers: { authorization: 'Bearer not-the-secret' } });
    expect(js.status).toBe(200);
    expect(js.headers['content-type']).toContain('javascript');
    const phone = await call(app, 'GET', '/.wetsign/x/builtin/phone', { origin: null });
    expect(phone.status).toBe(200);
    expect(phone.headers['content-type']).toContain('text/html');
    const keys = await call(app, 'GET', '/.wetsign/keys');
    expect(keys.status).toBe(200);
    expect(Array.isArray(keys.json.keys)).toBe(true);
  });

  it('refuses a retry whose bound header changed', async () => {
    const first = await call(app, 'POST', '/api/payee', { user: 'alice', body: { payee: 'Acme' }, headers: { 'x-account': 'A-1' } });
    const token = await approve(app, first, 'alice', alice);
    const r = await call(app, 'POST', '/api/payee', { user: 'alice', body: { payee: 'Acme' }, headers: { 'x-account': 'B-2', 'wetsign-approval': token } });
    expect(r.status).toBe(403);
    expect(codeOf(r)).toBe('action_changed');
    expect(runs).toHaveLength(0);

    const again = await call(app, 'POST', '/api/payee', { user: 'alice', body: { payee: 'Acme' }, headers: { 'x-account': 'A-1' } });
    const t2 = await approve(app, again, 'alice', alice);
    const ok = await call(app, 'POST', '/api/payee', { user: 'alice', body: { payee: 'Acme' }, headers: { 'x-account': 'A-1', 'wetsign-approval': t2 } });
    expect(ok.status).toBe(200);
    expect(runs).toHaveLength(1);
    expect(runs[0].account).toBe('A-1');
  });

  it('protects a URL-encoded form', async () => {
    const form = 'payee=Acme+Ltd&amount=5000';
    const first = await call(app, 'POST', '/api/pay', { user: 'alice', body: form, contentType: 'application/x-www-form-urlencoded' });
    expect(first.status).toBe(401);
    expect(first.json.wetsign.approval.summary.message).toBe('Pay 5000 to Acme Ltd');
    const token = await approve(app, first, 'alice', alice);
    const ok = await call(app, 'POST', '/api/pay', { user: 'alice', body: form, contentType: 'application/x-www-form-urlencoded', headers: { 'wetsign-approval': token } });
    expect(ok.status).toBe(200);
    expect(runs).toHaveLength(1);
    expect({ ...(runs[0].body as object) }).toEqual({ payee: 'Acme Ltd', amount: '5000' });
    expect(runs[0].raw).toBe(form);
  });

  it("works with Express's own parser when it keeps the bytes (express.json({ verify }))", async () => {
    const body = { form: 'GSTR-1' };
    const first = await call(app, 'POST', '/v/filing', { user: 'alice', body });
    expect(first.status).toBe(401);
    expect(first.json.wetsign.approval.summary.message).toBe('Submit GSTR-1 (verify)');
    const token = await approve(app, first, 'alice', alice);
    const ok = await call(app, 'POST', '/v/filing', { user: 'alice', body, headers: { 'wetsign-approval': token } });
    expect(ok.status).toBe(200);
    expect(runs).toHaveLength(1);
    expect(runs[0].body).toEqual(body);
    expect(runs[0].path).toBe('/v/filing');
  });

  it('reads the body itself when no parser ran', async () => {
    const doc = Buffer.from('%PDF-1.7 pretend document');
    const first = await call(app, 'POST', '/raw', { user: 'alice', body: doc, contentType: 'application/octet-stream' });
    expect(first.status).toBe(401);
    const token = await approve(app, first, 'alice', alice);
    const ok = await call(app, 'POST', '/raw', { user: 'alice', body: doc, contentType: 'application/octet-stream', headers: { 'wetsign-approval': token } });
    expect(ok.status).toBe(200);
    expect(runs).toHaveLength(1);
    expect(runs[0].body).toBe(doc.toString('utf8'));
  });

  it('refuses, with a fix in the message, when a parser consumed the body without keeping it', async () => {
    const r = await call(app, 'POST', '/c/filing', { user: 'alice', body: filing });
    expect(r.status).toBe(500);
    expect(codeOf(r)).toBe('misconfigured');
    expect(r.json.detail).toContain('wetsign.json()');
    expect(runs).toHaveLength(0);
  });

  it('refuses a level no configured way of approving can reach (no security keys set up)', async () => {
    const r = await call(app, 'POST', '/api/strong', { user: 'alice', body: {} });
    expect(r.status).toBe(403);
    expect(codeOf(r)).toBe('no_approver');
    expect(runs).toHaveLength(0);
  });

  it('refuses a body larger than maxBody', async () => {
    const r = await call(app, 'POST', '/raw', { user: 'alice', body: Buffer.alloc((1 << 20) + 1), contentType: 'application/octet-stream' });
    expect(r.status).toBe(413);
    expect(runs).toHaveLength(0);
  });
});
