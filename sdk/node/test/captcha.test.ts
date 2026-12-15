// A CAPTCHA service's verdict deciding a when: 'suspected' route, against the real engine and a local fake of the
// service's siteverify API (never the real service).
import express, { type Request } from 'express';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createWetsign, engineConfig } from '../src/index.js';
import { call, HAVE_BIN, startApp, type TestApp } from './helpers.js';

describe('the score option', () => {
  const o = { site: 'A', origin: 'https://a.example', identify: () => null };

  it('is passed to the engine in its own format', () => {
    const cfg = engineConfig({
      ...o,
      score: { builtin: false, sources: [{ type: 'turnstile', secretEnv: 'TS_SECRET', hostnames: ['a.example'], maxAge: 60_000, siteKey: undefined }] },
    });
    expect(cfg.score).toEqual({ builtin: false, sources: [{ type: 'turnstile', secret_env: 'TS_SECRET', hostnames: ['a.example'], max_age: '60000ms' }] });
  });

  it('refuses an unknown service at once', () => {
    // @ts-expect-error type is recaptcha, turnstile or hcaptcha
    expect(() => engineConfig({ ...o, score: { sources: [{ type: 'funcaptcha', secretEnv: 'X', hostnames: ['a.example'] }] } })).toThrow(/type must be/);
  });

  it('refuses binding the CAPTCHA header', () => {
    const w = createWetsign(o);
    expect(() => w.guard({ tier: 1, message: 'x', bindHeaders: ['Wetsign-Captcha'] })).toThrow(/cannot include/);
  });
});

describe.skipIf(!HAVE_BIN)('a CAPTCHA score source, against the engine', () => {
  let app: TestApp<Request>;
  let fake: Server;
  let asked: string[];
  let seen: { captcha: unknown; inRaw: boolean; passed: boolean | undefined }[];

  beforeAll(async () => {
    // The fake siteverify API: "good" passes; anything else is refused. The secret must arrive; the user's IP must not.
    fake = createServer((req, res) => {
      let body = '';
      req.on('data', (c: Buffer) => (body += c.toString('utf8')));
      req.on('end', () => {
        const form = new URLSearchParams(body);
        asked.push(form.get('response') ?? '');
        const ok = form.get('secret') === 'ts-secret' && form.get('response') === 'good' && !form.has('remoteip');
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify(ok ? { success: true, hostname: 'localhost', challenge_ts: new Date().toISOString() } : { success: false, 'error-codes': ['invalid-input-response'] }),
        );
      });
    });
    await new Promise<void>((r) => fake.listen(0, '127.0.0.1', r));
    const endpoint = `http://127.0.0.1:${(fake.address() as AddressInfo).port}/turnstile/v0/siteverify`;
    process.env.WETSIGN_TEST_TURNSTILE_SECRET = 'ts-secret';
    app = await startApp<Request>(
      (wetsign) => {
        const a = express();
        a.use(wetsign.handler());
        a.use(wetsign.json());
        a.post('/api/notes', wetsign.guard({ tier: 1, risk: 'change', when: 'suspected', message: 'Save a note' }), (req, res) => {
          seen.push({
            captcha: req.headers['wetsign-captcha'],
            inRaw: req.rawHeaders.some((h) => h.toLowerCase() === 'wetsign-captcha'),
            passed: req.wetsign?.passed,
          });
          res.json({ ok: true });
        });
        return a;
      },
      { score: { builtin: false, sources: [{ type: 'turnstile', secretEnv: 'WETSIGN_TEST_TURNSTILE_SECRET', hostnames: ['localhost'], endpoint }] } },
    );
    await app.wetsign.ready();
  });
  afterAll(async () => {
    await app?.close();
    await new Promise<void>((r) => (fake ? fake.close(() => r()) : r()));
    delete process.env.WETSIGN_TEST_TURNSTILE_SECRET;
  });
  beforeEach(() => {
    asked = [];
    seen = [];
  });

  const save = (headers: Record<string, string> = {}) => call(app, 'POST', '/api/notes', { user: 'alice', body: { text: 'hi' }, headers });

  it('runs a request the service accepts without asking, and removes the token before the handler', async () => {
    const ok = await save({ 'wetsign-captcha': 'good' });
    expect(ok.status).toBe(200);
    expect(asked).toEqual(['good']);
    expect(seen).toEqual([{ captcha: undefined, inRaw: false, passed: true }]);
  });

  it('asks the person when the service refuses the token, or there is none', async () => {
    expect((await save({ 'wetsign-captcha': 'bad' })).status).toBe(401);
    expect((await save()).status).toBe(401);
    // No token: the service is not asked at all.
    expect(asked).toEqual(['bad']);
    expect(seen).toHaveLength(0);
  });

  it('leaves out an oversized token: no call to the service, and the person is asked', async () => {
    expect((await save({ 'wetsign-captcha': 'g'.repeat(5000) })).status).toBe(401);
    expect(asked).toEqual([]);
  });
});
