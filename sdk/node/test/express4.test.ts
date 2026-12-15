import { createRequire } from 'node:module';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { approve, call, enrol, HAVE_BIN, SoftAuthenticator, startApp, type TestApp } from './helpers.js';

// Express 4, installed for the tests under the alias express4. Untyped here on purpose: the adapter must not need
// Express's types.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const express4 = createRequire(import.meta.url)('express4') as any;

describe.skipIf(!HAVE_BIN)('Express 4', () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let app: TestApp<any>;
  const runs: { body: unknown; query: unknown; url: string; receipt: unknown }[] = [];

  beforeAll(async () => {
    app = await startApp((wetsign) => {
      const a = express4();
      a.use(wetsign.handler());
      a.use(wetsign.json());
      const api = express4.Router();
      api.post(
        '/filing',
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        wetsign.guard({ tier: 1, risk: 'submit', message: (req: any) => `Submit ${req.body.form} for ${req.query.period}` }),
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        (req: any, res: any) => {
          runs.push({ body: req.body, query: req.query, url: req.url, receipt: req.wetsign?.receipt });
          res.json({ ok: true });
        },
      );
      a.use('/api', api);
      return a;
    });
  });
  afterAll(async () => app?.close());

  it('runs the approved request through a mounted router', async () => {
    const dev = new SoftAuthenticator(app.origin);
    await enrol(app, 'alice', dev);
    const first = await call(app, 'POST', '/api/filing?period=Nov', { user: 'alice', body: { form: 'GSTR-3B' } });
    expect(first.status).toBe(401);
    expect(first.json.wetsign.approval.summary.message).toBe('Submit GSTR-3B for Nov');
    const token = await approve(app, first, 'alice', dev);
    const changed = await call(app, 'POST', '/api/filing?period=Dec', { user: 'alice', body: { form: 'GSTR-3B' }, headers: { 'wetsign-approval': token } });
    expect(changed.status).toBe(403);
    const again = await call(app, 'POST', '/api/filing?period=Nov', { user: 'alice', body: { form: 'GSTR-3B' } });
    const t2 = await approve(app, again, 'alice', dev);
    const ok = await call(app, 'POST', '/api/filing?period=Nov', { user: 'alice', body: { form: 'GSTR-3B' }, headers: { 'wetsign-approval': t2 } });
    expect(ok.status).toBe(200);
    expect(runs).toHaveLength(1);
    expect(runs[0].body).toEqual({ form: 'GSTR-3B' });
    expect(runs[0].query).toEqual({ period: 'Nov' });
    expect(runs[0].url).toBe('/filing?period=Nov');
    expect(typeof runs[0].receipt).toBe('string');
  });
});
