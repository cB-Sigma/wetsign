// The framework-neutral core with Node's own http module, as in the README.
import { createServer, type IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createWetsign, readRawBody, sendDenial, type Wetsign } from '../src/index.js';
import { approve, BIN, call, enrol, HAVE_BIN, identifyByHeader, SoftAuthenticator } from './helpers.js';

describe.skipIf(!HAVE_BIN)('node:http', () => {
  const server = createServer();
  let wetsign: Wetsign<IncomingMessage>;
  let app: { port: number; origin: string };
  const ran: string[] = [];

  beforeAll(async () => {
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const port = (server.address() as AddressInfo).port;
    app = { port, origin: `http://localhost:${port}` };
    wetsign = createWetsign<IncomingMessage>({
      site: 'Test portal',
      origin: app.origin,
      identify: identifyByHeader,
      binary: BIN,
      noCoolDown: true,
      onAudit: () => undefined,
      onLog: () => undefined,
    });
    server.on('request', async (req, res) => {
      if (wetsign.owns(req)) return wetsign.forward(req, res);
      if (req.method === 'POST' && req.url === '/api/filing') {
        const body = await readRawBody(req, wetsign.maxBody);
        const filing = JSON.parse(body.toString() || '{}');
        const result = await wetsign.check(req, body, { tier: 1, risk: 'submit', message: `Submit ${filing.form}` });
        if (result.decision === 'deny') return sendDenial(res, result.response);
        ran.push(result.release.body.toString());
        res.end('filed');
        return;
      }
      res.statusCode = 404;
      res.end();
    });
  });
  afterAll(async () => {
    server.closeAllConnections();
    server.close();
    await wetsign.close();
  });

  it('protects a route with check() and serves the endpoints with forward()', async () => {
    const dev = new SoftAuthenticator(app.origin);
    await enrol(app, 'alice', dev);
    const first = await call(app, 'POST', '/api/filing', { user: 'alice', body: { form: 'GSTR-3B' } });
    expect(first.status).toBe(401);
    const token = await approve(app, first, 'alice', dev);
    const ok = await call(app, 'POST', '/api/filing', { user: 'alice', body: { form: 'GSTR-3B' }, headers: { 'wetsign-approval': token } });
    expect(ok.status).toBe(200);
    expect(ok.text).toBe('filed');
    expect(ran).toEqual(['{"form":"GSTR-3B"}']);
  });
});
