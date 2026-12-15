import { existsSync } from 'node:fs';
import { createServer, request, type IncomingMessage, type RequestListener, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWetsign, type AuditEvent, type Wetsign, type WetsignOptions } from '../src/index.js';
import { SoftAuthenticator } from './softauthn.js';

const here = dirname(fileURLToPath(import.meta.url));

/** The engine binary the tests run against: WETSIGN_BIN, else the repository's own build (make build). */
export const BIN = process.env.WETSIGN_BIN || resolve(here, '..', '..', '..', 'bin', 'wetsign');
export const HAVE_BIN = existsSync(BIN);
if (!HAVE_BIN) {
  process.stderr.write(`\nwetsign tests SKIPPED: no engine binary at ${BIN}. Run \`make build\` in the repository root, or set WETSIGN_BIN.\n\n`);
}

/** Who is signed in, in these tests: the X-User header (a stand-in for the app's own session). */
export function identifyByHeader(req: IncomingMessage) {
  const user = req.headers['x-user'];
  return typeof user === 'string' && user ? { subject: user, authTime: new Date() } : null;
}

export interface TestApp<Req extends IncomingMessage> {
  origin: string;
  port: number;
  wetsign: Wetsign<Req>;
  audits: AuditEvent[];
  logs: string[];
  close(): Promise<void>;
}

/** Starts an HTTP server first (so the origin is known), then wetsign and the app built by mount. */
export async function startApp<Req extends IncomingMessage>(
  build: (wetsign: Wetsign<Req>) => RequestListener,
  options: Partial<WetsignOptions<Req>> = {},
): Promise<TestApp<Req>> {
  const server: Server = createServer();
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as AddressInfo).port;
  const origin = `http://localhost:${port}`;
  const audits: AuditEvent[] = [];
  const logs: string[] = [];
  const wetsign = createWetsign<Req>({
    site: 'Test portal',
    origin,
    identify: identifyByHeader as WetsignOptions<Req>['identify'],
    binary: BIN,
    noCoolDown: true,
    onAudit: (e) => audits.push(e),
    onLog: (l) => logs.push(l),
    ...options,
  });
  server.on('request', build(wetsign));
  return {
    origin,
    port,
    wetsign,
    audits,
    logs,
    async close() {
      server.closeAllConnections();
      await new Promise<void>((r) => server.close(() => r()));
      await wetsign.close();
    },
  };
}

export interface Reply {
  status: number;
  headers: IncomingMessage['headers'];
  text: string;
  json: Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
}

export interface CallOptions {
  user?: string;
  body?: string | Buffer | object;
  contentType?: string;
  headers?: Record<string, string>;
  /** Defaults to the app's origin, as a page of the site would send it. */
  origin?: string | null;
}

/** One HTTP request to the test app, as the browser would send it. */
export function call(app: { port: number; origin: string }, method: string, path: string, o: CallOptions = {}): Promise<Reply> {
  let body: Buffer | undefined;
  let contentType = o.contentType;
  if (Buffer.isBuffer(o.body)) body = o.body;
  else if (typeof o.body === 'string') body = Buffer.from(o.body);
  else if (o.body !== undefined) {
    body = Buffer.from(JSON.stringify(o.body));
    contentType ??= 'application/json';
  }
  const headers: Record<string, string> = { host: `localhost:${app.port}` };
  if (o.origin !== null) headers.origin = o.origin ?? app.origin;
  if (o.user) headers['x-user'] = o.user;
  if (contentType) headers['content-type'] = contentType;
  if (body) headers['content-length'] = String(body.length);
  Object.assign(headers, o.headers);
  return new Promise((resolvePromise, reject) => {
    const req = request({ host: '127.0.0.1', port: app.port, method, path, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = {};
        try {
          json = JSON.parse(text);
        } catch {
          /* not JSON */
        }
        resolvePromise({ status: res.statusCode ?? 0, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    req.end(body);
  });
}

export const codeOf = (r: Reply): string | undefined => r.json?.wetsign?.code;

/** Adds a passkey for user through the approval endpoints, as <wetsign-enroll> does. */
export async function enrol(app: { port: number; origin: string }, user: string, dev: SoftAuthenticator): Promise<void> {
  const begin = await call(app, 'POST', '/.wetsign/x/builtin/credentials/begin', { user, body: { mode: 'passkey', label: 'test' } });
  if (begin.status !== 200) throw new Error(`enrol begin: ${begin.status} ${begin.text}`);
  const credential = dev.create(begin.json.options);
  const finish = await call(app, 'POST', '/.wetsign/x/builtin/credentials/finish', { user, body: { session: begin.json.session, credential } });
  if (finish.status !== 200) throw new Error(`enrol finish: ${finish.status} ${finish.text}`);
}

/** Approves a challenge with the passkey, as the approval dialog does, and returns the retry token. */
export async function approve(app: { port: number; origin: string }, challenge: Reply, user: string, dev: SoftAuthenticator): Promise<string> {
  const id = challenge.json?.wetsign?.approval?.id as string;
  if (challenge.status !== 401 || !id) throw new Error(`not a challenge: ${challenge.status} ${challenge.text}`);
  const start = await call(app, 'POST', `/.wetsign/approvals/${id}/start`, { user, body: { approver: 'passkey' } });
  if (start.status !== 200) throw new Error(`start: ${start.status} ${start.text}`);
  const response = dev.get(start.json.client);
  const done = await call(app, 'POST', `/.wetsign/approvals/${id}/complete`, { user, body: { approver: 'passkey', response } });
  if (done.status !== 200 || !done.json.retry_token) throw new Error(`complete: ${done.status} ${done.text}`);
  return done.json.retry_token as string;
}

export async function waitFor(cond: () => boolean, ms = 15_000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error('timed out waiting');
    await new Promise((r) => setTimeout(r, 25));
  }
}

export { SoftAuthenticator };
