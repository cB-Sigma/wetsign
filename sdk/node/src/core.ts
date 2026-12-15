import type { IncomingMessage, OutgoingHttpHeaders, ServerResponse } from 'node:http';
import { BodyError, rawBodyOf, type BodyCarrier } from './body.js';
import { Engine, EngineUnavailableError, type EngineState } from './engine.js';
import { engineConfig, normalizePrefix, type AuditEvent, type Identity, type IdentifyFn, type WetsignOptions } from './options.js';
import { problem, unavailable, type Denial } from './problem.js';

/** The kind of action, used in the wording of the approval. */
export type Risk = 'payment' | 'delete' | 'sign' | 'submit' | 'change' | 'other';

/** One line of detail shown with the action, such as { label: 'Project', value: 'Harbor' }. */
export interface Field {
  label: string;
  value: string;
}

/**
 * How much proof a protected action needs. Approval level 1, 2, 3 = a passkey on this computer, a security key, a
 * phone. Each level also accepts anything stronger.
 */
export type Level = 1 | 2 | 3;

/** A protected action, with its wording already worked out. */
export interface Route {
  /** The approval level: 1 = passkey on this computer, 2 = security key, 3 = phone. */
  tier: Level;
  /** With level 2: only an attested hardware security key will do (nothing that merely claims to be one). */
  verifiedSeparation?: boolean;
  /** The sentence the person approves, in plain words: "Delete project p-7 permanently". */
  message: string;
  /** The kind of action. Default "other". */
  risk?: Risk;
  /** Details shown under the sentence: a list, or an object of label: value. */
  fields?: Field[] | Record<string, string>;
  /** Request headers that are part of the action (the app reads them to decide what to do). They must not change between approval and retry. */
  bindHeaders?: string[];
  /**
   * When the person is asked. "always" (the default): every time. "suspected": only when the request looks
   * automated, judged on the server from what the page observed (sent in the Wetsign-Evidence header).
   */
  when?: When;
  /** With when: "suspected": the score, from 1 to 100, at or above which the person is asked. Default 50. */
  threshold?: number;
}

/** When a protected route asks the person: every time, or only when the request looks automated. */
export type When = 'always' | 'suspected';

/** The stored action the engine lets through. Run your handler with this, not with what the browser sent. */
export interface Release {
  method: string;
  host: string;
  /** The path, escaped as received. */
  path: string;
  /** The query string, without "?". */
  query: string;
  contentType: string;
  contentEncoding: string;
  /** The bound headers, from the stored action. */
  headers: Field[];
  /** The stored body: the exact bytes the person approved. */
  body: Buffer;
  /** The signed receipt (a compact JWS) saying who approved what, when and how. Empty when passed is true. */
  receipt: string;
  /** The receipt's ID. Empty when passed is true. */
  receiptId: string;
  /**
   * True when nobody was asked: the route uses when: "suspected" and the request did not look automated. There is
   * no receipt then, and the values above are the request's own.
   */
  passed: boolean;
  /** The server's score of the request's evidence, from 0 (nothing unusual) to 100 (automated); 0 when not scored. */
  score: number;
  /** Why the score is what it is, such as "webdriver" or "too_fast". */
  reasons: string[];
}

export type CheckResult = { decision: 'release'; release: Release } | { decision: 'deny'; response: Denial };

/** What a released request carries as req.wetsign. */
export interface Approved {
  /** True when nobody was asked, because the route asks only when a request looks automated and this one did not. */
  passed: boolean;
  /** The server's score of what the page observed: 0 (nothing unusual) to 100 (automated). 0 on an always-ask route. */
  score: number;
  /** Why the score is what it is, such as "webdriver" or "no_interaction". */
  reasons: string[];
  /** The signed receipt of the approval. Absent when passed is true: nobody approved anything. */
  receipt?: string;
  /** The receipt's ID. Absent when passed is true. */
  receiptId?: string;
}

export interface EngineStatus {
  state: EngineState;
  pid?: number;
}

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/** Headers never passed from a browser to the engine: identity is the application's to give, and the secret is ours. */
function blockedRequestHeader(name: string): boolean {
  const n = name.toLowerCase();
  return (
    HOP_BY_HOP.has(n) ||
    n.includes('_') ||
    n.startsWith('wetsign-engine-') ||
    n === 'authorization' ||
    n === 'cookie' ||
    n === 'host' ||
    n === 'content-length' ||
    n === 'expect'
  );
}

const RISKS = new Set(['payment', 'delete', 'sign', 'submit', 'change', 'other']);

/** The header the page sends its observations in. It is read by the engine and removed before the handler runs. */
export const EVIDENCE_HEADER = 'wetsign-evidence';
const MAX_EVIDENCE = 8192;
/**
 * The header the page sends a CAPTCHA service's token in (reCAPTCHA, Turnstile, hCaptcha), for the score sources
 * configured in the score option. It is read by the engine and removed before the handler runs.
 */
export const CAPTCHA_HEADER = 'wetsign-captcha';
const MAX_CAPTCHA = 4096;
/** Headers wetsign itself reads or sets; a route cannot bind them. */
const RESERVED = new Set(['wetsign-approval', 'wetsign-receipt', EVIDENCE_HEADER, CAPTCHA_HEADER]);

/** Checks a route's static parts once, when the app starts, so mistakes fail loudly then. */
export function validateRoute(r: { tier: unknown; risk?: unknown; bindHeaders?: unknown; when?: unknown; threshold?: unknown }): void {
  if (r.tier !== 1 && r.tier !== 2 && r.tier !== 3) {
    throw new TypeError('wetsign: tier must be 1 (passkey on this computer), 2 (security key) or 3 (phone)');
  }
  if (typeof r.risk === 'string' && !RISKS.has(r.risk)) {
    throw new TypeError(`wetsign: risk must be one of ${[...RISKS].join(', ')}`);
  }
  if (r.bindHeaders !== undefined && (!Array.isArray(r.bindHeaders) || r.bindHeaders.some((h) => typeof h !== 'string' || h === ''))) {
    throw new TypeError('wetsign: bindHeaders must be a list of header names');
  }
  const reserved = ((r.bindHeaders as string[] | undefined) ?? []).find((h) => RESERVED.has(h.toLowerCase()));
  if (reserved) {
    throw new TypeError(`wetsign: bindHeaders cannot include ${reserved}: wetsign reads that header itself`);
  }
  // A misspelt setting must fail now, never fall back to something weaker or stronger than what was meant.
  if (r.when !== undefined && r.when !== 'always' && r.when !== 'suspected') {
    throw new TypeError(`wetsign: when must be 'always' (the default) or 'suspected', not ${JSON.stringify(r.when)}`);
  }
  if (r.threshold !== undefined) {
    if (r.when !== 'suspected') {
      throw new TypeError("wetsign: threshold applies only with when: 'suspected'");
    }
    if (typeof r.threshold !== 'number' || !Number.isInteger(r.threshold) || r.threshold < 1 || r.threshold > 100) {
      throw new TypeError('wetsign: threshold must be a whole number from 1 to 100 (the score at or above which the person is asked; default 50)');
    }
  }
}

function fieldList(f: Route['fields']): Field[] {
  if (!f) return [];
  if (Array.isArray(f)) return f.map((x) => ({ label: String(x.label), value: String(x.value) }));
  return Object.entries(f).map(([label, value]) => ({ label, value: String(value) }));
}

function seconds(t: Identity['authTime']): number {
  if (t instanceof Date) return Math.floor(t.getTime() / 1000);
  if (typeof t === 'number' && Number.isFinite(t) && t > 0) return Math.floor(t);
  return 0;
}

/** The request target exactly as received: Express rewrites req.url under a mounted router, never req.originalUrl. */
export function targetOf(req: IncomingMessage & { originalUrl?: string }): string {
  return typeof req.originalUrl === 'string' && req.originalUrl !== '' ? req.originalUrl : (req.url ?? '/');
}

function b64(s: unknown): Buffer | undefined {
  if (typeof s !== 'string') return undefined;
  return Buffer.from(s, 'base64');
}

function str(v: unknown): string {
  return typeof v === 'string' ? v : '';
}

/** Reads the engine's answer to /v1/check, refusing anything that is not exactly one of its two shapes. */
function readCheck(raw: Buffer): CheckResult | undefined {
  let v: unknown;
  try {
    v = JSON.parse(raw.toString('utf8'));
  } catch {
    return undefined;
  }
  if (v === null || typeof v !== 'object') return undefined;
  const o = v as Record<string, unknown>;
  if (o.decision === 'deny') {
    const r = o.response as Record<string, unknown> | undefined;
    const body = b64(r?.body);
    if (!r || typeof r.status !== 'number' || r.status < 400 || r.status > 599 || !body) return undefined;
    const headers: Record<string, string[]> = {};
    if (r.headers && typeof r.headers === 'object') {
      for (const [k, vals] of Object.entries(r.headers as Record<string, unknown>)) {
        if (Array.isArray(vals)) headers[k.toLowerCase()] = vals.map(String);
      }
    }
    return { decision: 'deny', response: { status: r.status, headers, body } };
  }
  if (o.decision === 'release') {
    const r = o.release as Record<string, unknown> | undefined;
    const body = b64(r?.body ?? '');
    if (!r || !body || typeof r.method !== 'string' || typeof r.path !== 'string' || !r.path.startsWith('/')) return undefined;
    // Either a person approved (and there is a receipt), or nobody was asked (and there is none). Nothing in between.
    const passed = r.passed === true;
    if (r.passed !== undefined && typeof r.passed !== 'boolean') return undefined;
    if (passed ? r.receipt !== undefined && r.receipt !== '' : typeof r.receipt !== 'string' || r.receipt === '') return undefined;
    const score = r.score === undefined ? 0 : r.score;
    if (typeof score !== 'number' || !Number.isInteger(score) || score < 0 || score > 100) return undefined;
    const headers = Array.isArray(r.headers)
      ? (r.headers as Record<string, unknown>[]).map((h) => ({ label: str(h?.label), value: str(h?.value) })).filter((h) => h.label !== '')
      : [];
    return {
      decision: 'release',
      release: {
        method: r.method,
        host: str(r.host),
        path: r.path,
        query: str(r.query),
        contentType: str(r.content_type),
        contentEncoding: str(r.content_encoding),
        headers,
        body,
        receipt: passed ? '' : (r.receipt as string),
        receiptId: passed ? '' : str(r.receipt_id),
        passed,
        score,
        reasons: Array.isArray(r.reasons) ? r.reasons.filter((x): x is string => typeof x === 'string') : [],
      },
    };
  }
  return undefined;
}

/** The engine's { "error": "..." } message, or the start of whatever it sent. */
function engineError(raw: Buffer): string {
  try {
    const v = JSON.parse(raw.toString('utf8')) as { error?: unknown };
    if (typeof v?.error === 'string') return v.error.slice(0, 200);
  } catch {
    /* not JSON */
  }
  return raw.toString('utf8').slice(0, 200);
}

/** Sends a denial (the engine's challenge or refusal, or one of ours) as the response. */
export function sendDenial(res: ServerResponse, d: Denial): void {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  for (const [k, v] of Object.entries(d.headers)) res.setHeader(k, v);
  res.setHeader('content-length', String(d.body.length));
  res.statusCode = d.status;
  res.end(d.body);
}

let warnedNoCoolDown = false;

/** noCoolDown in production is almost certainly a mistake; say so once per process. */
function warnNoCoolDown(o: { noCoolDown?: boolean }): void {
  if (o.noCoolDown !== true || process.env.NODE_ENV !== 'production' || warnedNoCoolDown) return;
  warnedNoCoolDown = true;
  process.stderr.write(
    'wetsign: WARNING: noCoolDown is set while NODE_ENV is "production". A newly added passkey can approve at once, so a ' +
      'hijacked session can add one and approve with it. It is meant for demos and local trials only.\n',
  );
}

function defaultLog(line: string): void {
  process.stderr.write(`wetsign: ${line}\n`);
}

function defaultAudit(_e: AuditEvent, line: string): void {
  process.stdout.write(line + '\n');
}

/**
 * The framework-neutral core: it starts the engine, asks it about protected requests and forwards the approval
 * endpoints. Adapters (Express here; Fastify, Koa or Next later) only translate requests and responses.
 */
export class WetsignCore<Req extends IncomingMessage = IncomingMessage> {
  /** The path of the approval endpoints, such as "/.wetsign/". */
  readonly prefix: string;
  /** The largest protected body, in bytes. */
  readonly maxBody: number;
  readonly #engine: Engine;
  readonly #identify: IdentifyFn<Req>;
  readonly #log: (line: string) => void;

  constructor(options: WetsignOptions<Req>) {
    if (typeof options?.identify !== 'function') {
      throw new TypeError('wetsign: identify is required: a function (req) => ({ subject }) or null when signed out');
    }
    const config = engineConfig(options as WetsignOptions<never>);
    warnNoCoolDown(options);
    this.prefix = normalizePrefix(options.prefix);
    this.maxBody = options.maxBody && options.maxBody > 0 ? options.maxBody : 1 << 20;
    this.#identify = options.identify;
    this.#log = options.onLog ?? defaultLog;
    this.#engine = new Engine({
      config,
      binary: options.binary,
      onAudit: options.onAudit ?? defaultAudit,
      onLog: this.#log,
      timeout: options.timeout ?? 10_000,
      startTimeout: options.startTimeout ?? 15_000,
      restartDelay: options.restartDelay ?? 500,
    });
  }

  /** Starts the engine now rather than on the first request. Rejects with a clear error if it cannot start. */
  async ready(): Promise<void> {
    await this.#engine.ensure();
  }

  /** Stops the engine. */
  close(): Promise<void> {
    return this.#engine.close();
  }

  /** The engine's state, for health checks. */
  status(): EngineStatus {
    return { state: this.#engine.state, pid: this.#engine.pid };
  }

  /** Whether a request is for the approval endpoints. */
  owns(req: IncomingMessage & { originalUrl?: string }): boolean {
    return targetOf(req).startsWith(this.prefix);
  }

  async #identity(req: Req): Promise<{ subject: string; authTime: number }> {
    const id = await this.#identify(req);
    if (!id) return { subject: '', authTime: 0 };
    if (typeof id.subject !== 'string') throw new TypeError('wetsign: identify() must return { subject: string } or null');
    return { subject: id.subject, authTime: seconds(id.authTime) };
  }

  #fail(e: unknown, what: string): Denial {
    if (e instanceof BodyError) return problem(e.status, e.code, e.message);
    if (e instanceof EngineUnavailableError) {
      this.#log(JSON.stringify({ level: 'ERROR', msg: `${what}: ${e.message}` }));
      return unavailable();
    }
    this.#log(JSON.stringify({ level: 'ERROR', msg: `${what}: ${e instanceof Error ? e.message : String(e)}` }));
    return problem(500, 'misconfigured', 'the approval check failed; nothing was done');
  }

  /**
   * Asks the engine about one protected request. rawBody must be the exact bytes received. The result never
   * throws: if anything goes wrong it is a denial (503 when the engine is not available), so nothing runs.
   */
  async check(req: Req, rawBody: Buffer, route: Route): Promise<CheckResult> {
    try {
      validateRoute(route);
      if (typeof route.message !== 'string' || route.message.trim() === '') {
        return { decision: 'deny', response: problem(500, 'misconfigured', 'the protected route has no message to show the person') };
      }
      const identity = await this.#identity(req);
      const target = targetOf(req);
      const q = target.indexOf('?');
      const headers: Record<string, string[]> = {};
      const wanted = ['content-type', 'content-encoding', 'wetsign-approval', ...(route.bindHeaders ?? []).map((h) => h.toLowerCase())];
      for (const name of wanted) {
        const vals = req.headersDistinct[name];
        if (vals && vals.length) headers[name] = [...vals];
      }
      // What the page observed, for a route that asks only when the request looks automated. One value or none:
      // anything else is left out, which the engine reads as no evidence (and so as automated).
      const evidence = req.headersDistinct[EVIDENCE_HEADER];
      if (evidence && evidence.length === 1 && evidence[0].length > 0 && evidence[0].length <= MAX_EVIDENCE) {
        headers[EVIDENCE_HEADER] = [evidence[0]];
      }
      // A CAPTCHA token, under the same rule: one value or none, and none counts as automated.
      const captcha = req.headersDistinct[CAPTCHA_HEADER];
      if (captcha && captcha.length === 1 && captcha[0].length > 0 && captcha[0].length <= MAX_CAPTCHA) {
        headers[CAPTCHA_HEADER] = [captcha[0]];
      }
      const payload = {
        request: {
          method: req.method ?? 'GET',
          host: req.headers.host ?? '',
          path: q < 0 ? target : target.slice(0, q),
          query: q < 0 ? '' : target.slice(q + 1),
          headers,
          body: rawBody.toString('base64'),
        },
        identity: { subject: identity.subject, auth_time: identity.authTime },
        route: {
          tier: route.tier,
          verified_separation: route.verifiedSeparation === true,
          message: route.message,
          risk: route.risk ?? 'other',
          fields: fieldList(route.fields),
          bind_headers: route.bindHeaders ?? [],
          when: route.when ?? 'always',
          threshold: route.threshold ?? 0,
        },
      };
      const res = await this.#engine.call('POST', '/v1/check', { 'content-type': 'application/json' }, Buffer.from(JSON.stringify(payload)));
      if (res.status === 400) {
        // The engine could not rebuild this request (no Host header, a path it cannot read...). That is the
        // browser's request at fault, not the engine: say so, and do nothing.
        this.#log(JSON.stringify({ level: 'WARN', msg: `check: the engine could not read the request: ${engineError(res.body)}` }));
        return { decision: 'deny', response: problem(400, 'unreadable_action', 'the request could not be read; nothing was done') };
      }
      if (res.status !== 200) {
        throw new EngineUnavailableError(`wetsign: the engine refused the check (HTTP ${res.status}): ${res.body.toString('utf8').slice(0, 200)}`);
      }
      const out = readCheck(res.body);
      if (!out) throw new EngineUnavailableError('wetsign: the engine sent an answer that could not be read');
      return out;
    } catch (e) {
      return { decision: 'deny', response: this.#fail(e, 'check') };
    }
  }

  /**
   * Forwards a request for the approval endpoints to the engine and streams its answer back. The browser's own
   * identity headers and Authorization are dropped; identity comes from identify(). rawBody is optional: without
   * it the body is read from the request (or from req.rawBody).
   */
  async forward(req: Req, res: ServerResponse, rawBody?: Buffer): Promise<void> {
    let upstream;
    try {
      const body = rawBody ?? (await rawBodyOf(req as Req & BodyCarrier, 1 << 20, true));
      const headers: OutgoingHttpHeaders = {};
      for (const [k, v] of Object.entries(req.headersDistinct)) {
        if (!blockedRequestHeader(k) && v) headers[k] = v.length === 1 ? v[0] : v;
      }
      if (req.headers.host) headers.host = req.headers.host;
      const id = await this.#identity(req);
      if (id.subject) {
        headers['wetsign-engine-subject'] = id.subject;
        if (id.authTime > 0) headers['wetsign-engine-auth-time'] = String(id.authTime);
      }
      upstream = await this.#engine.open(req.method ?? 'GET', targetOf(req), headers, body);
    } catch (e) {
      sendDenial(res, this.#fail(e, 'forward'));
      return;
    }
    res.statusCode = upstream.statusCode ?? 502;
    for (const [k, v] of Object.entries(upstream.headers)) {
      if (v !== undefined && !HOP_BY_HOP.has(k)) res.setHeader(k, v);
    }
    await new Promise<void>((resolve) => {
      upstream.on('error', () => {
        res.destroy();
        resolve();
      });
      res.on('close', resolve);
      upstream.pipe(res);
    });
  }
}
