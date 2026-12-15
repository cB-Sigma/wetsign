import type { IncomingMessage, ServerResponse } from 'node:http';
import { parse as parseQuery } from 'node:querystring';
import { BodyError, bytes, hasBody, isJson, isUrlencoded, parseBody, rawBodyOf, readStream, type BodyCarrier } from './body.js';
import { CAPTCHA_HEADER, EVIDENCE_HEADER, sendDenial, targetOf, validateRoute, WetsignCore, type Approved, type Field, type Level, type Release, type Risk, type When } from './core.js';
import { problem } from './problem.js';

declare global {
  // Adds what wetsign sets to Express's request type (when @types/express is installed).
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      /** Present on a request wetsign released: whether nobody was asked (passed), the score, and the receipt of an approval. */
      wetsign?: Approved;
      /** The exact bytes of the body, kept by wetsign.json(), wetsign.urlencoded() or keepRawBody. */
      rawBody?: Buffer;
    }
  }
}

/** The request as this adapter sees it: Node's request plus what Express and body parsers add. */
export type AnyRequest = IncomingMessage & BodyCarrier & { originalUrl?: string; wetsign?: Approved };
export type Next = (err?: unknown) => void;
export type Middleware<Req> = (req: Req, res: ServerResponse, next: Next) => void;

type Dynamic<Req, T> = T | ((req: Req) => T | Promise<T>);

/** A protected route. message and fields may be functions of the request, which by then has its parsed body. */
export interface GuardOptions<Req> {
  /** The approval level: 1 = passkey on this computer, 2 = security key, 3 = phone. */
  tier: Level;
  /** With level 2: only an attested hardware security key will do. */
  verifiedSeparation?: boolean;
  /** The sentence the person approves, such as req => `Delete project ${req.params.id} permanently`. */
  message: Dynamic<Req, string>;
  /** The kind of action: payment, delete, sign, submit, change or other. */
  risk?: Dynamic<Req, Risk>;
  /** Details shown under the sentence: a list of { label, value } or an object of label: value. */
  fields?: Dynamic<Req, Field[] | Record<string, string>>;
  /** Request headers your handler reads to decide what to do; they cannot change between approval and retry. */
  bindHeaders?: string[];
  /**
   * When the person is asked. 'always' (the default): every time. 'suspected': only when the request looks
   * automated, judged on the server from what the page observed. The page's observations can be forged, so keep
   * 'always' where a miss is not acceptable.
   */
  when?: When;
  /** With when: 'suspected': the score, from 1 to 100, at or above which the person is asked. Default 50. */
  threshold?: number;
}

export interface ParserOptions {
  /** The largest body, as bytes or "100kb", "1mb". Default: the maxBody option (1 MiB). */
  limit?: number | string;
}

/**
 * Keeps the exact body bytes for wetsign when you use Express's own parsers:
 * app.use(express.json({ verify: keepRawBody })).
 */
export function keepRawBody(req: IncomingMessage, _res: unknown, buf: Buffer): void {
  (req as AnyRequest).rawBody = buf;
}

async function resolve<Req, T>(v: Dynamic<Req, T> | undefined, req: Req): Promise<T | undefined> {
  return typeof v === 'function' ? await (v as (req: Req) => T | Promise<T>)(req) : v;
}

// Headers with which a client asks an application to treat a request as another method or URL (and any name with
// an underscore, which some servers fold onto the dashed name). They are removed from a released request.
const OVERRIDES = new Set([
  'x-http-method-override',
  'x-http-method',
  'x-method-override',
  'x-original-url',
  'x-rewrite-url',
  'x-original-uri',
  'x-forwarded-uri',
  'x-forwarded-method',
]);

/** Removes a header from every view Node gives of the request: headers, headersDistinct and rawHeaders. */
function dropHeader(req: IncomingMessage, name: string): void {
  Reflect.deleteProperty(req.headers, name);
  Reflect.deleteProperty(req.headersDistinct, name);
  const raw = req.rawHeaders;
  for (let i = raw.length - 2; i >= 0; i -= 2) {
    if (raw[i].toLowerCase() === name) raw.splice(i, 2);
  }
}

function setOrDelete(h: IncomingMessage['headers'], name: string, value: string): void {
  const k = name.toLowerCase();
  if (value === '') Reflect.deleteProperty(h, k);
  else h[k] = value;
}

/** Makes the request the handler sees the stored action: method, target, content headers, bound headers and body. */
function applyRelease(req: AnyRequest, rel: Release, limit: number): void {
  req.method = rel.method;
  const target = rel.path + (rel.query ? `?${rel.query}` : '');
  const original = targetOf(req);
  if (original !== target) {
    // Keep Express's mount point: req.url is relative to the router the route sits in.
    const origPath = original.split('?')[0];
    const urlPath = (req.url ?? '/').split('?')[0];
    const mount = origPath.endsWith(urlPath) ? origPath.slice(0, origPath.length - urlPath.length) : '';
    req.url = mount && target.startsWith(mount) ? target.slice(mount.length) || '/' : target;
    if (typeof req.originalUrl === 'string') req.originalUrl = target;
    // Express 4 parsed the query once into an own property; Express 5 reads it from req.url on demand.
    if (Object.prototype.hasOwnProperty.call(req, 'query')) {
      Object.defineProperty(req, 'query', { value: parseQuery(rel.query), configurable: true, enumerable: true, writable: true });
    }
  }
  const h = req.headers;
  for (const name of Object.keys(h)) {
    if (name.includes('_') || OVERRIDES.has(name)) Reflect.deleteProperty(h, name);
  }
  // The approval token, the page's observations and a CAPTCHA token were for wetsign; a receipt is set below only when there is one.
  dropHeader(req, 'wetsign-approval');
  dropHeader(req, EVIDENCE_HEADER);
  dropHeader(req, CAPTCHA_HEADER);
  dropHeader(req, 'wetsign-receipt');
  for (const f of rel.headers) setOrDelete(h, f.label, f.value);
  setOrDelete(h, 'content-type', rel.contentType);
  setOrDelete(h, 'content-encoding', rel.contentEncoding);
  delete h['transfer-encoding'];
  h['content-length'] = String(rel.body.length);
  if (!rel.passed) h['wetsign-receipt'] = rel.receipt;
  req.rawBody = rel.body;
  req._body = true;
  try {
    req.body = parseBody(rel.contentType, rel.contentEncoding, rel.body, limit);
  } catch {
    req.body = rel.body;
  }
  req.wetsign = rel.passed
    ? { passed: true, score: rel.score, reasons: rel.reasons }
    : { passed: false, score: rel.score, reasons: rel.reasons, receipt: rel.receipt, receiptId: rel.receiptId };
}

/** The Express adapter. */
export class Wetsign<Req extends IncomingMessage = AnyRequest> extends WetsignCore<Req> {
  /** Keeps the exact body bytes when you use Express's own parsers: express.json({ verify: wetsign.keepRawBody }). */
  readonly keepRawBody = keepRawBody;

  /**
   * Serves the approval endpoints (everything under the prefix, "/.wetsign/" by default): the browser script, the
   * approval dialog's calls, adding a passkey or phone, and the phone page. Mount it after your session middleware
   * (it calls identify) and before your body parsers.
   */
  handler(): Middleware<Req> {
    return (req, res, next) => {
      if (!this.owns(req)) {
        next();
        return;
      }
      void this.forward(req, res);
    };
  }

  /**
   * Protects one route: the handler runs only after a person approved this exact request, and it sees the stored,
   * approved request. Until then the browser gets the approval challenge (401), which @cb-sigma/wetsign shows.
   */
  guard(options: GuardOptions<Req>): Middleware<Req> {
    validateRoute({
      tier: options?.tier,
      risk: typeof options?.risk === 'string' ? options.risk : undefined,
      bindHeaders: options?.bindHeaders,
      when: options?.when,
      threshold: options?.threshold,
    });
    if (options.message === undefined || (typeof options.message !== 'string' && typeof options.message !== 'function')) {
      throw new TypeError('wetsign: guard() needs a message: the sentence the person approves');
    }
    const limit = this.maxBody;
    return (req, res, next) => {
      void (async () => {
        const r = req as unknown as AnyRequest;
        let raw: Buffer;
        try {
          raw = await rawBodyOf(r, limit);
          if (r.body === undefined && raw.length > 0) {
            r.body = parseBody(r.headers['content-type'], r.headers['content-encoding'], raw, limit);
          }
        } catch (e) {
          const d = e instanceof BodyError ? problem(e.status, e.code, e.message) : problem(400, 'bad_request', 'the request body could not be read');
          if (e instanceof BodyError && e.status === 500) process.emitWarning(e.message);
          sendDenial(res, d);
          return;
        }
        let message: string | undefined;
        let risk: Risk | undefined;
        let fields: Field[] | Record<string, string> | undefined;
        try {
          message = await resolve(options.message, req);
          risk = await resolve(options.risk, req);
          fields = await resolve(options.fields, req);
        } catch (e) {
          process.emitWarning(`wetsign: the message, risk or fields function of a protected route threw: ${e instanceof Error ? e.message : String(e)}`);
          sendDenial(res, problem(400, 'unreadable_action', 'the action could not be described; nothing was done'));
          return;
        }
        const result = await this.check(req, raw, {
          tier: options.tier,
          verifiedSeparation: options.verifiedSeparation,
          message: message ?? '',
          risk,
          fields,
          bindHeaders: options.bindHeaders,
          when: options.when,
          threshold: options.threshold,
        });
        if (result.decision === 'deny') {
          sendDenial(res, result.response);
          return;
        }
        applyRelease(r, result.release, limit);
        next();
      })();
    };
  }

  #parser(match: (ct: string | undefined) => boolean, opts?: ParserOptions): Middleware<Req> {
    const limit = bytes(opts?.limit, this.maxBody);
    return (req, _res, next) => {
      const r = req as unknown as AnyRequest;
      if (r._body || r.rawBody !== undefined || !match(r.headers['content-type']) || !hasBody(r)) {
        next();
        return;
      }
      readStream(r, limit).then(
        (buf) => {
          r.rawBody = buf;
          r._body = true;
          try {
            r.body = parseBody(r.headers['content-type'], r.headers['content-encoding'], buf, limit);
          } catch (e) {
            next(Object.assign(e as Error, { status: (e as BodyError).status ?? 400, statusCode: (e as BodyError).status ?? 400, expose: true, type: 'entity.parse.failed' }));
            return;
          }
          next();
        },
        (e: BodyError) => next(Object.assign(e, { statusCode: e.status, expose: true })),
      );
    };
  }

  /** A JSON body parser that also keeps the exact bytes (req.rawBody). Use it in place of express.json(). */
  json(opts?: ParserOptions): Middleware<Req> {
    return this.#parser(isJson, opts);
  }

  /** A form body parser that also keeps the exact bytes (req.rawBody). Use it in place of express.urlencoded(). */
  urlencoded(opts?: ParserOptions): Middleware<Req> {
    return this.#parser(isUrlencoded, opts);
  }
}
