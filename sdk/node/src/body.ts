import type { IncomingMessage } from 'node:http';
import { parse as parseQuery } from 'node:querystring';
import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib';

/** What a request may carry besides Node's own fields, when a body parser or this package has run. */
export interface BodyCarrier {
  body?: unknown;
  rawBody?: unknown;
  /** Set by body parsers (the body-parser convention) once they have read the stream. */
  _body?: boolean;
}

export class BodyError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'BodyError';
    this.status = status;
    this.code = code;
  }
}

export const RAW_BODY_HELP =
  'wetsign needs the exact bytes of a protected request, but a body parser read them first and did not keep them. ' +
  'Fix it in one of these ways: use app.use(wetsign.json()) and app.use(wetsign.urlencoded()) in place of express.json() ' +
  'and express.urlencoded(); or keep the bytes with express.json({ verify: keepRawBody }) (import keepRawBody from ' +
  '@cb-sigma/wetsign-node); or mount the body parser after wetsign.guard() for this route.';

/** Whether the request declares a body. */
export function hasBody(req: IncomingMessage): boolean {
  if (req.headers['transfer-encoding'] !== undefined) return true;
  const n = Number(req.headers['content-length'] ?? 0);
  return Number.isFinite(n) && n > 0;
}

/** Reads the request stream to the end, refusing more than limit bytes. */
export async function readStream(req: IncomingMessage, limit: number): Promise<Buffer> {
  const declared = Number(req.headers['content-length'] ?? NaN);
  if (Number.isFinite(declared) && declared > limit) {
    req.resume();
    throw new BodyError(413, 'too_large', 'the request body is larger than allowed');
  }
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for await (const chunk of req as AsyncIterable<Buffer | string>) {
      const b = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
      size += b.length;
      if (size > limit) {
        throw new BodyError(413, 'too_large', 'the request body is larger than allowed');
      }
      chunks.push(b);
    }
  } catch (e) {
    if (e instanceof BodyError) {
      req.resume();
      throw e;
    }
    throw new BodyError(400, 'unreadable_action', 'the request body could not be read');
  }
  return Buffer.concat(chunks);
}

function mediaType(contentType: string | undefined): string {
  return (contentType ?? '').split(';')[0].trim().toLowerCase();
}

export function isJson(contentType: string | undefined): boolean {
  const t = mediaType(contentType);
  return t === 'application/json' || (t.startsWith('application/') && t.endsWith('+json'));
}

export function isUrlencoded(contentType: string | undefined): boolean {
  return mediaType(contentType) === 'application/x-www-form-urlencoded';
}

function decode(contentEncoding: string | undefined, raw: Buffer, limit: number): Buffer {
  const enc = (contentEncoding ?? '').trim().toLowerCase();
  const opts = { maxOutputLength: limit };
  switch (enc) {
    case '':
    case 'identity':
      return raw;
    case 'gzip':
    case 'x-gzip':
      return gunzipSync(raw, opts);
    case 'deflate':
      return inflateSync(raw, opts);
    case 'br':
      return brotliDecompressSync(raw, opts);
    default:
      throw new BodyError(415, 'unsupported_encoding', `content encoding ${enc} is not supported`);
  }
}

/**
 * Parses bytes the way the app's body parser would: JSON and URL-encoded forms become objects (a repeated form
 * field becomes an array), anything else stays a Buffer. Throws a 400 BodyError for unparseable JSON.
 */
export function parseBody(contentType: string | undefined, contentEncoding: string | undefined, raw: Buffer, limit = 16 << 20): unknown {
  const json = isJson(contentType);
  const form = isUrlencoded(contentType);
  if (!json && !form) return raw;
  let text: string;
  try {
    text = decode(contentEncoding, raw, limit).toString('utf8');
  } catch (e) {
    if (e instanceof BodyError) throw e;
    throw new BodyError(400, 'bad_request', 'the request body could not be decompressed');
  }
  if (form) return parseQuery(text);
  if (text.trim() === '') return undefined;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new BodyError(400, 'bad_request', 'the request body is not valid JSON');
  }
}

let warned = false;

/**
 * The exact bytes of a request: a raw body kept by a parser (req.rawBody), else the stream if nobody read it.
 * A stream that was read without keeping the bytes is refused, unless reserialize is set and the body is JSON:
 * then it is serialised again (with a warning), which is good enough for the approval endpoints only.
 */
export async function rawBodyOf(req: IncomingMessage & BodyCarrier, limit: number, reserialize = false): Promise<Buffer> {
  const kept = req.rawBody;
  if (Buffer.isBuffer(kept)) return kept;
  if (kept instanceof Uint8Array) return Buffer.from(kept);
  if (typeof kept === 'string') return Buffer.from(kept, 'utf8');
  if (!req.readableEnded && !req._body) return readStream(req, limit);
  if (!hasBody(req)) return Buffer.alloc(0);
  if (reserialize && req.body !== undefined && isJson(req.headers['content-type'])) {
    if (!warned) {
      warned = true;
      process.emitWarning(
        'wetsign: wetsign.handler() is mounted after a JSON body parser; the body was serialised again. Mount wetsign.handler() before your body parsers.',
      );
    }
    return Buffer.from(JSON.stringify(req.body));
  }
  throw new BodyError(500, 'misconfigured', RAW_BODY_HELP);
}

/** Converts "100kb", "1mb" or a number of bytes. */
export function bytes(limit: number | string | undefined, fallback: number): number {
  if (limit === undefined) return fallback;
  if (typeof limit === 'number') return limit;
  const m = /^\s*(\d+(?:\.\d+)?)\s*(b|kb|mb|gb)?\s*$/i.exec(limit);
  if (!m) throw new TypeError(`wetsign: ${JSON.stringify(limit)} is not a size such as "100kb" or "1mb"`);
  const mult = { b: 1, kb: 1024, mb: 1024 ** 2, gb: 1024 ** 3 }[(m[2] ?? 'b').toLowerCase() as 'b'];
  return Math.floor(Number(m[1]) * mult);
}
