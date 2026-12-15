import { WetsignError } from './errors.js';

/**
 * A request captured once, so that the retry after approval sends exactly the same bytes and headers as the
 * request that was approved.
 */
export interface PreparedRequest {
  url: string;
  method: string;
  headers: Headers;
  body: Uint8Array<ArrayBuffer> | undefined;
  /** Everything else from the caller's init (credentials, mode, signal...). */
  rest: RequestInit;
}

const MULTIPART =
  'wetsign cannot send FormData or multipart bodies: the browser picks a new multipart boundary on every attempt, ' +
  'so the retry would not be byte-identical to the approved request and the gate would refuse it. ' +
  'Send a string, URLSearchParams, JSON text, an ArrayBuffer, a typed array or a Blob instead.';

const STREAM =
  'wetsign cannot send a stream body: it must read the body once and send the same bytes again after approval. ' +
  'Send a string, URLSearchParams, JSON text, an ArrayBuffer, a typed array or a Blob instead.';

function copy(view: ArrayBufferView | ArrayBuffer): Uint8Array<ArrayBuffer> {
  const src = view instanceof ArrayBuffer ? new Uint8Array(view) : new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
  const out = new Uint8Array(new ArrayBuffer(src.byteLength));
  out.set(src);
  return out;
}

/** Reads an accepted body to bytes, with the Content-Type fetch would have given it. */
export async function bodyBytes(body: unknown): Promise<{ bytes: Uint8Array<ArrayBuffer> | undefined; type: string }> {
  if (body === undefined || body === null) return { bytes: undefined, type: '' };
  if (typeof FormData !== 'undefined' && body instanceof FormData) throw new WetsignError('unsupported_body', MULTIPART);
  if (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream) throw new WetsignError('unsupported_body', STREAM);
  if (typeof body === 'string') return { bytes: copy(new TextEncoder().encode(body)), type: 'text/plain;charset=UTF-8' };
  if (body instanceof URLSearchParams) {
    return { bytes: copy(new TextEncoder().encode(body.toString())), type: 'application/x-www-form-urlencoded;charset=UTF-8' };
  }
  if (body instanceof ArrayBuffer) return { bytes: copy(body), type: '' };
  if (ArrayBuffer.isView(body)) return { bytes: copy(body), type: '' };
  if (typeof Blob !== 'undefined' && body instanceof Blob) {
    if (/^multipart\//i.test(body.type)) throw new WetsignError('unsupported_body', MULTIPART);
    return { bytes: copy(await body.arrayBuffer()), type: body.type };
  }
  throw new WetsignError(
    'unsupported_body',
    'wetsign can send only a string, URLSearchParams, an ArrayBuffer, a typed array or a Blob as a request body.',
  );
}

/** Captures a fetch call's target, headers and body once. */
export async function prepare(input: RequestInfo | URL, init: RequestInit = {}): Promise<PreparedRequest> {
  const { body: initBody, headers: initHeaders, method: initMethod, ...rest } = init;
  let url: string;
  let method = 'GET';
  const headers = new Headers();
  let bytes: Uint8Array<ArrayBuffer> | undefined;
  let type = '';
  if (typeof Request !== 'undefined' && input instanceof Request) {
    url = input.url;
    method = input.method;
    input.headers.forEach((v, k) => headers.set(k, v));
    const base: RequestInit = { credentials: input.credentials, cache: input.cache, redirect: input.redirect, mode: input.mode };
    Object.assign(rest, { ...base, ...rest });
    if (initBody === undefined && input.body !== null) {
      if (/^multipart\//i.test(input.headers.get('Content-Type') || '')) throw new WetsignError('unsupported_body', MULTIPART);
      bytes = copy(await input.clone().arrayBuffer());
    }
  } else {
    url = String(input);
  }
  if (initMethod) method = initMethod;
  if (initHeaders) new Headers(initHeaders).forEach((v, k) => headers.set(k, v));
  if (initBody !== undefined && initBody !== null) {
    ({ bytes, type } = await bodyBytes(initBody));
  }
  if (/^multipart\//i.test(headers.get('Content-Type') || '')) throw new WetsignError('unsupported_body', MULTIPART);
  // fetch would add this header for some body types; the gate binds it, so it is fixed here for both attempts.
  if (bytes && type && !headers.has('Content-Type')) headers.set('Content-Type', type);
  return { url, method: method.toUpperCase(), headers, body: bytes, rest };
}

/** Builds the init for one attempt. Both attempts get the same bytes; only the extra headers differ. */
export function initFor(p: PreparedRequest, extra?: Record<string, string>): RequestInit {
  const headers = new Headers(p.headers);
  if (extra) for (const [k, v] of Object.entries(extra)) headers.set(k, v);
  const init: RequestInit = { ...p.rest, method: p.method, headers };
  if (p.body) init.body = p.body;
  return init;
}
