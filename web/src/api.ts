import { WetsignError } from './errors.js';
import {
  DEFAULT_ENDPOINT,
  PROBLEM_APPROVAL_REQUIRED,
  PROBLEM_REFUSED,
  type ApprovalView,
  type Challenge,
  type Problem,
} from './types.js';

/** Reads a problem+json (or JSON) body without consuming the response. Returns null for anything else. */
export async function readProblem(res: Response): Promise<Problem | null> {
  const ct = (res.headers.get('Content-Type') || '').toLowerCase();
  if (!ct.includes('json')) return null;
  try {
    const body: unknown = await res.clone().json();
    return body && typeof body === 'object' ? (body as Problem) : null;
  } catch {
    return null;
  }
}

/**
 * Returns the wetsign challenge a response carries, or null. Only a 401 whose JSON body has the approval-required
 * problem type and an approval ID counts: a bare 401 is the application's own business.
 */
export async function readChallenge(res: Response): Promise<Challenge | null> {
  if (res.status !== 401) return null;
  const p = await readProblem(res);
  if (!p || p.type !== PROBLEM_APPROVAL_REQUIRED) return null;
  const ws = p.wetsign as Partial<Challenge> | undefined;
  const a = ws?.approval;
  if (!ws || !a || typeof a !== 'object' || typeof a.id !== 'string' || a.id === '') return null;
  if (!a.summary || typeof a.summary.message !== 'string') return null;
  return {
    version: String(ws.version ?? ''),
    code: String(ws.code ?? ''),
    endpoint: typeof ws.endpoint === 'string' ? ws.endpoint : '',
    retry_header: typeof ws.retry_header === 'string' ? ws.retry_header : '',
    approval: { ...a, approvers: Array.isArray(a.approvers) ? a.approvers : [] },
  };
}

/** The refusal a problem carries, as an error. */
export function problemError(p: Problem | null, res: Response, fallback = 'refused'): WetsignError {
  const code = (p && p.type === PROBLEM_REFUSED && typeof p.wetsign?.code === 'string' && p.wetsign.code) || fallback;
  const detail = (p && typeof p.detail === 'string' && p.detail) || res.statusText || 'The request was refused.';
  return new WetsignError(code, detail, { status: res.status, response: res });
}

/**
 * Normalises an endpoint prefix. A prefix taken from a server response must be a path on this origin; one passed
 * by the page itself may be any URL.
 */
export function normalizeEndpoint(e: string | null | undefined, fromServer = false): string {
  let s = (e || '').trim();
  if (!s) return DEFAULT_ENDPOINT;
  if (fromServer && (!s.startsWith('/') || s.startsWith('//'))) return DEFAULT_ENDPOINT;
  if (!s.endsWith('/')) s += '/';
  return s;
}

export interface StartResult {
  approver: string;
  client: unknown;
}

export interface CompleteResult {
  state: string;
  retry_token?: string;
}

/** The gate's own endpoints, called same-origin with the page's cookies. */
export class GateClient {
  readonly endpoint: string;
  readonly #fetch: typeof fetch;

  constructor(endpoint: string, fetchImpl?: typeof fetch) {
    this.endpoint = normalizeEndpoint(endpoint);
    this.#fetch = fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  }

  async call<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    const init: RequestInit = { method, credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' } };
    if (body !== undefined) {
      init.headers = { Accept: 'application/json', 'Content-Type': 'application/json' };
      init.body = JSON.stringify(body);
    }
    if (signal) init.signal = signal;
    let res: Response;
    try {
      res = await this.#fetch(this.endpoint + path, init);
    } catch (e) {
      if (e instanceof DOMException && e.name === 'AbortError') throw e;
      throw new WetsignError('network', 'The approval service could not be reached.');
    }
    if (!res.ok) throw problemError(await readProblem(res), res, 'http_' + res.status);
    if (res.status === 204) return undefined as T;
    try {
      return (await res.json()) as T;
    } catch {
      throw new WetsignError('protocol', 'The approval service sent an unreadable answer.', { status: res.status });
    }
  }

  start(id: string, approver: string): Promise<StartResult> {
    return this.call('POST', 'approvals/' + encodeURIComponent(id) + '/start', { approver });
  }

  complete(id: string, approver: string, response: unknown): Promise<CompleteResult> {
    return this.call('POST', 'approvals/' + encodeURIComponent(id) + '/complete', { approver, response });
  }

  status(id: string, signal?: AbortSignal): Promise<ApprovalView> {
    return this.call('GET', 'approvals/' + encodeURIComponent(id), undefined, signal);
  }

  cancel(id: string): Promise<void> {
    return this.call('DELETE', 'approvals/' + encodeURIComponent(id));
  }
}
