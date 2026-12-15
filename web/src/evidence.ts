// The page token and the Wetsign-Evidence header.
//
// The server issues a one-time page token (POST {endpoint}evidence/token, same origin, with the session's cookies)
// and scores what the page reports against it. The page asks for one ahead of time, so the token is not brand
// new when the person acts (the server treats a token younger than a second as "too fast"), uses it once, and
// asks for the next. When no token can be had, no evidence is sent: the server then asks the person, which is safe.

import { normalizeEndpoint } from './api.js';
import { toB64url } from './b64.js';
import { DEFAULT_ENDPOINT } from './types.js';
import { collectEvidence } from './watch.js';

export const EVIDENCE_HEADER = 'Wetsign-Evidence';

/** A token is refreshed after this long unused; the server keeps it for 30 minutes. */
const REFRESH_MS = 25 * 60 * 1000;
/** How long a protected request waits for a token that is still being fetched. */
const WAIT_MS = 2000;
/** After a failed token request, the next try waits this long (a page whose server has no evidence endpoint, or
 * a person not signed in yet, should not cost a request every time). */
const BACKOFF_MS = 60 * 1000;

interface Slot {
  token?: string;
  at: number;
  inflight?: Promise<string | undefined>;
  failedAt: number;
  timer?: ReturnType<typeof setTimeout>;
}

const slots = new Map<string, Slot>();

function since(t: number): number {
  return Date.now() - t;
}

/** True for a URL on this page's own origin. Evidence is never sent anywhere else. */
export function sameOrigin(url: string): boolean {
  try {
    if (typeof location === 'undefined' || !/^https?:$/.test(location.protocol)) return false;
    return new URL(url, location.href).origin === location.origin;
  } catch {
    return false;
  }
}

function slotFor(endpoint: string): Slot {
  let s = slots.get(endpoint);
  if (!s) {
    s = { at: 0, failedAt: -Infinity };
    slots.set(endpoint, s);
  }
  return s;
}

async function requestToken(endpoint: string, f: typeof fetch): Promise<string | undefined> {
  const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : undefined;
  const t = ctrl ? setTimeout(() => ctrl.abort(), 10_000) : undefined;
  try {
    const res = await f(endpoint + 'evidence/token', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
      signal: ctrl?.signal,
    });
    if (!res.ok) return undefined;
    const body = (await res.json()) as { token?: unknown };
    return typeof body?.token === 'string' && /^[A-Za-z0-9_-]{8,256}$/.test(body.token) ? body.token : undefined;
  } catch {
    return undefined;
  } finally {
    if (t !== undefined) clearTimeout(t);
  }
}

function fetchInto(endpoint: string, s: Slot, f: typeof fetch): Promise<string | undefined> {
  if (s.inflight) return s.inflight;
  s.inflight = requestToken(endpoint, f).then((token) => {
    s.inflight = undefined;
    if (!token) {
      s.failedAt = Date.now();
      return undefined;
    }
    s.token = token;
    s.at = Date.now();
    if (s.timer !== undefined) clearTimeout(s.timer);
    // Replace a token before the server forgets it.
    s.timer = setTimeout(() => {
      if (s.token === token) {
        s.token = undefined;
        void fetchInto(endpoint, s, f);
      }
    }, REFRESH_MS);
    return token;
  });
  return s.inflight;
}

export interface PrepareOptions {
  /** The gate's endpoint prefix. Defaults to /.wetsign/. */
  endpoint?: string;
  /** The fetch to use. Defaults to the global fetch. */
  fetch?: typeof fetch;
}

function endpointOf(e?: string): string {
  return normalizeEndpoint(e || DEFAULT_ENDPOINT);
}

function fetchOf(f?: typeof fetch): typeof fetch {
  return f ?? ((i, n) => globalThis.fetch(i, n));
}

/**
 * Gets a page token ahead of time, so that the next protected request can carry evidence. The guard, the action
 * element and the React hook call it when they appear; call it yourself on a page that only uses wetsignFetch.
 * It does nothing when a fresh token is already held or being fetched, off this page's origin, or on a server.
 * Resolves true when a token is ready.
 */
export async function prepareEvidence(opts: PrepareOptions = {}): Promise<boolean> {
  const endpoint = endpointOf(opts.endpoint);
  if (!sameOrigin(endpoint)) return false;
  const s = slotFor(endpoint);
  if (s.token && since(s.at) < REFRESH_MS) return true;
  if (!s.inflight && since(s.failedAt) < BACKOFF_MS) return false;
  return !!(await fetchInto(endpoint, s, fetchOf(opts.fetch)));
}

/**
 * The Wetsign-Evidence header for one protected request to url, or undefined when none should be sent: the URL or
 * the endpoint is on another origin, or no page token could be had. Uses the token up and fetches the next.
 */
export async function evidenceHeader(url: string, opts: PrepareOptions & { target?: Element | null } = {}): Promise<string | undefined> {
  const endpoint = endpointOf(opts.endpoint);
  if (!sameOrigin(url) || !sameOrigin(endpoint)) return undefined;
  const f = fetchOf(opts.fetch);
  const s = slotFor(endpoint);
  if (s.token && since(s.at) >= REFRESH_MS) s.token = undefined;
  if (!s.token) {
    const pending = s.inflight ?? (since(s.failedAt) >= BACKOFF_MS ? fetchInto(endpoint, s, f) : undefined);
    if (pending) {
      let t: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([pending, new Promise((r) => (t = setTimeout(r, WAIT_MS)))]);
      if (t !== undefined) clearTimeout(t);
    }
  }
  const token = s.token;
  if (!token) return undefined;
  // One token vouches for one request: use it up, and fetch the next one now.
  s.token = undefined;
  if (s.timer !== undefined) clearTimeout(s.timer);
  s.timer = undefined;
  void fetchInto(endpoint, s, f);
  const e = collectEvidence(opts.target);
  const json = JSON.stringify({ v: 1, token, signals: e.signals, counts: e.counts });
  return toB64url(new TextEncoder().encode(json));
}

/** For tests: forgets every token. */
export function resetEvidence(): void {
  for (const s of slots.values()) if (s.timer !== undefined) clearTimeout(s.timer);
  slots.clear();
}
