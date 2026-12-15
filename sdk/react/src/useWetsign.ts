import { useCallback, useEffect, useRef, useState } from 'react';
import { useWetsignSettings, type WetsignSettings } from './context.js';
import { WetsignError, toWetsignError } from './errors.js';
import { loadWetsign } from './load.js';

export type WetsignFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface UseWetsign {
  /**
   * fetch, with the approval step. Resolves with the final response once the action went through (or once the
   * server answered without asking for an approval). Rejects with a WetsignError when the person cancelled, the
   * server refused, or the request could not be sent. One request at a time: a second call while one is open
   * rejects at once with code "busy".
   */
  fetch: WetsignFetch;
  /** True from the moment the request is sent until it went through or did not. */
  pending: boolean;
  /** True while the person is being asked to approve (the approval window is open). */
  waiting: boolean;
  /** Why the last request did not go through, or null. */
  error: WetsignError | null;
  /** Clears `error`. */
  reset: () => void;
}

interface State {
  pending: boolean;
  waiting: boolean;
  error: WetsignError | null;
}

const IDLE: State = { pending: false, waiting: false, error: null };

/** The browser package's problem type for an approval request; the hook only watches for it to set `waiting`. */
const APPROVAL_REQUIRED = 'urn:wetsign:problem:approval-required';
const REFUSED = 'urn:wetsign:problem:refused';

async function problemOf(res: Response): Promise<{ type?: unknown; detail?: unknown; wetsign?: { code?: unknown } } | null> {
  if (!(res.headers.get('Content-Type') || '').toLowerCase().includes('json')) return null;
  try {
    const body: unknown = await res.clone().json();
    return body && typeof body === 'object' ? (body as { type?: unknown }) : null;
  } catch {
    return null;
  }
}

function urlOf(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

/** One protected request, with its progress reported through update. */
async function send(
  input: RequestInfo | URL,
  init: RequestInit | undefined,
  s: WetsignSettings,
  busy: { current: boolean },
  update: (next: State) => void,
): Promise<Response> {
  if (busy.current) {
    throw new WetsignError('busy', 'An approval is already open for this action. Finish or cancel it first.');
  }
  busy.current = true;
  let asked = false;
  update({ pending: true, waiting: false, error: null });
  try {
    const mod = await loadWetsign();
    const base: typeof globalThis.fetch = s.fetch ?? ((i, n) => globalThis.fetch(i, n));
    // Watches the answers for the approval request, so the page can say it is waiting for the person.
    const watching: typeof globalThis.fetch = async (i, n) => {
      const res = await base(i, n);
      if (!asked && res.status === 401 && (await problemOf(res))?.type === APPROVAL_REQUIRED) {
        asked = true;
        update({ pending: true, waiting: true, error: null });
      }
      return res;
    };
    const res = await mod.wetsignFetch(input, init, { endpoint: s.endpoint, enrollUrl: s.enrollUrl, fetch: watching });
    if (!res.ok) {
      // A refusal before any approval was asked for (for example, no way to approve is set up).
      const p = await problemOf(res);
      if (p?.type === REFUSED) {
        const code = typeof p.wetsign?.code === 'string' && p.wetsign.code ? p.wetsign.code : 'refused';
        const detail = typeof p.detail === 'string' && p.detail ? p.detail : 'The action was refused. Nothing was done.';
        throw new WetsignError(code, detail, { status: res.status, response: res });
      }
    }
    update(IDLE);
    if (asked && res.ok) {
      const method = (init?.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
      s.onApproved?.(res, { url: urlOf(input), method });
    }
    return res;
  } catch (e) {
    const err = toWetsignError(e);
    update({ pending: false, waiting: false, error: err });
    s.onRefused?.(err);
    throw err;
  } finally {
    busy.current = false;
  }
}

/**
 * Sends requests that may need a person's approval. When the server asks for one, the approval window opens,
 * and the request is sent again once the person approved.
 *
 * ```tsx
 * const { fetch, pending, error } = useWetsign();
 * await fetch('/api/filings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
 * ```
 */
export function useWetsign(): UseWetsign {
  const settings = useWetsignSettings();
  const settingsRef = useRef<WetsignSettings>(settings);
  const mounted = useRef(false);
  const busy = useRef(false);
  const [state, setState] = useState<State>(IDLE);

  useEffect(() => {
    settingsRef.current = settings;
  }, [settings]);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const fetch = useCallback<WetsignFetch>(
    (input, init) =>
      send(input, init, settingsRef.current, busy, (next) => {
        if (mounted.current) setState(next);
      }),
    [],
  );

  const reset = useCallback(() => {
    if (mounted.current) setState((cur) => (cur.error ? { ...cur, error: null } : cur));
  }, []);

  return { fetch, pending: state.pending, waiting: state.waiting, error: state.error, reset };
}
