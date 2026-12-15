import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useWetsignSettings, type CaptchaSource, type WetsignSettings } from './context.js';
import { WetsignError, toWetsignError } from './errors.js';
import { loadWetsign } from './load.js';

export type WetsignFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface UseWetsign {
  /**
   * fetch, with the approval step. Resolves with the final response once the action went through (or once the
   * server answered without asking for an approval: with a server that asks only when a request looks automated,
   * the answer looks the same either way; `waiting` became true only if the person was asked). Rejects with a
   * WetsignError when the person cancelled, the server refused, or the request could not be sent. One request at
   * a time: a second call while one is open rejects at once with code "busy". Unmounting cancels an open approval.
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

/** Options for one useWetsign() hook. */
export interface UseWetsignOptions {
  /**
   * A token from the CAPTCHA your page already runs, or a function that gets a fresh one (called once per
   * request). Overrides the provider's `captcha`. Sent with the first request only, to the page's own origin.
   */
  captcha?: CaptchaSource;
}

interface State {
  pending: boolean;
  waiting: boolean;
  error: WetsignError | null;
}

const IDLE: State = { pending: false, waiting: false, error: null };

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
  signal: AbortSignal | undefined,
): Promise<Response> {
  if (busy.current) {
    throw new WetsignError('busy', 'An approval is already open for this action. Finish or cancel it first.');
  }
  busy.current = true;
  let asked = false;
  update({ pending: true, waiting: false, error: null });
  try {
    const mod = await loadWetsign();
    const res = await mod.wetsignFetch(input, init, {
      endpoint: s.endpoint,
      enrollUrl: s.enrollUrl,
      fetch: s.fetch,
      // What the page saw about who is driving it goes with the request, unless switched off.
      evidence: s.evidence === false ? false : undefined,
      // The CAPTCHA token, for a server that counts its verdict (first request only, same origin only).
      captcha: s.captcha,
      // Unmounting cancels an open approval (the server is told).
      signal,
      onApprovalStart: () => {
        asked = true;
        update({ pending: true, waiting: true, error: null });
      },
    });
    if (!res.ok) {
      // A refusal before any approval was asked for. The browser package throws these itself; this covers an
      // older copy of it that returned the response.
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
 * // or, with the CAPTCHA the page already runs: useWetsign({ captcha: () => turnstile.getResponse() })
 * await fetch('/api/filings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
 * ```
 */
export function useWetsign(options: UseWetsignOptions = {}): UseWetsign {
  const provided = useWetsignSettings();
  const captcha = options.captcha ?? provided.captcha;
  const settings = useMemo<WetsignSettings>(() => (captcha === provided.captcha ? provided : { ...provided, captcha }), [provided, captcha]);
  const settingsRef = useRef<WetsignSettings>(settings);
  const mounted = useRef(false);
  const busy = useRef(false);
  const aborter = useRef<AbortController | null>(null);
  const [state, setState] = useState<State>(IDLE);

  useEffect(() => {
    settingsRef.current = settings;
  }, [settings]);

  useEffect(() => {
    mounted.current = true;
    const ctrl = new AbortController();
    aborter.current = ctrl;
    // Load the browser package now, not on the first request: its watcher must see the person use the page
    // before they act, and a page token fetched now is not brand new when they do.
    const s = settingsRef.current;
    if (s.evidence !== false) {
      loadWetsign()
        .then((m) => m.prepareEvidence({ endpoint: s.endpoint, fetch: s.fetch }))
        .catch(() => undefined);
    }
    return () => {
      mounted.current = false;
      ctrl.abort();
    };
  }, []);

  const fetch = useCallback<WetsignFetch>(
    (input, init) =>
      send(
        input,
        init,
        settingsRef.current,
        busy,
        (next) => {
          if (mounted.current) setState(next);
        },
        aborter.current?.signal,
      ),
    [],
  );

  const reset = useCallback(() => {
    if (mounted.current) setState((cur) => (cur.error ? { ...cur, error: null } : cur));
  }, []);

  return { fetch, pending: state.pending, waiting: state.waiting, error: state.error, reset };
}
