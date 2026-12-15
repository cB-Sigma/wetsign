import { useCallback, useEffect, useRef, useState } from 'react';
import { WetsignError } from './errors.js';
import { useWetsign, type WetsignFetch } from './useWetsign.js';

export interface UseWetsignAction<A extends unknown[], T> {
  /**
   * Runs the action. Resolves with its result, or with undefined when it did not complete (see `error`). It never
   * rejects, so it can be used directly as an event handler. Ignored while the action is already running.
   */
  run: (...args: A) => Promise<T | undefined>;
  /** True while the action runs, including while the person is being asked to approve. */
  pending: boolean;
  /** True while the person is being asked to approve. */
  waiting: boolean;
  /** Why the last run failed: a WetsignError for a cancelled or refused approval, or whatever the action threw. */
  error: Error | null;
  /** What the last successful run returned. */
  data: T | undefined;
  /** Clears `error` and `data`. */
  reset: () => void;
}

/**
 * Wraps an async function that makes its requests with the `fetch` it is given, and tracks its progress.
 *
 * ```tsx
 * const submit = useWetsignAction(async (fetch, email: string) => {
 *   const res = await fetch('/api/admins', { method: 'POST', body: JSON.stringify({ email }) });
 *   if (!res.ok) throw new Error('The new admin was not accepted.');
 *   return res.json();
 * });
 * <button onClick={() => submit.run('sam@example.com')} disabled={submit.pending}>Add an admin</button>
 * ```
 */
export function useWetsignAction<A extends unknown[], T>(fn: (fetch: WetsignFetch, ...args: A) => Promise<T>): UseWetsignAction<A, T> {
  const { fetch, waiting } = useWetsign();
  const fnRef = useRef(fn);
  const mounted = useRef(false);
  const running = useRef(false);
  const [state, setState] = useState<{ pending: boolean; error: Error | null; data: T | undefined }>({
    pending: false,
    error: null,
    data: undefined,
  });

  useEffect(() => {
    fnRef.current = fn;
  }, [fn]);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const run = useCallback(
    async (...args: A): Promise<T | undefined> => {
      if (running.current) return undefined;
      running.current = true;
      if (mounted.current) setState((cur) => ({ pending: true, error: null, data: cur.data }));
      try {
        const data = await fnRef.current(fetch, ...args);
        if (mounted.current) setState({ pending: false, error: null, data });
        return data;
      } catch (e) {
        const error = e instanceof Error ? e : new WetsignError('failed', String(e));
        if (mounted.current) setState((cur) => ({ pending: false, error, data: cur.data }));
        return undefined;
      } finally {
        running.current = false;
      }
    },
    [fetch],
  );

  const reset = useCallback(() => {
    if (mounted.current) setState((cur) => (cur.pending ? { ...cur, error: null } : { pending: false, error: null, data: undefined }));
  }, []);

  return { run, pending: state.pending, waiting, error: state.error, data: state.data, reset };
}
