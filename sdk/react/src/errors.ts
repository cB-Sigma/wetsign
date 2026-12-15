/**
 * Why an action did not happen: the person cancelled, the server refused, or the request could not be sent.
 *
 * `code` is the server's refusal code (`action_changed`, `invalid_approval`, `denied`, ...) or one of:
 * `cancelled` (the person closed the approval; `name` is then "AbortError"), `denied`, `expired`,
 * `unsupported_body`, `network`, `busy` (another approval from the same hook is still open), `unavailable`
 * (called outside a browser).
 *
 * This class has the same shape as the browser package's `WetsignError`, and `instanceof` recognises errors from
 * either. It is defined here, rather than re-exported, because the browser package cannot be loaded during server
 * rendering: it defines custom elements when it is imported.
 */
export class WetsignError extends Error {
  readonly code: string;
  readonly detail: string;
  readonly status: number;
  readonly response: Response | undefined;

  constructor(code: string, detail: string, opts: { status?: number; response?: Response; cause?: unknown } = {}) {
    super(detail || code, opts.cause === undefined ? undefined : { cause: opts.cause });
    this.name = code === 'cancelled' ? 'AbortError' : 'WetsignError';
    this.code = code;
    this.detail = detail;
    this.status = opts.status ?? 0;
    this.response = opts.response;
  }

  static override [Symbol.hasInstance](value: unknown): boolean {
    if (Function.prototype[Symbol.hasInstance].call(this, value)) return true;
    // An error made by @cb-sigma/wetsign itself: the same fields, a different class object.
    if (this !== WetsignError || !(value instanceof Error)) return false;
    const v = value as Error & Partial<Record<'code' | 'detail' | 'status', unknown>>;
    return (
      (v.name === 'WetsignError' || v.name === 'AbortError') &&
      typeof v.code === 'string' &&
      typeof v.detail === 'string' &&
      typeof v.status === 'number'
    );
  }
}

/** True for any WetsignError, whichever package created it. */
export function isWetsignError(e: unknown): e is WetsignError {
  return e instanceof WetsignError;
}

/** Turns anything a request threw into a WetsignError, keeping the original as `cause`. */
export function toWetsignError(e: unknown): WetsignError {
  if (e instanceof WetsignError) return e;
  if (e instanceof Error && e.name === 'AbortError') {
    return new WetsignError('cancelled', 'The request was cancelled. Nothing was done.', { cause: e });
  }
  return new WetsignError('network', 'The request could not be sent. Check the connection and try again.', { cause: e });
}
