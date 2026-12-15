/**
 * An approval that did not lead to the action: the person cancelled, the server refused, or the request could not
 * be sent safely. `code` is the server's `wetsign.code` for refusals, or one of the page's own codes:
 * `cancelled`, `denied`, `expired`, `unsupported_body`, `network`, `protocol`.
 */
export class WetsignError extends Error {
  readonly code: string;
  readonly detail: string;
  readonly status: number;
  readonly response: Response | undefined;

  constructor(code: string, detail: string, opts: { status?: number; response?: Response } = {}) {
    super(detail || code);
    // A cancelled approval behaves like an aborted fetch, so callers can handle both the same way.
    this.name = code === 'cancelled' ? 'AbortError' : 'WetsignError';
    this.code = code;
    this.detail = detail;
    this.status = opts.status ?? 0;
    this.response = opts.response;
  }
}

export function isWetsignError(e: unknown): e is WetsignError {
  return e instanceof WetsignError;
}
