import { GateClient, normalizeEndpoint, problemError, readChallenge, readProblem } from './api.js';
import { initFor, prepare } from './body.js';
import { WetsignDialog } from './dialog.js';
import { WetsignError } from './errors.js';
import { DEFAULT_RETRY_HEADER, PROBLEM_REFUSED, type Challenge, type WetsignOptions } from './types.js';

function retryHeader(ch: Challenge): string {
  return /^[A-Za-z0-9-]{1,64}$/.test(ch.retry_header) ? ch.retry_header : DEFAULT_RETRY_HEADER;
}

/** Shows the approval dialog for a challenge and resolves with the retry token. */
export async function approve(ch: Challenge, options: WetsignOptions = {}): Promise<string> {
  const endpoint = options.endpoint ? normalizeEndpoint(options.endpoint) : normalizeEndpoint(ch.endpoint, true);
  const client = new GateClient(endpoint, options.fetch);
  if (typeof customElements !== 'undefined' && !customElements.get('wetsign-dialog')) {
    customElements.define('wetsign-dialog', WetsignDialog);
  }
  const dialog = document.createElement('wetsign-dialog') as WetsignDialog;
  (options.container || document.body).append(dialog);
  try {
    return await dialog.run(ch.approval, { client, enrollUrl: options.enrollUrl });
  } finally {
    dialog.remove();
  }
}

/**
 * fetch, with wetsign's approval step. When the gate answers with an approval challenge, the approval dialog
 * opens; once a person approves, the same request (the same bytes, the same headers) is sent once more with the
 * retry token. A refused retry rejects with a WetsignError carrying the gate's code; a cancelled approval rejects
 * with a WetsignError whose code is "cancelled" and whose name is "AbortError". Anything else is fetch as usual.
 *
 * Bodies must be strings, URLSearchParams, ArrayBuffers, typed arrays or Blobs: they are read once and the same
 * bytes are sent on both attempts. FormData and streams are refused, because they cannot be sent twice identically.
 */
export async function wetsignFetch(input: RequestInfo | URL, init?: RequestInit, options: WetsignOptions = {}): Promise<Response> {
  const f: typeof fetch = options.fetch ?? ((i, n) => globalThis.fetch(i, n));
  const req = await prepare(input, init);
  const first = await f(req.url, initFor(req));
  const ch = await readChallenge(first);
  if (!ch) return first;
  const token = await approve(ch, options);
  const second = await f(req.url, initFor(req, { [retryHeader(ch)]: token }));
  if (second.ok) return second;
  // Never loop: one approval, one retry.
  if ((await readChallenge(second)) !== null) {
    throw new WetsignError('approval_required', 'The action asked for another approval after it was approved. Nothing was done.', {
      status: second.status,
      response: second,
    });
  }
  const p = await readProblem(second);
  if (p && p.type === PROBLEM_REFUSED) throw problemError(p, second);
  return second;
}
