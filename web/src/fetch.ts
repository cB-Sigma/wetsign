import { GateClient, normalizeEndpoint, problemError, readChallenge, readProblem } from './api.js';
import { initFor, prepare } from './body.js';
import { WetsignDialog } from './dialog.js';
import { WetsignError } from './errors.js';
import { CAPTCHA_HEADER, captchaHeader } from './captcha.js';
import { EVIDENCE_HEADER, evidenceHeader } from './evidence.js';
import { DEFAULT_RETRY_HEADER, PROBLEM_REFUSED, type Challenge, type WetsignOptions } from './types.js';

function retryHeader(ch: Challenge): string {
  return /^[A-Za-z0-9-]{1,64}$/.test(ch.retry_header) ? ch.retry_header : DEFAULT_RETRY_HEADER;
}

function cancelled(): WetsignError {
  return new WetsignError('cancelled', 'The approval was cancelled. Nothing was done.');
}

/**
 * Shows the approval dialog for a challenge and resolves with the retry token. options.signal cancels it;
 * options.onApprovalStart is called once the dialog is open.
 */
export async function approve(ch: Challenge, options: WetsignOptions = {}): Promise<string> {
  const endpoint = options.endpoint ? normalizeEndpoint(options.endpoint) : normalizeEndpoint(ch.endpoint, true);
  const client = new GateClient(endpoint, options.fetch);
  const signal = options.signal;
  if (signal?.aborted) {
    // Nobody will see this approval: withdraw it.
    await client.cancel(ch.approval.id).catch(() => undefined);
    throw cancelled();
  }
  if (typeof customElements !== 'undefined' && !customElements.get('wetsign-dialog')) {
    customElements.define('wetsign-dialog', WetsignDialog);
  }
  const dialog = document.createElement('wetsign-dialog') as WetsignDialog;
  (options.container || document.body).append(dialog);
  const onAbort = () => void dialog.cancel();
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    const result = dialog.run(ch.approval, { client, enrollUrl: options.enrollUrl });
    try {
      options.onApprovalStart?.(ch.approval);
    } catch (e) {
      console.error('wetsign: onApprovalStart threw', e);
    }
    return await result;
  } finally {
    signal?.removeEventListener('abort', onAbort);
    dialog.remove();
  }
}

/**
 * fetch, with wetsign's approval step. When the gate answers with an approval challenge, the approval dialog
 * opens; once a person approves, the same request (the same bytes, the same headers) is sent once more with the
 * retry token. A refusal from the gate (on the first request or on the retry) rejects with a WetsignError carrying
 * the gate's code; a cancelled approval rejects with a WetsignError whose code is "cancelled" and whose name is
 * "AbortError". Anything else is fetch as usual.
 *
 * The first request carries what the page observed about who is driving it (the Wetsign-Evidence header), for
 * servers that ask only when a request looks automated; same origin only, and `evidence: false` switches it off.
 * `captcha` adds the token of the CAPTCHA the page already runs (the Wetsign-Captcha header), on the first request
 * only and to the same origin only.
 *
 * Bodies must be strings, URLSearchParams, ArrayBuffers, typed arrays or Blobs: they are read once and the same
 * bytes are sent on both attempts. FormData and streams are refused, because they cannot be sent twice identically.
 */
export async function wetsignFetch(input: RequestInfo | URL, init?: RequestInit, options: WetsignOptions = {}): Promise<Response> {
  const f: typeof fetch = options.fetch ?? ((i, n) => globalThis.fetch(i, n));
  if (options.signal?.aborted) throw cancelled();
  const req = await prepare(input, init);
  const extra: Record<string, string> = {};
  if (options.evidence !== false) {
    const target = typeof Element !== 'undefined' && options.evidence instanceof Element ? options.evidence : null;
    const ev = await evidenceHeader(req.url, { endpoint: options.endpoint, fetch: options.fetch, target });
    if (ev) extra[EVIDENCE_HEADER] = ev;
  }
  const captcha = await captchaHeader(req.url, options.captcha);
  if (captcha) extra[CAPTCHA_HEADER] = captcha;
  const first = await f(req.url, initFor(req, extra));
  const ch = await readChallenge(first);
  if (!ch) {
    // A refusal before any approval (no way to approve is set up, ...) is an error, like a refused retry.
    if (!first.ok) {
      const p = await readProblem(first);
      if (p && p.type === PROBLEM_REFUSED) throw problemError(p, first);
    }
    return first;
  }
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
