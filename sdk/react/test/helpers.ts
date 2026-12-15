import type { WetsignOptions } from '@cb-sigma/wetsign';

/** A promise with its resolve and reject exposed. */
export function deferred<T>() {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** An error shaped like the browser package's WetsignError, but a different class, as the real one would be. */
export class ForeignError extends Error {
  readonly code: string;
  readonly detail: string;
  readonly status: number;
  readonly response: Response | undefined = undefined;
  constructor(code: string, detail: string, status = 0) {
    super(detail);
    this.name = code === 'cancelled' ? 'AbortError' : 'WetsignError';
    this.code = code;
    this.detail = detail;
    this.status = status;
  }
}

export function json(status: number, body: unknown, type = 'application/json'): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': type } });
}

/** The approval request a protected route answers with (the same shape as web/test/helpers.ts). */
export function challenge(message = 'Add sam@example.com as an admin of Atlas'): Response {
  return json(
    401,
    {
      type: 'urn:wetsign:problem:approval-required',
      title: 'Approval required',
      status: 401,
      wetsign: {
        version: '1',
        code: 'approval_required',
        endpoint: '/.wetsign/',
        retry_header: 'Wetsign-Approval',
        approval: {
          id: 'ap1',
          state: 'pending',
          challenge: 'Y2hhbGxlbmdl',
          action_digest: 'ZGlnZXN0',
          required: { tier: 1 },
          summary: { message, risk: 'change', site: 'Example portal', fields: [{ label: 'Email', value: 'sam@example.com' }] },
          expires_at: Math.floor(Date.now() / 1000) + 180,
          approvers: [{ id: 'passkey', kind: 'webauthn', label: 'Passkey on this device', tier: 1, usable: true }],
        },
      },
    },
    'application/problem+json',
  );
}

export function refused(status: number, code: string, detail = 'Refused.'): Response {
  return json(status, { type: 'urn:wetsign:problem:refused', title: 'Refused', status, detail, wetsign: { version: '1', code } }, 'application/problem+json');
}

/** What the mocked wetsignFetch was last called with. */
export type FetchArgs = [RequestInfo | URL, RequestInit | undefined, WetsignOptions | undefined];
