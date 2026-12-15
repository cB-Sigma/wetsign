import { vi } from 'vitest';
import { PROBLEM_APPROVAL_REQUIRED, PROBLEM_REFUSED, type ApprovalView } from '../src/index.js';

export interface Call {
  url: string;
  method: string;
  headers: Headers;
  body: unknown;
}

/**
 * A fetch mock that records every call and answers through handler. Page-token requests (evidence/token) are
 * answered 404 and not recorded, unless `tokens` is set: then they go to the handler like any other call.
 */
export function mockFetch(handler: (c: Call, n: number) => Response | Promise<Response>, opts: { tokens?: boolean } = {}) {
  const calls: Call[] = [];
  const f = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const c: Call = { url: String(input), method: (init.method || 'GET').toUpperCase(), headers: new Headers(init.headers), body: init.body };
    if (!opts.tokens && c.url.endsWith('/evidence/token')) return new Response('{}', { status: 404, headers: { 'Content-Type': 'application/json' } });
    calls.push(c);
    return handler(c, calls.length);
  });
  return { f: f as unknown as typeof fetch, calls };
}

export function approval(over: Partial<ApprovalView> = {}): ApprovalView {
  return {
    id: 'ap1',
    state: 'pending',
    challenge: 'Y2hhbGxlbmdl',
    action_digest: 'ZGlnZXN0',
    required: { tier: 1 },
    summary: { message: 'Delete project Harbor permanently', risk: 'delete', site: 'Driftwood', fields: [{ label: 'Project', value: 'Harbor' }, { label: 'Effect', value: 'Cannot be undone' }] },
    expires_at: Math.floor(Date.now() / 1000) + 180,
    approvers: [
      { id: 'passkey', kind: 'webauthn', label: 'Passkey on this device', tier: 1, usable: true },
      { id: 'phone', kind: 'phone', label: 'Approve on your phone', tier: 3, usable: false },
    ],
    ...over,
  };
}

export function json(status: number, body: unknown, type = 'application/json'): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': type } });
}

export function challenge(a: ApprovalView = approval()): Response {
  return json(
    401,
    {
      type: PROBLEM_APPROVAL_REQUIRED,
      title: 'Approval required',
      status: 401,
      wetsign: { version: '1', code: 'approval_required', endpoint: '/.wetsign/', retry_header: 'Wetsign-Approval', approval: a },
    },
    'application/problem+json',
  );
}

export function refused(status: number, code: string, detail = 'refused'): Response {
  return json(status, { type: PROBLEM_REFUSED, title: 'Refused', status, detail, wetsign: { version: '1', code } }, 'application/problem+json');
}

export function shadow(sel: string): ShadowRoot {
  const el = document.querySelector(sel);
  if (!el || !el.shadowRoot) throw new Error('no ' + sel);
  return el.shadowRoot;
}

/** Waits for the open approval dialog to show its approver buttons. */
export async function dialogRoot(): Promise<ShadowRoot> {
  return vi.waitFor(
    () => {
      const r = shadow('wetsign-dialog');
      if (!r.querySelector('ul')) throw new Error('not ready');
      return r;
    },
    { timeout: 3000, interval: 10 },
  );
}

/** A button's accessible name, as far as these elements set it: aria-label, else its text. */
export function accessibleName(b: Element): string {
  return b.getAttribute('aria-label') || (b.textContent || '').trim();
}

export function button(root: ParentNode, name: string | RegExp): HTMLButtonElement {
  const all = Array.from(root.querySelectorAll('button'));
  const b = all.find((x) => (typeof name === 'string' ? accessibleName(x) === name : name.test(accessibleName(x))));
  if (!b) throw new Error('no button ' + name + ' in ' + all.map(accessibleName).join(' | '));
  return b;
}

export function bytes(body: unknown): string {
  if (body instanceof Uint8Array) return Array.from(body).join(',');
  throw new Error('body is not bytes: ' + Object.prototype.toString.call(body));
}

/** A credential as navigator.credentials.get returns it. */
export function fakeAssertion() {
  const buf = (s: string) => new TextEncoder().encode(s).buffer;
  return {
    id: 'Y3JlZA',
    rawId: buf('cred'),
    type: 'public-key',
    response: { clientDataJSON: buf('{"type":"webauthn.get"}'), authenticatorData: buf('auth'), signature: buf('sig'), userHandle: null },
  };
}

export function stubCredentials(get: () => Promise<unknown>) {
  Object.defineProperty(navigator, 'credentials', { value: { get: vi.fn(get), create: vi.fn() }, configurable: true });
}
