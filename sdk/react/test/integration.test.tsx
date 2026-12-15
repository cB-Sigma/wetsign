// No mock here: the real @cb-sigma/wetsign opens its real approval window (<wetsign-dialog>) in the DOM emulator.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WetsignProvider, useWetsign } from '../src/index.js';
import { challenge, json } from './helpers.js';

interface Call {
  url: string;
  method: string;
  headers: Headers;
  body: unknown;
}

/** A server with one protected route: it asks for approval, then accepts the request carrying the approval. */
function server() {
  const calls: Call[] = [];
  const f = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const c: Call = { url: String(input), method: (init.method || 'GET').toUpperCase(), headers: new Headers(init.headers), body: init.body };
    calls.push(c);
    if (c.url.endsWith('/approvals/ap1/start')) {
      return json(200, { approver: 'passkey', client: { publicKey: { challenge: 'Y2hhbGxlbmdl', rpId: 'localhost', allowCredentials: [{ type: 'public-key', id: 'Y3JlZA' }] } } });
    }
    if (c.url.endsWith('/approvals/ap1/complete')) return json(200, { state: 'approved', retry_token: 'tok123' });
    if (c.url.endsWith('/approvals/ap1') && c.method === 'DELETE') return new Response(null, { status: 204 });
    if (c.url === '/api/admins') return c.headers.has('Wetsign-Approval') ? json(200, { member: 'sam@example.com' }) : challenge();
    return json(404, {});
  });
  return { f: f as unknown as typeof fetch, calls };
}

/** What navigator.credentials.get gives back for a passkey. */
function stubPasskey() {
  const buf = (s: string) => new TextEncoder().encode(s).buffer;
  const assertion = {
    id: 'Y3JlZA',
    rawId: buf('cred'),
    type: 'public-key',
    response: { clientDataJSON: buf('{"type":"webauthn.get"}'), authenticatorData: buf('auth'), signature: buf('sig'), userHandle: null },
  };
  Object.defineProperty(navigator, 'credentials', { value: { get: vi.fn(async () => assertion), create: vi.fn() }, configurable: true });
}

function AddAdmin() {
  const { fetch, pending, waiting, error } = useWetsign();
  return (
    <div>
      <button
        disabled={pending}
        onClick={async () => {
          const res = await fetch('/api/admins', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"email":"sam@example.com"}' }).catch(() => null);
          if (res) document.title = 'done ' + res.status;
        }}
      >
        Add sam@example.com as an admin of Atlas
      </button>
      <p role="status">{waiting ? 'Waiting for your approval…' : pending ? 'Sending…' : error ? error.code : ''}</p>
    </div>
  );
}

afterEach(() => {
  cleanup();
  document.body.replaceChildren();
  document.title = '';
});

describe('with the real browser package', () => {
  it('opens the approval window, and sends the request again after the person approves', async () => {
    stubPasskey();
    const { f, calls } = server();
    render(
      <WetsignProvider fetch={f}>
        <AddAdmin />
      </WetsignProvider>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Add sam@example.com as an admin of Atlas' }));
    await waitFor(() => expect(screen.getByRole('status').textContent).toBe('Waiting for your approval…'));
    const root = await vi.waitFor(
      () => {
        const r = document.querySelector('wetsign-dialog')?.shadowRoot;
        if (!r?.querySelector('ul')) throw new Error('the approval window is not open');
        return r;
      },
      { timeout: 3000, interval: 10 },
    );
    expect(root.textContent).toContain('Add sam@example.com as an admin of Atlas');
    const approve = Array.from(root.querySelectorAll('button')).find((b) => /^Approve with /.test(b.textContent || ''));
    expect(approve, 'an "Approve with …" button').toBeDefined();
    approve!.click();
    await waitFor(() => expect(document.title).toBe('done 200'), { timeout: 3000 });
    const sends = calls.filter((c) => c.url === '/api/admins');
    expect(sends).toHaveLength(2);
    expect(sends[1].headers.get('Wetsign-Approval')).toBe('tok123');
    expect(document.querySelector('wetsign-dialog')).toBeNull();
    expect(screen.getByRole('status').textContent).toBe('');
  });

  it('ends with "cancelled" when the person cancels', async () => {
    const { f, calls } = server();
    render(
      <WetsignProvider fetch={f}>
        <AddAdmin />
      </WetsignProvider>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Add sam@example.com as an admin of Atlas' }));
    const root = await vi.waitFor(
      () => {
        const r = document.querySelector('wetsign-dialog')?.shadowRoot;
        if (!r?.querySelector('ul')) throw new Error('the approval window is not open');
        return r;
      },
      { timeout: 3000, interval: 10 },
    );
    const cancel = Array.from(root.querySelectorAll('button')).find((b) => /^Cancel/.test(b.textContent || ''));
    expect(cancel, 'a "Cancel" button').toBeDefined();
    cancel!.click();
    await waitFor(() => expect(screen.getByRole('status').textContent).toBe('cancelled'));
    expect(calls.filter((c) => c.url === '/api/admins')).toHaveLength(1);
    expect(calls.some((c) => c.method === 'DELETE')).toBe(true);
  });

  it('sends the provider\'s CAPTCHA token with the first request only', async () => {
    stubPasskey();
    const { f, calls } = server();
    const captcha = vi.fn(async () => 'turnstile-token');
    render(
      <WetsignProvider fetch={f} captcha={captcha}>
        <AddAdmin />
      </WetsignProvider>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Add sam@example.com as an admin of Atlas' }));
    const root = await vi.waitFor(
      () => {
        const r = document.querySelector('wetsign-dialog')?.shadowRoot;
        if (!r?.querySelector('ul')) throw new Error('the approval window is not open');
        return r;
      },
      { timeout: 3000, interval: 10 },
    );
    Array.from(root.querySelectorAll('button')).find((b) => /^Approve with /.test(b.textContent || ''))!.click();
    await waitFor(() => expect(document.title).toBe('done 200'), { timeout: 3000 });
    const sends = calls.filter((c) => c.url === '/api/admins');
    expect(sends.map((c) => c.headers.get('Wetsign-Captcha'))).toEqual(['turnstile-token', null]);
    expect(captcha).toHaveBeenCalledTimes(1);
  });
});
