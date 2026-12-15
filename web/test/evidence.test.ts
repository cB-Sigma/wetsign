import { afterEach, describe, expect, it, vi } from 'vitest';
import { EVIDENCE_HEADER, WetsignError, prepareEvidence, recordSignal, wetsignFetch } from '../src/index.js';
import { approval, button, challenge, dialogRoot, fakeAssertion, json, mockFetch, refused, stubCredentials, type Call } from './helpers.js';

afterEach(() => {
  document.body.replaceChildren();
  vi.useRealTimers();
});

function decode(h: string | null): { v: number; token: string; signals: Record<string, boolean>; counts: Record<string, number> } {
  if (!h) throw new Error('no evidence header');
  expect(h).toMatch(/^[A-Za-z0-9_-]+$/); // base64url, no padding
  const b64 = h.replace(/-/g, '+').replace(/_/g, '/');
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))));
}

/** A server that issues page tokens tok-1, tok-2, ... and runs /api/projects/delete without asking. */
function server(over: (c: Call) => Response | undefined = () => undefined) {
  let n = 0;
  return mockFetch(
    (c) => {
      const o = over(c);
      if (o) return o;
      if (c.url === '/.wetsign/evidence/token') return json(200, { token: 'page-token-' + ++n });
      return json(200, { ok: true });
    },
    { tokens: true },
  );
}

const tokenCalls = (calls: Call[]) => calls.filter((c) => c.url.endsWith('/evidence/token'));

describe('evidence on protected requests', () => {
  it('fetches a page token ahead of time, once, and sends it with the observations', async () => {
    const { f, calls } = server();
    expect(await prepareEvidence({ fetch: f })).toBe(true);
    expect(await prepareEvidence({ fetch: f })).toBe(true);
    expect(tokenCalls(calls)).toHaveLength(1);
    expect(tokenCalls(calls)[0]).toMatchObject({ method: 'POST', url: '/.wetsign/evidence/token' });
    recordSignal('decoy_pressed');
    await wetsignFetch('/api/projects/delete', { method: 'POST', body: '{"project":"demo"}' }, { fetch: f });
    const sent = calls.find((c) => c.url === '/api/projects/delete')!;
    const e = decode(sent.headers.get(EVIDENCE_HEADER));
    expect(e).toEqual({ v: 1, token: 'page-token-1', signals: { decoy_pressed: true }, counts: { pointer_moves: 0, key_downs: 0, touches: 0 } });
  });

  it('uses each token once and fetches the next one straight away', async () => {
    const { f, calls } = server();
    await wetsignFetch('/api/projects/delete', { method: 'POST' }, { fetch: f });
    await vi.waitFor(() => expect(tokenCalls(calls)).toHaveLength(2));
    await wetsignFetch('/api/projects/delete', { method: 'POST' }, { fetch: f });
    const sends = calls.filter((c) => c.url === '/api/projects/delete');
    expect(sends.map((c) => decode(c.headers.get(EVIDENCE_HEADER)).token)).toEqual(['page-token-1', 'page-token-2']);
  });

  it('sends no evidence when no token can be had, and does not ask again at once', async () => {
    const { f, calls } = server((c) => (c.url.endsWith('/evidence/token') ? refused(403, 'no_identity', 'sign in first') : undefined));
    await wetsignFetch('/api/projects/delete', { method: 'POST' }, { fetch: f });
    await wetsignFetch('/api/projects/delete', { method: 'POST' }, { fetch: f });
    const sends = calls.filter((c) => c.url === '/api/projects/delete');
    expect(sends.map((c) => c.headers.get(EVIDENCE_HEADER))).toEqual([null, null]);
    expect(tokenCalls(calls)).toHaveLength(1);
  });

  it('never sends evidence, or asks for a token, for another origin', async () => {
    const { f, calls } = server();
    await wetsignFetch('https://elsewhere.example/api/projects/delete', { method: 'POST' }, { fetch: f });
    await wetsignFetch('/api/projects/delete', { method: 'POST' }, { fetch: f, endpoint: 'https://elsewhere.example/.wetsign/' });
    expect(await prepareEvidence({ fetch: f, endpoint: 'https://elsewhere.example/.wetsign/' })).toBe(false);
    expect(tokenCalls(calls)).toHaveLength(0);
    expect(calls.every((c) => !c.headers.has(EVIDENCE_HEADER))).toBe(true);
  });

  it('is switched off with evidence: false', async () => {
    const { f, calls } = server();
    await wetsignFetch('/api/projects/delete', { method: 'POST' }, { fetch: f, evidence: false });
    expect(calls).toHaveLength(1);
    expect(calls[0].headers.has(EVIDENCE_HEADER)).toBe(false);
  });

  it('replaces a token before the server forgets it (30 minutes)', async () => {
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
    const { f, calls } = server();
    await prepareEvidence({ fetch: f });
    await vi.advanceTimersByTimeAsync(25 * 60 * 1000 + 1);
    expect(tokenCalls(calls)).toHaveLength(2);
    await wetsignFetch('/api/projects/delete', { method: 'POST' }, { fetch: f });
    expect(decode(calls.find((c) => c.url === '/api/projects/delete')!.headers.get(EVIDENCE_HEADER)).token).toBe('page-token-2');
  });

  it('is sent with the first request only: the retry after approval carries the approval instead', async () => {
    stubCredentials(async () => fakeAssertion());
    const { f, calls } = server((c) => {
      if (c.url.endsWith('/approvals/ap1/start')) return json(200, { approver: 'passkey', client: { publicKey: { challenge: 'Y2hhbGxlbmdl', rpId: 'localhost' } } });
      if (c.url.endsWith('/approvals/ap1/complete')) return json(200, { state: 'approved', retry_token: 'tok123' });
      if (c.url === '/api/projects/delete' && !c.headers.has('Wetsign-Approval')) return challenge();
      return undefined;
    });
    const p = wetsignFetch('/api/projects/delete', { method: 'POST', body: '{}' }, { fetch: f });
    button(await dialogRoot(), /^Approve with passkey/).click();
    expect((await p).status).toBe(200);
    const sends = calls.filter((c) => c.url === '/api/projects/delete');
    expect(sends[0].headers.has(EVIDENCE_HEADER)).toBe(true);
    expect(sends[1].headers.has(EVIDENCE_HEADER)).toBe(false);
    expect(sends[1].headers.get('Wetsign-Approval')).toBe('tok123');
  });
});

describe('wetsignFetch options', () => {
  function gate() {
    return mockFetch((c) => {
      if (c.url.endsWith('/approvals/ap1') && c.method === 'DELETE') return new Response(null, { status: 204 });
      if (c.url === '/api/projects/delete') return challenge(approval({ summary: { message: 'Delete project permanently', risk: 'delete' } }));
      return json(404, {});
    });
  }

  it('calls onApprovalStart when the dialog opens', async () => {
    const { f } = gate();
    const started = vi.fn();
    const p = wetsignFetch('/api/projects/delete', { method: 'POST' }, { fetch: f, onApprovalStart: started });
    const root = await dialogRoot();
    expect(started).toHaveBeenCalledTimes(1);
    expect(started.mock.calls[0][0]).toMatchObject({ id: 'ap1', summary: { message: 'Delete project permanently' } });
    button(root, 'Cancel: do nothing').click();
    await expect(p).rejects.toMatchObject({ code: 'cancelled' });
  });

  it('cancels an open approval when signal aborts: the dialog closes and the server is told', async () => {
    const { f, calls } = gate();
    const ctrl = new AbortController();
    const p = wetsignFetch('/api/projects/delete', { method: 'POST' }, { fetch: f, signal: ctrl.signal });
    await dialogRoot();
    ctrl.abort();
    const err = await p.catch((e: unknown) => e);
    expect(err).toBeInstanceOf(WetsignError);
    expect(err).toMatchObject({ code: 'cancelled', name: 'AbortError' });
    expect(calls.filter((c) => c.method === 'DELETE').map((c) => c.url)).toEqual(['/.wetsign/approvals/ap1']);
    expect(document.querySelector('wetsign-dialog')).toBeNull();
  });

  it('sends nothing when signal has already aborted', async () => {
    const { f, calls } = gate();
    const ctrl = new AbortController();
    ctrl.abort();
    await expect(wetsignFetch('/api/projects/delete', { method: 'POST' }, { fetch: f, signal: ctrl.signal })).rejects.toMatchObject({ code: 'cancelled' });
    expect(calls).toHaveLength(0);
  });

  it('throws a refusal on the first request, as it does for a refused retry', async () => {
    const { f } = mockFetch(() => refused(403, 'tier_unavailable', 'No security key is set up for this account.'));
    const err = await wetsignFetch('/api/projects/delete', { method: 'POST' }, { fetch: f }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(WetsignError);
    expect(err).toMatchObject({ code: 'tier_unavailable', status: 403, detail: 'No security key is set up for this account.' });
    expect((err as WetsignError).response?.status).toBe(403);
  });
});
