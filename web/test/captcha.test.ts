import { afterEach, describe, expect, it, vi } from 'vitest';
import { CAPTCHA_HEADER, wetsignFetch } from '../src/index.js';
import { button, challenge, dialogRoot, fakeAssertion, json, mockFetch, stubCredentials } from './helpers.js';

afterEach(() => {
  document.body.replaceChildren();
  vi.restoreAllMocks();
});

const sent = (calls: { url: string; headers: Headers }[]) => calls.filter((c) => c.url.includes('/api/members'));

describe('captcha option', () => {
  it('is exported as Wetsign-Captcha', () => {
    expect(CAPTCHA_HEADER).toBe('Wetsign-Captcha');
  });

  it('sends a string token with the first request', async () => {
    const { f, calls } = mockFetch(() => json(200, { ok: true }));
    await wetsignFetch('/api/members', { method: 'POST', body: '{}' }, { fetch: f, captcha: 'cf-token.abc_123' });
    expect(sent(calls)[0].headers.get(CAPTCHA_HEADER)).toBe('cf-token.abc_123');
  });

  it('calls a function (sync or async) once per request, and not before the request', async () => {
    const { f, calls } = mockFetch(() => json(200, { ok: true }));
    let n = 0;
    const get = vi.fn(async () => 'token-' + ++n);
    await wetsignFetch('/api/members', { method: 'POST' }, { fetch: f, captcha: get });
    await wetsignFetch('/api/members', { method: 'POST' }, { fetch: f, captcha: () => 'sync-token' });
    await wetsignFetch('/api/members', { method: 'POST' }, { fetch: f, captcha: get });
    expect(get).toHaveBeenCalledTimes(2);
    expect(sent(calls).map((c) => c.headers.get(CAPTCHA_HEADER))).toEqual(['token-1', 'sync-token', 'token-2']);
  });

  it('is not sent on the retry after approval, and the function is not called again', async () => {
    stubCredentials(async () => fakeAssertion());
    const { f, calls } = mockFetch((c) => {
      if (c.url.endsWith('/approvals/ap1/start')) return json(200, { approver: 'passkey', client: { publicKey: { challenge: 'Y2hhbGxlbmdl', rpId: 'localhost' } } });
      if (c.url.endsWith('/approvals/ap1/complete')) return json(200, { state: 'approved', retry_token: 'tok123' });
      if (c.url === '/api/members') return c.headers.has('Wetsign-Approval') ? json(200, { ok: true }) : challenge();
      return json(404, {});
    });
    const get = vi.fn(() => 'first-only');
    const p = wetsignFetch('/api/members', { method: 'POST', body: '{}' }, { fetch: f, captcha: get });
    button(await dialogRoot(), /^Approve with passkey/).click();
    expect((await p).status).toBe(200);
    const sends = sent(calls);
    expect(sends).toHaveLength(2);
    expect(sends[0].headers.get(CAPTCHA_HEADER)).toBe('first-only');
    expect(sends[1].headers.has(CAPTCHA_HEADER)).toBe(false);
    expect(sends[1].headers.get('Wetsign-Approval')).toBe('tok123');
    expect(get).toHaveBeenCalledTimes(1);
  });

  it('is never sent to another origin, and the function is not called for one', async () => {
    const { f, calls } = mockFetch(() => json(200, { ok: true }));
    const get = vi.fn(() => 'secret-ish');
    await wetsignFetch('https://elsewhere.example/api/members', { method: 'POST' }, { fetch: f, captcha: get });
    await wetsignFetch('https://elsewhere.example/api/members', { method: 'POST' }, { fetch: f, captcha: 'plain' });
    expect(get).not.toHaveBeenCalled();
    expect(calls.every((c) => !c.headers.has(CAPTCHA_HEADER))).toBe(true);
  });

  it('drops empty, too long, non-string and header-unsafe values, and a function that throws', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const { f, calls } = mockFetch(() => json(200, { ok: true }));
    const bad: unknown[] = [
      '',
      'x'.repeat(4097),
      () => '',
      async () => 42,
      () => 'two\nlines',
      () => {
        throw new Error('widget not ready');
      },
      async () => Promise.reject(new Error('expired')),
    ];
    for (const captcha of bad) {
      const res = await wetsignFetch('/api/members', { method: 'POST' }, { fetch: f, captcha: captcha as string });
      expect(res.status).toBe(200);
    }
    expect(sent(calls)).toHaveLength(bad.length);
    expect(sent(calls).every((c) => !c.headers.has(CAPTCHA_HEADER))).toBe(true);
    await wetsignFetch('/api/members', { method: 'POST' }, { fetch: f, captcha: 'y'.repeat(4096) });
    expect(sent(calls).at(-1)!.headers.get(CAPTCHA_HEADER)).toHaveLength(4096);
  });

  it('is independent of evidence: false', async () => {
    const { f, calls } = mockFetch(() => json(200, { ok: true }));
    await wetsignFetch('/api/members', { method: 'POST' }, { fetch: f, evidence: false, captcha: 'tok' });
    expect(sent(calls)[0].headers.get(CAPTCHA_HEADER)).toBe('tok');
  });
});
