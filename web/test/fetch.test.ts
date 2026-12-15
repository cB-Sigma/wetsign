import { afterEach, describe, expect, it, vi } from 'vitest';
import { WetsignError, readChallenge, wetsignFetch } from '../src/index.js';
import { approval, button, bytes, challenge, dialogRoot, fakeAssertion, json, mockFetch, refused, stubCredentials } from './helpers.js';

afterEach(() => {
  document.body.replaceChildren();
  vi.restoreAllMocks();
});

/** A gate that challenges the first request, approves a passkey, and answers the retry with retryResponse. */
function gate(retryResponse: () => Response = () => json(200, { ok: true })) {
  return mockFetch((c) => {
    if (c.url.endsWith('/approvals/ap1/start')) return json(200, { approver: 'passkey', client: { publicKey: { challenge: 'Y2hhbGxlbmdl', rpId: 'localhost', allowCredentials: [{ type: 'public-key', id: 'Y3JlZA' }] } } });
    if (c.url.endsWith('/approvals/ap1/complete')) return json(200, { state: 'approved', retry_token: 'tok123' });
    if (c.url.endsWith('/approvals/ap1') && c.method === 'DELETE') return new Response(null, { status: 204 });
    if (c.url === '/api/projects/delete') return c.headers.has('Wetsign-Approval') ? retryResponse() : challenge();
    return json(404, {});
  });
}

async function approveWithPasskey() {
  const root = await dialogRoot();
  button(root, 'Approve with passkey: Delete project Harbor permanently').click();
}

describe('challenge detection', () => {
  it('ignores a bare 401', async () => {
    const res = new Response('no', { status: 401, headers: { 'WWW-Authenticate': 'Bearer' } });
    expect(await readChallenge(res)).toBeNull();
    const { f, calls } = mockFetch(() => new Response('no', { status: 401 }));
    const out = await wetsignFetch('/api/projects/delete', { method: 'POST', body: 'x' }, { fetch: f });
    expect(out.status).toBe(401);
    expect(calls).toHaveLength(1);
    expect(document.querySelector('wetsign-dialog')).toBeNull();
  });

  it('ignores a 401 of another problem type, or without an approval ID', async () => {
    const other = json(401, { type: 'about:blank', wetsign: { approval: { id: 'x', summary: { message: 'v' } } } }, 'application/problem+json');
    expect(await readChallenge(other)).toBeNull();
    const noId = json(401, { type: 'urn:wetsign:problem:approval-required', wetsign: { approval: { summary: { message: 'v' } } } }, 'application/problem+json');
    expect(await readChallenge(noId)).toBeNull();
    expect(await readChallenge(json(403, { type: 'urn:wetsign:problem:approval-required' }))).toBeNull();
    const { f, calls } = mockFetch(() => other.clone());
    expect((await wetsignFetch('/x', {}, { fetch: f })).status).toBe(401);
    expect(calls).toHaveLength(1);
  });

  it('recognises the gate challenge and leaves the response readable', async () => {
    const res = challenge();
    const ch = await readChallenge(res);
    expect(ch?.approval.id).toBe('ap1');
    expect(ch?.retry_header).toBe('Wetsign-Approval');
    expect((await res.json()).status).toBe(401);
  });

  it('passes other responses through untouched', async () => {
    const { f, calls } = mockFetch(() => json(200, { fine: true }));
    const out = await wetsignFetch('/x', { method: 'POST', body: 'a=1' }, { fetch: f });
    expect(await out.json()).toEqual({ fine: true });
    expect(calls).toHaveLength(1);
  });
});

describe('approval and retry', () => {
  it('re-sends the byte-identical body with the retry header', async () => {
    stubCredentials(async () => fakeAssertion());
    const { f, calls } = gate();
    const p = wetsignFetch('/api/projects/delete', { method: 'POST', body: 'project=harbor&reason=Old+work', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Extra': '1' } }, { fetch: f });
    await approveWithPasskey();
    const res = await p;
    expect(res.status).toBe(200);
    const sends = calls.filter((c) => c.url === '/api/projects/delete');
    expect(sends).toHaveLength(2);
    expect(bytes(sends[0].body)).toBe(bytes(sends[1].body));
    expect(new TextDecoder().decode(sends[1].body as Uint8Array)).toBe('project=harbor&reason=Old+work');
    expect(sends[0].headers.get('Wetsign-Approval')).toBeNull();
    expect(sends[1].headers.get('Wetsign-Approval')).toBe('tok123');
    for (const h of ['Content-Type', 'X-Extra']) expect(sends[1].headers.get(h)).toBe(sends[0].headers.get(h));
    expect(sends[0].method).toBe('POST');
    expect(sends[1].method).toBe('POST');
    // The assertion went to the gate as base64url JSON.
    const complete = calls.find((c) => c.url.endsWith('/complete'))!;
    const sent = JSON.parse(complete.body as string);
    expect(sent).toMatchObject({ approver: 'passkey', response: { id: 'Y3JlZA', rawId: 'Y3JlZA', type: 'public-key' } });
    expect(sent.response.response.signature).toBe('c2ln');
    expect(complete.headers.get('Content-Type')).toBe('application/json');
    // WebAuthn got ArrayBuffers, not strings.
    const opts = (navigator.credentials.get as ReturnType<typeof vi.fn>).mock.calls[0][0].publicKey;
    expect(opts.challenge).toBeInstanceOf(Uint8Array);
    expect(opts.allowCredentials[0].id).toBeInstanceOf(Uint8Array);
    expect(document.querySelector('wetsign-dialog')).toBeNull();
  });

  it.each([
    ['URLSearchParams', () => new URLSearchParams({ a: '1', b: 'ü' }), 'application/x-www-form-urlencoded;charset=UTF-8'],
    ['ArrayBuffer', () => new Uint8Array([1, 2, 3]).buffer, null],
    ['typed array', () => new Uint16Array([258, 772]), null],
    ['Blob', () => new Blob(['{"a":1}'], { type: 'application/json' }), 'application/json'],
  ])('reads a %s body once and sends the same bytes twice', async (_name, make, type) => {
    stubCredentials(async () => fakeAssertion());
    const { f, calls } = gate();
    const p = wetsignFetch('/api/projects/delete', { method: 'POST', body: make() as BodyInit }, { fetch: f });
    await approveWithPasskey();
    await p;
    const sends = calls.filter((c) => c.url === '/api/projects/delete');
    expect(sends).toHaveLength(2);
    expect(sends[0].body).toBeInstanceOf(Uint8Array);
    expect(bytes(sends[0].body)).toBe(bytes(sends[1].body));
    expect(sends[0].headers.get('Content-Type')).toBe(type);
    expect(sends[1].headers.get('Content-Type')).toBe(type);
  });

  it('refuses FormData and streams before sending anything', async () => {
    const { f, calls } = mockFetch(() => json(200, {}));
    const fd = new FormData();
    fd.append('a', '1');
    await expect(wetsignFetch('/x', { method: 'POST', body: fd }, { fetch: f })).rejects.toMatchObject({ code: 'unsupported_body', message: expect.stringMatching(/multipart boundary/) });
    const stream = new ReadableStream({ start: (c) => c.close() });
    await expect(wetsignFetch('/x', { method: 'POST', body: stream }, { fetch: f })).rejects.toMatchObject({ code: 'unsupported_body' });
    await expect(wetsignFetch('/x', { method: 'POST', body: 'x', headers: { 'Content-Type': 'multipart/form-data; boundary=x' } }, { fetch: f })).rejects.toBeInstanceOf(WetsignError);
    expect(calls).toHaveLength(0);
  });

  it('cancels with DELETE and rejects like an abort', async () => {
    stubCredentials(async () => fakeAssertion());
    const { f, calls } = gate();
    const p = wetsignFetch('/api/projects/delete', { method: 'POST', body: 'a=1' }, { fetch: f });
    const root = await dialogRoot();
    button(root, 'Cancel: do nothing').click();
    const err = await p.catch((e) => e);
    expect(err).toBeInstanceOf(WetsignError);
    expect(err.code).toBe('cancelled');
    expect(err.name).toBe('AbortError');
    const del = calls.filter((c) => c.method === 'DELETE');
    expect(del.map((c) => c.url)).toEqual(['/.wetsign/approvals/ap1']);
    expect(calls.filter((c) => c.url === '/api/projects/delete')).toHaveLength(1);
    expect(document.querySelector('wetsign-dialog')).toBeNull();
  });

  it('surfaces a refused retry with the server code and never loops', async () => {
    stubCredentials(async () => fakeAssertion());
    const { f, calls } = gate(() => refused(403, 'action_changed', 'the retried request differs'));
    const p = wetsignFetch('/api/projects/delete', { method: 'POST', body: 'a=1' }, { fetch: f });
    await approveWithPasskey();
    await expect(p).rejects.toMatchObject({ code: 'action_changed', status: 403 });
    expect(calls.filter((c) => c.url === '/api/projects/delete')).toHaveLength(2);
  });

  it('does not approve twice when the retry is challenged again', async () => {
    stubCredentials(async () => fakeAssertion());
    const { f, calls } = gate(() => challenge());
    const p = wetsignFetch('/api/projects/delete', { method: 'POST', body: 'a=1' }, { fetch: f });
    await approveWithPasskey();
    await expect(p).rejects.toMatchObject({ code: 'approval_required' });
    expect(calls.filter((c) => c.url === '/api/projects/delete')).toHaveLength(2);
    expect(calls.filter((c) => c.url.endsWith('/start'))).toHaveLength(1);
  });

  it('returns to the choice when the person dismisses the browser prompt', async () => {
    stubCredentials(async () => {
      throw new DOMException('dismissed', 'NotAllowedError');
    });
    const { f, calls } = gate();
    const p = wetsignFetch('/api/projects/delete', { method: 'POST', body: 'a=1' }, { fetch: f });
    await approveWithPasskey();
    const root = await vi.waitFor(() => {
      const r = document.querySelector('wetsign-dialog')!.shadowRoot!;
      if (!/Nothing was approved/.test(r.querySelector('[role=status]')?.textContent || '')) throw new Error('not yet');
      return r;
    });
    expect(button(root, 'Approve with passkey: Delete project Harbor permanently').disabled).toBe(false);
    expect(calls.filter((c) => c.url.endsWith('/complete'))).toHaveLength(0);
    button(root, 'Cancel: do nothing').click();
    await expect(p).rejects.toMatchObject({ code: 'cancelled' });
  });

  it('uses the endpoint option over the challenge, and a server path only on this origin', async () => {
    stubCredentials(async () => fakeAssertion());
    const seen: string[] = [];
    const { f } = mockFetch((c) => {
      seen.push(c.url);
      if (c.url === '/api/projects/delete') return challenge();
      return json(500, {});
    });
    const p = wetsignFetch('/api/projects/delete', { method: 'POST', body: 'a=1' }, { fetch: f, endpoint: '/gate' });
    const root = await dialogRoot();
    button(root, 'Cancel: do nothing').click();
    await p.catch(() => undefined);
    expect(seen).toContain('/gate/approvals/ap1');
  });

  it('shows a phone QR code as an image and finishes when the phone approves', async () => {
    let polls = 0;
    const a = approval({ approvers: [{ id: 'phone', kind: 'phone', label: 'Approve on your phone', tier: 3, usable: true }], required: { tier: 3 } });
    const { f, calls } = mockFetch((c) => {
      if (c.url === '/api/admins') return c.headers.has('Wetsign-Approval') ? json(200, {}) : challenge(a);
      if (c.url.endsWith('/start')) return json(200, { approver: 'phone', client: { url: 'http://localhost/x', qr_svg: '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', expires_at: 0 } });
      if (c.url.endsWith('/approvals/ap1') && c.method === 'GET') return json(200, { ...a, state: ++polls < 2 ? 'pending' : 'approved', retry_token: polls < 2 ? undefined : 'phonetok' });
      return json(404, {});
    });
    const p = wetsignFetch('/api/admins', { method: 'POST', body: '{}' }, { fetch: f });
    const root = await dialogRoot();
    expect(root.querySelector('[role=status]')).not.toBeNull();
    button(root, 'Approve on your phone: Delete project Harbor permanently').click();
    const img = await vi.waitFor(() => {
      const i = root.querySelector('img');
      if (!i) throw new Error('no qr');
      return i;
    });
    expect(img.getAttribute('alt')).toBe('QR code to approve on your phone');
    expect(img.getAttribute('src')).toMatch(/^data:image\/svg\+xml;base64,/);
    // The server's SVG is only ever an image: no element of it reached the page. Our own icons are drawn in code.
    expect(root.querySelector('script, svg:not(.icon)')).toBeNull();
    const res = await p;
    expect(res.status).toBe(200);
    expect(calls.filter((c) => c.url === '/api/admins')[1].headers.get('Wetsign-Approval')).toBe('phonetok');
  }, 10000);

  it('reports a refusal on the phone and rejects after the person closes the dialog', async () => {
    const a = approval({ approvers: [{ id: 'phone', kind: 'phone', label: 'Approve on your phone', tier: 3, usable: true }] });
    const { f, calls } = mockFetch((c) => {
      if (c.url === '/api/admins') return challenge(a);
      if (c.url.endsWith('/start')) return json(200, { approver: 'phone', client: { url: 'u', qr_svg: '<svg></svg>', expires_at: 0 } });
      if (c.method === 'GET') return json(200, { ...a, state: 'denied' });
      return new Response(null, { status: 204 });
    });
    const p = wetsignFetch('/api/admins', { method: 'POST', body: '{}' }, { fetch: f });
    const root = await dialogRoot();
    button(root, /^Approve on your phone/).click();
    await vi.waitFor(() => {
      if (!/Refused on your phone/.test(root.querySelector('[role=alert]')?.textContent || '')) throw new Error('not yet');
    }, { timeout: 5000 });
    button(root, 'Close').click();
    await expect(p).rejects.toMatchObject({ code: 'denied' });
    expect(calls.filter((c) => c.method === 'DELETE')).toHaveLength(0);
  }, 10000);
});
