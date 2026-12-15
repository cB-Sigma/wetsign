import { afterEach, describe, expect, it, vi } from 'vitest';
import { GateClient, WetsignDialog } from '../src/index.js';
import { approval, button, json, mockFetch, refused, type Call } from './helpers.js';

afterEach(() => {
  document.body.replaceChildren();
  vi.restoreAllMocks();
});

const VERB = 'Delete project Harbor permanently';

const otpStart = (over: Record<string, unknown> = {}) =>
  json(200, { approver: 'otp', client: { message: 'Enter the code sent to the phone ending ••••••••10', input: 'code', digits: 6, ref: '3fa9c1', ...over } });

/** Opens the dialog with one approver of the given kind, answered by handler, and picks that approver. */
async function begin(kind: string, handler: (c: Call, n: number) => Response | Promise<Response>) {
  const a = approval({ approvers: [{ id: kind, kind, label: kind === 'otp' ? 'Code by text message' : 'UPI', tier: 2, usable: true }] });
  const d = document.createElement('wetsign-dialog') as WetsignDialog;
  document.body.append(d);
  const { f, calls } = mockFetch(handler);
  const p = d.run(a, { client: new GateClient('/.wetsign/', f) });
  p.catch(() => undefined);
  const root = d.shadowRoot!;
  button(root, /^Approve with /).click();
  return { root, p, calls };
}

async function codeInput(root: ShadowRoot): Promise<HTMLInputElement> {
  return vi.waitFor(() => {
    const i = root.querySelector<HTMLInputElement>('input#wetsign-code');
    if (!i) throw new Error('no code input');
    return i;
  });
}

function enter(root: ShadowRoot, input: HTMLInputElement, code: string) {
  input.value = code;
  button(root, 'Confirm with code: ' + VERB).click();
}

const completes = (calls: Call[]) => calls.filter((c) => c.url.endsWith('/complete'));
const starts = (calls: Call[]) => calls.filter((c) => c.url.endsWith('/start'));

describe('code entry', () => {
  it('shows the message, reference and a labelled numeric input, and posts the code to complete', async () => {
    const { root, p, calls } = await begin('otp', (c) => {
      if (c.url.endsWith('/start')) return otpStart();
      if (c.url.endsWith('/complete')) return json(200, { state: 'approved', retry_token: 'otptok' });
      return json(404, {});
    });
    const input = await codeInput(root);
    expect(root.textContent).toContain('Enter the code sent to the phone ending ••••••••10');
    expect(root.textContent).toContain('Reference in the message: 3fa9c1');
    expect(root.querySelector('label[for=wetsign-code]')!.textContent).toBe('Code from your phone');
    expect(input.getAttribute('inputmode')).toBe('numeric');
    expect(input.getAttribute('autocomplete')).toBe('one-time-code');
    expect(input.getAttribute('maxlength')).toBe('6');
    expect(input.getAttribute('pattern')).toBe('[0-9]*');
    expect(button(root, 'Send a new code')).toBeTruthy();
    enter(root, input, '482913');
    await expect(p).resolves.toBe('otptok');
    const sent = completes(calls);
    expect(sent).toHaveLength(1);
    expect(sent[0].url).toBe('/.wetsign/approvals/ap1/complete');
    expect(JSON.parse(sent[0].body as string)).toEqual({ approver: 'otp', response: { code: '482913' } });
  });

  it('checks the length before sending', async () => {
    const { root, p, calls } = await begin('otp', (c) => (c.url.endsWith('/start') ? otpStart() : new Response(null, { status: 204 })));
    const input = await codeInput(root);
    enter(root, input, '123');
    expect(root.getElementById('wetsign-code-error')!.textContent).toBe('Enter the 6-digit code from the message.');
    expect(completes(calls)).toHaveLength(0);
    button(root, 'Cancel: do nothing').click();
    await expect(p).rejects.toMatchObject({ code: 'cancelled' });
  });

  it('shows a rejected code inline and lets the person try again', async () => {
    let n = 0;
    const { root, p, calls } = await begin('otp', (c) => {
      if (c.url.endsWith('/start')) return otpStart();
      if (c.url.endsWith('/complete')) return ++n === 1 ? refused(403, 'attempt_rejected', 'that approval attempt was not accepted') : json(200, { state: 'approved', retry_token: 'second' });
      return json(404, {});
    });
    const input = await codeInput(root);
    enter(root, input, '000000');
    const error = root.getElementById('wetsign-code-error')!;
    await vi.waitFor(() => expect(error.textContent).toBe('That code was not accepted. Check the message and try again.'));
    // The dialog stays on the code view, ready for another try.
    expect(root.querySelector('input#wetsign-code')).toBe(input);
    expect(button(root, 'Confirm with code: ' + VERB).disabled).toBe(false);
    enter(root, input, '482913');
    await expect(p).resolves.toBe('second');
    expect(completes(calls).map((c) => JSON.parse(c.body as string).response.code)).toEqual(['000000', '482913']);
  });

  it('ends with a refusal when the tries are used up', async () => {
    const { root, p, calls } = await begin('otp', (c) => {
      if (c.url.endsWith('/start')) return otpStart();
      if (c.url.endsWith('/complete')) return refused(403, 'denied', 'the approval was refused');
      return new Response(null, { status: 204 });
    });
    const input = await codeInput(root);
    enter(root, input, '000000');
    await vi.waitFor(() => expect(root.querySelector('[role=alert]#wetsign-status')?.textContent).toBe('The approval was refused. Nothing was done.'));
    expect(root.querySelector('input#wetsign-code')).toBeNull();
    button(root, 'Close').click();
    await expect(p).rejects.toMatchObject({ code: 'denied' });
    expect(calls.filter((c) => c.method === 'DELETE')).toHaveLength(0);
  });

  it('sends a new code by calling start again, and shows a rate limit from the server', async () => {
    let n = 0;
    const { root, p, calls } = await begin('otp', (c) => {
      if (c.url.endsWith('/start')) {
        n++;
        if (n === 2) return otpStart({ ref: '77aa01' });
        if (n === 3) return refused(429, 'rate_limited', 'a code was sent moments ago; wait half a minute before asking for another');
        return otpStart();
      }
      return new Response(null, { status: 204 });
    });
    await codeInput(root);
    button(root, 'Send a new code').click();
    await vi.waitFor(() => expect(root.textContent).toContain('Reference in the message: 77aa01'));
    expect(root.getElementById('wetsign-status')!.textContent).toMatch(/A new code was sent/);
    button(root, 'Send a new code').click();
    await vi.waitFor(() =>
      expect(root.getElementById('wetsign-code-error')!.textContent).toBe('a code was sent moments ago; wait half a minute before asking for another'),
    );
    expect(starts(calls)).toHaveLength(3);
    for (const s of starts(calls)) expect(JSON.parse(s.body as string)).toEqual({ approver: 'otp' });
    button(root, 'Cancel: do nothing').click();
    await expect(p).rejects.toMatchObject({ code: 'cancelled' });
  });

  it('renders markup in the message and reference as text', async () => {
    const evil = '<img src=x onerror="window.__pwned=1">';
    const { root, p } = await begin('otp', (c) => (c.url.endsWith('/start') ? otpStart({ message: evil, ref: '<b>r</b>' }) : new Response(null, { status: 204 })));
    await codeInput(root);
    expect(root.querySelectorAll('img, b, script').length).toBe(0);
    expect(root.textContent).toContain(evil);
    expect(root.textContent).toContain('Reference in the message: <b>r</b>');
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    button(root, 'Cancel: do nothing').click();
    await expect(p).rejects.toMatchObject({ code: 'cancelled' });
  });
});

describe('out-of-band QR code', () => {
  it('shows a UPI QR code as an image and the reference as text', async () => {
    const svg = '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect width="1" height="1"/></svg>';
    const { root, p } = await begin('upi', (c) => {
      if (c.url.endsWith('/start')) return json(200, { approver: 'upi', client: { message: 'Scan with any UPI app and approve ₹5,000.00 to Acme Ltd', qr_svg: svg, reference: 'wsabcdefghij0123456789' } });
      return new Response(null, { status: 204 });
    });
    const img = await vi.waitFor(() => {
      const i = root.querySelector('img');
      if (!i) throw new Error('no qr');
      return i;
    });
    expect(img.getAttribute('alt')).toBe('QR code to approve this action');
    expect(img.getAttribute('src')).toMatch(/^data:image\/svg\+xml;base64,/);
    // The server's SVG is only ever an image: no element of it reached the page. Our own icons are drawn in code.
    expect(root.querySelector('script, svg:not(.icon), rect[width="1"]')).toBeNull();
    expect(root.textContent).toContain('Reference: wsabcdefghij0123456789');
    expect(root.textContent).toContain('Scan with any UPI app');
    button(root, 'Cancel: do nothing').click();
    await expect(p).rejects.toMatchObject({ code: 'cancelled' });
  });
});
