import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ADVISORY, GateClient, WetsignDialog } from '../src/index.js';
import { approval, button, challenge, json, mockFetch, refused } from './helpers.js';

afterEach(() => {
  document.body.replaceChildren();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function mount(html: string): HTMLElement {
  const host = document.createElement('div');
  // Test fixture only: static markup written here, never data.
  // eslint-disable-next-line no-restricted-syntax
  host.innerHTML = html;
  document.body.append(host);
  return host.firstElementChild as HTMLElement;
}

describe('<wetsign-action> labels', () => {
  let warn: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  });

  it('names the submit button after the action', () => {
    const el = mount('<wetsign-action label="Pay ₹5,000 to Acme Ltd" risk="payment"><form action="/api/pay" method="post"><button></button></form></wetsign-action>');
    const b = el.querySelector('button')!;
    expect(b.textContent).toBe('Pay ₹5,000 to Acme Ltd');
    expect(b.getAttribute('aria-label')).toBe('Pay ₹5,000 to Acme Ltd');
    expect(el.getAttribute('data-wetsign-risk')).toBe('payment');
    expect(b.getAttribute('data-wetsign-risk')).toBe('payment');
    expect(el.hasAttribute('data-wetsign-warning')).toBe(false);
    expect(warn).not.toHaveBeenCalled();
    // The label can change with the form; the button follows.
    el.setAttribute('label', 'Pay ₹6,000 to Acme Ltd');
    expect(b.textContent).toBe('Pay ₹6,000 to Acme Ltd');
    expect(b.getAttribute('aria-label')).toBe('Pay ₹6,000 to Acme Ltd');
  });

  it('keeps visible text the page wrote, but always sets the accessible name', () => {
    const el = mount('<wetsign-action label="Delete account permanently"><form><button type="submit">Delete</button></form></wetsign-action>');
    const b = el.querySelector('button')!;
    expect(b.textContent).toBe('Delete');
    expect(b.getAttribute('aria-label')).toBe('Delete account permanently');
  });

  it.each(['Submit', 'ok', 'CONTINUE', 'confirm', 'Send', 'done'])('warns about the generic label %s', (label) => {
    const el = mount(`<wetsign-action label="${label}"><form><button></button></form></wetsign-action>`);
    expect(el.getAttribute('data-wetsign-warning')).toBe('generic-label');
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('warns about a missing label', () => {
    const el = mount('<wetsign-action><form><button>Go</button></form></wetsign-action>');
    expect(el.getAttribute('data-wetsign-warning')).toBe('missing-label');
    expect(warn).toHaveBeenCalled();
  });
});

describe('<wetsign-action> submit', () => {
  function events(el: HTMLElement) {
    const seen: { type: string; detail: unknown }[] = [];
    for (const t of ['wetsign-success', 'wetsign-refused', 'wetsign-cancelled']) {
      document.body.addEventListener(t, (e) => seen.push({ type: t, detail: (e as CustomEvent).detail }));
    }
    return { seen, submit: () => el.querySelector('form')!.requestSubmit() };
  }

  it('sends the form urlencoded and reports success', async () => {
    const { f, calls } = mockFetch(() => json(200, { ok: true }));
    vi.stubGlobal('fetch', f);
    const el = mount('<wetsign-action label="Pay ₹5,000 to Acme Ltd"><form action="/api/pay" method="post"><input name="payee" value="Acme Ltd"><input name="amount" value="5000"><button></button></form></wetsign-action>');
    const { seen, submit } = events(el);
    submit();
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    expect(seen[0].type).toBe('wetsign-success');
    expect(calls[0].method).toBe('POST');
    expect(new URL(calls[0].url).pathname).toBe('/api/pay');
    expect(new TextDecoder().decode(calls[0].body as Uint8Array)).toBe('payee=Acme+Ltd&amount=5000');
    expect(calls[0].headers.get('Content-Type')).toBe('application/x-www-form-urlencoded');
  });

  it('sends JSON when asked, with numbers from number inputs', async () => {
    const { f, calls } = mockFetch(() => json(200, {}));
    vi.stubGlobal('fetch', f);
    const el = mount('<wetsign-action json label="Submit GSTR-3B for 2026-11"><form action="/api/filing" method="post"><input name="form" value="GSTR-3B"><input name="tax" type="number" value="1200"><button></button></form></wetsign-action>');
    const { seen, submit } = events(el);
    submit();
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    expect(JSON.parse(new TextDecoder().decode(calls[0].body as Uint8Array))).toEqual({ form: 'GSTR-3B', tax: 1200 });
    expect(calls[0].headers.get('Content-Type')).toBe('application/json');
  });

  it('reports a refusal with the server code', async () => {
    vi.stubGlobal('fetch', mockFetch(() => refused(403, 'no_approver', 'no configured approver')).f);
    const el = mount('<wetsign-action label="Delete account permanently" risk="delete"><form action="/api/delete-account" method="post"><button></button></form></wetsign-action>');
    const { seen, submit } = events(el);
    submit();
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    expect(seen[0]).toEqual({ type: 'wetsign-refused', detail: { code: 'no_approver', detail: 'no configured approver' } });
  });

  it('reports a cancelled approval', async () => {
    const { f, calls } = mockFetch((c) => (c.method === 'DELETE' ? new Response(null, { status: 204 }) : challenge()));
    vi.stubGlobal('fetch', f);
    const el = mount('<wetsign-action label="Pay ₹5,000 to Acme Ltd"><form action="/api/pay" method="post"><button></button></form></wetsign-action>');
    const { seen, submit } = events(el);
    submit();
    const root = await vi.waitFor(() => {
      const r = document.querySelector('wetsign-dialog')?.shadowRoot;
      if (!r?.querySelector('ul')) throw new Error('no dialog');
      return r;
    });
    button(root, 'Cancel: do nothing').click();
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    expect(seen[0].type).toBe('wetsign-cancelled');
    expect(calls.some((c) => c.method === 'DELETE' && c.url === '/.wetsign/approvals/ap1')).toBe(true);
  });
});

describe('<wetsign-dialog>', () => {
  function open(a = approval(), enrollUrl?: string) {
    const d = document.createElement('wetsign-dialog') as WetsignDialog;
    document.body.append(d);
    const { f, calls } = mockFetch(() => new Response(null, { status: 204 }));
    const p = d.run(a, { client: new GateClient('/.wetsign/', f), enrollUrl });
    p.catch(() => undefined);
    return { d, root: d.shadowRoot!, p, calls };
  }

  it('renders the summary as text only: markup in it creates no elements', () => {
    const evil = '<img src=x onerror="window.__pwned=1">';
    const { root } = open(
      approval({
        summary: { message: 'Pay ' + evil, risk: 'payment', site: '<b>site</b>', fields: [{ label: '<i>Payee</i>', value: evil }] },
        approvers: [{ id: 'passkey', kind: 'webauthn', label: '<u>x</u>', tier: 1, usable: true }],
      }),
    );
    expect(root.querySelectorAll('img, b, i, u, script').length).toBe(0);
    expect(root.querySelector('h2')!.textContent).toBe('Pay ' + evil);
    expect(root.querySelector('dd')!.textContent).toBe(evil);
    expect(root.querySelector('dt')!.textContent).toBe('<i>Payee</i>');
    expect(button(root, 'Approve with passkey: Pay ' + evil)).toBeTruthy();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });

  it('shows the site, message, fields, tier, advisory, approvers and countdown', () => {
    const { root } = open(approval({ required: { tier: 3 } }), '/security');
    const dialog = root.querySelector('dialog')!;
    expect(dialog.getAttribute('aria-labelledby')).toBe('wetsign-message');
    expect(root.getElementById('wetsign-message')!.textContent).toBe('Pay ₹5,000 to Acme Ltd');
    expect(root.querySelector('.site')!.textContent).toBe('Seva demo portal');
    expect(Array.from(root.querySelectorAll('dt, dd')).map((n) => n.textContent)).toEqual(['Payee', 'Acme Ltd', 'Amount', '₹5,000']);
    expect(root.textContent).toContain('Required: Approve on your phone');
    expect(root.textContent).toContain(ADVISORY);
    expect(button(root, 'Approve with passkey: Pay ₹5,000 to Acme Ltd').disabled).toBe(false);
    const phone = button(root, 'Approve on your phone: Pay ₹5,000 to Acme Ltd');
    expect(phone.disabled).toBe(true);
    const link = root.querySelector('a')!;
    expect(link.getAttribute('href')).toBe('/security');
    expect(root.getElementById('wetsign-countdown')!.textContent).toMatch(/^Expires in [23]:\d\d$/);
    expect(button(root, 'Cancel: do nothing')).toBeTruthy();
  });

  it('shows no enrolment link without enrollUrl', () => {
    const { root } = open();
    expect(root.querySelector('a')).toBeNull();
  });

  it('cancels on Escape (the dialog closing) with a DELETE', async () => {
    const { root, p, calls } = open();
    root.querySelector('dialog')!.dispatchEvent(new Event('close'));
    await expect(p).rejects.toMatchObject({ code: 'cancelled' });
    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual(['DELETE /.wetsign/approvals/ap1']);
  });
});
