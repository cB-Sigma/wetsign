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
    const el = mount('<wetsign-action label="Delete project Harbor permanently" risk="delete"><form action="/api/projects/delete" method="post"><button></button></form></wetsign-action>');
    const b = el.querySelector('button')!;
    expect(b.textContent).toBe('Delete project Harbor permanently');
    expect(b.getAttribute('aria-label')).toBe('Delete project Harbor permanently');
    expect(el.getAttribute('data-wetsign-risk')).toBe('delete');
    expect(b.getAttribute('data-wetsign-risk')).toBe('delete');
    expect(el.hasAttribute('data-wetsign-warning')).toBe(false);
    expect(warn).not.toHaveBeenCalled();
    // The label can change with the form; the button follows.
    el.setAttribute('label', 'Delete project Atlas permanently');
    expect(b.textContent).toBe('Delete project Atlas permanently');
    expect(b.getAttribute('aria-label')).toBe('Delete project Atlas permanently');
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
    const el = mount('<wetsign-action label="Delete project Harbor permanently"><form action="/api/projects/delete" method="post"><input name="project" value="harbor"><input name="reason" value="Old work"><button></button></form></wetsign-action>');
    const { seen, submit } = events(el);
    submit();
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    expect(seen[0].type).toBe('wetsign-success');
    expect(calls[0].method).toBe('POST');
    expect(new URL(calls[0].url).pathname).toBe('/api/projects/delete');
    expect(new TextDecoder().decode(calls[0].body as Uint8Array)).toBe('project=harbor&reason=Old+work');
    expect(calls[0].headers.get('Content-Type')).toBe('application/x-www-form-urlencoded');
  });

  it('sends JSON when asked, with numbers from number inputs', async () => {
    const { f, calls } = mockFetch(() => json(200, {}));
    vi.stubGlobal('fetch', f);
    const el = mount('<wetsign-action json label="Add sam@example.com as an admin of Atlas"><form action="/api/admins" method="post"><input name="email" value="sam@example.com"><input name="days" type="number" value="30"><button></button></form></wetsign-action>');
    const { seen, submit } = events(el);
    submit();
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    expect(JSON.parse(new TextDecoder().decode(calls[0].body as Uint8Array))).toEqual({ email: 'sam@example.com', days: 30 });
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
    const el = mount('<wetsign-action label="Delete project Harbor permanently"><form action="/api/projects/delete" method="post"><button></button></form></wetsign-action>');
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
        summary: { message: 'Delete project ' + evil, risk: 'delete', site: '<b>site</b>', fields: [{ label: '<i>Project</i>', value: evil }] },
        approvers: [{ id: 'passkey', kind: 'webauthn', label: '<u>x</u>', tier: 1, usable: true }],
      }),
    );
    expect(root.querySelectorAll('img, b, i, u, script').length).toBe(0);
    expect(root.querySelector('h2')!.textContent).toBe('Delete project ' + evil);
    expect(root.querySelector('dd')!.textContent).toBe(evil);
    expect(root.querySelector('dt')!.textContent).toBe('<i>Project</i>');
    expect(button(root, 'Approve with passkey: Delete project ' + evil)).toBeTruthy();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });

  it('shows the site, message, fields, tier, advisory, approvers and countdown', () => {
    const { root } = open(approval({ required: { tier: 3 } }), '/security');
    const dialog = root.querySelector('dialog')!;
    expect(dialog.getAttribute('aria-labelledby')).toBe('wetsign-message');
    expect(root.getElementById('wetsign-message')!.textContent).toBe('Delete project Harbor permanently');
    expect(dialog.getAttribute('aria-describedby')).toBe('wetsign-advisory');
    expect(root.getElementById('wetsign-advisory')!.textContent).toBe(ADVISORY);
    expect(root.getElementById('wetsign-site-name')!.textContent).toBe('Driftwood');
    expect(root.querySelector('.site')!.textContent).toBe('Driftwood asks you to approve');
    expect(Array.from(root.querySelectorAll('dt, dd')).map((n) => n.textContent)).toEqual(['Project', 'Harbor', 'Effect', 'Cannot be undone']);
    expect(root.getElementById('wetsign-tier')!.textContent).toBe('This action needs your phone.');
    expect(root.textContent).toContain(ADVISORY);
    const passkey = button(root, 'Approve with passkey: Delete project Harbor permanently');
    expect(passkey.disabled).toBe(false);
    // The visible title is the start of the accessible name, with one line of help under it.
    expect(passkey.querySelector('.opt-title')!.textContent).toBe('Approve with passkey');
    expect(passkey.querySelector('.opt-help')!.textContent).toMatch(/passkey on this computer/);
    const phone = button(root, 'Approve on your phone: Delete project Harbor permanently');
    expect(phone.disabled).toBe(true);
    expect(root.getElementById(phone.getAttribute('aria-describedby')!)!.textContent).toMatch(/No phone set up yet/);
    const link = root.querySelector('a')!;
    expect(link.getAttribute('href')).toBe('/security');
    expect(link.textContent).toBe('Set up');
    expect(link.getAttribute('aria-label')).toBe('Set up your phone (opens in a new tab)');
    expect(root.getElementById('wetsign-countdown')!.textContent).toMatch(/^Expires in [23]:\d\d$/);
    expect(root.getElementById('wetsign-countdown')!.classList.contains('urgent')).toBe(false);
    expect(button(root, 'Cancel: do nothing').textContent).toBe('Cancel');
  });

  it('lists the strongest usable way first and marks it recommended', () => {
    const { root } = open(
      approval({
        approvers: [
          { id: 'passkey', kind: 'webauthn', label: 'Passkey', tier: 1, usable: true },
          { id: 'key', kind: 'webauthn-key', label: 'Security key', tier: 2, usable: false },
          { id: 'phone', kind: 'phone', label: 'Phone', tier: 3, usable: true },
        ],
      }),
    );
    const order = Array.from(root.querySelectorAll('ul.options button')).map((b) => b.getAttribute('data-approver'));
    expect(order).toEqual(['phone', 'passkey', 'key']);
    const first = root.querySelector('ul.options button')!;
    expect(first.classList.contains('first')).toBe(true);
    expect(first.textContent).toContain('Recommended');
    expect(root.getElementById('wetsign-tier')!.textContent).toBe('This action needs a passkey on this computer, or a stronger way to approve.');
  });

  it('warns in words, not only colour, when less than 30 seconds are left', () => {
    const { root } = open(approval({ expires_at: Math.floor(Date.now() / 1000) + 20 }));
    const c = root.getElementById('wetsign-countdown')!;
    expect(c.textContent).toMatch(/^Expires in 0:(19|20)$/);
    expect(c.classList.contains('urgent')).toBe(true);
    expect(c.querySelector('svg.icon-alert')).not.toBeNull();
  });

  it('shows an expired approval with what happened and what to do next, and rejects on Close', async () => {
    const { root, p, calls } = open(approval({ expires_at: Math.floor(Date.now() / 1000) - 1 }));
    const status = root.getElementById('wetsign-status')!;
    expect(status.getAttribute('role')).toBe('alert');
    expect(status.textContent).toBe('This approval expired. Nothing was done.');
    expect(root.getElementById('wetsign-screen')!.textContent).toBe('If you still want to do this, start it again.');
    expect(root.querySelector('ul.options')).toBeNull();
    button(root, 'Close').click();
    await expect(p).rejects.toMatchObject({ code: 'expired' });
    expect(calls).toHaveLength(0);
  });

  it('says plainly when no way to approve is set up', () => {
    const { root } = open(approval({ approvers: [{ id: 'phone', kind: 'phone', label: 'Phone', tier: 3, usable: false }] }));
    expect(root.textContent).toContain('None of the ways to approve this action is set up for your account yet.');
    expect(root.querySelectorAll('button.option:not(:disabled)')).toHaveLength(0);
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

describe('<wetsign-enroll>', () => {
  const now = () => Math.floor(Date.now() / 1000);
  const list = (over: Record<string, unknown> = {}) => ({
    credentials: [
      { id: 'c1', mode: 'passkey', label: '', attested: false, created_at: now() - 86400, usable_from: now() - 3600 },
      { id: 'c2', mode: 'phone', label: '<b>Pixel</b>', attested: false, created_at: now() - 60, usable_from: now() + 86400 },
      { id: 'c3', mode: 'key', label: 'Blue key', attested: true, created_at: now() - 60, usable_from: now() - 1 },
    ],
    modes: ['passkey', 'key', 'phone'],
    cool_down_seconds: 86400,
    ...over,
  });

  async function enrolRoot(handler: Parameters<typeof mockFetch>[0]) {
    const { f, calls } = mockFetch(handler);
    vi.stubGlobal('fetch', f);
    const el = mount('<wetsign-enroll endpoint="/.wetsign/" sign-in-url="/login?again=1"></wetsign-enroll>');
    const root = el.shadowRoot!;
    await vi.waitFor(() => {
      // Rendered: either the list has items, or it was hidden for having none.
      if (!root.querySelector('ul.creds li') && !root.querySelector('ul.creds')!.hasAttribute('hidden')) throw new Error('not yet');
    });
    return { el, root, calls };
  }

  it('lists each way to approve with when it can approve, in words and not only colour', async () => {
    const { root } = await enrolRoot(() => json(200, list()));
    const items = Array.from(root.querySelectorAll('ul.creds li'));
    expect(items.map((li) => li.querySelector('.name')!.textContent)).toEqual(['Passkey', '<b>Pixel</b>', 'Blue keyVerified key']);
    expect(root.querySelectorAll('b')).toHaveLength(0);
    expect(items[0].querySelector('.ready')!.textContent).toBe('Can approve now');
    expect(items[1].querySelector('.ready')!.textContent).toMatch(/^Can approve from /);
    expect(items[1].querySelector('.ready svg.icon-clock')).not.toBeNull();
    expect(button(root, 'Remove phone: <b>Pixel</b>').textContent).toBe('Remove');
    expect(root.textContent).not.toMatch(/attest|tier|enrol/i);
    for (const name of ['Add a passkey on this computer', 'Add a security key', 'Add a phone']) expect(button(root, name).hidden).toBe(false);
  });

  it('shows an empty state and only the ways the site offers', async () => {
    const { root } = await enrolRoot(() => json(200, list({ credentials: [], modes: ['passkey'] })));
    expect(root.querySelector('.empty')!.hasAttribute('hidden')).toBe(false);
    expect(root.querySelector('.empty')!.textContent).toBe('No way to approve is set up yet. Add one below.');
    expect(button(root, 'Add a security key').hidden).toBe(true);
    expect(button(root, 'Add a phone').hidden).toBe(true);
  });

  it('asks the person to sign in again, with a link, when the server wants a fresh sign-in', async () => {
    const { root, calls } = await enrolRoot((c) =>
      c.url.endsWith('/credentials/begin') ? refused(403, 'fresh_sign_in_required', 'sign in again, then change your credentials straight away') : json(200, list()),
    );
    button(root, 'Add a passkey on this computer').click();
    const msg = await vi.waitFor(() => {
      const m = root.querySelector('.msg.error');
      if (!m) throw new Error('not yet');
      return m;
    });
    expect(msg.getAttribute('role')).toBe('status');
    expect(msg.textContent).toContain('sign in again before you change your ways to approve. Nothing was changed.');
    expect(msg.querySelector('a')!.getAttribute('href')).toBe('/login?again=1');
    expect(msg.querySelector('a')!.textContent).toBe('Sign in again');
    expect(button(root, 'Add a passkey on this computer').disabled).toBe(false);
    expect(calls.filter((c) => c.url.endsWith('/credentials/begin'))).toHaveLength(1);
  });
});
