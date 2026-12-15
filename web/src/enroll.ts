import { GateClient } from './api.js';
import { utf8ToB64 } from './b64.js';
import { BaseElement, h, sleep } from './dom.js';
import { WetsignError } from './errors.js';
import { applyStyles, baseCSS, icon, spinner, type IconName } from './style.js';
import { attestationJSON, creationOptions, publicKeyOf, type JSONCreationOptions } from './webauthn.js';

export interface CredentialView {
  id: string;
  mode: string;
  label: string;
  attested: boolean;
  created_at: number;
  usable_from: number;
}

interface CredentialList {
  credentials: CredentialView[];
  modes: string[];
  cool_down_seconds: number;
}

const MODE_NAMES: Record<string, string> = { passkey: 'passkey', key: 'security key', phone: 'phone' };
const MODE_ICONS: Record<string, IconName> = { passkey: 'laptop', key: 'key', phone: 'phone' };

function modeName(mode: string): string {
  return MODE_NAMES[mode] || mode;
}

function capital(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** A server's short reason as a sentence: capitalised, with a full stop. */
function sentence(s: string): string {
  const t = s.trim();
  if (!t) return t;
  return capital(t) + (/[.!?…]$/.test(t) ? '' : '.');
}

function when(ts: number): string {
  try {
    return new Date(ts * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  } catch {
    return new Date(ts * 1000).toISOString();
  }
}

function day(ts: number): string {
  try {
    return new Date(ts * 1000).toLocaleDateString(undefined, { dateStyle: 'medium' });
  } catch {
    return new Date(ts * 1000).toISOString().slice(0, 10);
  }
}

const css =
  baseCSS +
  `
:host { display: block; }
.wrap { display: flex; flex-direction: column; gap: 1.25rem; }
.msg {
  display: flex; gap: 0.6rem; align-items: flex-start; padding: 0.75rem 1rem;
  border-radius: var(--_radius); border: 1px solid var(--_border); background: var(--_surface);
}
.msg .icon, .msg .spinner { margin-top: 0.15em; }
.msg.error { border-color: var(--_danger); color: var(--_fg); }
.msg.error > .icon { color: var(--_danger); }
.msg.success { border-color: var(--_success); }
.msg.success > .icon { color: var(--_success); }
.msg.progress .spinner { color: var(--_accent); }
.msg-text { display: flex; flex-wrap: wrap; gap: 0.25rem 0.75rem; align-items: center; }
.msg a { font-weight: 600; }
ul.creds { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column;
  border: 1px solid var(--_border); border-radius: var(--_radius); background: var(--_bg); }
ul.creds li { display: flex; flex-wrap: wrap; gap: 0.5rem 0.9rem; align-items: center; padding: 0.85rem 1rem; }
ul.creds li + li { border-top: 1px solid var(--_border); }
.cred-icon { display: grid; place-items: center; width: 2.5rem; height: 2.5rem; flex: none; border-radius: 50%;
  background: var(--_surface); color: var(--_accent); }
.cred-text { display: flex; flex-direction: column; gap: 0.1rem; flex: 1 1 12rem; min-width: 0; }
.name { font-weight: 600; overflow-wrap: anywhere; }
.meta { font-size: 0.875rem; color: var(--_muted); }
.ready { display: inline-flex; align-items: center; gap: 0.35rem; font-size: 0.875rem; font-weight: 600; }
.ready.now { color: var(--_success); }
.ready.later { color: var(--_warning); }
.ready .icon { width: 1.1em; height: 1.1em; }
.badge { font-size: 0.75rem; font-weight: 600; padding: 0.05rem 0.5rem; border-radius: 999px;
  border: 1px solid var(--_border); color: var(--_muted); margin-left: 0.4rem; white-space: nowrap; }
button.remove { color: var(--_danger); margin-left: auto; }
.empty { display: flex; gap: 0.6rem; align-items: center; padding: 1rem; border: 1px dashed var(--_border);
  border-radius: var(--_radius); color: var(--_muted); }
.add { display: flex; flex-direction: column; gap: 0.75rem; }
h3 { margin: 0; font-size: 1rem; }
.field { display: flex; flex-direction: column; gap: 0.3rem; }
label { font-weight: 600; }
.field-help { font-size: 0.875rem; color: var(--_muted); }
input { font: inherit; min-height: 44px; padding: 0.45em 0.75em; border-radius: calc(var(--_radius) * 0.75);
  border: 1px solid var(--_border); background: var(--_bg); color: var(--_fg); width: min(22rem, 100%); }
.add-options { display: grid; gap: 0.5rem; grid-template-columns: repeat(auto-fit, minmax(14rem, 1fr)); }
button.add-option { justify-content: flex-start; text-align: start; font-weight: 400; gap: 0.8rem; padding: 0.75rem 1rem;
  min-height: 4rem; border-radius: var(--_radius); }
button.add-option:hover:not(:disabled) { border-color: var(--_accent); }
.add-option .cred-icon { width: 2.25rem; height: 2.25rem; }
.opt-text { display: flex; flex-direction: column; gap: 0.1rem; min-width: 0; }
.opt-title { font-weight: 600; }
.opt-help { font-size: 0.875rem; color: var(--_muted); }
.phone { padding: 1.25rem; border: 2px solid var(--_accent); border-radius: var(--_radius); display: flex;
  flex-direction: column; gap: 1rem; }
.phone-head { display: flex; gap: 0.9rem; align-items: flex-start; }
.phone-head .cred-icon { background: var(--_accent); color: var(--_accent-fg); }
.qr-view { display: flex; gap: 1.25rem; align-items: center; flex-wrap: wrap; }
ol.steps { margin: 0; padding: 0; list-style: none; counter-reset: step; display: flex; flex-direction: column; gap: 0.6rem; flex: 1 1 12rem; }
ol.steps li { counter-increment: step; display: flex; gap: 0.6rem; align-items: baseline; font-size: 0.9375rem; }
ol.steps li::before { content: counter(step); flex: none; display: inline-grid; place-items: center; width: 1.5rem; height: 1.5rem;
  border-radius: 50%; background: var(--_surface); border: 1px solid var(--_border); font-size: 0.8125rem; font-weight: 700; }
.phone-status { display: flex; gap: 0.6rem; align-items: center; color: var(--_muted); font-variant-numeric: tabular-nums; }
.phone-status:empty { display: none; }
.phone-status .spinner { color: var(--_accent); }
.phone-foot { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; }
`;

/**
 * <wetsign-enroll endpoint="/.wetsign/" sign-in-url="/login"></wetsign-enroll>
 *
 * Lists the signed-in person's ways to approve and adds or removes them through the built-in approver's
 * enrolment endpoints. Adding and removing need a fresh sign-in; a new one has a waiting period before it can
 * approve.
 */
export class WetsignEnroll extends BaseElement {
  readonly #list: HTMLUListElement;
  readonly #empty: HTMLParagraphElement;
  readonly #msg: HTMLParagraphElement;
  readonly #name: HTMLInputElement;
  readonly #add: HTMLDivElement;
  readonly #addPasskey: HTMLButtonElement;
  readonly #addKey: HTMLButtonElement;
  readonly #addPhone: HTMLButtonElement;
  readonly #phone: HTMLDivElement;
  readonly #phoneBody: HTMLDivElement;
  readonly #phoneStatus: HTMLParagraphElement;
  #phoneCtrl: AbortController | undefined;
  #busy = false;
  #last: CredentialList | undefined;

  constructor() {
    super();
    const root = this.attachShadow({ mode: 'open' });
    applyStyles(root, css);
    this.#msg = h('p', { class: 'msg', role: 'status', 'aria-live': 'polite', hidden: true });
    this.#list = h('ul', { class: 'creds', 'aria-label': 'Your ways to approve' });
    this.#empty = h('p', { class: 'empty' }, icon('info'), 'No way to approve is set up yet. Add one below.');
    this.#name = h('input', { id: 'wetsign-name', type: 'text', maxlength: '40', autocomplete: 'off', 'aria-describedby': 'wetsign-name-help' });
    this.#addPasskey = this.#addButton('passkey', 'Add a passkey on this computer', 'Uses this computer’s fingerprint, face or screen lock.');
    this.#addKey = this.#addButton('key', 'Add a security key', 'A USB or NFC key that you touch to approve.');
    this.#addPhone = this.#addButton('phone', 'Add a phone', 'Scan a code with your phone, then confirm on it.');
    this.#addKey.hidden = true;
    this.#addPhone.hidden = true;
    this.#phoneBody = h('div', { class: 'phone-body' });
    this.#phoneStatus = h('p', { class: 'phone-status', role: 'status', 'aria-live': 'polite' });
    this.#phone = h('div', { class: 'phone', hidden: true }, this.#phoneBody, this.#phoneStatus);
    this.#addPasskey.addEventListener('click', () => void this.#addWebAuthn('passkey'));
    this.#addKey.addEventListener('click', () => void this.#addWebAuthn('key'));
    this.#addPhone.addEventListener('click', () => void this.#addPhoneFlow());
    this.#add = h(
      'div',
      { class: 'add' },
      h('h3', {}, 'Add a way to approve'),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'wetsign-name' }, 'Name (optional)'),
        this.#name,
        h('span', { class: 'field-help', id: 'wetsign-name-help' }, 'So you can tell them apart, such as “Work laptop” or “Pixel 8”.'),
      ),
      h('div', { class: 'add-options' }, this.#addPasskey, this.#addKey, this.#addPhone),
      this.#phone,
    );
    root.append(h('div', { class: 'wrap' }, this.#msg, this.#list, this.#empty, this.#add));
  }

  #addButton(mode: string, title: string, help: string): HTMLButtonElement {
    const helpId = 'wetsign-add-' + mode + '-help';
    return h(
      'button',
      { type: 'button', class: 'add-option', 'aria-label': title, 'aria-describedby': helpId },
      h('span', { class: 'cred-icon' }, icon(MODE_ICONS[mode] || 'shield')),
      h('span', { class: 'opt-text' }, h('span', { class: 'opt-title' }, title), h('span', { class: 'opt-help', id: helpId }, help)),
    );
  }

  connectedCallback(): void {
    void this.refresh();
  }

  disconnectedCallback(): void {
    this.#phoneCtrl?.abort();
  }

  get #client(): GateClient {
    return new GateClient(this.getAttribute('endpoint') || '/.wetsign/');
  }

  #emit(name: string, detail?: unknown): void {
    this.dispatchEvent(new CustomEvent(name, { detail, bubbles: true, composed: true }));
  }

  #say(text: string, kind: 'info' | 'error' | 'success' | 'progress' = 'info', ...extra: Node[]): void {
    this.#msg.className = 'msg ' + kind;
    if (!text) {
      this.#msg.replaceChildren();
      this.#msg.hidden = true;
      return;
    }
    const lead = kind === 'progress' ? spinner() : icon(kind === 'error' ? 'alert' : kind === 'success' ? 'check' : 'info');
    this.#msg.replaceChildren(lead, h('span', { class: 'msg-text' }, h('span', {}, text), ...extra));
    this.#msg.hidden = false;
  }

  #sayError(e: unknown): void {
    if (e instanceof WetsignError) {
      if (e.code === 'fresh_sign_in_required') {
        const signIn = this.getAttribute('sign-in-url');
        const link = signIn ? [h('a', { href: signIn }, 'Sign in again')] : [];
        return this.#say('For your safety, sign in again before you change your ways to approve. Nothing was changed.', 'error', ...link);
      }
      return this.#say(sentence(e.detail || '') || 'That did not work. Nothing was changed.', 'error');
    }
    this.#say('That did not work. Nothing was changed.', 'error');
  }

  /** Reloads the list from the server. */
  async refresh(): Promise<CredentialList | undefined> {
    try {
      const data = await this.#client.call<CredentialList>('GET', 'x/builtin/credentials');
      this.#render(data);
      return data;
    } catch (e) {
      this.#sayError(e);
      return undefined;
    }
  }

  #render(data: CredentialList): void {
    this.#last = data;
    const now = Date.now() / 1000;
    const items = (data.credentials || []).map((c) => {
      const kind = modeName(c.mode);
      const label = c.label || capital(kind);
      const ready =
        c.usable_from <= now
          ? h('span', { class: 'ready now' }, icon('check'), 'Can approve now')
          : h('span', { class: 'ready later' }, icon('clock'), 'Can approve from ' + when(c.usable_from));
      const name = h('span', { class: 'name' }, label);
      if (c.attested) name.append(h('span', { class: 'badge' }, 'Verified key'));
      const remove = h('button', { type: 'button', class: 'quiet remove', 'aria-label': `Remove ${kind}: ${label}` }, 'Remove');
      remove.disabled = this.#busy;
      remove.addEventListener('click', () => void this.#remove(c, label, remove));
      return h(
        'li',
        { 'data-mode': c.mode, 'data-id': c.id },
        h('span', { class: 'cred-icon' }, icon(MODE_ICONS[c.mode] || 'shield')),
        h('span', { class: 'cred-text' }, name, h('span', { class: 'meta' }, (c.label ? capital(kind) + ' · added ' : 'Added ') + day(c.created_at)), ready),
        remove,
      );
    });
    this.#list.replaceChildren(...items);
    this.#list.hidden = items.length === 0;
    this.#empty.hidden = items.length !== 0;
    const modes = data.modes || [];
    this.#addPasskey.hidden = !modes.includes('passkey');
    this.#addKey.hidden = !modes.includes('key');
    this.#addPhone.hidden = !modes.includes('phone');
    this.#add.hidden = modes.length === 0;
  }

  #buttons(): HTMLButtonElement[] {
    return [this.#addPasskey, this.#addKey, this.#addPhone, ...Array.from(this.#list.querySelectorAll('button'))];
  }

  async #run(fn: () => Promise<void>, from?: HTMLButtonElement): Promise<void> {
    if (this.#busy) return;
    this.#busy = true;
    for (const b of this.#buttons()) b.disabled = true;
    const sp = spinner();
    if (from) from.append(sp);
    this.setAttribute('aria-busy', 'true');
    try {
      await fn();
    } finally {
      this.#busy = false;
      sp.remove();
      this.removeAttribute('aria-busy');
      for (const b of this.#buttons()) b.disabled = false;
    }
  }

  #addWebAuthn(mode: 'passkey' | 'key'): Promise<void> {
    return this.#run(
      async () => {
        const kind = modeName(mode);
        this.#say(mode === 'key' ? 'Insert your security key and touch it when it blinks.' : 'Follow your browser’s prompt to create a passkey.', 'progress');
        let begin: { session: string; options: unknown };
        try {
          begin = await this.#client.call('POST', 'x/builtin/credentials/begin', { mode, label: this.#name.value.trim() });
        } catch (e) {
          return this.#sayError(e);
        }
        const pk = publicKeyOf<JSONCreationOptions>(begin.options);
        if (!pk || !navigator.credentials) return this.#say('This browser cannot create a passkey or use a security key.', 'error');
        let cred: Credential | null;
        try {
          cred = await navigator.credentials.create({ publicKey: creationOptions(pk) });
        } catch (e) {
          const name = e instanceof Error ? e.name : '';
          if (name === 'InvalidStateError') return this.#say(`This ${kind} is already set up.`, 'error');
          return this.#say('Nothing was added.', name !== 'NotAllowedError' ? 'error' : 'info');
        }
        if (!cred) return this.#say('Nothing was added.');
        this.#say('Saving…', 'progress');
        try {
          await this.#client.call('POST', 'x/builtin/credentials/finish', { session: begin.session, credential: attestationJSON(cred as PublicKeyCredential) });
        } catch (e) {
          return this.#sayError(e);
        }
        this.#name.value = '';
        const data = await this.refresh();
        this.#say(`Your ${kind} was added.` + this.#coolDownNote(data), 'success');
        this.#emit('wetsign-enrolled', { mode });
      },
      mode === 'key' ? this.#addKey : this.#addPasskey,
    );
  }

  #coolDownNote(data: CredentialList | undefined): string {
    const s = data?.cool_down_seconds ?? 0;
    if (s <= 0) return '';
    const hours = Math.round(s / 3600);
    return hours >= 1 ? ` It can approve after a waiting period of ${hours} hour${hours === 1 ? '' : 's'}.` : ' It can approve after a short waiting period.';
  }

  #addPhoneFlow(): Promise<void> {
    return this.#run(async () => {
      this.#phoneCtrl?.abort();
      const ctrl = new AbortController();
      this.#phoneCtrl = ctrl;
      this.#say('Getting a code for your phone…', 'progress');
      let begin: { qr_svg?: unknown; expires_at?: number };
      try {
        begin = await this.#client.call('POST', 'x/builtin/phone/enrol/begin', { label: this.#name.value.trim() });
      } catch (e) {
        return this.#sayError(e);
      }
      if (typeof begin.qr_svg !== 'string' || !/^\s*<svg[\s>]/.test(begin.qr_svg)) return this.#say('No code was received for your phone. Try again.', 'error');
      const known = new Set((this.#last?.credentials || []).map((c) => c.id));
      // The QR code is loaded as an image, never inserted as markup.
      const img = h('img', { class: 'qr', alt: 'QR code to add your phone', width: '200', height: '200' });
      img.src = 'data:image/svg+xml;base64,' + utf8ToB64(begin.qr_svg);
      const stop = h('button', { type: 'button' }, 'Stop: do not add a phone');
      stop.addEventListener('click', () => ctrl.abort());
      const expires = typeof begin.expires_at === 'number' ? begin.expires_at : Date.now() / 1000 + 300;
      const left = h('span', { class: 'meta' });
      const tick = () => {
        const s = Math.max(0, Math.round(expires - Date.now() / 1000));
        left.textContent = `Code expires in ${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
      };
      tick();
      this.#phoneBody.replaceChildren(
        h(
          'div',
          { class: 'phone-head' },
          h('span', { class: 'cred-icon' }, icon('phone')),
          h('span', { class: 'opt-text' }, h('h3', {}, 'Scan with your phone’s camera'), h('span', { class: 'opt-help' }, 'The code works once, and only for your account.')),
        ),
        h(
          'div',
          { class: 'qr-view' },
          h('div', { class: 'qr-tile' }, img),
          h(
            'ol',
            { class: 'steps', 'aria-label': 'What happens next' },
            h('li', {}, 'Your phone opens a page from this site.'),
            h('li', {}, 'Tap “Add this phone”.'),
            h('li', {}, 'Confirm with your fingerprint, face or screen lock.'),
          ),
        ),
      );
      this.#phoneStatus.replaceChildren(spinner(), 'Waiting for your phone…');
      this.#phone.append(h('div', { class: 'phone-foot' }, left, stop));
      this.#phone.hidden = false;
      this.#say('');
      const timer = setInterval(tick, 1000);
      try {
        while (!ctrl.signal.aborted) {
          if (!(await sleep(1500, ctrl.signal))) break;
          if (Date.now() / 1000 >= expires) {
            this.#say('The code expired before your phone was added. Choose “Add a phone” for a new code.', 'error');
            break;
          }
          const data = await this.refresh();
          const added = data?.credentials.find((c) => c.mode === 'phone' && !known.has(c.id));
          if (added) {
            this.#say('Your phone was added.' + this.#coolDownNote(data), 'success');
            this.#emit('wetsign-enrolled', { mode: 'phone' });
            break;
          }
        }
        if (ctrl.signal.aborted && this.isConnected) this.#say('No phone was added.');
      } finally {
        clearInterval(timer);
        this.#phone.hidden = true;
        this.#phoneBody.replaceChildren();
        this.#phoneStatus.replaceChildren();
        this.#phone.querySelector('.phone-foot')?.remove();
        if (this.#phoneCtrl === ctrl) this.#phoneCtrl = undefined;
      }
    }, this.#addPhone);
  }

  #remove(c: CredentialView, label: string, from: HTMLButtonElement): Promise<void> {
    return this.#run(async () => {
      this.#say(`Removing ${modeName(c.mode)}: ${label}…`, 'progress');
      try {
        await this.#client.call('DELETE', 'x/builtin/credentials/' + encodeURIComponent(c.id));
      } catch (e) {
        return this.#sayError(e);
      }
      await this.refresh();
      this.#say(`Removed ${modeName(c.mode)}: ${label}. It can no longer approve.`, 'success');
      this.#emit('wetsign-removed', { mode: c.mode });
    }, from);
  }
}
