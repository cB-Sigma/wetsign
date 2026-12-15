import { GateClient } from './api.js';
import { utf8ToB64 } from './b64.js';
import { h, sleep } from './dom.js';
import { WetsignError } from './errors.js';
import { applyStyles, baseCSS } from './style.js';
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

function modeName(mode: string): string {
  return MODE_NAMES[mode] || mode;
}

function capital(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function when(ts: number): string {
  try {
    return new Date(ts * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  } catch {
    return new Date(ts * 1000).toISOString();
  }
}

const css =
  baseCSS +
  `
:host { display: block; }
ul.creds { list-style: none; padding: 0; margin: 0 0 1rem; display: grid; gap: 0.5rem; }
ul.creds li { display: flex; flex-wrap: wrap; gap: 0.25rem 1rem; align-items: center; justify-content: space-between;
  padding: 0.6rem 0.8rem; border: 1px solid var(--_border); border-radius: var(--_radius); }
.name { font-weight: 600; }
.meta { display: block; font-size: 0.9em; color: var(--_muted); }
.add { display: flex; flex-wrap: wrap; gap: 0.5rem; margin: 0.75rem 0; }
label { display: block; margin: 0.75rem 0 0.25rem; }
input { font: inherit; padding: 0.4em 0.6em; border-radius: var(--_radius); border: 1px solid var(--_border);
  background: var(--_bg); color: var(--_fg); width: min(20rem, 100%); box-sizing: border-box; }
.phone { margin: 1rem 0; padding: 1rem; border: 1px dashed var(--_border); border-radius: var(--_radius); }
.phone > * + * { margin-top: 0.75rem; }
.msg:empty { display: none; }
`;

/**
 * <wetsign-enroll endpoint="/.wetsign/" sign-in-url="/login"></wetsign-enroll>
 *
 * Lists the signed-in person's approval credentials and adds or removes them through the built-in approver's
 * enrolment endpoints. Adding and removing need a fresh sign-in; a new credential has a waiting period before it
 * can approve.
 */
export class WetsignEnroll extends HTMLElement {
  readonly #list: HTMLUListElement;
  readonly #empty: HTMLParagraphElement;
  readonly #msg: HTMLParagraphElement;
  readonly #name: HTMLInputElement;
  readonly #addPasskey: HTMLButtonElement;
  readonly #addKey: HTMLButtonElement;
  readonly #addPhone: HTMLButtonElement;
  readonly #phone: HTMLDivElement;
  #phoneCtrl: AbortController | undefined;
  #busy = false;
  #last: CredentialList | undefined;

  constructor() {
    super();
    const root = this.attachShadow({ mode: 'open' });
    applyStyles(root, css);
    this.#msg = h('p', { class: 'msg', role: 'status', 'aria-live': 'polite' });
    this.#list = h('ul', { class: 'creds', 'aria-label': 'Your ways to approve' });
    this.#empty = h('p', { class: 'muted' }, 'No way to approve is set up yet.');
    this.#name = h('input', { id: 'wetsign-name', type: 'text', maxlength: '40', autocomplete: 'off' });
    this.#addPasskey = h('button', { type: 'button', class: 'primary' }, 'Add a passkey on this device');
    this.#addKey = h('button', { type: 'button', hidden: true }, 'Add a security key');
    this.#addPhone = h('button', { type: 'button', hidden: true }, 'Add a phone');
    this.#phone = h('div', { class: 'phone', hidden: true });
    this.#addPasskey.addEventListener('click', () => void this.#addWebAuthn('passkey'));
    this.#addKey.addEventListener('click', () => void this.#addWebAuthn('key'));
    this.#addPhone.addEventListener('click', () => void this.#addPhoneFlow());
    root.append(
      this.#msg,
      this.#list,
      this.#empty,
      h('label', { for: 'wetsign-name' }, 'Name for a new one (optional)'),
      this.#name,
      h('div', { class: 'add' }, this.#addPasskey, this.#addKey, this.#addPhone),
      this.#phone,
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

  #say(text: string, error = false): void {
    this.#msg.replaceChildren(text);
    this.#msg.classList.toggle('error', error);
  }

  #sayError(e: unknown): void {
    if (e instanceof WetsignError) {
      this.#say(e.detail || 'That did not work.', true);
      const signIn = this.getAttribute('sign-in-url');
      if (e.code === 'fresh_sign_in_required' && signIn) {
        this.#msg.append(' ', h('a', { href: signIn }, 'Sign in again'));
      }
      return;
    }
    this.#say('That did not work. Nothing was changed.', true);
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
      const ready = c.usable_from <= now ? 'Can approve now' : 'Can approve from ' + when(c.usable_from);
      const meta = capital(kind) + (c.attested ? ' (attested)' : '') + ' · added ' + when(c.created_at) + ' · ' + ready;
      const remove = h('button', { type: 'button' }, `Remove ${kind}: ${label}`);
      remove.addEventListener('click', () => void this.#remove(c, label));
      return h('li', { 'data-mode': c.mode, 'data-id': c.id }, h('span', {}, h('span', { class: 'name' }, label), h('span', { class: 'meta' }, meta)), remove);
    });
    this.#list.replaceChildren(...items);
    this.#list.hidden = items.length === 0;
    this.#empty.hidden = items.length !== 0;
    const modes = data.modes || [];
    this.#addPasskey.hidden = !modes.includes('passkey');
    this.#addKey.hidden = !modes.includes('key');
    this.#addPhone.hidden = !modes.includes('phone');
  }

  async #run(fn: () => Promise<void>): Promise<void> {
    if (this.#busy) return;
    this.#busy = true;
    for (const b of [this.#addPasskey, this.#addKey, this.#addPhone]) b.disabled = true;
    try {
      await fn();
    } finally {
      this.#busy = false;
      for (const b of [this.#addPasskey, this.#addKey, this.#addPhone]) b.disabled = false;
    }
  }

  #addWebAuthn(mode: 'passkey' | 'key'): Promise<void> {
    return this.#run(async () => {
      const kind = modeName(mode);
      this.#say(mode === 'key' ? 'Insert your security key and touch it when it blinks.' : 'Follow your browser’s prompt to create a passkey.');
      let begin: { session: string; options: unknown };
      try {
        begin = await this.#client.call('POST', 'x/builtin/credentials/begin', { mode, label: this.#name.value.trim() });
      } catch (e) {
        return this.#sayError(e);
      }
      const pk = publicKeyOf<JSONCreationOptions>(begin.options);
      if (!pk || !navigator.credentials) return this.#say('This browser cannot create a passkey or use a security key.', true);
      let cred: Credential | null;
      try {
        cred = await navigator.credentials.create({ publicKey: creationOptions(pk) });
      } catch (e) {
        const name = e instanceof Error ? e.name : '';
        if (name === 'InvalidStateError') return this.#say(`This ${kind} is already set up.`, true);
        return this.#say(`Nothing was added.`, name !== 'NotAllowedError');
      }
      if (!cred) return this.#say('Nothing was added.');
      try {
        await this.#client.call('POST', 'x/builtin/credentials/finish', { session: begin.session, credential: attestationJSON(cred as PublicKeyCredential) });
      } catch (e) {
        return this.#sayError(e);
      }
      this.#name.value = '';
      const data = await this.refresh();
      this.#say(`Your ${kind} was added.` + this.#coolDownNote(data));
      this.#emit('wetsign-enrolled', { mode });
    });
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
      let begin: { qr_svg?: unknown; expires_at?: number };
      try {
        begin = await this.#client.call('POST', 'x/builtin/phone/enrol/begin', { label: this.#name.value.trim() });
      } catch (e) {
        return this.#sayError(e);
      }
      if (typeof begin.qr_svg !== 'string' || !/^\s*<svg[\s>]/.test(begin.qr_svg)) return this.#say('No code was received for your phone.', true);
      const known = new Set((this.#last?.credentials || []).map((c) => c.id));
      const img = h('img', { class: 'qr', alt: 'QR code to add your phone', width: '220', height: '220' });
      img.src = 'data:image/svg+xml;base64,' + utf8ToB64(begin.qr_svg);
      const stop = h('button', { type: 'button' }, 'Stop waiting for the phone');
      stop.addEventListener('click', () => ctrl.abort());
      this.#phone.replaceChildren(
        h('p', {}, 'Scan this code with your phone’s camera and follow the steps on the phone.'),
        img,
        h('p', { class: 'muted' }, 'Waiting for your phone…'),
        stop,
      );
      this.#phone.hidden = false;
      this.#say('');
      const expires = typeof begin.expires_at === 'number' ? begin.expires_at : Date.now() / 1000 + 300;
      try {
        while (!ctrl.signal.aborted) {
          if (!(await sleep(1500, ctrl.signal))) break;
          if (Date.now() / 1000 >= expires) {
            this.#say('The code expired. Choose “Add a phone” again for a new one.', true);
            break;
          }
          const data = await this.refresh();
          const added = data?.credentials.find((c) => c.mode === 'phone' && !known.has(c.id));
          if (added) {
            this.#say('Your phone was added.' + this.#coolDownNote(data));
            this.#emit('wetsign-enrolled', { mode: 'phone' });
            break;
          }
        }
      } finally {
        this.#phone.hidden = true;
        this.#phone.replaceChildren();
        if (this.#phoneCtrl === ctrl) this.#phoneCtrl = undefined;
      }
    });
  }

  #remove(c: CredentialView, label: string): Promise<void> {
    return this.#run(async () => {
      try {
        await this.#client.call('DELETE', 'x/builtin/credentials/' + encodeURIComponent(c.id));
      } catch (e) {
        return this.#sayError(e);
      }
      await this.refresh();
      this.#say(`Removed ${modeName(c.mode)}: ${label}.`);
      this.#emit('wetsign-removed', { mode: c.mode });
    });
  }
}
