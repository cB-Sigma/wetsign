import { GateClient } from './api.js';
import { utf8ToB64 } from './b64.js';
import { h, sleep } from './dom.js';
import { WetsignError } from './errors.js';
import { applyStyles, baseCSS } from './style.js';
import type { ApprovalView, ApproverView } from './types.js';
import { assertionJSON, publicKeyOf, requestOptions, type JSONRequestOptions } from './webauthn.js';

/** The required tier, in words a person understands. */
export const TIER_WORDS: Record<number, string> = {
  1: 'Confirm on this device',
  2: 'Touch your security key',
  3: 'Approve on your phone',
};

export const ADVISORY = 'This step must be completed by a person.';

const POLL_MS = 1500;

/** A QR code the server sent: SVG markup, shown only as an image. */
const SVG_START = /^\s*<svg[\s>]/;

const CODE_REJECTED = 'That code was not accepted. Check the message and try again.';

/** What an approver that asks for a typed code sends from start. */
interface CodeClient {
  message?: unknown;
  input?: unknown;
  digits?: unknown;
  ref?: unknown;
}

function wantsCode(client: unknown): boolean {
  return !!client && typeof client === 'object' && (client as CodeClient).input === 'code';
}

/** The visible and accessible name of the button that approves with one approver. */
export function approveName(a: Pick<ApproverView, 'kind' | 'label'>, message: string): string {
  let prefix: string;
  switch (a.kind) {
    case 'webauthn':
      prefix = 'Approve with passkey';
      break;
    case 'webauthn-key':
      prefix = 'Approve with security key';
      break;
    case 'phone':
      prefix = 'Approve on your phone';
      break;
    default:
      prefix = 'Approve with ' + (a.label || a.kind);
  }
  return prefix + ': ' + message;
}

function notReadyHint(kind: string): string {
  switch (kind) {
    case 'webauthn':
      return 'Not ready: no passkey is set up for your account, or a new one is still in its waiting period.';
    case 'webauthn-key':
      return 'Not ready: no security key is set up for your account, or a new one is still in its waiting period.';
    case 'phone':
      return 'Not ready: no phone is set up for your account, or a new one is still in its waiting period.';
    default:
      return 'Not available for your account.';
  }
}

/** A refusal from the gate, in plain words. The server's own text is the fallback. */
export function refusalText(e: unknown): string {
  if (!(e instanceof WetsignError)) return 'Something went wrong. Nothing was done.';
  switch (e.code) {
    case 'not_enrolled':
      return 'This way of approving is not set up for your account yet.';
    case 'cooling_down':
      return 'Your new credential cannot approve yet: it is still in its waiting period.';
    case 'tier_too_low':
      return 'This way of approving is not strong enough for this action.';
    case 'attempt_rejected':
      return 'That approval was not accepted. Nothing was done; you can try again.';
    case 'denied':
      return 'The approval was refused. Nothing was done.';
    case 'not_pending':
      return 'This approval is no longer pending. Nothing was done.';
    case 'rate_limited':
      return 'Too many approval requests. Wait a minute, then try again.';
    default:
      return e.detail || 'The request was refused. Nothing was done.';
  }
}

const css =
  baseCSS +
  `
dialog {
  box-sizing: border-box;
  width: min(34rem, calc(100vw - 2rem));
  max-height: calc(100vh - 2rem);
  overflow: auto;
  padding: 1.25rem 1.5rem;
  border: 1px solid var(--_border);
  border-radius: calc(var(--_radius) * 1.5);
  background: var(--_bg);
  color: var(--_fg);
  box-shadow: 0 12px 40px rgb(0 0 0 / 0.3);
}
dialog::backdrop { background: rgb(0 0 0 / 0.45); }
.site { margin: 0; font-size: 0.9em; color: var(--_muted); }
h2 { margin: 0.25rem 0 0.75rem; font-size: 1.35em; line-height: 1.25; }
h2:focus { outline: none; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; margin: 0 0 0.75rem; }
dt { color: var(--_muted); }
dd { margin: 0; font-weight: 600; overflow-wrap: anywhere; }
.tier { margin: 0 0 0.25rem; }
.advisory { margin: 0 0 1rem; font-weight: 600; }
ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 0.5rem; }
li button { width: 100%; }
.hint { display: block; font-size: 0.85em; color: var(--_muted); margin-top: 0.2rem; }
.status:empty { display: none; }
.status { margin: 0.75rem 0 0; }
.footer { display: flex; justify-content: space-between; align-items: center; gap: 1rem; margin-top: 1rem; flex-wrap: wrap; }
.countdown { font-size: 0.9em; color: var(--_muted); font-variant-numeric: tabular-nums; }
.screen > * + * { margin-top: 0.75rem; }
.screen p { margin-bottom: 0; }
.code-form { display: grid; gap: 0.5rem; }
.code-form label { font-weight: 600; }
.code-form input {
  font: inherit;
  font-size: 1.4em;
  letter-spacing: 0.2em;
  font-variant-numeric: tabular-nums;
  width: 12ch;
  padding: 0.35em 0.5em;
  border: 1px solid var(--_border);
  border-radius: var(--_radius);
  background: var(--_bg);
  color: var(--_fg);
}
.code-actions { display: flex; gap: 0.5rem; flex-wrap: wrap; }
.code-error:empty { display: none; }
.code-error { margin: 0; }
`;

type Final = { message: string; error: WetsignError };

/**
 * The approval dialog. It shows only what the server sent about the action, always as text, and runs the approver
 * the person picks. `run` resolves with the retry token, or rejects with a WetsignError.
 */
export class WetsignDialog extends HTMLElement {
  readonly #dialog: HTMLDialogElement;
  readonly #site: HTMLParagraphElement;
  readonly #message: HTMLHeadingElement;
  readonly #fields: HTMLDListElement;
  readonly #tier: HTMLParagraphElement;
  readonly #screen: HTMLDivElement;
  readonly #status: HTMLParagraphElement;
  readonly #countdown: HTMLSpanElement;
  readonly #cancel: HTMLButtonElement;

  #approval: ApprovalView | undefined;
  #client: GateClient | undefined;
  #enrollUrl = '';
  #resolve: ((token: string) => void) | undefined;
  #reject: ((e: WetsignError) => void) | undefined;
  #settled = true;
  #final: Final | undefined;
  #timer: ReturnType<typeof setInterval> | undefined;
  #attempt: AbortController | undefined;

  constructor() {
    super();
    const root = this.attachShadow({ mode: 'open' });
    applyStyles(root, css);
    this.#site = h('p', { class: 'site', id: 'wetsign-site' });
    this.#message = h('h2', { id: 'wetsign-message', tabindex: '-1', autofocus: true });
    this.#fields = h('dl', { id: 'wetsign-fields' });
    this.#tier = h('p', { class: 'tier', id: 'wetsign-tier' });
    const advisory = h('p', { class: 'advisory', id: 'wetsign-advisory' }, ADVISORY);
    this.#screen = h('div', { class: 'screen', id: 'wetsign-screen' });
    this.#status = h('p', { class: 'status', id: 'wetsign-status', role: 'status', 'aria-live': 'polite' });
    this.#countdown = h('span', { class: 'countdown', id: 'wetsign-countdown' });
    this.#cancel = h('button', { type: 'button', id: 'wetsign-cancel' }, 'Cancel: do nothing');
    this.#cancel.addEventListener('click', () => void this.#onCancel());
    this.#dialog = h(
      'dialog',
      { 'aria-labelledby': 'wetsign-message', 'aria-describedby': 'wetsign-advisory' },
      this.#site,
      this.#message,
      this.#fields,
      this.#tier,
      advisory,
      this.#screen,
      this.#status,
      h('div', { class: 'footer' }, this.#countdown, this.#cancel),
    );
    // Escape closes a modal dialog; whatever closed it, an unsettled approval is cancelled.
    this.#dialog.addEventListener('close', () => void this.#onCancel());
    root.append(this.#dialog);
  }

  /** Shows the approval and runs it. Resolves with the retry token. */
  run(approval: ApprovalView, opts: { client: GateClient; enrollUrl?: string }): Promise<string> {
    if (!this.#settled) return Promise.reject(new WetsignError('busy', 'An approval is already in progress.'));
    this.#approval = approval;
    this.#client = opts.client;
    this.#enrollUrl = opts.enrollUrl || '';
    this.#settled = false;
    this.#final = undefined;
    const promise = new Promise<string>((resolve, reject) => {
      this.#resolve = resolve;
      this.#reject = reject;
    });
    this.#renderSummary(approval);
    this.#showChoice();
    if (typeof this.#dialog.showModal === 'function' && this.isConnected) {
      if (!this.#dialog.open) this.#dialog.showModal();
    } else {
      this.#dialog.setAttribute('open', '');
    }
    this.#message.focus();
    this.#tick();
    this.#timer = setInterval(() => this.#tick(), 1000);
    return promise;
  }

  /** The approval this dialog is showing. */
  get approval(): ApprovalView | undefined {
    return this.#approval;
  }

  #renderSummary(a: ApprovalView): void {
    const s = a.summary;
    this.#site.textContent = s.site || location.host;
    this.#message.textContent = s.message;
    this.#fields.replaceChildren();
    for (const f of s.fields || []) {
      this.#fields.append(h('dt', {}, String(f.label)), h('dd', {}, String(f.value)));
    }
    this.#fields.hidden = !(s.fields && s.fields.length);
    const words = TIER_WORDS[a.required?.tier] || 'Approve';
    this.#tier.textContent = 'Required: ' + words + (a.required?.verified_separation ? ' (a registered, attested key)' : '');
  }

  #tick(): void {
    const a = this.#approval;
    if (!a || this.#settled || this.#final) return;
    const left = Math.max(0, Math.round(a.expires_at - Date.now() / 1000));
    const m = Math.floor(left / 60);
    const s = String(left % 60).padStart(2, '0');
    this.#countdown.textContent = `Expires in ${m}:${s}`;
    if (left <= 0) this.#showFinal({ message: 'This approval expired. Nothing was done.', error: new WetsignError('expired', 'The approval expired.') });
  }

  #stopAttempt(): void {
    this.#attempt?.abort();
    this.#attempt = undefined;
  }

  #cleanup(): void {
    this.#stopAttempt();
    if (this.#timer !== undefined) clearInterval(this.#timer);
    this.#timer = undefined;
  }

  #close(): void {
    this.#settled = true;
    this.#cleanup();
    if (this.#dialog.open) this.#dialog.close();
  }

  #finish(token: string): void {
    if (this.#settled) return;
    this.#close();
    this.#resolve?.(token);
  }

  #fail(e: WetsignError): void {
    if (this.#settled) return;
    this.#close();
    this.#reject?.(e);
  }

  async #onCancel(): Promise<void> {
    if (this.#settled) return;
    if (this.#final) return this.#fail(this.#final.error);
    const a = this.#approval;
    this.#settled = true;
    this.#cleanup();
    if (this.#dialog.open) this.#dialog.close();
    try {
      if (a && this.#client) await this.#client.cancel(a.id);
    } catch {
      // The approval may already be gone; nothing was done either way.
    }
    this.#reject?.(new WetsignError('cancelled', 'The approval was cancelled. Nothing was done.'));
  }

  #setStatus(text: string, error = false): void {
    this.#status.textContent = text;
    this.#status.classList.toggle('error', error);
  }

  #showFinal(f: Final): void {
    if (this.#settled) return;
    this.#stopAttempt();
    if (this.#timer !== undefined) clearInterval(this.#timer);
    this.#timer = undefined;
    this.#final = f;
    this.#screen.replaceChildren();
    this.#countdown.textContent = '';
    this.#setStatus(f.message, true);
    this.#status.setAttribute('role', 'alert');
    this.#cancel.textContent = 'Close';
    this.#cancel.focus();
  }

  #showChoice(note = '', error = false): void {
    const a = this.#approval;
    if (!a || this.#settled || this.#final) return;
    this.#stopAttempt();
    this.#status.setAttribute('role', 'status');
    this.#cancel.textContent = 'Cancel: do nothing';
    const list = h('ul', { 'aria-label': 'Ways to approve' });
    const usable = a.approvers.filter((x) => x.usable);
    const unusable = a.approvers.filter((x) => !x.usable);
    for (const ap of usable) {
      const b = h('button', { type: 'button', class: 'primary', 'data-approver': ap.id }, approveName(ap, a.summary.message));
      b.addEventListener('click', () => void this.#begin(ap));
      list.append(h('li', {}, b));
    }
    for (const ap of unusable) {
      const hintId = 'wetsign-hint-' + ap.id.replace(/[^A-Za-z0-9_-]/g, '_');
      const b = h('button', { type: 'button', disabled: true, 'aria-describedby': hintId, 'data-approver': ap.id }, approveName(ap, a.summary.message));
      const hint = h('span', { class: 'hint', id: hintId }, notReadyHint(ap.kind));
      if (this.#enrollUrl) {
        hint.append(' ', h('a', { href: this.#enrollUrl, target: '_blank', rel: 'noopener' }, 'Set up a way to approve'));
      }
      list.append(h('li', {}, b, hint));
    }
    const children: Node[] = [];
    if (a.approvers.length === 0) children.push(h('p', {}, 'No way of approving this action is available.'));
    else if (usable.length === 0) children.push(h('p', {}, 'None of the ways to approve this action is ready for your account.'));
    children.push(list);
    this.#screen.replaceChildren(...children);
    this.#setStatus(note, error);
  }

  #showWaiting(...children: Node[]): void {
    const back = h('button', { type: 'button' }, 'Choose another way');
    back.addEventListener('click', () => this.#showChoice());
    this.#screen.replaceChildren(...children, back);
  }

  async #begin(ap: ApproverView): Promise<void> {
    const a = this.#approval;
    const client = this.#client;
    if (!a || !client || this.#settled) return;
    this.#stopAttempt();
    const ctrl = new AbortController();
    this.#attempt = ctrl;
    this.#showWaiting(h('p', {}, 'Starting…'));
    this.#setStatus('');
    let started: { client: unknown };
    try {
      started = await client.start(a.id, ap.id);
    } catch (e) {
      if (!ctrl.signal.aborted) this.#onRefusal(e);
      return;
    }
    if (ctrl.signal.aborted) return;
    // Any approver that asks for a typed code gets the code view, whatever its kind.
    if (wantsCode(started.client)) return this.#code(a, ap, started.client, ctrl);
    switch (ap.kind) {
      case 'webauthn':
      case 'webauthn-key':
        return this.#webauthn(a, ap, started.client, ctrl);
      case 'phone':
        return this.#phone(a, started.client, ctrl);
      case 'oidc':
        return this.#popup(a, started.client, ctrl);
      default:
        return this.#outOfBand(a, ap, started.client, ctrl);
    }
  }

  #onRefusal(e: unknown): void {
    const code = e instanceof WetsignError ? e.code : 'protocol';
    if (code === 'denied' || code === 'not_pending') {
      const err = e instanceof WetsignError ? e : new WetsignError(code, refusalText(e));
      return this.#showFinal({ message: refusalText(e), error: err });
    }
    this.#showChoice(refusalText(e), true);
  }

  async #webauthn(a: ApprovalView, ap: ApproverView, client: unknown, ctrl: AbortController): Promise<void> {
    const pk = publicKeyOf<JSONRequestOptions>(client);
    if (!pk) return this.#showChoice('The approval service sent no request for your passkey or key.', true);
    if (typeof navigator === 'undefined' || !navigator.credentials) {
      return this.#showChoice('This browser cannot use passkeys or security keys.', true);
    }
    const what = ap.kind === 'webauthn-key' ? 'Touch your security key when it blinks.' : 'Confirm with your passkey in the browser’s prompt.';
    this.#showWaiting(h('p', {}, what));
    let cred: Credential | null;
    try {
      cred = await navigator.credentials.get({ publicKey: requestOptions(pk), signal: ctrl.signal });
    } catch (e) {
      if (ctrl.signal.aborted) return;
      const name = e instanceof Error ? e.name : '';
      // The person dismissed the browser's prompt, or it timed out: nothing was signed, so offer the choice again.
      if (name === 'NotAllowedError' || name === 'AbortError') return this.#showChoice('Nothing was approved. Choose a way to approve, or cancel.');
      return this.#showChoice('The browser could not use this passkey or key. Nothing was approved.', true);
    }
    if (ctrl.signal.aborted) return;
    if (!cred) return this.#showChoice('Nothing was approved.');
    let res;
    try {
      res = await this.#client!.complete(a.id, ap.id, assertionJSON(cred as PublicKeyCredential));
    } catch (e) {
      if (!ctrl.signal.aborted) this.#onRefusal(e);
      return;
    }
    if (ctrl.signal.aborted) return;
    if (res.state === 'approved' && typeof res.retry_token === 'string' && res.retry_token) return this.#finish(res.retry_token);
    if (res.state === 'denied') return this.#showFinal({ message: refusalText(new WetsignError('denied', '')), error: new WetsignError('denied', 'The approval was refused.') });
    this.#showChoice('That approval was not accepted. Nothing was done; you can try again.', true);
  }

  async #phone(a: ApprovalView, client: unknown, ctrl: AbortController): Promise<void> {
    const c = (client || {}) as { qr_svg?: unknown };
    if (typeof c.qr_svg !== 'string' || !SVG_START.test(c.qr_svg)) {
      return this.#showChoice('The approval service sent no code for your phone.', true);
    }
    // The QR code is loaded as an image, never inserted as markup: nothing in it can run or reach this page.
    const img = h('img', { class: 'qr', alt: 'QR code to approve on your phone', width: '220', height: '220' });
    img.src = 'data:image/svg+xml;base64,' + utf8ToB64(c.qr_svg);
    this.#showWaiting(
      h('p', {}, 'Scan this code with your phone’s camera. Your phone shows the action: check it, then approve or refuse it there.'),
      img,
      h('p', { class: 'muted' }, 'Waiting for your phone…'),
    );
    await this.#poll(a, ctrl, 'Refused on your phone. Nothing was done.');
  }

  async #popup(a: ApprovalView, client: unknown, ctrl: AbortController): Promise<void> {
    const url = (client as { url?: unknown } | null)?.url;
    let target: URL | null;
    try {
      target = typeof url === 'string' ? new URL(url, location.href) : null;
    } catch {
      target = null;
    }
    if (!target || (target.protocol !== 'https:' && target.protocol !== 'http:')) {
      return this.#showChoice('The approval service sent no sign-in address.', true);
    }
    // Not noopener: the page needs the handle to notice the window closing. Nothing is passed through it.
    const win = window.open(target.href, 'wetsign-approval', 'popup=yes,width=520,height=680');
    if (!win) return this.#showChoice('The sign-in window was blocked. Allow pop-ups for this site, then try again.', true);
    ctrl.signal.addEventListener('abort', () => {
      try {
        if (!win.closed) win.close();
      } catch {
        // ignore
      }
    });
    this.#showWaiting(h('p', {}, 'Continue in the sign-in window that opened. This dialog continues by itself when you are done.'));
    let closedTicks = 0;
    await this.#poll(a, ctrl, 'The approval was refused. Nothing was done.', () => {
      if (!win.closed) return true;
      // One more look at the state after the window closed, in case it closed right after approving.
      if (++closedTicks < 2) return true;
      this.#showChoice('The sign-in window was closed before the approval finished.');
      return false;
    });
  }

  /** The code view: the person types the code a message brought them; the gate checks it. */
  #code(a: ApprovalView, ap: ApproverView, client: unknown, ctrl: AbortController, note = ''): void {
    if (ctrl.signal.aborted || this.#settled || this.#final) return;
    const c = (client || {}) as CodeClient;
    const digits = typeof c.digits === 'number' && Number.isInteger(c.digits) && c.digits >= 4 && c.digits <= 12 ? c.digits : 0;
    const parts: Node[] = [h('p', {}, typeof c.message === 'string' && c.message ? c.message : 'Enter the code sent to you.')];
    if (typeof c.ref === 'string' && c.ref) parts.push(h('p', {}, 'Reference in the message: ', h('strong', {}, c.ref)));
    const input = h('input', {
      id: 'wetsign-code',
      name: 'code',
      type: 'text',
      inputmode: 'numeric',
      autocomplete: 'one-time-code',
      pattern: '[0-9]*',
      maxlength: digits ? String(digits) : undefined,
      required: true,
      spellcheck: 'false',
      'aria-describedby': 'wetsign-code-error',
    });
    const error = h('p', { class: 'code-error error', id: 'wetsign-code-error', role: 'alert' });
    const submit = h('button', { type: 'submit', class: 'primary' }, 'Confirm with code: ' + a.summary.message);
    const resend = h('button', { type: 'button' }, 'Send a new code');
    const form = h(
      'form',
      { class: 'code-form', novalidate: true },
      h('label', { for: 'wetsign-code' }, 'Code from your phone'),
      input,
      error,
      h('div', { class: 'code-actions' }, submit, resend),
    );
    const busy = (on: boolean) => {
      submit.disabled = on;
      resend.disabled = on;
      input.readOnly = on;
    };
    const showError = (text: string) => {
      error.textContent = text;
      input.setAttribute('aria-invalid', text ? 'true' : 'false');
    };
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      void (async () => {
        const code = input.value.replace(/\s+/g, '');
        // A convenience only: the gate decides whether the code is right.
        if (!/^[0-9]+$/.test(code) || (digits && code.length !== digits)) {
          showError(digits ? `Enter the ${digits}-digit code from the message.` : 'Enter the code from the message, digits only.');
          input.focus();
          return;
        }
        showError('');
        busy(true);
        let res;
        try {
          res = await this.#client!.complete(a.id, ap.id, { code });
        } catch (e) {
          if (ctrl.signal.aborted || this.#settled) return;
          busy(false);
          const ecode = e instanceof WetsignError ? e.code : '';
          if (ecode === 'denied' || ecode === 'not_pending') return this.#onRefusal(e);
          showError(ecode === 'attempt_rejected' ? CODE_REJECTED : refusalText(e));
          input.select();
          input.focus();
          return;
        }
        if (ctrl.signal.aborted || this.#settled) return;
        if (res.state === 'approved' && typeof res.retry_token === 'string' && res.retry_token) return this.#finish(res.retry_token);
        if (res.state === 'denied') return this.#showFinal({ message: refusalText(new WetsignError('denied', '')), error: new WetsignError('denied', 'The approval was refused.') });
        busy(false);
        showError(CODE_REJECTED);
        input.select();
        input.focus();
      })();
    });
    resend.addEventListener('click', () => {
      void (async () => {
        showError('');
        busy(true);
        let started;
        try {
          started = await this.#client!.start(a.id, ap.id);
        } catch (e) {
          if (ctrl.signal.aborted || this.#settled) return;
          busy(false);
          const ecode = e instanceof WetsignError ? e.code : '';
          if (ecode === 'denied' || ecode === 'not_pending') return this.#onRefusal(e);
          showError(ecode === 'rate_limited' && e instanceof WetsignError && e.detail ? e.detail : refusalText(e));
          return;
        }
        if (ctrl.signal.aborted || this.#settled) return;
        this.#code(a, ap, started.client, ctrl, 'A new code was sent. The earlier code no longer works.');
      })();
    });
    this.#showWaiting(...parts, form);
    this.#setStatus(note);
    input.focus();
  }

  async #outOfBand(a: ApprovalView, ap: ApproverView, client: unknown, ctrl: AbortController): Promise<void> {
    const c = (client || {}) as { message?: unknown; code?: unknown; qr_svg?: unknown; reference?: unknown };
    const parts: Node[] = [h('p', {}, typeof c.message === 'string' && c.message ? c.message : `Approve with ${ap.label || ap.kind} to continue.`)];
    if (typeof c.code === 'string' && c.code) parts.push(h('p', {}, 'Code: ', h('strong', {}, c.code)));
    if (typeof c.qr_svg === 'string' && SVG_START.test(c.qr_svg)) {
      // As in the phone view: loaded as an image, never inserted as markup.
      const img = h('img', { class: 'qr', alt: 'QR code to approve this action', width: '220', height: '220' });
      img.src = 'data:image/svg+xml;base64,' + utf8ToB64(c.qr_svg);
      parts.push(img);
    }
    if (typeof c.reference === 'string' && c.reference) parts.push(h('p', {}, 'Reference: ', h('strong', {}, c.reference)));
    parts.push(h('p', { class: 'muted' }, 'Waiting for your approval…'));
    this.#showWaiting(...parts);
    await this.#poll(a, ctrl, 'The approval was refused. Nothing was done.');
  }

  /** Polls the approval until it leaves the pending state, the attempt is abandoned, or onTick says stop. */
  async #poll(a: ApprovalView, ctrl: AbortController, deniedText: string, onTick?: () => boolean): Promise<void> {
    let failures = 0;
    while (!ctrl.signal.aborted && !this.#settled) {
      if (!(await sleep(POLL_MS, ctrl.signal))) return;
      let v: ApprovalView;
      try {
        v = await this.#client!.status(a.id, ctrl.signal);
        failures = 0;
      } catch (e) {
        if (ctrl.signal.aborted) return;
        if (e instanceof WetsignError && e.code === 'not_pending') {
          return this.#showFinal({ message: 'This approval is no longer pending. Nothing was done.', error: e });
        }
        if (++failures >= 5) return this.#showChoice('The approval service is not answering. Nothing was done.', true);
        continue;
      }
      if (ctrl.signal.aborted) return;
      switch (v.state) {
        case 'approved':
          if (typeof v.retry_token === 'string' && v.retry_token) return this.#finish(v.retry_token);
          return this.#showFinal({
            message: 'The approval was given, but not to this page. Nothing was done; start again.',
            error: new WetsignError('protocol', 'No retry token was issued to this page.'),
          });
        case 'denied':
          return this.#showFinal({ message: deniedText, error: new WetsignError('denied', deniedText) });
        case 'cancelled':
          return this.#showFinal({ message: 'This approval was cancelled. Nothing was done.', error: new WetsignError('cancelled', 'The approval was cancelled.') });
        case 'expired':
          return this.#showFinal({ message: 'This approval expired. Nothing was done.', error: new WetsignError('expired', 'The approval expired.') });
        case 'pending':
          break;
        default:
          return this.#showFinal({ message: 'This approval cannot be used any more. Nothing was done.', error: new WetsignError('protocol', 'Unexpected approval state.') });
      }
      if (onTick && !onTick()) return;
    }
  }
}
