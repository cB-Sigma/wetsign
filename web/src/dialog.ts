import { GateClient } from './api.js';
import { utf8ToB64 } from './b64.js';
import { BaseElement, h, sleep } from './dom.js';
import { WetsignError } from './errors.js';
import { applyStyles, baseCSS, icon, spinner, type IconName } from './style.js';
import type { ApprovalView, ApproverView } from './types.js';
import { assertionJSON, publicKeyOf, requestOptions, type JSONRequestOptions } from './webauthn.js';

/** What the action needs, in words a person understands: "This action needs …". */
export const TIER_WORDS: Record<number, string> = {
  1: 'a passkey on this computer, or a stronger way to approve',
  2: 'a security key, or a stronger way to approve',
  3: 'your phone',
};

export const ADVISORY = 'This step must be completed by a person.';

const POLL_MS = 1500;
const URGENT_SECONDS = 30;

/** A QR code the server sent: SVG markup, shown only as an image. */
const SVG_START = /^\s*<svg[\s>]/;

const CODE_REJECTED = 'That code was not accepted. Check the message and try again.';
const START_AGAIN = 'If you still want to do this, start it again.';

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

/** The start of every approve button's name: what it does, in words. */
function approvePrefix(a: Pick<ApproverView, 'kind' | 'label'>): string {
  switch (a.kind) {
    case 'webauthn':
      return 'Approve with passkey';
    case 'webauthn-key':
      return 'Approve with security key';
    case 'phone':
      return 'Approve on your phone';
    default:
      return 'Approve with ' + (a.label || a.kind);
  }
}

/**
 * The accessible name of the button that approves with one approver: what it does and to which action, so that
 * anyone (or anything) reading the page sees the risk. The visible title is its first part.
 */
export function approveName(a: Pick<ApproverView, 'kind' | 'label'>, message: string): string {
  return approvePrefix(a) + ': ' + message;
}

/** The one line of help under each way to approve. */
function approveHelp(kind: string): string {
  switch (kind) {
    case 'webauthn':
      return 'Use the passkey on this computer: your fingerprint, face or screen lock.';
    case 'webauthn-key':
      return 'Insert or tap your security key, then touch it.';
    case 'phone':
      return 'Scan a code, then confirm with your fingerprint or face on your phone.';
    case 'oidc':
      return 'Sign in again in a new window.';
    default:
      return 'Follow the steps that appear next.';
  }
}

function kindIcon(kind: string): IconName {
  switch (kind) {
    case 'webauthn':
      return 'laptop';
    case 'webauthn-key':
      return 'key';
    case 'phone':
      return 'phone';
    case 'oidc':
      return 'window';
    case 'otp':
      return 'message';
    default:
      return 'shield';
  }
}

/** The accessible name of the link that sets up a way to approve that is not ready. */
function setUpName(a: Pick<ApproverView, 'kind' | 'label'>): string {
  switch (a.kind) {
    case 'webauthn':
      return 'Set up a passkey (opens in a new tab)';
    case 'webauthn-key':
      return 'Set up a security key (opens in a new tab)';
    case 'phone':
      return 'Set up your phone (opens in a new tab)';
    default:
      return 'Set up ' + (a.label || a.kind) + ' (opens in a new tab)';
  }
}

function notReadyHint(kind: string): string {
  switch (kind) {
    case 'webauthn':
      return 'No passkey set up yet, or a new one is not ready yet.';
    case 'webauthn-key':
      return 'No security key set up yet, or a new one is not ready yet.';
    case 'phone':
      return 'No phone set up yet, or a new one is not ready yet.';
    default:
      return 'Not available for your account.';
  }
}

/** A refusal from the gate, in plain words. The server's own text is the fallback. */
export function refusalText(e: unknown): string {
  if (!(e instanceof WetsignError)) return 'Something went wrong. Nothing was done.';
  switch (e.code) {
    case 'not_enrolled':
      return 'This way to approve is not set up for your account yet. Choose another way, or set it up first.';
    case 'cooling_down':
      return 'This way to approve was added recently and cannot approve yet. Choose another way, or try again later.';
    case 'tier_too_low':
      return 'This way to approve is not strong enough for this action. Choose a stronger way.';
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
  width: min(32rem, calc(100vw - 2rem));
  max-width: none;
  max-height: calc(100dvh - 2rem);
  overflow: auto;
  padding: 0;
  border: 1px solid var(--_border);
  border-radius: calc(var(--_radius) * 1.5);
  background: var(--_bg);
  color: var(--_fg);
  box-shadow: 0 24px 64px rgb(0 0 0 / 0.28), 0 2px 8px rgb(0 0 0 / 0.12);
  overscroll-behavior: contain;
  scroll-padding-bottom: 5rem;
}
dialog::backdrop { background: rgb(15 18 22 / 0.55); }
.body { display: flex; flex-direction: column; gap: 1.25rem; padding: 1.5rem 1.5rem 1.25rem; }
.site { display: flex; align-items: center; gap: 0.45rem; font-size: 0.875rem; color: var(--_muted); }
.site .icon { color: var(--_accent); }
.site-name { font-weight: 600; color: var(--_fg); overflow-wrap: anywhere; }
h2 { margin: 0.4rem 0 0; font-size: 1.5rem; line-height: 1.25; font-weight: 700; overflow-wrap: anywhere; }
h2:focus { outline: none; }
h3 { margin: 0; font-size: 1rem; line-height: 1.3; }
.details {
  display: grid; grid-template-columns: minmax(5.5rem, max-content) 1fr; margin: 0;
  background: var(--_surface); border-radius: var(--_radius); padding: 0.25rem 1rem;
}
.details dt, .details dd { padding: 0.6rem 0; border-top: 1px solid var(--_border); }
.details dt:first-of-type, .details dd:first-of-type { border-top: 0; }
.details dt { color: var(--_muted); padding-right: 1rem; }
.details dd { margin: 0; font-weight: 600; overflow-wrap: anywhere; }
.status {
  display: flex; gap: 0.6rem; align-items: flex-start; padding: 0.75rem 1rem;
  border-radius: var(--_radius); border: 1px solid var(--_border); background: var(--_surface);
}
.status .icon, .status .spinner { margin-top: 0.15em; }
.status.error, .status.final { color: var(--_fg); border-color: var(--_danger); }
.status.error .icon, .status.final .icon { color: var(--_danger); }
.status.final { font-weight: 600; }
.status.progress { border-color: transparent; background: transparent; padding: 0; color: var(--_muted); }
.status.progress .spinner { color: var(--_accent); }
.status.success .icon { color: var(--_success); }
/* Choice: a refusal shows above the ways to approve; progress shows under what the person is looking at. */
.mode-choice .status, .mode-final .status { order: 2; }
.screen { order: 3; display: flex; flex-direction: column; gap: 0.75rem; }
.mode-progress .status { order: 4; }
.advisory { order: 6; display: flex; align-items: center; gap: 0.4rem; font-size: 0.8125rem; color: var(--_muted); }
.advisory .icon { width: 1.1em; height: 1.1em; }
.ways-head { display: flex; flex-direction: column; gap: 0.15rem; }
.tier { font-size: 0.875rem; color: var(--_muted); }
ul.options { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.5rem; }
button.option {
  width: 100%; min-height: 4rem; padding: 0.75rem 1rem; gap: 0.9rem; justify-content: flex-start; text-align: start;
  font-weight: 400; border-radius: var(--_radius); border: 1px solid var(--_border); background: var(--_bg);
}
button.option:hover:not(:disabled) { border-color: var(--_accent); background: var(--_surface); }
button.option.first { border: 2px solid var(--_accent); padding: calc(0.75rem - 1px) calc(1rem - 1px); }
.opt-icon {
  display: grid; place-items: center; width: 2.5rem; height: 2.5rem; flex: none; border-radius: 50%;
  background: var(--_surface); color: var(--_accent);
}
button.option.first .opt-icon { background: var(--_accent); color: var(--_accent-fg); }
.opt-text { display: flex; flex-direction: column; gap: 0.1rem; flex: 1; min-width: 0; }
.opt-title { font-weight: 600; display: flex; flex-wrap: wrap; align-items: center; gap: 0.25rem 0.5rem; }
.opt-help { font-size: 0.875rem; color: var(--_muted); }
.badge {
  font-size: 0.75rem; font-weight: 600; padding: 0.05rem 0.5rem; border-radius: 999px;
  border: 1px solid var(--_accent); color: var(--_accent);
}
.chev { color: var(--_muted); }
li.unavailable {
  display: flex; flex-wrap: wrap; align-items: center; gap: 0.25rem 0.75rem; padding: 0.25rem 1rem 0.25rem 0;
  border: 1px dashed var(--_border); border-radius: var(--_radius);
}
li.unavailable button.option { flex: 1 1 14rem; width: auto; border: 0; background: transparent; opacity: 1; color: var(--_muted); }
li.unavailable .opt-icon { color: var(--_muted); }
li.unavailable .opt-title { color: var(--_fg); font-weight: 600; }
li.unavailable a { font-weight: 600; min-height: 44px; display: inline-flex; align-items: center; padding: 0 0.25rem; margin-left: auto; }
.empty { color: var(--_fg); }
.progress-head { display: flex; gap: 0.9rem; align-items: flex-start; }
.progress-head .opt-icon { background: var(--_accent); color: var(--_accent-fg); }
.progress-head .opt-text p { color: var(--_muted); }
.qr-view { display: flex; gap: 1.25rem; align-items: center; flex-wrap: wrap; }
ol.steps { margin: 0; padding: 0; list-style: none; counter-reset: step; display: flex; flex-direction: column; gap: 0.6rem; flex: 1 1 12rem; }
ol.steps li { counter-increment: step; display: flex; gap: 0.6rem; align-items: baseline; font-size: 0.9375rem; }
ol.steps li::before {
  content: counter(step); flex: none; display: inline-grid; place-items: center; width: 1.5rem; height: 1.5rem;
  border-radius: 50%; background: var(--_surface); border: 1px solid var(--_border); font-size: 0.8125rem; font-weight: 700;
}
.back { order: 5; align-self: flex-start; margin-top: -0.5rem; }
.next { color: var(--_fg); }
.oob { display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; margin: 0; }
.oob dt { color: var(--_muted); }
.oob dd { margin: 0; font-weight: 700; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.code-form { display: flex; flex-direction: column; gap: 0.5rem; }
.code-form label { font-weight: 600; }
.code-form input {
  font: inherit; font-size: 1.5rem; letter-spacing: 0.25em; font-variant-numeric: tabular-nums;
  width: min(14ch, 100%); min-height: 48px; padding: 0.3em 0.5em;
  border: 1px solid var(--_border); border-radius: calc(var(--_radius) * 0.75); background: var(--_bg); color: var(--_fg);
}
.code-form input[aria-invalid="true"] { border-color: var(--_danger); }
.code-actions { display: flex; gap: 0.5rem; flex-wrap: wrap; margin-top: 0.25rem; }
.code-error:empty { display: none; }
.code-error { font-size: 0.9375rem; display: flex; gap: 0.4rem; align-items: flex-start; }
.code-error .icon { margin-top: 0.1em; }
.footer {
  display: flex; justify-content: space-between; align-items: center; gap: 0.75rem; flex-wrap: wrap;
  padding: 0.75rem 1.5rem; border-top: 1px solid var(--_border); background: var(--_surface);
  position: sticky; bottom: 0;
}
.countdown { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.875rem; color: var(--_muted); font-variant-numeric: tabular-nums; }
.countdown:empty { display: none; }
.countdown.urgent { color: var(--_warning); font-weight: 700; }
.footer button { margin-left: auto; }
@media (max-width: 30rem) {
  dialog {
    width: 100vw; margin: auto 0 0; max-height: 94dvh;
    border-radius: calc(var(--_radius) * 1.5) calc(var(--_radius) * 1.5) 0 0; border-bottom: 0;
  }
  .body { padding: 1.25rem 1rem 1rem; gap: 1rem; }
  .footer { padding: 0.75rem 1rem calc(0.75rem + env(safe-area-inset-bottom)); }
  h2 { font-size: 1.375rem; }
  .qr-view { justify-content: center; }
}
`;

type Final = { message: string; error: WetsignError };
type StatusKind = '' | 'info' | 'error' | 'progress' | 'success' | 'final';

const STATUS_ICON: Record<string, IconName> = { info: 'info', error: 'alert', success: 'check', final: 'cross' };

/**
 * The approval dialog. It shows only what the server sent about the action, always as text, and runs the approver
 * the person picks. `run` resolves with the retry token, or rejects with a WetsignError.
 */
export class WetsignDialog extends BaseElement {
  readonly #dialog: HTMLDialogElement;
  readonly #body: HTMLDivElement;
  readonly #site: HTMLSpanElement;
  readonly #message: HTMLHeadingElement;
  readonly #fields: HTMLDListElement;
  readonly #screen: HTMLDivElement;
  readonly #status: HTMLParagraphElement;
  readonly #countdown: HTMLSpanElement;
  readonly #cancel: HTMLButtonElement;
  readonly #back: HTMLButtonElement;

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
    this.#site = h('span', { class: 'site-name', id: 'wetsign-site-name' });
    this.#message = h('h2', { id: 'wetsign-message', tabindex: '-1', autofocus: true });
    this.#fields = h('dl', { class: 'details', id: 'wetsign-fields', 'aria-label': 'Details' });
    const advisory = h('p', { class: 'advisory' }, icon('person'), h('span', { id: 'wetsign-advisory' }, ADVISORY));
    this.#screen = h('div', { class: 'screen', id: 'wetsign-screen' });
    this.#status = h('p', { class: 'status', id: 'wetsign-status', role: 'status', 'aria-live': 'polite', hidden: true });
    this.#countdown = h('span', { class: 'countdown', id: 'wetsign-countdown' });
    this.#cancel = h('button', { type: 'button', id: 'wetsign-cancel' });
    this.#cancel.addEventListener('click', () => void this.#onCancel());
    this.#back = h('button', { type: 'button', class: 'quiet back', hidden: true }, icon('back'), 'Choose another way');
    this.#back.addEventListener('click', () => this.#showChoice());
    this.#body = h(
      'div',
      { class: 'body mode-choice' },
      h(
        'header',
        {},
        h('p', { class: 'site', id: 'wetsign-site' }, icon('shield'), h('span', {}, this.#site, ' asks you to approve')),
        this.#message,
      ),
      this.#fields,
      this.#status,
      this.#screen,
      this.#back,
      advisory,
    );
    this.#dialog = h(
      'dialog',
      { 'aria-labelledby': 'wetsign-message', 'aria-describedby': 'wetsign-advisory' },
      this.#body,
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

  /** Cancels the open approval, as the Cancel button does: the server is told, and run rejects with "cancelled". */
  cancel(): Promise<void> {
    return this.#onCancel();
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
  }

  /** "This action needs …", from the server's requirement. */
  #needs(a: ApprovalView): string {
    if (a.required?.verified_separation) return 'This action needs a security key registered with this site.';
    const words = TIER_WORDS[a.required?.tier];
    return words ? 'This action needs ' + words + '.' : '';
  }

  #mode(mode: 'choice' | 'progress' | 'final'): void {
    this.#body.className = 'body mode-' + mode;
    this.#back.hidden = mode !== 'progress';
  }

  #tick(): void {
    const a = this.#approval;
    if (!a || this.#settled || this.#final) return;
    const left = Math.max(0, Math.round(a.expires_at - Date.now() / 1000));
    const m = Math.floor(left / 60);
    const s = String(left % 60).padStart(2, '0');
    const urgent = left < URGENT_SECONDS;
    const text = `Expires in ${m}:${s}`;
    if (this.#countdown.textContent !== text) {
      this.#countdown.replaceChildren(icon(urgent ? 'alert' : 'clock'), text);
    }
    this.#countdown.classList.toggle('urgent', urgent);
    if (left <= 0) {
      this.#showFinal({ message: 'This approval expired. Nothing was done.', error: new WetsignError('expired', 'The approval expired.') }, 'clock');
    }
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

  /** The one status line: a live region whose text is exactly the message, with an icon beside it. */
  #setStatus(text: string, kind: StatusKind = 'info', mark?: IconName): void {
    this.#status.className = 'status' + (kind ? ' ' + kind : '');
    if (!text) {
      this.#status.replaceChildren();
      this.#status.hidden = true;
      return;
    }
    const lead = kind === 'progress' ? spinner() : icon(mark || STATUS_ICON[kind] || 'info');
    this.#status.replaceChildren(lead, h('span', {}, text));
    this.#status.hidden = false;
  }

  #cancelButton(final: boolean): void {
    this.#cancel.replaceChildren(final ? 'Close' : 'Cancel');
    this.#cancel.className = final ? 'primary' : '';
    // The accessible name says what cancelling does; the visible "Cancel" is its first word.
    if (final) this.#cancel.removeAttribute('aria-label');
    else this.#cancel.setAttribute('aria-label', 'Cancel: do nothing');
  }

  #showFinal(f: Final, mark: IconName = 'cross'): void {
    if (this.#settled) return;
    this.#stopAttempt();
    if (this.#timer !== undefined) clearInterval(this.#timer);
    this.#timer = undefined;
    this.#final = f;
    this.#mode('final');
    this.#screen.replaceChildren(h('p', { class: 'next' }, START_AGAIN));
    this.#countdown.replaceChildren();
    this.#countdown.classList.remove('urgent');
    this.#setStatus(f.message, 'final', mark);
    this.#status.setAttribute('role', 'alert');
    this.#cancelButton(true);
    this.#cancel.focus();
  }

  #showChoice(note = '', error = false): void {
    const a = this.#approval;
    if (!a || this.#settled || this.#final) return;
    this.#stopAttempt();
    this.#mode('choice');
    this.#status.setAttribute('role', 'status');
    this.#cancelButton(false);
    // The strongest way first, as the server ranks them.
    const usable = a.approvers.filter((x) => x.usable).sort((x, y) => (Number(y.tier) || 0) - (Number(x.tier) || 0));
    const unusable = a.approvers.filter((x) => !x.usable);
    const list = h('ul', { class: 'options', 'aria-labelledby': 'wetsign-ways' });
    usable.forEach((ap, i) => {
      const first = i === 0 && usable.length > 1;
      const title = h('span', { class: 'opt-title' }, approvePrefix(ap));
      if (first) title.append(h('span', { class: 'badge' }, 'Recommended'));
      const b = h(
        'button',
        { type: 'button', class: 'option' + (i === 0 ? ' first' : ''), 'data-approver': ap.id, 'aria-label': approveName(ap, a.summary.message) },
        h('span', { class: 'opt-icon' }, icon(kindIcon(ap.kind))),
        h('span', { class: 'opt-text' }, title, h('span', { class: 'opt-help' }, approveHelp(ap.kind))),
        h('span', { class: 'chev' }, icon('chevron')),
      );
      b.addEventListener('click', () => void this.#begin(ap));
      list.append(h('li', {}, b));
    });
    for (const ap of unusable) {
      const hintId = 'wetsign-hint-' + ap.id.replace(/[^A-Za-z0-9_-]/g, '_');
      const b = h(
        'button',
        { type: 'button', class: 'option', disabled: true, 'aria-describedby': hintId, 'data-approver': ap.id, 'aria-label': approveName(ap, a.summary.message) },
        h('span', { class: 'opt-icon' }, icon(kindIcon(ap.kind))),
        h('span', { class: 'opt-text' }, h('span', { class: 'opt-title' }, approvePrefix(ap)), h('span', { class: 'opt-help', id: hintId }, notReadyHint(ap.kind))),
      );
      const li = h('li', { class: 'unavailable' }, b);
      if (this.#enrollUrl) {
        li.append(h('a', { href: this.#enrollUrl, target: '_blank', rel: 'noopener', 'aria-label': setUpName(ap) }, 'Set up'));
      }
      list.append(li);
    }
    const head = h('div', { class: 'ways-head' }, h('h3', { id: 'wetsign-ways' }, 'Choose how to approve'));
    const needs = this.#needs(a);
    if (needs) head.append(h('p', { class: 'tier', id: 'wetsign-tier' }, needs));
    const children: Node[] = [head];
    if (a.approvers.length === 0) children.push(h('p', { class: 'empty' }, 'No way to approve this action is available.'));
    else if (usable.length === 0) children.push(h('p', { class: 'empty' }, 'None of the ways to approve this action is set up for your account yet.'));
    children.push(list);
    this.#screen.replaceChildren(...children);
    this.#setStatus(note, note ? (error ? 'error' : 'info') : '');
  }

  /** A step in progress: what to do, any extra content, and a way back to the choice. */
  #showWaiting(head: { icon: IconName; title: string; help?: string }, ...children: Node[]): void {
    this.#mode('progress');
    const text = h('span', { class: 'opt-text' }, h('h3', {}, head.title));
    if (head.help) text.append(h('p', {}, head.help));
    this.#screen.replaceChildren(h('div', { class: 'progress-head' }, h('span', { class: 'opt-icon' }, icon(head.icon)), text), ...children);
  }

  async #begin(ap: ApproverView): Promise<void> {
    const a = this.#approval;
    const client = this.#client;
    if (!a || !client || this.#settled) return;
    this.#stopAttempt();
    const ctrl = new AbortController();
    this.#attempt = ctrl;
    this.#showWaiting({ icon: kindIcon(ap.kind), title: approvePrefix(ap), help: approveHelp(ap.kind) });
    this.#setStatus('Starting…', 'progress');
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
    if (!pk) return this.#showChoice('The site sent no request for your passkey or security key. Nothing was done.', true);
    if (typeof navigator === 'undefined' || !navigator.credentials) {
      return this.#showChoice('This browser cannot use passkeys or security keys. Choose another way.', true);
    }
    const key = ap.kind === 'webauthn-key';
    this.#showWaiting(
      key
        ? { icon: 'key', title: 'Touch your security key', help: 'Insert or tap your key, then touch it when it blinks.' }
        : { icon: 'laptop', title: 'Confirm with your passkey', help: 'Use your fingerprint, face or screen lock when your browser asks.' },
    );
    this.#setStatus(key ? 'Waiting for your security key…' : 'Waiting for your passkey…', 'progress');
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
    this.#setStatus('Checking your approval…', 'progress');
    let res;
    try {
      res = await this.#client!.complete(a.id, ap.id, assertionJSON(cred as PublicKeyCredential));
    } catch (e) {
      if (!ctrl.signal.aborted) this.#onRefusal(e);
      return;
    }
    if (ctrl.signal.aborted) return;
    if (res.state === 'approved' && typeof res.retry_token === 'string' && res.retry_token) return this.#approved(res.retry_token, 'Approved.');
    if (res.state === 'denied') return this.#showFinal({ message: refusalText(new WetsignError('denied', '')), error: new WetsignError('denied', 'The approval was refused.') });
    this.#showChoice('That approval was not accepted. Nothing was done; you can try again.', true);
  }

  /** Approved: say so in the status line, then hand the token back at once. */
  #approved(token: string, text: string): void {
    this.#setStatus(text, 'success');
    this.#finish(token);
  }

  #qr(svg: string, alt: string): HTMLDivElement {
    // The QR code is loaded as an image, never inserted as markup: nothing in it can run or reach this page.
    const img = h('img', { class: 'qr', alt, width: '200', height: '200' });
    img.src = 'data:image/svg+xml;base64,' + utf8ToB64(svg);
    return h('div', { class: 'qr-tile' }, img);
  }

  async #phone(a: ApprovalView, client: unknown, ctrl: AbortController): Promise<void> {
    const c = (client || {}) as { qr_svg?: unknown };
    if (typeof c.qr_svg !== 'string' || !SVG_START.test(c.qr_svg)) {
      return this.#showChoice('The site sent no code for your phone. Nothing was done.', true);
    }
    this.#showWaiting(
      { icon: 'phone', title: 'Scan with your phone’s camera', help: 'The code works once, for this action only.' },
      h(
        'div',
        { class: 'qr-view' },
        this.#qr(c.qr_svg, 'QR code to approve on your phone'),
        h(
          'ol',
          { class: 'steps', 'aria-label': 'What happens next' },
          h('li', {}, 'Your phone opens a page that shows this action.'),
          h('li', {}, 'Check it is what you asked for.'),
          h('li', {}, 'Approve with your fingerprint or face. This window continues by itself.'),
        ),
      ),
    );
    this.#setStatus('Waiting for your phone…', 'progress');
    await this.#poll(a, ctrl, 'Refused on your phone. Nothing was done.', undefined, 'Approved on your phone.');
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
      return this.#showChoice('The site sent no sign-in address. Nothing was done.', true);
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
    this.#showWaiting({ icon: 'window', title: 'Continue in the sign-in window', help: 'This window continues by itself when you are done.' });
    this.#setStatus('Waiting for you to finish signing in…', 'progress');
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
    const parts: Node[] = [];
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
    const submitLabel = h('span', {}, 'Confirm with code');
    const submit = h('button', { type: 'submit', class: 'primary', 'aria-label': 'Confirm with code: ' + a.summary.message }, submitLabel);
    const resend = h('button', { type: 'button', class: 'quiet' }, 'Send a new code');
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
      submit.replaceChildren(...(on ? [spinner(), submitLabel] : [submitLabel]));
      if (on) form.setAttribute('aria-busy', 'true');
      else form.removeAttribute('aria-busy');
    };
    const showError = (text: string) => {
      error.replaceChildren(...(text ? [icon('alert'), h('span', {}, text)] : []));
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
        if (res.state === 'approved' && typeof res.retry_token === 'string' && res.retry_token) return this.#approved(res.retry_token, 'Approved.');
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
    const help = typeof c.message === 'string' && c.message ? c.message : 'Enter the code sent to you.';
    this.#showWaiting({ icon: 'message', title: 'Enter the code', help }, ...parts, form);
    this.#setStatus(note, note ? 'info' : '');
    input.focus();
  }

  async #outOfBand(a: ApprovalView, ap: ApproverView, client: unknown, ctrl: AbortController): Promise<void> {
    const c = (client || {}) as { message?: unknown; code?: unknown; qr_svg?: unknown; reference?: unknown };
    const help = typeof c.message === 'string' && c.message ? c.message : `Approve with ${ap.label || ap.kind} to continue.`;
    const parts: Node[] = [];
    if (typeof c.qr_svg === 'string' && SVG_START.test(c.qr_svg)) {
      // As in the phone view: loaded as an image, never inserted as markup.
      parts.push(this.#qr(c.qr_svg, 'QR code to approve this action'));
    }
    const facts = h('dl', { class: 'oob' });
    if (typeof c.code === 'string' && c.code) facts.append(h('dt', {}, 'Code:'), h('dd', {}, ' ', c.code));
    if (typeof c.reference === 'string' && c.reference) facts.append(h('dt', {}, 'Reference:'), h('dd', {}, ' ', c.reference));
    if (facts.childElementCount) parts.push(facts);
    this.#showWaiting({ icon: kindIcon(ap.kind), title: approvePrefix(ap), help }, ...parts);
    this.#setStatus('Waiting for your approval…', 'progress');
    await this.#poll(a, ctrl, 'The approval was refused. Nothing was done.');
  }

  /** Polls the approval until it leaves the pending state, the attempt is abandoned, or onTick says stop. */
  async #poll(a: ApprovalView, ctrl: AbortController, deniedText: string, onTick?: () => boolean, approvedText = 'Approved.'): Promise<void> {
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
        if (++failures >= 5) return this.#showChoice('The site is not answering. Nothing was done; try again in a moment.', true);
        continue;
      }
      if (ctrl.signal.aborted) return;
      switch (v.state) {
        case 'approved':
          if (typeof v.retry_token === 'string' && v.retry_token) return this.#approved(v.retry_token, approvedText);
          return this.#showFinal(
            {
              message: 'The approval was given, but not to this page. Nothing was done.',
              error: new WetsignError('protocol', 'No retry token was issued to this page.'),
            },
            'alert',
          );
        case 'denied':
          return this.#showFinal({ message: deniedText, error: new WetsignError('denied', deniedText) });
        case 'cancelled':
          return this.#showFinal({ message: 'This approval was cancelled. Nothing was done.', error: new WetsignError('cancelled', 'The approval was cancelled.') });
        case 'expired':
          return this.#showFinal({ message: 'This approval expired. Nothing was done.', error: new WetsignError('expired', 'The approval expired.') }, 'clock');
        case 'pending':
          break;
        default:
          return this.#showFinal(
            { message: 'This approval cannot be used any more. Nothing was done.', error: new WetsignError('protocol', 'Unexpected approval state.') },
            'alert',
          );
      }
      if (onTick && !onTick()) return;
    }
  }
}
