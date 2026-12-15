import { BaseElement } from './dom.js';
import { readProblem } from './api.js';
import { WetsignError } from './errors.js';
import { prepareEvidence } from './evidence.js';
import { wetsignFetch } from './fetch.js';
import { PROBLEM_REFUSED } from './types.js';

/** Labels that say nothing about the risk of what the button does. */
export const GENERIC_LABEL = /^(submit|ok|okay|continue|next|confirm|yes|go|proceed|send|done)$/i;

export interface SuccessDetail {
  response: Response;
}
export interface RefusedDetail {
  code: string;
  detail: string;
}

function submitButton(form: HTMLFormElement): HTMLButtonElement | HTMLInputElement | null {
  return form.querySelector<HTMLButtonElement | HTMLInputElement>('button[type="submit"], button:not([type]), input[type="submit"]');
}

/** Serialises a form as name/value pairs. Files cannot be sent through the gate. */
function entries(form: HTMLFormElement, submitter: HTMLElement | null): [string, string, Element | null][] {
  const out: [string, string, Element | null][] = [];
  const fd = submitter ? new FormData(form, submitter) : new FormData(form);
  for (const [k, v] of fd.entries()) {
    if (typeof v !== 'string') throw new WetsignError('unsupported_body', 'Files cannot be sent with an approved action.');
    const el = form.elements.namedItem(k);
    out.push([k, v, el instanceof Element ? el : null]);
  }
  return out;
}

function toJSON(list: [string, string, Element | null][]): string {
  const obj: Record<string, unknown> = {};
  for (const [k, v, el] of list) {
    let value: unknown = v;
    if (el instanceof HTMLInputElement && (el.type === 'number' || el.type === 'range') && v.trim() !== '' && Number.isFinite(Number(v))) {
      value = Number(v);
    }
    if (Object.prototype.hasOwnProperty.call(obj, k)) {
      const cur = obj[k];
      obj[k] = Array.isArray(cur) ? [...cur, value] : [cur, value];
    } else {
      obj[k] = value;
    }
  }
  return JSON.stringify(obj);
}

/**
 * <wetsign-action label="Pay ₹5,000 to Acme Ltd" risk="payment"><form action="/api/pay" method="post">…</form></wetsign-action>
 *
 * Sends the form through wetsignFetch. The label is the plain, risk-worded name of the action: it becomes the
 * submit button's accessible name, so that anyone (or anything) reading the page sees what the button does.
 */
export class WetsignAction extends BaseElement {
  static observedAttributes = ['label', 'risk'];

  #observer: MutationObserver | undefined;
  #busy = false;
  #warned = '';
  readonly #onSubmit = (ev: Event): void => void this.#submit(ev as SubmitEvent);

  connectedCallback(): void {
    this.addEventListener('submit', this.#onSubmit);
    this.#apply();
    // A page token now, so the submit can carry what the page saw (see evidence.ts).
    void prepareEvidence({ endpoint: this.getAttribute('endpoint') || undefined });
    // The form may be parsed after the element is upgraded.
    if (typeof MutationObserver !== 'undefined') {
      this.#observer = new MutationObserver(() => this.#apply());
      this.#observer.observe(this, { childList: true, subtree: true });
    }
  }

  disconnectedCallback(): void {
    this.removeEventListener('submit', this.#onSubmit);
    this.#observer?.disconnect();
    this.#observer = undefined;
  }

  attributeChangedCallback(): void {
    if (this.isConnected) this.#apply();
  }

  get form(): HTMLFormElement | null {
    return this.querySelector('form');
  }

  #apply(): void {
    const label = (this.getAttribute('label') || '').trim();
    const problem = !label ? 'missing-label' : GENERIC_LABEL.test(label) ? 'generic-label' : '';
    if (problem) {
      if (this.getAttribute('data-wetsign-warning') !== problem) this.setAttribute('data-wetsign-warning', problem);
      if (this.#warned !== problem + label) {
        this.#warned = problem + label;
        console.warn(
          problem === 'missing-label'
            ? '<wetsign-action> needs a label attribute: the plain, risk-worded name of the action, such as "Pay ₹5,000 to Acme Ltd".'
            : `<wetsign-action> label "${label}" does not say what the action does. Use its risk-worded name, such as "Delete account permanently".`,
        );
      }
    } else if (this.hasAttribute('data-wetsign-warning')) {
      this.removeAttribute('data-wetsign-warning');
    }
    const risk = (this.getAttribute('risk') || '').trim();
    if (risk) {
      if (this.getAttribute('data-wetsign-risk') !== risk) this.setAttribute('data-wetsign-risk', risk);
    } else if (this.hasAttribute('data-wetsign-risk')) {
      this.removeAttribute('data-wetsign-risk');
    }
    const form = this.form;
    const button = form ? submitButton(form) : null;
    if (!button || !label) return;
    if (button instanceof HTMLButtonElement) {
      // Fill an empty button, and keep following the label for a button this element filled.
      if (button.textContent?.trim() === '' || button.hasAttribute('data-wetsign-text')) {
        if (button.textContent !== label) button.textContent = label;
        if (!button.hasAttribute('data-wetsign-text')) button.setAttribute('data-wetsign-text', '');
      }
    } else if (!button.value || button.hasAttribute('data-wetsign-text')) {
      if (button.value !== label) button.value = label;
      if (!button.hasAttribute('data-wetsign-text')) button.setAttribute('data-wetsign-text', '');
    }
    if (button.getAttribute('aria-label') !== label) button.setAttribute('aria-label', label);
    if (risk && button.getAttribute('data-wetsign-risk') !== risk) button.setAttribute('data-wetsign-risk', risk);
  }

  #emit<T>(name: string, detail?: T): void {
    this.dispatchEvent(new CustomEvent(name, { detail, bubbles: true, composed: true }));
  }

  async #submit(ev: SubmitEvent): Promise<void> {
    const form = ev.target;
    if (!(form instanceof HTMLFormElement) || !this.contains(form)) return;
    ev.preventDefault();
    if (this.#busy) return;
    const button = submitButton(form);
    this.#busy = true;
    this.setAttribute('aria-busy', 'true');
    if (button) button.disabled = true;
    try {
      const s = ev.submitter;
      const submitter = (s instanceof HTMLButtonElement || s instanceof HTMLInputElement) && s.form === form ? s : null;
      // Attributes, not the form's properties: a control named "action" or "method" would shadow those.
      const method = (submitter?.getAttribute('formmethod') || form.getAttribute('method') || 'get').toUpperCase();
      const url = new URL(submitter?.getAttribute('formaction') || form.getAttribute('action') || location.href, location.href);
      const list = entries(form, submitter);
      const init: RequestInit = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
      if (method === 'GET' || method === 'HEAD') {
        url.search = new URLSearchParams(list.map(([k, v]) => [k, v])).toString();
      } else if (this.hasAttribute('json')) {
        init.headers = { Accept: 'application/json', 'Content-Type': 'application/json' };
        init.body = toJSON(list);
      } else {
        init.headers = { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' };
        init.body = new URLSearchParams(list.map(([k, v]) => [k, v])).toString();
      }
      const res = await wetsignFetch(url.href, init, {
        endpoint: this.getAttribute('endpoint') || undefined,
        enrollUrl: this.getAttribute('enroll-url') || undefined,
        evidence: this.getAttribute('evidence') === 'off' ? false : this,
      });
      if (res.ok) {
        this.#emit<SuccessDetail>('wetsign-success', { response: res });
        return;
      }
      const p = await readProblem(res);
      const code = (p && p.type === PROBLEM_REFUSED && typeof p.wetsign?.code === 'string' && p.wetsign.code) || 'http_' + res.status;
      const detail = (p && typeof p.detail === 'string' && p.detail) || res.statusText || 'The request was refused.';
      this.#emit<RefusedDetail>('wetsign-refused', { code, detail });
    } catch (e) {
      if (e instanceof WetsignError && e.code === 'cancelled') {
        this.#emit('wetsign-cancelled');
      } else if (e instanceof WetsignError) {
        this.#emit<RefusedDetail>('wetsign-refused', { code: e.code, detail: e.detail });
      } else {
        this.#emit<RefusedDetail>('wetsign-refused', { code: 'network', detail: 'The request could not be sent.' });
      }
    } finally {
      this.#busy = false;
      this.removeAttribute('aria-busy');
      if (button) button.disabled = false;
    }
  }
}
