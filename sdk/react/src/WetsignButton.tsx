import { forwardRef, useEffect, type ButtonHTMLAttributes, type MouseEvent, type ReactNode } from 'react';
import { WetsignError } from './errors.js';
import { useWetsign } from './useWetsign.js';

declare const process: { env: { NODE_ENV?: string } };

/** Labels that say nothing about what the button does. */
export const GENERIC_LABEL = /^(submit|ok|okay|continue|next|confirm|yes|go|proceed|send|done)$/i;

const warned = new Set<string>();

function isDev(): boolean {
  try {
    return process.env.NODE_ENV !== 'production';
  } catch {
    return false;
  }
}

function warnLabel(label: string): void {
  const trimmed = label.trim();
  const problem = !trimmed ? 'missing' : GENERIC_LABEL.test(trimmed) ? 'generic' : '';
  if (!problem || warned.has(trimmed) || !isDev()) return;
  warned.add(trimmed);
  console.warn(
    problem === 'missing'
      ? '<WetsignButton> needs a label: the plain name of the action and its risk, such as "Delete account permanently".'
      : `<WetsignButton> label "${trimmed}" does not say what the button does. Name the action and its risk, such as ` +
          '"Add sam@example.com as an admin of Atlas" or "Delete account permanently". Screen readers, and software acting ' +
          'for a person, read this name to decide how careful to be.',
  );
}

async function refusal(res: Response): Promise<WetsignError> {
  let detail = res.statusText || 'The request was not accepted.';
  try {
    if ((res.headers.get('Content-Type') || '').includes('json')) {
      const p = (await res.clone().json()) as { detail?: unknown };
      if (p && typeof p.detail === 'string' && p.detail) detail = p.detail;
    }
  } catch {
    // keep the status text
  }
  return new WetsignError('http_' + res.status, detail, { status: res.status, response: res });
}

export interface WetsignButtonProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'type' | 'onError' | 'aria-label'> {
  /** The URL the request goes to. */
  action: string;
  /** The request method. Defaults to POST. */
  method?: string;
  /** A value to send as JSON. Sets Content-Type: application/json. */
  json?: unknown;
  /** A body to send as it is: a string, URLSearchParams, ArrayBuffer, typed array or Blob (not FormData). */
  body?: BodyInit;
  /** Extra request headers. */
  headers?: HeadersInit;
  /**
   * Required. The plain name of the action, including its risk: "Add sam@example.com as an admin of Atlas", "Delete
   * account permanently". It is the button's text (unless you give children) and always its accessible name.
   */
  label: string;
  /** A short word for the kind of risk ("delete", "change", "sign"). Set as data-wetsign-risk. */
  risk?: string;
  /** What the button shows while the action is waiting. Defaults to "Waiting for your approval…". */
  pendingLabel?: ReactNode;
  /** Called with the response once the action went through. */
  onSuccess?: (response: Response) => void;
  /** Called when the action did not happen. `error.code` is "cancelled" when the person cancelled. */
  onError?: (error: WetsignError) => void;
}

/**
 * A button that performs one request that needs a person's approval.
 *
 * ```tsx
 * <WetsignButton action="/api/account" method="DELETE" label="Delete account permanently" risk="delete" />
 * ```
 */
export const WetsignButton = forwardRef<HTMLButtonElement, WetsignButtonProps>(function WetsignButton(
  { action, method = 'POST', json, body, headers, label, risk, pendingLabel = 'Waiting for your approval…', onSuccess, onError, onClick, disabled, children, ...rest },
  ref,
) {
  const { fetch, pending } = useWetsign();

  useEffect(() => warnLabel(label), [label]);

  const handleClick = async (ev: MouseEvent<HTMLButtonElement>) => {
    onClick?.(ev);
    if (ev.defaultPrevented || pending) return;
    const h = new Headers(headers);
    if (!h.has('Accept')) h.set('Accept', 'application/json');
    let payload = body;
    if (json !== undefined) {
      h.set('Content-Type', 'application/json');
      payload = JSON.stringify(json);
    }
    try {
      const res = await fetch(action, { method: method.toUpperCase(), headers: h, body: payload, credentials: 'same-origin' });
      if (res.ok) onSuccess?.(res);
      else onError?.(await refusal(res));
    } catch (e) {
      if (e instanceof WetsignError && e.code === 'busy') return;
      onError?.(e as WetsignError);
    }
  };

  return (
    <button
      {...rest}
      ref={ref}
      type="button"
      aria-label={label}
      aria-busy={pending || undefined}
      data-wetsign-risk={risk || undefined}
      disabled={disabled || pending}
      onClick={(ev) => void handleClick(ev)}
    >
      {pending ? pendingLabel : (children ?? label)}
    </button>
  );
});
