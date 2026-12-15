import { createElement, forwardRef, useCallback, useEffect, useRef, type CSSProperties, type ForwardedRef } from 'react';
import { useWetsignSettings } from './context.js';
import { loadWetsign } from './load.js';

/** What <WetsignEnroll> reports when a way of approving was added or removed. */
export interface EnrollDetail {
  /** "passkey" (on this computer), "key" (a security key) or "phone". */
  mode: string;
}

export interface WetsignEnrollProps {
  /** Where the server's wetsign endpoints live. Defaults to the provider's, then "/.wetsign/". */
  endpoint?: string;
  /** Your sign-in page. Adding or removing needs a recent sign-in; the element links here when it is too old. */
  signInUrl?: string;
  className?: string;
  style?: CSSProperties;
  id?: string;
  /** Called after a passkey, security key or phone was added. */
  onEnrolled?: (detail: EnrollDetail) => void;
  /** Called after one was removed. */
  onRemoved?: (detail: EnrollDetail) => void;
}

function setRef<T>(ref: ForwardedRef<T>, value: T | null): void {
  if (typeof ref === 'function') ref(value);
  else if (ref) ref.current = value;
}

/**
 * The page where a person sets up how they approve: a passkey on this computer, a security key, or their phone.
 * It lists what is set up and lets them add or remove one. Renders the <wetsign-enroll> element.
 */
export const WetsignEnroll = forwardRef<HTMLElement, WetsignEnrollProps>(function WetsignEnroll(
  { endpoint, signInUrl, className, style, id, onEnrolled, onRemoved },
  ref,
) {
  const settings = useWetsignSettings();
  const el = useRef<HTMLElement | null>(null);
  const handlers = useRef({ onEnrolled, onRemoved });
  const ep = endpoint || settings.endpoint || '/.wetsign/';

  useEffect(() => {
    handlers.current = { onEnrolled, onRemoved };
  }, [onEnrolled, onRemoved]);

  // Registers the custom elements (in the browser only), which upgrades this one.
  useEffect(() => {
    loadWetsign().catch((e: unknown) => console.error('wetsign could not be loaded.', e));
  }, []);

  useEffect(() => {
    const node = el.current;
    if (!node) return;
    const enrolled = (ev: Event) => handlers.current.onEnrolled?.((ev as CustomEvent<EnrollDetail>).detail);
    const removed = (ev: Event) => handlers.current.onRemoved?.((ev as CustomEvent<EnrollDetail>).detail);
    node.addEventListener('wetsign-enrolled', enrolled);
    node.addEventListener('wetsign-removed', removed);
    return () => {
      node.removeEventListener('wetsign-enrolled', enrolled);
      node.removeEventListener('wetsign-removed', removed);
    };
  }, [ep]);

  const attach = useCallback(
    (node: HTMLElement | null) => {
      el.current = node;
      setRef(ref, node);
    },
    [ref],
  );

  // Plain attributes, set by React before the element is attached, so it reads the right endpoint on its first
  // load in React 18 and 19 alike. The element reads its endpoint once, so a new endpoint means a new element.
  return createElement('wetsign-enroll', {
    key: ep,
    ref: attach,
    endpoint: ep,
    'sign-in-url': signInUrl,
    class: className,
    style,
    id,
  });
});
