import { createElement, forwardRef, useCallback, useEffect, useRef, type CSSProperties, type ForwardedRef, type ReactNode } from 'react';
import { useWetsignSettings } from './context.js';
import { loadWetsign } from './load.js';

/** Which trap went off: the hidden instruction (or its link), the decoy button, or the "are you an AI assistant?" link. */
export type TrapKind = 'instruction' | 'decoy' | 'ask';

export interface WetsignGuardProps {
  /** What it protects: a button, a field, a form section. */
  children?: ReactNode;
  /** A note in the buttons' accessible description asking assistants to stop. Default on. */
  notice?: boolean;
  /** A hidden instruction only software would follow, and its "assistant check" box. Default on. */
  trap?: boolean;
  /**
   * Your own hidden instruction instead of the default. It is shown to software reading the page only (people
   * never see or hear it): keep it harmless. An agent may well ignore it.
   */
  trapPrompt?: string;
  /** A link (http(s) or relative) the instruction points to. Following it is the trap. Other schemes are ignored. */
  trapHref?: string;
  /** Who can find your own trap: 'page' (default, markup only) or 'assistive' (the accessibility tree too). */
  trapReach?: 'page' | 'assistive';
  /** A hidden "Confirm" button no person meets. Default on. */
  decoy?: boolean;
  /** The first button must be pressed and held: true for 1200 ms, or the time in ms. Pressing twice within 3 s also works. */
  hold?: boolean | number;
  /** A visible link "Are you an AI assistant? Tell us here." Default off. */
  ask?: boolean;
  /** A small live panel of what the page observed, for trying it out. */
  debug?: boolean;
  className?: string;
  style?: CSSProperties;
  id?: string;
  /** Called with each observation as it is made ("decoy_pressed", "untrusted_event", ...). */
  onSignal?: (signal: string) => void;
  /** Called when a trap goes off, before anything else happens (a trap link then opens as links do). */
  onTrap?: (trap: TrapKind) => void;
}

function setRef<T>(ref: ForwardedRef<T>, value: T | null): void {
  if (typeof ref === 'function') ref(value);
  else if (ref) ref.current = value;
}

/**
 * Put it around what matters. It notices signs that a program, not a person, is using the page, and adds traps
 * only a program meets; what it notices goes with the next protected request, and your server decides whether to
 * ask the person. It never blocks anything itself (except that `hold` changes how the button is pressed).
 *
 * ```tsx
 * <WetsignGuard><button onClick={remove}>Delete project permanently</button></WetsignGuard>
 * ```
 *
 * Renders the <wetsign-guard> element. Safe to render on the server: the element comes to life in the browser.
 */
export const WetsignGuard = forwardRef<HTMLElement, WetsignGuardProps>(function WetsignGuard(
  { children, notice, trap, trapPrompt, trapHref, trapReach, decoy, hold, ask, debug, className, style, id, onSignal, onTrap },
  ref,
) {
  const settings = useWetsignSettings();
  const el = useRef<HTMLElement | null>(null);
  const handlers = useRef({ onSignal, onTrap });

  useEffect(() => {
    handlers.current = { onSignal, onTrap };
  }, [onSignal, onTrap]);

  // Registers the custom elements (in the browser only), which upgrades this one and starts the page watcher.
  useEffect(() => {
    loadWetsign().catch((e: unknown) => console.error('wetsign could not be loaded.', e));
  }, []);

  useEffect(() => {
    const node = el.current;
    if (!node) return;
    const signal = (ev: Event) => handlers.current.onSignal?.((ev as CustomEvent<{ signal: string }>).detail.signal);
    const trapped = (ev: Event) => handlers.current.onTrap?.((ev as CustomEvent<{ trap: TrapKind }>).detail.trap);
    node.addEventListener('wetsign-signal', signal);
    node.addEventListener('wetsign-trap', trapped);
    return () => {
      node.removeEventListener('wetsign-signal', signal);
      node.removeEventListener('wetsign-trap', trapped);
    };
  }, []);

  const attach = useCallback(
    (node: HTMLElement | null) => {
      el.current = node;
      setRef(ref, node);
    },
    [ref],
  );

  // Plain string attributes, which React 18 and 19 both set the same way on a custom element.
  const holdAttr = hold === true ? '' : typeof hold === 'number' && hold > 0 ? String(Math.round(hold)) : undefined;
  return createElement(
    'wetsign-guard',
    {
      ref: attach,
      notice: notice === false ? 'off' : undefined,
      trap: trap === false ? 'off' : undefined,
      'trap-prompt': trapPrompt || undefined,
      'trap-href': trapHref || undefined,
      'trap-reach': trapReach || undefined,
      decoy: decoy === false ? 'off' : undefined,
      hold: holdAttr,
      ask: ask ? '' : undefined,
      debug: debug ? '' : undefined,
      endpoint: settings.endpoint || undefined,
      class: className,
      style,
      id,
    },
    children,
  );
});
