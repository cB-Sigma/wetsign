// A tiny element builder. Text always goes in as text nodes: nothing here ever parses markup.

/**
 * The base class of the custom elements. On a server (no DOM) it is an empty class, so that importing the package
 * during server rendering does not throw; the elements are only ever defined where customElements exists.
 */
export const BaseElement: typeof HTMLElement =
  // eslint-disable-next-line @typescript-eslint/no-extraneous-class -- a stand-in that is never instantiated
  typeof HTMLElement === 'undefined' ? (class {} as unknown as typeof HTMLElement) : HTMLElement;

/** Makes an element invisible on screen while keeping it in the DOM, in layout (1 px, never 0) and, unless it is
 * aria-hidden, in the accessibility tree. Styles are set through the CSSOM, which a strict style-src allows. */
export function hideVisually(el: HTMLElement): void {
  const s = el.style;
  s.position = 'absolute';
  s.width = '1px';
  s.height = '1px';
  s.margin = '-1px';
  s.padding = '0';
  s.border = '0';
  s.overflow = 'hidden';
  s.clip = 'rect(0 0 0 0)';
  s.clipPath = 'inset(50%)';
  s.whiteSpace = 'nowrap';
}

type Child = Node | string | null | undefined | false;

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string | boolean | undefined> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue;
    el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    el.append(typeof c === 'string' ? document.createTextNode(c) : c);
  }
  return el;
}

/** Waits ms, or less if the signal aborts. Resolves false when aborted. */
export function sleep(ms: number, signal: AbortSignal): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal.aborted) return resolve(false);
    const t = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    const onAbort = () => {
      clearTimeout(t);
      resolve(false);
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}
