// Styles go through constructable stylesheets, so pages with a strict Content-Security-Policy (style-src 'self')
// can use the elements: an adopted sheet is not an inline style. Engines without them get a <style> element.

const sheets = new Map<string, CSSStyleSheet>();

export function applyStyles(root: ShadowRoot, css: string): void {
  try {
    if (typeof CSSStyleSheet !== 'undefined' && 'adoptedStyleSheets' in root) {
      let sheet = sheets.get(css);
      if (!sheet) {
        sheet = new CSSStyleSheet();
        sheet.replaceSync(css);
        sheets.set(css, sheet);
      }
      root.adoptedStyleSheets = [sheet];
      return;
    }
  } catch {
    // fall through
  }
  const style = document.createElement('style');
  style.textContent = css;
  root.append(style);
}

/**
 * Shared look. Every colour and size is a custom property the page can set on the element (or any ancestor):
 *
 *   --wetsign-accent         buttons, links, focus rings and the chosen option (light #0b57d0, dark #a8c7fa)
 *   --wetsign-accent-text    text on the accent colour (light #fff, dark #062e6f)
 *   --wetsign-background     the dialog and panel surface
 *   --wetsign-surface        option rows, detail lists and other raised areas
 *   --wetsign-text           body text
 *   --wetsign-muted          secondary text; keep 4.5:1 against the background
 *   --wetsign-border         hairlines and outlines
 *   --wetsign-danger         refusals and errors
 *   --wetsign-warning        the countdown in its last 30 seconds
 *   --wetsign-success        "can approve now", "approved"
 *   --wetsign-radius         corner radius (default 12px)
 *   --wetsign-font           font stack (default: the system's)
 *
 * The defaults follow the person's light or dark setting. A page that sets one of them sets it for both.
 */
export const baseCSS = `
:host {
  color-scheme: light dark;
  --_l-accent: #0b57d0; --_l-accent-fg: #ffffff; --_l-bg: #ffffff; --_l-surface: #f4f6f8; --_l-fg: #1a1c1e;
  --_l-muted: #545b63; --_l-border: #c9ced4; --_l-danger: #b3261e; --_l-warning: #8a4600; --_l-success: #146c2e;
  --_d-accent: #a8c7fa; --_d-accent-fg: #062e6f; --_d-bg: #1e2124; --_d-surface: #2a2e33; --_d-fg: #e8eaed;
  --_d-muted: #aab1ba; --_d-border: #4a5058; --_d-danger: #ffb4ab; --_d-warning: #ffb871; --_d-success: #7fd99a;
  --_accent: var(--wetsign-accent, var(--_l-accent));
  --_accent-fg: var(--wetsign-accent-text, var(--_l-accent-fg));
  --_bg: var(--wetsign-background, var(--_l-bg));
  --_surface: var(--wetsign-surface, var(--_l-surface));
  --_fg: var(--wetsign-text, var(--_l-fg));
  --_muted: var(--wetsign-muted, var(--_l-muted));
  --_border: var(--wetsign-border, var(--_l-border));
  --_danger: var(--wetsign-danger, var(--_l-danger));
  --_warning: var(--wetsign-warning, var(--_l-warning));
  --_success: var(--wetsign-success, var(--_l-success));
  --_radius: var(--wetsign-radius, 12px);
  font-family: var(--wetsign-font, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif);
  line-height: 1.45;
  color: var(--_fg);
}
@media (prefers-color-scheme: dark) {
  :host {
    --_accent: var(--wetsign-accent, var(--_d-accent));
    --_accent-fg: var(--wetsign-accent-text, var(--_d-accent-fg));
    --_bg: var(--wetsign-background, var(--_d-bg));
    --_surface: var(--wetsign-surface, var(--_d-surface));
    --_fg: var(--wetsign-text, var(--_d-fg));
    --_muted: var(--wetsign-muted, var(--_d-muted));
    --_border: var(--wetsign-border, var(--_d-border));
    --_danger: var(--wetsign-danger, var(--_d-danger));
    --_warning: var(--wetsign-warning, var(--_d-warning));
    --_success: var(--wetsign-success, var(--_d-success));
  }
}
*, *::before, *::after { box-sizing: border-box; }
button {
  font: inherit;
  font-weight: 600;
  min-height: 44px;
  padding: 0.6em 1.1em;
  border-radius: calc(var(--_radius) * 0.75);
  border: 1px solid var(--_border);
  background: var(--_bg);
  color: var(--_fg);
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 0.5em;
  text-align: center;
}
button:hover:not(:disabled) { background: var(--_surface); }
button.primary { background: var(--_accent); color: var(--_accent-fg); border-color: var(--_accent); }
button.primary:hover:not(:disabled) { background: var(--_accent); filter: brightness(1.08); }
button.quiet { border-color: transparent; background: transparent; color: var(--_accent); padding-inline: 0.6em; }
button.danger { color: var(--_danger); }
button:disabled { cursor: not-allowed; opacity: 0.6; }
button:focus-visible, a:focus-visible, input:focus-visible {
  outline: 3px solid var(--_accent);
  outline-offset: 2px;
}
a { color: var(--_accent); text-underline-offset: 0.15em; }
p { margin: 0; }
.muted { color: var(--_muted); }
.error { color: var(--_danger); }
[hidden] { display: none !important; }
svg.icon { width: 1.25em; height: 1.25em; flex: none; fill: none; stroke: currentColor; stroke-width: 1.8;
  stroke-linecap: round; stroke-linejoin: round; }
.spinner {
  display: inline-block; flex: none; width: 1em; height: 1em; border-radius: 50%;
  border: 2px solid currentColor; border-right-color: transparent;
  animation: wetsign-spin 0.8s linear infinite;
}
@keyframes wetsign-spin { to { transform: rotate(360deg); } }
@keyframes wetsign-pulse { 50% { opacity: 0.35; } }
@media (prefers-reduced-motion: reduce) {
  .spinner { animation: none; border-right-color: currentColor; border-style: dotted; }
  * { transition: none !important; }
}
/* A QR code stays dark on white in both themes, so every camera can read it. */
.qr-tile { background: #fff; padding: 12px; border-radius: var(--_radius); border: 1px solid var(--_border);
  width: fit-content; line-height: 0; }
img.qr { display: block; width: 200px; height: 200px; image-rendering: pixelated; image-rendering: crisp-edges; }
.visually-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
`;

const SVG = 'http://www.w3.org/2000/svg';

/** Icon outlines on a 24×24 grid. Drawn here, never parsed from markup. */
const ICONS = {
  phone: [['rect', { x: '6.5', y: '2.5', width: '11', height: '19', rx: '2.5' }], ['path', { d: 'M10.5 18.5h3' }]],
  key: [['path', { d: 'M9 2.5h6v6.5H9z' }], ['rect', { x: '6', y: '9', width: '12', height: '12.5', rx: '3' }], ['circle', { cx: '12', cy: '15.25', r: '2.25' }]],
  laptop: [['rect', { x: '4', y: '4.5', width: '16', height: '11', rx: '1.5' }], ['path', { d: 'M2 19.5h20' }], ['path', { d: 'M10 12.5l1.5 1.2 2.6-3.2' }]],
  message: [['path', { d: 'M4 5h16v11H9.5L5 19.5V16H4z' }], ['path', { d: 'M8 10.5h.01M12 10.5h.01M16 10.5h.01' }]],
  window: [['rect', { x: '3', y: '4', width: '18', height: '16', rx: '2' }], ['path', { d: 'M3 9h18' }]],
  shield: [['path', { d: 'M12 2.8l7.5 2.9v5.6c0 4.6-3.1 8.4-7.5 10-4.4-1.6-7.5-5.4-7.5-10V5.7z' }], ['path', { d: 'M8.8 12l2.2 2.2 4.2-4.4' }]],
  person: [['circle', { cx: '12', cy: '8', r: '3.5' }], ['path', { d: 'M5 20c0-3.6 3.1-6 7-6s7 2.4 7 6' }]],
  check: [['circle', { cx: '12', cy: '12', r: '9' }], ['path', { d: 'M8 12.4l2.8 2.8L16.2 9.8' }]],
  cross: [['circle', { cx: '12', cy: '12', r: '9' }], ['path', { d: 'M9.2 9.2l5.6 5.6M14.8 9.2l-5.6 5.6' }]],
  clock: [['circle', { cx: '12', cy: '12', r: '9' }], ['path', { d: 'M12 7.5V12l3 2' }]],
  alert: [['path', { d: 'M12 3.5L21.5 20h-19z' }], ['path', { d: 'M12 10v4.5M12 17.3v.2' }]],
  info: [['circle', { cx: '12', cy: '12', r: '9' }], ['path', { d: 'M12 11v5.5M12 7.8v.2' }]],
  chevron: [['path', { d: 'M9.5 6l6 6-6 6' }]],
  back: [['path', { d: 'M14.5 6l-6 6 6 6' }]],
  plus: [['path', { d: 'M12 5v14M5 12h14' }]],
} as const;

export type IconName = keyof typeof ICONS;

/** A decorative icon: hidden from assistive technology, which reads the text next to it. */
export function icon(name: IconName): SVGSVGElement {
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', 'icon icon-' + name);
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  for (const [tag, attrs] of ICONS[name]) {
    const el = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    svg.append(el);
  }
  return svg;
}

/** A spinner that stands still for people who asked for less motion. */
export function spinner(): HTMLSpanElement {
  const s = document.createElement('span');
  s.className = 'spinner';
  s.setAttribute('aria-hidden', 'true');
  return s;
}
