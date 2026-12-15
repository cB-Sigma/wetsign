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

/** Shared look. Every colour and size is a custom property the page can override. */
export const baseCSS = `
:host {
  color-scheme: light dark;
  --_accent: var(--wetsign-accent, #0b57d0);
  --_accent-fg: var(--wetsign-accent-text, #fff);
  --_bg: var(--wetsign-background, Canvas);
  --_fg: var(--wetsign-text, CanvasText);
  --_muted: var(--wetsign-muted, GrayText);
  --_border: var(--wetsign-border, color-mix(in srgb, CanvasText 25%, transparent));
  --_danger: var(--wetsign-danger, #b3261e);
  --_radius: var(--wetsign-radius, 8px);
  font-family: var(--wetsign-font, system-ui, sans-serif);
}
button {
  font: inherit;
  padding: 0.55em 1em;
  border-radius: var(--_radius);
  border: 1px solid var(--_border);
  background: var(--_bg);
  color: var(--_fg);
  cursor: pointer;
  text-align: start;
}
button.primary {
  background: var(--_accent);
  color: var(--_accent-fg);
  border-color: var(--_accent);
}
button:disabled { opacity: 0.55; cursor: not-allowed; }
button:focus-visible, a:focus-visible, input:focus-visible { outline: 3px solid var(--_accent); outline-offset: 2px; }
a { color: var(--_accent); }
.muted { color: var(--_muted); }
.error { color: var(--_danger); }
[hidden] { display: none !important; }
img.qr { display: block; width: 220px; height: 220px; background: #fff; padding: 8px; border-radius: var(--_radius); }
`;
