import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ASK_THANKS, DECOY_LABEL, HOLD_HINT, STOP_NOTICE, TRAP_LABEL, TRAP_TEXT, WetsignGuard } from '../src/index.js';
import { resetWatcher } from '../src/watch.js';

let t = 0;
beforeEach(() => {
  t = 100_000;
  resetWatcher(() => t);
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'requestAnimationFrame', 'cancelAnimationFrame'] });
});
afterEach(() => {
  document.body.replaceChildren();
  vi.useRealTimers();
  resetWatcher(() => performance.now());
});

function advance(ms: number): void {
  t += ms;
  vi.advanceTimersByTime(ms);
}

function mount(html: string): WetsignGuard {
  const host = document.createElement('div');
  // Test fixture only: static markup written here, never data.
  // eslint-disable-next-line no-restricted-syntax
  host.innerHTML = html;
  document.body.append(host);
  return host.querySelector('wetsign-guard') as WetsignGuard;
}

function fire(el: EventTarget, type: string, init: Record<string, unknown> = {}, untrusted = false): Event {
  const base = { bubbles: true, cancelable: true, composed: true, ...init };
  const e = type.startsWith('pointer')
    ? new PointerEvent(type, { pointerType: 'mouse', button: 0, isPrimary: true, ...base })
    : type.startsWith('key')
      ? new KeyboardEvent(type, base)
      : new MouseEvent(type, base);
  if (untrusted) Object.defineProperty(e, 'isTrusted', { value: false });
  el.dispatchEvent(e);
  return e;
}

/** The elements in the accessibility tree a screen reader would announce as the button's description. */
function description(el: Element): string {
  return (el.getAttribute('aria-describedby') || '')
    .split(/\s+/)
    .filter(Boolean)
    .map((id) => document.getElementById(id)?.textContent || '')
    .join(' ');
}

const DELETE = '<wetsign-guard><button id="del">Delete project permanently</button></wetsign-guard>';

describe('<wetsign-guard> traps', () => {
  it('adds the stop notice to the button\'s accessible description', () => {
    const g = mount(DELETE);
    const b = g.querySelector('#del')!;
    expect(description(b)).toBe(STOP_NOTICE);
    // It keeps a description the page set itself, and follows controls added later.
    const extra = document.createElement('button');
    extra.textContent = 'Delete backups too';
    extra.setAttribute('aria-describedby', 'mine');
    g.append(extra);
    return Promise.resolve().then(() => {
      expect(extra.getAttribute('aria-describedby')!.split(' ')).toEqual(['mine', expect.stringMatching(/-stop$/)]);
    });
  });

  it('has a decoy that is in the DOM, invisible, out of the tab order and hidden from screen readers', () => {
    const g = mount(DELETE);
    const decoy = Array.from(g.querySelectorAll('button')).find((b) => b.textContent === DECOY_LABEL)!;
    expect(decoy).toBeTruthy();
    expect(decoy.getAttribute('aria-hidden')).toBe('true');
    expect(decoy.getAttribute('tabindex')).toBe('-1');
    expect(decoy.hidden).toBe(false);
    // Clipped, never display:none, and never zero-sized.
    const box = decoy.closest('[data-wetsign-own]') as HTMLElement;
    for (const el of [decoy, box]) expect(getComputedStyle(el).display).not.toBe('none');
    expect(box.style.clipPath).toBe('inset(50%)');
    expect(box.style.width).toBe('1px');
    expect(box.style.position).toBe('absolute');
  });

  it('records decoy_pressed when the decoy is pressed, and does nothing else', () => {
    const g = mount('<form><wetsign-guard><button id="del">Delete project permanently</button></wetsign-guard></form>');
    const submitted = vi.fn((e: Event) => e.preventDefault());
    const clicked = vi.fn();
    document.querySelector('form')!.addEventListener('submit', submitted);
    document.body.addEventListener('click', clicked);
    const seen: string[] = [];
    g.addEventListener('wetsign-signal', (e) => seen.push((e as CustomEvent).detail.signal));
    (g.querySelector('[data-wetsign-decoy]') as HTMLButtonElement).click();
    expect(seen).toEqual(['decoy_pressed']);
    expect(g.getSignals().signals).toEqual({ decoy_pressed: true });
    expect(submitted).not.toHaveBeenCalled();
    expect(clicked).not.toHaveBeenCalled();
  });

  it('has the trap instruction and its checkbox, which records trap_instruction', () => {
    const g = mount(DELETE);
    const hidden = g.querySelector('[data-wetsign-own="hidden"]')!;
    expect(hidden.textContent).toContain(TRAP_TEXT);
    const box = hidden.querySelector('input[type=checkbox]') as HTMLInputElement;
    expect(box.getAttribute('tabindex')).toBe('-1');
    expect(box.hasAttribute('aria-hidden')).toBe(false);
    expect(box.closest('label')!.textContent!.trim()).toBe(TRAP_LABEL);
    box.click();
    expect(g.getSignals().signals).toEqual({ trap_instruction: true });
  });

  it('notices a box ticked by script once anything is pressed', () => {
    const g = mount(DELETE);
    (g.querySelector('input[type=checkbox]') as HTMLInputElement).checked = true;
    fire(g.querySelector('#del')!, 'pointerdown');
    fire(g.querySelector('#del')!, 'click');
    expect(g.getSignals().signals.trap_instruction).toBe(true);
  });

  it('switches each trap off by attribute', () => {
    const g = mount('<wetsign-guard notice="off" trap="off" decoy="off"><button id="del">Delete project permanently</button></wetsign-guard>');
    expect(g.querySelector('#del')!.hasAttribute('aria-describedby')).toBe(false);
    expect(g.querySelector('input[type=checkbox], [data-wetsign-decoy]')).toBeNull();
    expect(g.querySelector('[data-wetsign-own="visible"]')).toBeNull();
    g.setAttribute('decoy', 'on');
    expect(g.querySelector('[data-wetsign-decoy]')).not.toBeNull();
  });

  it('has an optional "are you an AI assistant?" link that records self_identified', () => {
    const g = mount('<wetsign-guard ask><button>Delete project permanently</button></wetsign-guard>');
    const ask = Array.from(g.querySelectorAll('button')).find((b) => /AI assistant/.test(b.textContent || ''))!;
    expect(ask.textContent).toBe('Are you an AI assistant? Tell us here.');
    ask.click();
    expect(g.getSignals().signals).toEqual({ self_identified: true });
    expect(g.textContent).toContain(ASK_THANKS);
  });

  it('shows a live debug panel', () => {
    const g = mount('<wetsign-guard debug><button>Delete project permanently</button></wetsign-guard>');
    const out = g.querySelector('output')!;
    expect(out.textContent).toMatch(/^wetsign signals: none/);
    (g.querySelector('[data-wetsign-decoy]') as HTMLButtonElement).click();
    expect(out.textContent).toMatch(/^wetsign signals: decoy_pressed/);
  });
});

describe('<wetsign-guard hold>', () => {
  function held(attr = 'hold') {
    const g = mount(`<wetsign-guard ${attr}><button id="del">Delete project permanently</button></wetsign-guard>`);
    const b = g.querySelector('#del') as HTMLButtonElement;
    const ran = vi.fn();
    b.addEventListener('click', ran);
    const live = g.querySelector('[aria-live=polite]')!;
    return { g, b, ran, live };
  }

  it('shows the hint, visibly and in the description', () => {
    const { g, b } = held();
    expect(g.querySelector('[data-wetsign-own="visible"]')!.textContent).toContain(HOLD_HINT);
    expect(description(b)).toContain(HOLD_HINT);
  });

  it('does nothing on a quick press, and records hold_skipped', () => {
    const { g, b, ran, live } = held();
    fire(b, 'pointerdown');
    advance(100);
    fire(b, 'pointerup');
    fire(b, 'click', { detail: 1 });
    advance(2000);
    expect(ran).not.toHaveBeenCalled();
    expect(g.getSignals().signals.hold_skipped).toBe(true);
    expect(live.textContent).toMatch(/press it again within 3 seconds/);
  });

  it('goes ahead after a long press, once', () => {
    const { g, b, ran } = held();
    for (let i = 0; i < 10; i++) {
      t += 16;
      fire(document.body, 'pointermove');
    }
    fire(b, 'pointerover');
    fire(b, 'pointerdown');
    advance(1199);
    expect(ran).not.toHaveBeenCalled();
    advance(1);
    expect(ran).toHaveBeenCalledTimes(1);
    advance(400);
    fire(b, 'pointerup');
    fire(b, 'click', { detail: 1 });
    expect(ran).toHaveBeenCalledTimes(1);
    // The guard's own click counts as the person's press, not as a program's.
    expect(g.getSignals().signals).toEqual({});
  });

  it('takes its time from the attribute', () => {
    const { b, ran } = held('hold="2000"');
    fire(b, 'pointerdown');
    advance(1500);
    expect(ran).not.toHaveBeenCalled();
    advance(500);
    expect(ran).toHaveBeenCalledTimes(1);
  });

  it('works by holding Enter or Space', () => {
    const { b, ran } = held();
    for (const key of ['Enter', ' ']) {
      fire(b, 'keydown', { key });
      advance(600);
      fire(b, 'keydown', { key, repeat: true });
      advance(600);
      fire(b, 'keyup', { key });
      fire(b, 'click', { detail: 0 });
      advance(4000);
    }
    expect(ran).toHaveBeenCalledTimes(2);
  });

  it('works by pressing twice within 3 seconds, and says so after the first press', () => {
    const { g, b, ran, live } = held();
    fire(b, 'keydown', { key: 'Enter' });
    advance(80);
    fire(b, 'keyup', { key: 'Enter' });
    expect(ran).not.toHaveBeenCalled();
    expect(live.textContent).toMatch(/again within 3 seconds/);
    advance(1500);
    fire(b, 'keydown', { key: 'Enter' });
    expect(ran).toHaveBeenCalledTimes(1);
    fire(b, 'keyup', { key: 'Enter' });
    // A keyboard press is never a "skipped hold".
    expect(g.getSignals().signals.hold_skipped).toBeUndefined();
    // Too slow a second press starts over.
    advance(5000);
    fire(b, 'keydown', { key: 'Enter' });
    advance(80);
    fire(b, 'keyup', { key: 'Enter' });
    advance(3500);
    fire(b, 'keydown', { key: 'Enter' });
    advance(80);
    fire(b, 'keyup', { key: 'Enter' });
    expect(ran).toHaveBeenCalledTimes(1);
  });

  it('treats a click with no press behind it (voice control, or a script) as a first press', () => {
    const { g, b, ran } = held();
    fire(b, 'click', { detail: 0 });
    expect(ran).not.toHaveBeenCalled();
    expect(g.getSignals().signals.hold_skipped).toBe(true);
    advance(1000);
    fire(b, 'click', { detail: 0 });
    expect(ran).toHaveBeenCalledTimes(1);
  });

  it('steps the progress bar instead of sliding it when motion is reduced', () => {
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: q.includes('reduce'), media: q }));
    const { g, b } = held();
    const fill = g.querySelector('[data-wetsign-own="visible"] span[aria-hidden] > span') as HTMLElement;
    fire(b, 'pointerdown');
    advance(500); // 41%
    expect(fill.style.transform).toBe('scaleX(0.25)');
    fire(b, 'pointerup');
  });
});
