import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AGENT_MARKER_IDS, collectEvidence, recordSignal } from '../src/index.js';
import { resetWatcher } from '../src/watch.js';

// happy-dom leaves isTrusted undefined on dispatched events, which the watcher reads as "made by the browser":
// these tests dispatch a person's events as they are, and mark a program's events with isTrusted false.

let t = 0;
beforeEach(() => {
  t = 100_000;
  resetWatcher(() => t);
});
afterEach(() => {
  document.body.replaceChildren();
  resetWatcher(() => performance.now());
});

function mount(html: string): HTMLElement {
  const host = document.createElement('div');
  // Test fixture only: static markup written here, never data.
  // eslint-disable-next-line no-restricted-syntax
  host.innerHTML = html;
  document.body.append(host);
  return host;
}

type Init = Record<string, unknown>;

function fire(el: EventTarget, type: string, init: Init = {}, untrusted = false): Event {
  const base = { bubbles: true, cancelable: true, composed: true, ...init };
  let e: Event;
  if (type.startsWith('pointer')) e = new PointerEvent(type, { pointerType: 'mouse', button: 0, isPrimary: true, ...base });
  else if (type.startsWith('key')) e = new KeyboardEvent(type, base);
  else if (type === 'input' || type === 'beforeinput') e = new InputEvent(type, base);
  else if (type.startsWith('composition')) e = new CompositionEvent(type, base);
  else if (type === 'click' || type.startsWith('mouse')) e = new MouseEvent(type, base);
  else e = new Event(type, base);
  if (untrusted) Object.defineProperty(e, 'isTrusted', { value: false });
  el.dispatchEvent(e);
  return e;
}

/** A person moving the mouse across the page and onto el. */
function moveOnto(el: Element, steps = 12): void {
  for (let i = 0; i < steps; i++) {
    t += 16;
    fire(document.body, 'pointermove');
  }
  t += 16;
  fire(el, 'pointerover');
  fire(el, 'pointermove');
}

/** A mouse click: press, release, click. */
function mouseClick(el: Element, type = 'mouse'): void {
  t += 30;
  fire(el, 'pointerdown', { pointerType: type });
  t += 80;
  fire(el, 'pointerup', { pointerType: type });
  fire(el, 'click', { detail: 1 });
}

function signals(target?: Element): string[] {
  return Object.keys(collectEvidence(target).signals).sort();
}

function form(): { scope: HTMLElement; button: HTMLButtonElement; name: HTMLInputElement } {
  const host = mount(
    '<div data-wetsign-watch><form><label>Project name <input id="name"></label><button id="go" type="submit">Delete project permanently</button></form></div>',
  );
  const scope = host.firstElementChild as HTMLElement;
  scope.querySelector('form')!.addEventListener('submit', (e) => e.preventDefault());
  return { scope, button: host.querySelector('#go')!, name: host.querySelector('#name')! };
}

function type(field: Element, text: string): void {
  for (const ch of text) {
    t += 90;
    fire(field, 'keydown', { key: ch });
    fire(field, 'input', { inputType: 'insertText', data: ch });
    fire(field, 'keyup', { key: ch });
  }
}

describe('a person', () => {
  it('who moves, clicks and types leaves no signals', () => {
    const { scope, button, name } = form();
    moveOnto(name);
    mouseClick(name);
    type(name, 'demo');
    moveOnto(button);
    t += 2000; // reading before clicking: the cursor rests on the button
    mouseClick(button);
    expect(signals(scope)).toEqual([]);
    expect(signals()).toEqual([]);
    const c = collectEvidence().counts;
    expect(c.pointer_moves).toBeGreaterThan(20);
    expect(c.key_downs).toBe(4);
    expect(c.touches).toBe(0);
  });

  it('who presses Enter or Space on the button, or Enter in a field, is keyboard activation', () => {
    const { scope, button, name } = form();
    fire(button, 'keydown', { key: 'Enter' });
    fire(button, 'click', { detail: 0 });
    t += 5000;
    fire(button, 'keydown', { key: ' ' });
    t += 2500; // Space held a while: the click comes on release
    fire(button, 'keyup', { key: ' ' });
    fire(button, 'click', { detail: 0 });
    t += 5000;
    fire(name, 'keydown', { key: 'Enter' });
    fire(button, 'click', { detail: 0 }); // implicit submission clicks the submit button
    expect(signals(scope)).toEqual([]);
  });

  it('who holds the mouse button down a long time before letting go is still a pointer press', () => {
    const { scope, button } = form();
    moveOnto(button);
    fire(button, 'pointerdown');
    t += 4000;
    fire(button, 'pointerup');
    fire(button, 'click', { detail: 1 });
    expect(signals(scope)).toEqual([]);
  });

  it('on a touch screen or with a pen is neither a click without pointer nor a teleport', () => {
    const { scope, button } = form();
    mouseClick(button, 'touch');
    t += 5000;
    mouseClick(button, 'pen');
    expect(signals(scope)).toEqual([]);
    expect(collectEvidence().counts.touches).toBe(2);
  });

  it('who clicks a label is not a click without pointer on its field', () => {
    const host = mount('<div data-wetsign-watch><input type="checkbox" id="c"><label for="c" id="l">Also delete backups</label></div>');
    const label = host.querySelector('#l')!;
    const box = host.querySelector('#c')!;
    moveOnto(label);
    t += 30;
    fire(label, 'pointerdown');
    fire(label, 'pointerup');
    fire(label, 'click', { detail: 1 });
    fire(box, 'click', { detail: 1 });
    expect(signals()).toEqual([]);
  });

  it('who pastes, drops, composes with an input method or uses a keyboard suggestion types no "text without keys"', () => {
    const { scope, name } = form();
    fire(name, 'input', { inputType: 'insertFromPaste', data: 'demo' });
    fire(name, 'input', { inputType: 'insertFromDrop', data: 'demo' });
    fire(name, 'input', { inputType: 'insertReplacementText', data: 'demo' });
    fire(document.body, 'paste');
    fire(name, 'input', { inputType: 'insertText', data: 'demo' }); // a paste reported as typing
    t += 5000;
    fire(name, 'compositionstart');
    fire(name, 'input', { inputType: 'insertCompositionText', data: 'でも', isComposing: true });
    fire(name, 'input', { inputType: 'insertText', data: 'でも', isComposing: true });
    fire(name, 'compositionend');
    t += 5000;
    fire(name, 'pointerdown', { pointerType: 'touch' });
    t += 3000;
    fire(name, 'input', { inputType: 'insertText', data: 'project ' }); // a suggestion tapped on the on-screen keyboard
    expect(signals(scope)).toEqual([]);
  });

  it('whose password manager fills a field, even with its own events, is not flagged', () => {
    const host = mount(
      '<div data-wetsign-watch><input id="pw" type="password"><input id="em" type="email"><input id="tel" type="tel"><input id="user" autocomplete="username"><input id="sec" autocomplete="section-a shipping street-address"></div>',
    );
    for (const id of ['pw', 'em', 'tel', 'user', 'sec']) {
      const f = host.querySelector('#' + id)!;
      fire(f, 'input', { inputType: 'insertText', data: 'filled-in' });
      fire(f, 'input', { inputType: 'insertText', data: 'filled-in' }, true);
      fire(f, 'keydown', { key: 'a' }, true);
    }
    expect(signals()).toEqual([]);
  });

  it('whose page code passes a click on (a custom control) is not an untrusted event', () => {
    const host = mount('<div data-wetsign-watch><span id="fancy">Delete project permanently</span><button id="real" hidden>x</button></div>');
    const fancy = host.querySelector('#fancy')!;
    const real = host.querySelector('#real')!;
    fancy.addEventListener('click', () => fire(real, 'click', {}, true));
    moveOnto(fancy);
    mouseClick(fancy);
    expect(signals()).toEqual([]);
  });

  it('whose cursor appeared over a control by itself is the one way a person may look teleported', () => {
    const { scope, button } = form();
    // No movement at all before the press: the pointer never travelled.
    t += 30;
    fire(button, 'pointerover');
    mouseClick(button);
    expect(signals(scope)).toEqual(['pointer_teleport']);
  });
});

describe('a program', () => {
  it('that clicks through the page (element.click()) makes an untrusted event', () => {
    const { scope, button } = form();
    fire(button, 'click', {}, true);
    expect(signals(scope)).toContain('untrusted_event');
  });

  it('that types or sets text through events makes untrusted events', () => {
    const { name } = form();
    fire(name, 'keydown', { key: 'a' }, true);
    expect(signals()).toEqual(['untrusted_event']);
    resetWatcher(() => t);
    fire(name, 'input', { inputType: 'insertText', data: 'demo' }, true);
    expect(signals()).toEqual(['untrusted_event']);
  });

  it('that presses a control without a pointer press makes a click without pointer', () => {
    const { scope, button } = form();
    fire(button, 'click', { detail: 0 });
    expect(signals(scope)).toEqual(['click_without_pointer']);
  });

  it('that jumps the cursor onto a control makes a pointer teleport', () => {
    const { scope, button } = form();
    t += 16;
    fire(button, 'pointerover');
    fire(button, 'pointermove');
    mouseClick(button);
    expect(signals(scope)).toEqual(['pointer_teleport']);
  });

  it('that inserts text without keystrokes makes text without keys', () => {
    const { scope, name } = form();
    fire(name, 'input', { inputType: 'insertText', data: 'demo' });
    expect(signals(scope)).toEqual(['text_without_keys']);
  });

  it('that types a whole string on one key makes a multi-character key', () => {
    const { scope, name } = form();
    fire(name, 'keydown', { key: 'd' });
    fire(name, 'input', { inputType: 'insertText', data: 'demo' });
    expect(signals(scope)).toEqual(['multi_char_key']);
  });

  it('is not confused with one character that is two UTF-16 units, or an input method key', () => {
    const { scope, name } = form();
    fire(name, 'keydown', { key: '👍' });
    fire(name, 'input', { inputType: 'insertText', data: '👍' });
    fire(name, 'keydown', { key: 'Unidentified', keyCode: 229 });
    fire(name, 'input', { inputType: 'insertText', data: 'demo' });
    expect(signals(scope)).toEqual([]);
  });

  it('is noticed only in watched places, except for the click that triggers a request', () => {
    const host = mount('<button id="plain">Delete project permanently</button><input id="free">');
    fire(host.querySelector('#free')!, 'input', { inputType: 'insertText', data: 'demo' });
    t += 1000;
    fire(host.querySelector('#plain')!, 'click', {}, true);
    expect(signals()).toEqual(['untrusted_event']); // the click just now
    t += 6000;
    expect(signals()).toEqual([]);
  });
});

describe('page-wide signs', () => {
  it('reports navigator.webdriver', () => {
    Object.defineProperty(navigator, 'webdriver', { value: true, configurable: true });
    expect(signals()).toEqual(['webdriver']);
  });

  it('reports a known agent marker, and the list can be changed', () => {
    const el = mount('<div id="claude-phantom-cursor"></div>');
    expect(signals()).toEqual(['agent_marker']);
    el.remove();
    expect(signals()).toEqual([]);
    AGENT_MARKER_IDS.push('my-test-overlay');
    try {
      mount('<div id="my-test-overlay"></div>');
      expect(signals()).toEqual(['agent_marker']);
    } finally {
      AGENT_MARKER_IDS.pop();
    }
  });

  it('counts only events the browser made, and caps the counts', () => {
    for (let i = 0; i < 1200; i++) fire(document.body, 'pointermove');
    fire(document.body, 'pointermove', {}, true);
    fire(document.body, 'keydown', { key: 'x' }, true);
    expect(collectEvidence().counts).toEqual({ pointer_moves: 1000, key_downs: 0, touches: 0 });
  });

  it('fires a bubbling wetsign-signal event, and keeps trap signals for the whole page', () => {
    const { scope } = form();
    const other = mount('<div id="elsewhere"></div>').firstElementChild!;
    const seen: string[] = [];
    document.addEventListener('wetsign-signal', (e) => seen.push((e as CustomEvent<{ signal: string }>).detail.signal));
    recordSignal('decoy_pressed', other);
    expect(seen).toEqual(['decoy_pressed']);
    expect(signals(scope)).toEqual(['decoy_pressed']);
  });

  it('never puts what was typed into the evidence', () => {
    const { name } = form();
    fire(name, 'input', { inputType: 'insertText', data: 'secret-project-name' });
    expect(JSON.stringify(collectEvidence())).not.toContain('secret');
  });
});
