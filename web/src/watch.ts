// The page watcher: is a person or a program driving this page?
//
// It listens, passively and in the capture phase on the document, to the SHAPE of input events: whether the browser
// made them (isTrusted), whether a click had a pointer press behind it, whether text arrived with keystrokes. It
// never reads what anyone typed (no field values, no keys beyond Enter and Space), sends nothing by itself and
// stores nothing. Its record is small, in memory, and rolls over: page-level counters and at most a few dozen
// recent observations.
//
// It reports observations, never a verdict: the server scores them. Every observation below has an innocent
// cause too (named next to its rule), which is why most of them only count together.

/** Ids of elements that some browser agents are reported to inject into the pages they drive. Unverified: the
 * list is a guess from public reports and may be wrong or out of date. It is an ordinary array, so a page can
 * add or remove ids. */
export const AGENT_MARKER_IDS: string[] = [
  'claude-agent-glow-border',
  'claude-phantom-cursor',
  'claude-agent-animation-styles',
  'codex-agent-overlay-root',
];

/** Elements whose content is watched closely: inputs inside them may produce per-field observations. */
export const WATCH_SELECTOR = 'wetsign-guard, wetsign-action, [data-wetsign-watch]';
/** The guard's own helper elements (the decoy, the trap checkbox, ...): the guard reports what happens to them. */
const OWN_SELECTOR = '[data-wetsign-own]';

/** What the page saw, as it is sent to the server. */
export interface Evidence {
  /** Observations that are true, by name. */
  signals: Record<string, true>;
  /** How much ordinary interaction the page saw (each capped at 1000). */
  counts: { pointer_moves: number; key_downs: number; touches: number };
}

/** Everything the watcher may report. Names the server does not know still count for something there. */
export type SignalName =
  | 'webdriver'
  | 'untrusted_event'
  | 'agent_marker'
  | 'click_without_pointer'
  | 'text_without_keys'
  | 'pointer_teleport'
  | 'multi_char_key'
  | 'trap_instruction'
  | 'decoy_pressed'
  | 'self_identified'
  | 'hold_skipped';

/** Detail of the bubbling `wetsign-signal` event. */
export interface SignalDetail {
  signal: string;
}

const CAP = 1000;
/** How far back a click looks for the press (pointer, Enter or Space) that caused it. */
const PRESS_LOOKBACK_MS = 1500;
/** How far back pointer_teleport counts mouse movement before the pointer entered the clicked element. */
const TELEPORT_WINDOW_MS = 1500;
/** How long a keystroke vouches for text that arrives after it. */
const KEY_VOUCH_MS = 1000;
/** A touch this recent explains text without keystrokes (an on-screen keyboard's suggestion). */
const TOUCH_TEXT_MS = 10_000;
/** An untrusted event this soon after a person's own event is the page's code passing it on, not an agent. */
const DERIVED_MS = 100;
/** How long the click that started a protected request counts as its trigger. */
const TRIGGER_MS = 5000;
/** How long an observation is kept. */
const KEEP_MS = 10 * 60 * 1000;
const MAX_ENTRIES = 64;

/** Observations that describe the whole page once seen anywhere: they are sent with every protected request. */
const PAGE_WIDE = new Set(['webdriver', 'agent_marker', 'untrusted_event', 'trap_instruction', 'decoy_pressed', 'self_identified']);

/** Text that arrives this way is a paste, a drop, a spelling fix or an input method: not typing, but a person. */
const EXEMPT_INPUT_TYPES = new Set([
  'insertFromPaste',
  'insertFromPasteAsQuotation',
  'insertFromDrop',
  'insertReplacementText',
  'insertCompositionText',
  'insertFromYank',
]);

interface Entry {
  name: string;
  el: Element | null;
  at: number;
  told: number;
}

interface Press {
  el: Element;
  at: number;
  type: string;
}

interface State {
  started: boolean;
  entries: Entry[];
  moves: number[];
  counts: { pointer_moves: number; key_downs: number; touches: number };
  lastDown: Press | null;
  lastUpAt: number;
  lastOver: { el: Element; at: number; before: number } | null;
  lastActivationKey: Press | null;
  pendingKey: { el: Element; at: number; imeLike: boolean } | null;
  lastTouchAt: number;
  lastPasteAt: number;
  composing: boolean;
  lastCompositionAt: number;
  lastPersonEventAt: number;
  lastClick: { el: Element; at: number; signals: string[] } | null;
  own: { since: number } | null;
}

function fresh(): State {
  return {
    started: false,
    entries: [],
    moves: [],
    counts: { pointer_moves: 0, key_downs: 0, touches: 0 },
    lastDown: null,
    lastUpAt: -Infinity,
    lastOver: null,
    lastActivationKey: null,
    pendingKey: null,
    lastTouchAt: -Infinity,
    lastPasteAt: -Infinity,
    composing: false,
    lastCompositionAt: -Infinity,
    lastPersonEventAt: -Infinity,
    lastClick: null,
    own: null,
  };
}

let s: State = fresh();
let clock: () => number = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());
let hasPointerEvents = typeof PointerEvent !== 'undefined';

/** A browser event is made by the browser from real input unless isTrusted is false. Code-made events have it false. */
function trusted(e: Event): boolean {
  return e.isTrusted !== false;
}

function elementOf(t: EventTarget | null): Element | null {
  if (!t || typeof Element === 'undefined') return null;
  if (t instanceof Element) return t;
  return t instanceof Node ? t.parentElement : null;
}

function watched(el: Element): boolean {
  return !!el.closest(WATCH_SELECTOR);
}

function own(el: Element): boolean {
  return !!el.closest(OWN_SELECTOR);
}

/** Two elements belong to one action: one contains the other, a label points at the other, or they share a form. */
function related(a: Element, b: Element, sameForm = false): boolean {
  if (a === b || a.contains(b) || b.contains(a)) return true;
  const label = a.closest('label');
  if (label && (label as HTMLLabelElement).control === b) return true;
  if (sameForm) {
    const fa = (a as HTMLInputElement).form;
    const fb = (b as HTMLButtonElement).form;
    if (fa && fa === fb) return true;
  }
  return false;
}

/**
 * Fields a browser or password manager fills by itself. Text arriving there without keystrokes, and code-made
 * input events (some password managers dispatch their own), say nothing about who is at the keyboard.
 */
export function autofillField(el: Element): boolean {
  if (el instanceof HTMLInputElement && ['password', 'email', 'tel'].includes(el.type)) return true;
  const ac = (el.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/).filter((t) => t && t !== 'off' && t !== 'on');
  if (ac.length) return true;
  for (const sel of [':autofill', ':-webkit-autofill']) {
    try {
      if (el.matches(sel)) return true;
    } catch {
      // an engine without the selector
    }
  }
  return false;
}

function markerPresent(): boolean {
  if (typeof document === 'undefined') return false;
  return AGENT_MARKER_IDS.some((id) => !!id && !!document.getElementById(id));
}

function cap(n: number): number {
  return n >= CAP ? CAP : n + 1;
}

function movesBetween(from: number, to: number): number {
  let n = 0;
  for (const t of s.moves) if (t >= from && t < to) n++;
  return n;
}

function prune(now: number): void {
  s.entries = s.entries.filter((e) => PAGE_WIDE.has(e.name) || now - e.at < KEEP_MS);
  if (s.entries.length > MAX_ENTRIES) s.entries.splice(0, s.entries.length - MAX_ENTRIES);
}

/**
 * Records an observation about el (or the page) and fires a bubbling `wetsign-signal` event from it, with
 * `detail.signal`. The guard uses it for its traps; a page can use it for observations of its own (the server
 * counts names it does not know a little).
 */
export function recordSignal(name: string, el: Element | null = null): void {
  const now = clock();
  prune(now);
  let entry = s.entries.find((e) => e.name === name && e.el === el);
  const tell = !entry || now - entry.told > 1000;
  if (entry) entry.at = now;
  else {
    entry = { name, el, at: now, told: now };
    s.entries.push(entry);
  }
  if (!tell) return;
  entry.told = now;
  const target: EventTarget | null = el && el.isConnected ? el : typeof document !== 'undefined' ? document : null;
  target?.dispatchEvent(new CustomEvent<SignalDetail>('wetsign-signal', { detail: { signal: name }, bubbles: true, composed: true }));
}

/**
 * Runs fn, in which a click the package itself dispatches (the press-and-hold control activating its button) is
 * judged as the person's press that started at `since`.
 */
export function asPersonPress<T>(since: number, fn: () => T): T {
  const prev = s.own;
  s.own = { since };
  try {
    return fn();
  } finally {
    s.own = prev;
  }
}

/** The watcher's clock (performance.now), shared with the guard so their times compare. */
export function now(): number {
  return clock();
}

// ---- listeners ----

function onPointerMove(e: Event): void {
  if (!trusted(e)) return;
  s.counts.pointer_moves = cap(s.counts.pointer_moves);
  const type = (e as PointerEvent).pointerType;
  if (e.type === 'mousemove' || type === 'mouse' || type === undefined) {
    s.moves.push(clock());
    if (s.moves.length > 64) s.moves.shift();
  }
}

function onPointerOver(e: Event): void {
  if (!trusted(e)) return;
  const type = (e as PointerEvent).pointerType;
  if (e.type === 'pointerover' && type && type !== 'mouse') return;
  if (e.type === 'mouseover' && hasPointerEvents) return;
  const el = elementOf(e.target);
  if (!el) return;
  const at = clock();
  s.lastOver = { el, at, before: movesBetween(at - TELEPORT_WINDOW_MS, at) };
}

function onPress(e: Event): void {
  const el = elementOf(e.target);
  if (!el) return;
  if (!trusted(e)) {
    if (e.type !== 'touchstart') untrusted(el);
    return;
  }
  const at = clock();
  if (e.type === 'touchstart') {
    s.lastTouchAt = at;
    if (!hasPointerEvents) s.counts.touches = cap(s.counts.touches);
    return;
  }
  if (e.type === 'mousedown' && hasPointerEvents) return;
  const type = e.type === 'mousedown' ? 'mouse' : (e as PointerEvent).pointerType || 'mouse';
  if (type !== 'mouse') {
    s.lastTouchAt = at;
    s.counts.touches = cap(s.counts.touches);
  }
  s.lastDown = { el, at, type };
}

function onPersonEvent(e: Event): void {
  if (!trusted(e)) return;
  s.lastPersonEventAt = clock();
  if (e.type === 'pointerup' || (e.type === 'mouseup' && !hasPointerEvents)) s.lastUpAt = s.lastPersonEventAt;
}

/**
 * untrusted_event: a click, press, keydown or input event made by code (isTrusted false) on or inside a watched
 * element. An agent that drives the page through its scripts produces these. Not counted: an event the page's own
 * code passes on within 100 ms of a person's event (a custom control forwarding a click), the package's own
 * clicks, and keydown or input in fields a password manager fills (some managers dispatch their own events).
 */
function untrusted(el: Element): void {
  if (s.own || own(el) || !watched(el)) return;
  if (clock() - s.lastPersonEventAt < DERIVED_MS) return;
  recordSignal('untrusted_event', el);
}

function onKeyDown(e: Event): void {
  const el = elementOf(e.target);
  if (!el) return;
  const k = e as KeyboardEvent;
  if (!trusted(e)) {
    if (!autofillField(el)) untrusted(el);
    return;
  }
  const at = clock();
  s.counts.key_downs = cap(s.counts.key_downs);
  if (k.key === 'Enter' || k.key === ' ' || k.key === 'Spacebar') s.lastActivationKey = { el, at, type: 'key' };
  s.pendingKey = { el, at, imeLike: k.isComposing || k.keyCode === 229 || k.key === 'Unidentified' || k.key === 'Process' };
}

function onKeyUp(e: Event): void {
  if (!trusted(e)) return;
  s.lastPersonEventAt = clock();
  const k = e as KeyboardEvent;
  const el = elementOf(e.target);
  // Space activates a button when it is released.
  if (el && (k.key === ' ' || k.key === 'Spacebar')) s.lastActivationKey = { el, at: clock(), type: 'key' };
}

function onComposition(e: Event): void {
  s.composing = e.type !== 'compositionend';
  s.lastCompositionAt = clock();
}

function onPaste(): void {
  s.lastPasteAt = clock();
}

function codePoints(t: string): number {
  return Array.from(t).length;
}

/**
 * text_without_keys: text inserted into a watched field with no keystroke on it in the second before, and no
 * paste, drop or input-method composition behind it. Programs that set field text directly produce it; so do
 * dictation, voice control and some assistive technology, which is why it is a partial signal. Exempt: fields a
 * browser or password manager fills (type password, email or tel; an autocomplete token other than on/off; a
 * field the browser shows as autofilled), the input types of paste, drop, spelling replacement and composition,
 * and text shortly after a touch (an on-screen keyboard's word suggestion).
 *
 * multi_char_key: a keystroke followed by an insertion of more than one character (outside composition and input
 * methods). A key press types one character; tools that "type" whole strings at once produce more.
 */
function onInput(e: Event): void {
  const el = elementOf(e.target);
  if (!el) return;
  if (!trusted(e)) {
    if (!autofillField(el)) untrusted(el);
    return;
  }
  if (own(el) || !watched(el)) return;
  const ie = e as InputEvent;
  const type = ie.inputType || '';
  if (!type.startsWith('insert') || EXEMPT_INPUT_TYPES.has(type)) return;
  const at = clock();
  if (ie.isComposing || s.composing || at - s.lastCompositionAt < 100) return;
  if (autofillField(el)) return;
  const key = s.pendingKey && related(s.pendingKey.el, el) && at - s.pendingKey.at < KEY_VOUCH_MS ? s.pendingKey : null;
  if (!key) {
    if (at - s.lastPasteAt < KEY_VOUCH_MS || at - s.lastTouchAt < TOUCH_TEXT_MS) return;
    recordSignal('text_without_keys', el);
    return;
  }
  // One keystroke vouches for one insertion.
  s.pendingKey = null;
  if (!key.imeLike && codePoints(ie.data || '') > 1) recordSignal('multi_char_key', el);
}

/**
 * The click checks, for every click (kept as the possible trigger of the next protected request) and recorded on
 * watched elements:
 *
 * click_without_pointer: a click with no pointer or mouse press on the same element (or its label) pressed or
 * released in the 1.5 s before, that is not keyboard activation (Enter or Space on it, or Enter in its form) and not part of a touch or
 * pen sequence. Programs that "press" a control through the page or the accessibility tree produce it; so do
 * screen readers, voice control and switch access, which is why it is a partial signal.
 *
 * pointer_teleport: a mouse click whose pointer entered the element with at most one mouse movement in the 1.5 s
 * before it entered: the cursor appeared over the control instead of travelling to it. Never for touch, pen or
 * keyboard. A person whose cursor already rested where the control then appeared can produce it.
 */
function onClick(e: Event): void {
  const el = elementOf(e.target);
  if (!el || own(el)) return;
  const at = clock();
  const signals: string[] = [];
  if (markerPresent()) signals.push('agent_marker');
  const isOwn = !!s.own;
  if (!trusted(e) && !isOwn) {
    if (at - s.lastPersonEventAt >= DERIVED_MS) signals.push('untrusted_event');
  } else {
    const lookback = isOwn ? Math.max(PRESS_LOOKBACK_MS, at - s.own!.since + 500) : PRESS_LOOKBACK_MS;
    const key = s.lastActivationKey;
    const keyboard = !!key && at - key.at < lookback && related(key.el, el, true);
    const touch = at - s.lastTouchAt < lookback;
    // A press counts when it, or its release (a press can be held for long), was recent.
    const d = s.lastDown;
    const recent = !!d && (at - d.at < lookback || (s.lastUpAt >= d.at && at - s.lastUpAt < PRESS_LOOKBACK_MS));
    const down = d && recent && related(d.el, el) ? d : null;
    if (!down && !keyboard && !touch) signals.push('click_without_pointer');
    if (down && down.type === 'mouse' && !keyboard) {
      const over = s.lastOver;
      const before = over && related(over.el, el) ? over.before : movesBetween(down.at - TELEPORT_WINDOW_MS, down.at);
      if (before <= 1) signals.push('pointer_teleport');
    }
  }
  s.lastClick = { el, at, signals };
  if (watched(el)) for (const name of signals) recordSignal(name, el);
}

const LISTENERS: [string, (e: Event) => void][] = [
  ['pointermove', onPointerMove],
  ['mousemove', (e) => !hasPointerEvents && onPointerMove(e)],
  ['pointerover', onPointerOver],
  ['mouseover', onPointerOver],
  ['pointerdown', onPress],
  ['mousedown', onPress],
  ['touchstart', onPress],
  ['pointerup', onPersonEvent],
  ['mouseup', onPersonEvent],
  ['touchend', onPersonEvent],
  ['change', onPersonEvent],
  ['submit', onPersonEvent],
  ['keydown', onKeyDown],
  ['keyup', onKeyUp],
  ['compositionstart', onComposition],
  ['compositionupdate', onComposition],
  ['compositionend', onComposition],
  ['paste', onPaste],
  ['drop', onPaste],
  ['input', onInput],
  ['click', onClick],
];

// A person's click, keydown and input are themselves "person events" for the derived-event rule: they are noted
// before the click, keydown and input checks run, in the same capture pass.
function notePerson(e: Event): void {
  if (trusted(e)) s.lastPersonEventAt = clock();
}

/**
 * Starts the watcher (once; later calls do nothing). It runs on import in a browser and does nothing on a server.
 */
export function startWatching(): void {
  if (s.started || typeof document === 'undefined' || typeof document.addEventListener !== 'function') return;
  s.started = true;
  hasPointerEvents = typeof PointerEvent !== 'undefined';
  const opts: AddEventListenerOptions = { capture: true, passive: true };
  for (const [type, fn] of LISTENERS) {
    document.addEventListener(type, (e) => {
      if (type === 'click' || type === 'keydown' || type === 'input') {
        const wasPerson = trusted(e);
        fn(e);
        if (wasPerson) notePerson(e);
        return;
      }
      fn(e);
    }, opts);
  }
}

/**
 * What the page saw, as it would be sent with a protected request: the observations (page-wide ones, and those on
 * elements inside `target` when it is given, else anywhere), the click that just happened if it is inside target,
 * and the interaction counts. Field values are never part of it.
 */
export function collectEvidence(target?: Element | null): Evidence {
  const at = clock();
  prune(at);
  const signals: Record<string, true> = {};
  if (typeof navigator !== 'undefined' && (navigator as Navigator & { webdriver?: boolean }).webdriver === true) signals.webdriver = true;
  if (markerPresent()) signals.agent_marker = true;
  const inside = (el: Element | null) => !target || !el || target === el || target.contains(el);
  for (const e of s.entries) {
    if (PAGE_WIDE.has(e.name) || inside(e.el)) signals[e.name] = true;
  }
  const c = s.lastClick;
  if (c && at - c.at < TRIGGER_MS && inside(c.el)) for (const name of c.signals) signals[name] = true;
  return { signals, counts: { ...s.counts } };
}

/** For tests: forgets everything, optionally with another clock. The listeners stay. */
export function resetWatcher(newClock?: () => number): void {
  const started = s.started;
  s = fresh();
  s.started = started;
  if (newClock) clock = newClock;
}
