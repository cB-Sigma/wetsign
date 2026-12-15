// Shared test setup: no test reaches the network, and the page watcher and page tokens start afresh.
import { afterEach, beforeEach, vi } from 'vitest';
import { resetEvidence } from '../src/evidence.js';
import { resetWatcher } from '../src/watch.js';

beforeEach(() => {
  // The elements fetch a page token when they appear; without a server, answer that there is none.
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 404, headers: { 'Content-Type': 'application/json' } })));
  // happy-dom reports navigator.webdriver as true; a real person's browser does not.
  Object.defineProperty(navigator, 'webdriver', { value: false, configurable: true });
});

afterEach(() => {
  resetEvidence();
  resetWatcher();
  vi.unstubAllGlobals();
});
