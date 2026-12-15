import { WetsignError } from './errors.js';

import type { BrowserModule } from './types.js';

let loading: Promise<BrowserModule> | undefined;

/**
 * Loads @cb-sigma/wetsign, which registers its custom elements as it loads. It is loaded on first use, in the
 * browser only: the package defines classes that extend HTMLElement, which does not exist during server rendering.
 */
export function loadWetsign(): Promise<BrowserModule> {
  if (typeof window === 'undefined' || typeof customElements === 'undefined') {
    return Promise.reject(new WetsignError('unavailable', 'wetsign needs a browser: it cannot run during server rendering.'));
  }
  if (!loading) {
    loading = import('@cb-sigma/wetsign').catch((e: unknown) => {
      loading = undefined;
      throw e;
    });
  }
  return loading;
}

/** Loads the approval window and the custom elements ahead of time (in the browser). Optional. */
export function preloadWetsign(): Promise<void> {
  return loadWetsign().then(() => undefined);
}
