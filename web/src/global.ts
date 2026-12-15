// The script the gate serves at {prefix}wetsign.js: a plain <script src> registers the elements and exposes
// window.wetsign for pages without a bundler.

import { WetsignError, approve, collectEvidence, prepareEvidence, wetsignFetch } from './index.js';

declare global {
  interface Window {
    wetsign?: {
      fetch: typeof wetsignFetch;
      approve: typeof approve;
      WetsignError: typeof WetsignError;
      collectEvidence: typeof collectEvidence;
      prepareEvidence: typeof prepareEvidence;
    };
  }
}

if (typeof window !== 'undefined' && !window.wetsign) {
  window.wetsign = Object.freeze({ fetch: wetsignFetch, approve, WetsignError, collectEvidence, prepareEvidence });
}
