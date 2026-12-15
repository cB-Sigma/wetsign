// @cb-sigma/wetsign: the browser side of wetsign. A gated request is answered with an approval challenge; this
// package shows the approval to the person, runs the approver they choose and sends the same request again.

import { WetsignAction } from './action.js';
import { WetsignDialog } from './dialog.js';
import { WetsignEnroll } from './enroll.js';

export { wetsignFetch, approve } from './fetch.js';
export { WetsignError, isWetsignError } from './errors.js';
export { readChallenge, readProblem, GateClient } from './api.js';
export { toB64url, fromB64url } from './b64.js';
export { WetsignAction, GENERIC_LABEL, type SuccessDetail, type RefusedDetail } from './action.js';
export { WetsignDialog, TIER_WORDS, ADVISORY, approveName } from './dialog.js';
export { WetsignEnroll, type CredentialView } from './enroll.js';
export {
  PROBLEM_APPROVAL_REQUIRED,
  PROBLEM_REFUSED,
  DEFAULT_ENDPOINT,
  DEFAULT_RETRY_HEADER,
  type ApprovalView,
  type ApproverView,
  type Challenge,
  type Problem,
  type Summary,
  type SummaryField,
  type WetsignOptions,
} from './types.js';

/** Registers the custom elements. It runs on import and is safe to call again. */
export function defineElements(): void {
  if (typeof customElements === 'undefined') return;
  const all: [string, CustomElementConstructor][] = [
    ['wetsign-dialog', WetsignDialog],
    ['wetsign-action', WetsignAction],
    ['wetsign-enroll', WetsignEnroll],
  ];
  for (const [name, ctor] of all) {
    if (!customElements.get(name)) customElements.define(name, ctor);
  }
}

defineElements();
