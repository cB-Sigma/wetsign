// @cb-sigma/wetsign: the browser side of wetsign. A gated request is answered with an approval challenge; this
// package shows the approval to the person, runs the approver they choose and sends the same request again.

import { WetsignAction } from './action.js';
import { WetsignDialog } from './dialog.js';
import { WetsignEnroll } from './enroll.js';
import { WetsignGuard } from './guard.js';
import { startWatching } from './watch.js';

export { wetsignFetch, approve } from './fetch.js';
export { WetsignError, isWetsignError } from './errors.js';
export { readChallenge, readProblem, GateClient } from './api.js';
export { toB64url, fromB64url } from './b64.js';
export { WetsignAction, GENERIC_LABEL, type SuccessDetail, type RefusedDetail } from './action.js';
export { WetsignDialog, TIER_WORDS, ADVISORY, approveName } from './dialog.js';
export { WetsignEnroll, type CredentialView } from './enroll.js';
export {
  WetsignGuard,
  safeTrapHref,
  STOP_NOTICE,
  TRAP_TEXT,
  TRAP_LABEL,
  DECOY_LABEL,
  ASK_TEXT,
  ASK_THANKS,
  HOLD_HINT,
  type TrapDetail,
  type TrapKind,
} from './guard.js';
export {
  AGENT_MARKER_IDS,
  WATCH_SELECTOR,
  collectEvidence,
  recordSignal,
  startWatching,
  type Evidence,
  type SignalDetail,
  type SignalName,
} from './watch.js';
export { EVIDENCE_HEADER, prepareEvidence, type PrepareOptions } from './evidence.js';
export { CAPTCHA_HEADER, type CaptchaSource } from './captcha.js';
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
    ['wetsign-guard', WetsignGuard],
  ];
  for (const [name, ctor] of all) {
    if (!customElements.get(name)) customElements.define(name, ctor);
  }
}

defineElements();
// The watcher starts with the package (passive listeners only; nothing is sent until a protected request).
startWatching();
