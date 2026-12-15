// @cb-sigma/wetsign-react: React hooks and components for wetsign. Nothing here touches the browser when it is
// imported: the browser package (and its custom elements) is loaded on first use, in the browser only.

export {
  WetsignProvider,
  useWetsignSettings,
  type WetsignProviderProps,
  type WetsignSettings,
  type ApprovedInfo,
  type CaptchaSource,
} from './context.js';
export { useWetsign, type UseWetsign, type UseWetsignOptions, type WetsignFetch } from './useWetsign.js';
export { useWetsignAction, type UseWetsignAction } from './useWetsignAction.js';
export { WetsignButton, GENERIC_LABEL, type WetsignButtonProps } from './WetsignButton.js';
export { WetsignEnroll, type WetsignEnrollProps, type EnrollDetail } from './WetsignEnroll.js';
export { WetsignGuard, type WetsignGuardProps, type TrapKind } from './WetsignGuard.js';
export { WetsignError, isWetsignError } from './errors.js';
export { preloadWetsign } from './load.js';
export type {
  ApprovalView,
  ApproverView,
  Challenge,
  CredentialView,
  Evidence,
  Problem,
  Summary,
  SummaryField,
  WetsignOptions,
} from './types.js';
