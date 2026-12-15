// The wire contract, as the page sees it. Everything here comes from the server; the page never invents any of it.

export const PROBLEM_APPROVAL_REQUIRED = 'urn:wetsign:problem:approval-required';
export const PROBLEM_REFUSED = 'urn:wetsign:problem:refused';
export const DEFAULT_ENDPOINT = '/.wetsign/';
export const DEFAULT_RETRY_HEADER = 'Wetsign-Approval';

export interface SummaryField {
  label: string;
  value: string;
}

export interface Summary {
  message: string;
  risk: string;
  site?: string;
  fields?: SummaryField[];
}

export interface ApproverView {
  id: string;
  kind: string;
  label: string;
  tier: number;
  usable: boolean;
}

export interface ApprovalView {
  id: string;
  state: string;
  challenge: string;
  action_digest: string;
  required: { tier: number; verified_separation?: boolean };
  summary: Summary;
  expires_at: number;
  approvers: ApproverView[];
  retry_token?: string;
}

export interface Challenge {
  version: string;
  code: string;
  endpoint: string;
  retry_header: string;
  approval: ApprovalView;
}

export interface Problem {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  wetsign?: { version?: string; code?: string; [k: string]: unknown };
}

/** Options shared by wetsignFetch and the elements. */
export interface WetsignOptions {
  /** The gate's endpoint prefix. Defaults to the challenge's own, then to /.wetsign/. */
  endpoint?: string;
  /** Where a person can set up an approver that is not usable yet. No link is shown without it. */
  enrollUrl?: string;
  /** The fetch implementation to use. Defaults to the global fetch. */
  fetch?: typeof fetch;
  /** Where the approval dialog is attached. Defaults to document.body. */
  container?: HTMLElement;
  /**
   * What the page observed about who is driving it, sent with the first request as the Wetsign-Evidence header
   * (same origin only) for servers that ask only when a request looks automated. On by default; `false` switches
   * it off. An element limits the per-field observations to those inside it.
   */
  evidence?: boolean | Element;
  /**
   * A token from the CAPTCHA the page already runs (reCAPTCHA v3, Turnstile, hCaptcha), or a function returning
   * one (called once per request). Sent with the first request only, as the Wetsign-Captcha header, and only to the
   * page's own origin; dropped unless it is a non-empty string of at most 4096 characters.
   */
  captcha?: string | (() => string | Promise<string>);
  /**
   * Cancels an open approval when it aborts: the dialog closes, the server is told (DELETE), and the call rejects
   * with code "cancelled". A request that was already approved is still sent.
   */
  signal?: AbortSignal;
  /** Called when the approval dialog opens, with the approval the server asked for. */
  onApprovalStart?: (approval: ApprovalView) => void;
}
