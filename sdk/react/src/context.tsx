import { createContext, useContext, useMemo, type ReactNode } from 'react';
import type { WetsignError } from './errors.js';

/** What a completed action looked like, for WetsignProvider's onApproved. */
export interface ApprovedInfo {
  /** The URL the request was sent to. */
  url: string;
  /** The request's method, in capitals. */
  method: string;
}

export interface WetsignSettings {
  /** Where the server's wetsign endpoints live. Defaults to what the server says, then "/.wetsign/". */
  endpoint?: string;
  /** Your page for setting up approvals (the one with <WetsignEnroll>). The approval window links to it. */
  enrollUrl?: string;
  /** Called after a person approved an action and it went through. */
  onApproved?: (response: Response, info: ApprovedInfo) => void;
  /** Called when an action did not happen: cancelled, refused by the server, or not sent. */
  onRefused?: (error: WetsignError) => void;
  /** The fetch to use instead of the global one. */
  fetch?: typeof fetch;
  /**
   * Send what the page observed about who is driving it with each protected request (the Wetsign-Evidence
   * header, same origin only). On by default; false switches it off.
   */
  evidence?: boolean;
  /**
   * A token from the CAPTCHA your page already runs (reCAPTCHA v3, Turnstile, hCaptcha), or a function that gets a
   * fresh one (sync or async), for a server that counts its verdict. Sent with the first request of each action
   * only, as the Wetsign-Captcha header, and only to the page's own origin. `useWetsign({ captcha })` overrides it.
   */
  captcha?: CaptchaSource;
}

/** A CAPTCHA token, or a function returning one (sync or async). */
export type CaptchaSource = string | (() => string | Promise<string>);

export interface WetsignProviderProps extends WetsignSettings {
  children?: ReactNode;
}

const NONE: WetsignSettings = {};

const SettingsContext = createContext<WetsignSettings>(NONE);

/**
 * Settings shared by every wetsign hook and component below it. Optional: without it, everything uses the
 * defaults.
 */
export function WetsignProvider({ endpoint, enrollUrl, onApproved, onRefused, fetch, evidence, captcha, children }: WetsignProviderProps) {
  const value = useMemo<WetsignSettings>(
    () => ({ endpoint, enrollUrl, onApproved, onRefused, fetch, evidence, captcha }),
    [endpoint, enrollUrl, onApproved, onRefused, fetch, evidence, captcha],
  );
  return <SettingsContext.Provider value={value}>{children}</SettingsContext.Provider>;
}

/** The settings from the nearest WetsignProvider, or the defaults. */
export function useWetsignSettings(): WetsignSettings {
  return useContext(SettingsContext);
}
