// The Wetsign-Captcha header: a token from the CAPTCHA the page already runs (reCAPTCHA v3, Turnstile, hCaptcha),
// which the server asks the CAPTCHA service about when a route asks only when a request looks automated.

import { sameOrigin } from './evidence.js';

export const CAPTCHA_HEADER = 'Wetsign-Captcha';

/** The longest token sent. Longer values are dropped, as are empty ones. */
export const CAPTCHA_MAX = 4096;

/** A CAPTCHA token, or a function that gets a fresh one (sync or async). */
export type CaptchaSource = string | (() => string | Promise<string>);

/**
 * The Wetsign-Captcha value for one request to url, or undefined when none should be sent: the URL is on another
 * origin, or the token is not a non-empty string of at most 4096 visible characters. A function is called once,
 * and only for a request to the page's own origin; if it throws, no token is sent (the server then counts the
 * token as missing, which is safe).
 */
export async function captchaHeader(url: string, source: CaptchaSource | undefined): Promise<string | undefined> {
  if (source === undefined || source === null || !sameOrigin(url)) return undefined;
  let value: unknown = source;
  if (typeof source === 'function') {
    try {
      value = await source();
    } catch (e) {
      console.warn('wetsign: the captcha function threw; the request is sent without a CAPTCHA token.', e);
      return undefined;
    }
  }
  // Visible ASCII only: anything else could not go in a header (fetch would throw) and is no CAPTCHA token.
  if (typeof value !== 'string' || value.length === 0 || value.length > CAPTCHA_MAX || !/^[\x21-\x7e]+$/.test(value)) {
    return undefined;
  }
  return value;
}
