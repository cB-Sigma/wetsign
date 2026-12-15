import type { IncomingMessage } from 'node:http';

/** A duration the engine reads: a string such as "90s", "5m" or "24h", or a number of milliseconds. */
export type Duration = string | number;

/** Who is signed in, as your own sign-in knows it. */
export interface Identity {
  /** A stable ID of the signed-in person (user ID, email...). */
  subject: string;
  /**
   * When the person last signed in interactively, as a Date or as seconds since 1970. Needed only for adding or
   * removing a passkey, security key or phone: that requires a sign-in from the last few minutes.
   */
  authTime?: Date | number;
}

/** Your function that says who a request belongs to. Return null (or undefined) for a signed-out visitor. */
export type IdentifyFn<Req> = (req: Req) => Identity | null | undefined | Promise<Identity | null | undefined>;

/** An audit event the engine writes for every challenge, approval, refusal and release. */
export interface AuditEvent {
  event: string;
  [key: string]: unknown;
}

/**
 * A CAPTCHA service you already run, asked about routes with when: 'suspected'. Experimental: tested against fakes of
 * each service only. The page sends the service's token in the Wetsign-Captcha header.
 */
export interface ScoreSource {
  type: 'recaptcha' | 'turnstile' | 'hcaptcha';
  /** The secret key: exactly one of the name of an environment variable that holds it, or a file that does. */
  secretEnv?: string;
  secretFile?: string;
  /** The host names the token may have been solved on, such as ['portal.example']. Required. */
  hostnames: string[];
  /** When set, the action the service reports must be this one. */
  action?: string;
  /** hCaptcha only: the site key, sent so hCaptcha refuses a token from another site. */
  siteKey?: string;
  /** How long ago the challenge may have been solved. Default "2m". */
  maxAge?: Duration;
  /** How long to wait for the service. Default "5s". */
  timeout?: Duration;
  /** Replaces the service's verification URL (a regional one, or a local fake in tests). https only, except on loopback. */
  endpoint?: string;
}

/** What decides whether a request looks automated, on routes with when: 'suspected'. */
export interface ScoreOptions {
  /** wetsign's own reading of what the page observed. Default true; with false, at least one source is required. */
  builtin?: boolean;
  /** CAPTCHA services; each is asked and the worst score stands. */
  sources?: ScoreSource[];
}

export interface WetsignOptions<Req extends IncomingMessage = IncomingMessage> {
  /** Your site's name. It is shown to the person in every approval: "Example portal asks you to...". */
  site: string;
  /** Where your pages are served from, such as "https://portal.example". Several are allowed; the first is the main one. */
  origin: string | string[];
  /** Says who is signed in. */
  identify: IdentifyFn<Req>;

  /** Path of the approval endpoints. Default "/.wetsign/". */
  prefix?: string;

  // ---- the built-in approver: passkeys, security keys and phones ----
  /** The passkey domain. Default: the host name of the first origin. */
  rpId?: string;
  /** The name authenticators show. Default: site. */
  rpName?: string;
  /** The origin phones open the approval page on, when it differs from the first origin. It must be in origin too. */
  phoneOrigin?: string;
  /** Set false to switch passkeys on this computer off. */
  passkey?: boolean;
  /** Set false to switch phone approval off. */
  phone?: boolean;
  /** How long a newly added passkey, key or phone waits before it can approve. Default "24h". */
  coolDown?: Duration;
  /**
   * For demos and local trials only: a newly added passkey, key or phone can approve at once (no coolDown). With it,
   * anyone riding a signed-in session can add a passkey and approve with it straight away. Overrides coolDown.
   */
  noCoolDown?: boolean;
  /** How recent the sign-in must be to add or remove a passkey, key or phone. Default "5m". */
  freshSignIn?: Duration;
  /** Turns security keys on: the makers' root certificates and the key models you accept. */
  hardwareKeys?: { rootsFile: string; aaguids: string[]; requireUserVerification?: boolean };
  /** Refuse the phone page in a browser that is signed in to your site (that is the computer, not a phone). */
  refusePhoneInSignedInBrowser?: boolean;
  /** Where enrolled public keys are kept. Default "memory" (lost on restart), or "file" when credentialsFile is set. */
  credentials?: 'memory' | 'file' | 'postgres';
  /** A file that keeps enrolled public keys across restarts. */
  credentialsFile?: string;

  // ---- limits ----
  /** How long a person has to approve. Default "3m", at most "15m". */
  challengeTtl?: Duration;
  /** How long after approving the request must be sent again. */
  redeemWindow?: Duration;
  /** The largest protected request body, in bytes. Default 1 MiB. */
  maxBody?: number;
  /** Challenges per person per minute. */
  maxPerMinute?: number;

  // ---- shared state and integrations (camelCase; converted to the engine's configuration) ----
  /** Pending approvals in Redis or Postgres, so several servers share them: { redis: { address, passwordFile, ... } }. */
  state?: Record<string, unknown>;
  /** Receipt signing: { issuer, keyFile } or { transit: { ... } }. */
  receipts?: Record<string, unknown>;
  /** Other approvers: { oidc: [...], duo: {...}, byo: [...] }. */
  approvers?: Record<string, unknown>;
  /** Lowers an approver's level by its ID. */
  caps?: Record<string, 1 | 2 | 3>;
  /** Policy service: { opa: {...} } or { authzen: {...} }. */
  policy?: Record<string, unknown>;
  /** Audit webhook: { webhook: { url, timeout } }. */
  audit?: Record<string, unknown>;
  hopKeyFile?: string;
  /** Scores for when: 'suspected': { builtin, sources: [{ type: 'turnstile', secretEnv, hostnames }] }. */
  score?: ScoreOptions;
  /** Anything else, in the engine's own configuration format (snake_case). Merged last, over everything above. */
  engineConfig?: Record<string, unknown>;

  // ---- the engine process ----
  /** Path of the wetsign program. Default: WETSIGN_BIN, then the platform package, then PATH. */
  binary?: string;
  /** Receives every audit event. Default: each event is written to standard output as one JSON line. */
  onAudit?: (event: AuditEvent, line: string) => void;
  /** Receives the engine's log lines. Default: written to standard error. */
  onLog?: (line: string) => void;
  /** How long to wait for the engine's answer, in milliseconds. Default 10000. */
  timeout?: number;
  /** How long the engine may take to start, in milliseconds. Default 15000. */
  startTimeout?: number;
  /** The first wait before restarting a stopped engine, in milliseconds; it doubles up to 30 s. Default 500. */
  restartDelay?: number;
}

const durationKeys = new Set(['cool_down', 'fresh_sign_in', 'challenge_ttl', 'redeem_window', 'timeout', 'max_age']);

function snake(key: string): string {
  return key.replace(/[A-Z]/g, (c) => '_' + c.toLowerCase());
}

/** Converts camelCase keys to the engine's snake_case, recursively. Numbers given for durations become milliseconds. */
export function toEngineKeys(v: unknown, key = ''): unknown {
  if (Array.isArray(v)) return v.map((x) => toEngineKeys(x));
  if (typeof v === 'number' && durationKeys.has(key)) return `${v}ms`;
  if (v === null || typeof v !== 'object') return v;
  const out: Record<string, unknown> = {};
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
    if (val === undefined) continue;
    const sk = snake(k);
    out[sk] = toEngineKeys(val, sk);
  }
  return out;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Deep merge; b wins. Arrays are replaced, not merged. */
export function merge(a: Record<string, unknown>, b: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...a };
  for (const [k, v] of Object.entries(b)) {
    out[k] = isPlainObject(v) && isPlainObject(out[k]) ? merge(out[k] as Record<string, unknown>, v) : v;
  }
  return out;
}

export function origins(o: string | string[]): string[] {
  const list = (Array.isArray(o) ? o : [o]).map((s) => s.replace(/\/+$/, ''));
  if (list.length === 0 || list.some((s) => typeof s !== 'string' || s === '')) {
    throw new TypeError('wetsign: origin is required, such as "https://portal.example"');
  }
  for (const s of list) {
    let u: URL;
    try {
      u = new URL(s);
    } catch {
      throw new TypeError(`wetsign: origin ${JSON.stringify(s)} is not a URL such as "https://portal.example"`);
    }
    if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.pathname !== '/' || u.search || u.hash) {
      throw new TypeError(`wetsign: origin ${JSON.stringify(s)} must be a scheme and host only, such as "https://portal.example"`);
    }
  }
  return list;
}

export function normalizePrefix(p: string | undefined): string {
  let s = p ?? '/.wetsign/';
  if (!s.startsWith('/')) s = '/' + s;
  if (!s.endsWith('/')) s += '/';
  return s;
}

/** Builds the engine's configuration document from the options. */
export function engineConfig(o: WetsignOptions<never>): Record<string, unknown> {
  if (!o || typeof o.site !== 'string' || o.site.trim() === '') {
    throw new TypeError('wetsign: site is required: it names your site in every approval');
  }
  const list = origins(o.origin);
  if (o.noCoolDown !== undefined && typeof o.noCoolDown !== 'boolean') {
    throw new TypeError('wetsign: noCoolDown must be true or false');
  }
  if (o.score !== undefined) {
    const sources = o.score?.sources ?? [];
    if (!Array.isArray(sources) || sources.some((x) => !x || !['recaptcha', 'turnstile', 'hcaptcha'].includes(x.type))) {
      throw new TypeError("wetsign: score.sources[].type must be 'recaptcha', 'turnstile' or 'hcaptcha'");
    }
  }
  const builtin: Record<string, unknown> = {
    rp_id: o.rpId ?? new URL(list[0]).hostname,
    rp_name: o.rpName,
    phone_origin: o.phoneOrigin,
    passkey: o.passkey,
    phone: o.phone,
    cool_down: o.coolDown,
    no_cool_down: o.noCoolDown === true ? true : undefined,
    fresh_sign_in: o.freshSignIn,
    hardware_keys: o.hardwareKeys,
    refuse_phone_in_signed_in_browser: o.refusePhoneInSignedInBrowser,
    credentials: o.credentials ?? (o.credentialsFile ? 'file' : undefined),
    credentials_file: o.credentialsFile,
  };
  const cfg: Record<string, unknown> = {
    site: o.site,
    mode: 'engine',
    origins: list,
    prefix: normalizePrefix(o.prefix),
    challenge_ttl: o.challengeTtl,
    redeem_window: o.redeemWindow,
    max_body: o.maxBody,
    max_per_minute: o.maxPerMinute,
    approvers: { ...(toEngineKeys(o.approvers ?? {}) as Record<string, unknown>), builtin: toEngineKeys(builtin) },
    state: o.state,
    receipts: o.receipts,
    policy: o.policy,
    audit: o.audit,
    hop_key_file: o.hopKeyFile,
    score: o.score,
  };
  const converted = toEngineKeys(cfg) as Record<string, unknown>;
  // Caps are keyed by approver IDs, which are names, not settings: they are passed unchanged.
  if (o.caps) converted.caps = { ...o.caps };
  return o.engineConfig ? merge(converted, o.engineConfig) : converted;
}
