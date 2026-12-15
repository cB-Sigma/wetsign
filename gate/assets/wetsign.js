// wetsign web component. Generated from web/ by `make web`: do not edit.
"use strict";
(() => {
  // src/errors.ts
  var WetsignError = class extends Error {
    code;
    detail;
    status;
    response;
    constructor(code, detail, opts = {}) {
      super(detail || code);
      this.name = code === "cancelled" ? "AbortError" : "WetsignError";
      this.code = code;
      this.detail = detail;
      this.status = opts.status ?? 0;
      this.response = opts.response;
    }
  };

  // src/types.ts
  var PROBLEM_APPROVAL_REQUIRED = "urn:wetsign:problem:approval-required";
  var PROBLEM_REFUSED = "urn:wetsign:problem:refused";
  var DEFAULT_ENDPOINT = "/.wetsign/";
  var DEFAULT_RETRY_HEADER = "Wetsign-Approval";

  // src/api.ts
  async function readProblem(res) {
    const ct = (res.headers.get("Content-Type") || "").toLowerCase();
    if (!ct.includes("json")) return null;
    try {
      const body = await res.clone().json();
      return body && typeof body === "object" ? body : null;
    } catch {
      return null;
    }
  }
  async function readChallenge(res) {
    if (res.status !== 401) return null;
    const p = await readProblem(res);
    if (!p || p.type !== PROBLEM_APPROVAL_REQUIRED) return null;
    const ws = p.wetsign;
    const a = ws?.approval;
    if (!ws || !a || typeof a !== "object" || typeof a.id !== "string" || a.id === "") return null;
    if (!a.summary || typeof a.summary.message !== "string") return null;
    return {
      version: String(ws.version ?? ""),
      code: String(ws.code ?? ""),
      endpoint: typeof ws.endpoint === "string" ? ws.endpoint : "",
      retry_header: typeof ws.retry_header === "string" ? ws.retry_header : "",
      approval: { ...a, approvers: Array.isArray(a.approvers) ? a.approvers : [] }
    };
  }
  function problemError(p, res, fallback = "refused") {
    const code = p && p.type === PROBLEM_REFUSED && typeof p.wetsign?.code === "string" && p.wetsign.code || fallback;
    const detail = p && typeof p.detail === "string" && p.detail || res.statusText || "The request was refused.";
    return new WetsignError(code, detail, { status: res.status, response: res });
  }
  function normalizeEndpoint(e, fromServer = false) {
    let s = (e || "").trim();
    if (!s) return DEFAULT_ENDPOINT;
    if (fromServer && (!s.startsWith("/") || s.startsWith("//"))) return DEFAULT_ENDPOINT;
    if (!s.endsWith("/")) s += "/";
    return s;
  }
  var GateClient = class {
    endpoint;
    #fetch;
    constructor(endpoint, fetchImpl) {
      this.endpoint = normalizeEndpoint(endpoint);
      this.#fetch = fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
    }
    async call(method, path, body, signal) {
      const init = { method, credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" } };
      if (body !== void 0) {
        init.headers = { Accept: "application/json", "Content-Type": "application/json" };
        init.body = JSON.stringify(body);
      }
      if (signal) init.signal = signal;
      let res;
      try {
        res = await this.#fetch(this.endpoint + path, init);
      } catch (e) {
        if (e instanceof DOMException && e.name === "AbortError") throw e;
        throw new WetsignError("network", "The approval service could not be reached.");
      }
      if (!res.ok) throw problemError(await readProblem(res), res, "http_" + res.status);
      if (res.status === 204) return void 0;
      try {
        return await res.json();
      } catch {
        throw new WetsignError("protocol", "The approval service sent an unreadable answer.", { status: res.status });
      }
    }
    start(id, approver) {
      return this.call("POST", "approvals/" + encodeURIComponent(id) + "/start", { approver });
    }
    complete(id, approver, response) {
      return this.call("POST", "approvals/" + encodeURIComponent(id) + "/complete", { approver, response });
    }
    status(id, signal) {
      return this.call("GET", "approvals/" + encodeURIComponent(id), void 0, signal);
    }
    cancel(id) {
      return this.call("DELETE", "approvals/" + encodeURIComponent(id));
    }
  };

  // src/body.ts
  var MULTIPART = "wetsign cannot send FormData or multipart bodies: the browser picks a new multipart boundary on every attempt, so the retry would not be byte-identical to the approved request and the gate would refuse it. Send a string, URLSearchParams, JSON text, an ArrayBuffer, a typed array or a Blob instead.";
  var STREAM = "wetsign cannot send a stream body: it must read the body once and send the same bytes again after approval. Send a string, URLSearchParams, JSON text, an ArrayBuffer, a typed array or a Blob instead.";
  function copy(view) {
    const src = view instanceof ArrayBuffer ? new Uint8Array(view) : new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
    const out = new Uint8Array(new ArrayBuffer(src.byteLength));
    out.set(src);
    return out;
  }
  async function bodyBytes(body) {
    if (body === void 0 || body === null) return { bytes: void 0, type: "" };
    if (typeof FormData !== "undefined" && body instanceof FormData) throw new WetsignError("unsupported_body", MULTIPART);
    if (typeof ReadableStream !== "undefined" && body instanceof ReadableStream) throw new WetsignError("unsupported_body", STREAM);
    if (typeof body === "string") return { bytes: copy(new TextEncoder().encode(body)), type: "text/plain;charset=UTF-8" };
    if (body instanceof URLSearchParams) {
      return { bytes: copy(new TextEncoder().encode(body.toString())), type: "application/x-www-form-urlencoded;charset=UTF-8" };
    }
    if (body instanceof ArrayBuffer) return { bytes: copy(body), type: "" };
    if (ArrayBuffer.isView(body)) return { bytes: copy(body), type: "" };
    if (typeof Blob !== "undefined" && body instanceof Blob) {
      if (/^multipart\//i.test(body.type)) throw new WetsignError("unsupported_body", MULTIPART);
      return { bytes: copy(await body.arrayBuffer()), type: body.type };
    }
    throw new WetsignError(
      "unsupported_body",
      "wetsign can send only a string, URLSearchParams, an ArrayBuffer, a typed array or a Blob as a request body."
    );
  }
  async function prepare(input, init = {}) {
    const { body: initBody, headers: initHeaders, method: initMethod, ...rest } = init;
    let url;
    let method = "GET";
    const headers = new Headers();
    let bytes;
    let type = "";
    if (typeof Request !== "undefined" && input instanceof Request) {
      url = input.url;
      method = input.method;
      input.headers.forEach((v, k) => headers.set(k, v));
      const base = { credentials: input.credentials, cache: input.cache, redirect: input.redirect, mode: input.mode };
      Object.assign(rest, { ...base, ...rest });
      if (initBody === void 0 && input.body !== null) {
        if (/^multipart\//i.test(input.headers.get("Content-Type") || "")) throw new WetsignError("unsupported_body", MULTIPART);
        bytes = copy(await input.clone().arrayBuffer());
      }
    } else {
      url = String(input);
    }
    if (initMethod) method = initMethod;
    if (initHeaders) new Headers(initHeaders).forEach((v, k) => headers.set(k, v));
    if (initBody !== void 0 && initBody !== null) {
      ({ bytes, type } = await bodyBytes(initBody));
    }
    if (/^multipart\//i.test(headers.get("Content-Type") || "")) throw new WetsignError("unsupported_body", MULTIPART);
    if (bytes && type && !headers.has("Content-Type")) headers.set("Content-Type", type);
    return { url, method: method.toUpperCase(), headers, body: bytes, rest };
  }
  function initFor(p, extra) {
    const headers = new Headers(p.headers);
    if (extra) for (const [k, v] of Object.entries(extra)) headers.set(k, v);
    const init = { ...p.rest, method: p.method, headers };
    if (p.body) init.body = p.body;
    return init;
  }

  // src/b64.ts
  function toB64url(data) {
    const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    let bin = "";
    for (let i = 0; i < bytes.length; i += 32768) {
      bin += String.fromCharCode(...bytes.subarray(i, i + 32768));
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function fromB64url(s) {
    if (!/^[A-Za-z0-9_-]*={0,2}$/.test(s)) throw new TypeError("wetsign: not base64url");
    const plain = s.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
    const padded = plain + "===".slice((plain.length + 3) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function utf8ToB64(s) {
    const bytes = new TextEncoder().encode(s);
    let bin = "";
    for (let i = 0; i < bytes.length; i += 32768) {
      bin += String.fromCharCode(...bytes.subarray(i, i + 32768));
    }
    return btoa(bin);
  }

  // src/dom.ts
  function h(tag, attrs = {}, ...children) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === void 0 || v === false) continue;
      el.setAttribute(k, v === true ? "" : v);
    }
    for (const c of children) {
      if (c === null || c === void 0 || c === false) continue;
      el.append(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return el;
  }
  function sleep(ms, signal) {
    return new Promise((resolve) => {
      if (signal.aborted) return resolve(false);
      const t = setTimeout(() => {
        signal.removeEventListener("abort", onAbort);
        resolve(true);
      }, ms);
      const onAbort = () => {
        clearTimeout(t);
        resolve(false);
      };
      signal.addEventListener("abort", onAbort, { once: true });
    });
  }

  // src/style.ts
  var sheets = /* @__PURE__ */ new Map();
  function applyStyles(root, css3) {
    try {
      if (typeof CSSStyleSheet !== "undefined" && "adoptedStyleSheets" in root) {
        let sheet = sheets.get(css3);
        if (!sheet) {
          sheet = new CSSStyleSheet();
          sheet.replaceSync(css3);
          sheets.set(css3, sheet);
        }
        root.adoptedStyleSheets = [sheet];
        return;
      }
    } catch {
    }
    const style = document.createElement("style");
    style.textContent = css3;
    root.append(style);
  }
  var baseCSS = `
:host {
  color-scheme: light dark;
  --_accent: var(--wetsign-accent, #0b57d0);
  --_accent-fg: var(--wetsign-accent-text, #fff);
  --_bg: var(--wetsign-background, Canvas);
  --_fg: var(--wetsign-text, CanvasText);
  --_muted: var(--wetsign-muted, GrayText);
  --_border: var(--wetsign-border, color-mix(in srgb, CanvasText 25%, transparent));
  --_danger: var(--wetsign-danger, #b3261e);
  --_radius: var(--wetsign-radius, 8px);
  font-family: var(--wetsign-font, system-ui, sans-serif);
}
button {
  font: inherit;
  padding: 0.55em 1em;
  border-radius: var(--_radius);
  border: 1px solid var(--_border);
  background: var(--_bg);
  color: var(--_fg);
  cursor: pointer;
  text-align: start;
}
button.primary {
  background: var(--_accent);
  color: var(--_accent-fg);
  border-color: var(--_accent);
}
button:disabled { opacity: 0.55; cursor: not-allowed; }
button:focus-visible, a:focus-visible, input:focus-visible { outline: 3px solid var(--_accent); outline-offset: 2px; }
a { color: var(--_accent); }
.muted { color: var(--_muted); }
.error { color: var(--_danger); }
[hidden] { display: none !important; }
img.qr { display: block; width: 220px; height: 220px; background: #fff; padding: 8px; border-radius: var(--_radius); }
`;

  // src/webauthn.ts
  function descriptor(c) {
    const d = { type: "public-key", id: fromB64url(c.id) };
    if (Array.isArray(c.transports)) d.transports = c.transports;
    return d;
  }
  function requestOptions(o) {
    if (!o || typeof o.challenge !== "string") throw new TypeError("wetsign: no WebAuthn challenge");
    const out = {
      challenge: fromB64url(o.challenge),
      allowCredentials: (o.allowCredentials || []).map(descriptor)
    };
    if (o.rpId) out.rpId = o.rpId;
    if (typeof o.timeout === "number") out.timeout = o.timeout;
    if (o.userVerification) out.userVerification = o.userVerification;
    return out;
  }
  function creationOptions(o) {
    if (!o || typeof o.challenge !== "string" || !o.user || !o.rp) throw new TypeError("wetsign: incomplete creation options");
    const out = {
      challenge: fromB64url(o.challenge),
      rp: o.rp.id ? { id: o.rp.id, name: o.rp.name } : { name: o.rp.name },
      user: { id: fromB64url(o.user.id), name: o.user.name, displayName: o.user.displayName },
      pubKeyCredParams: (o.pubKeyCredParams || []).map((p) => ({ type: "public-key", alg: p.alg })),
      excludeCredentials: (o.excludeCredentials || []).map(descriptor)
    };
    if (typeof o.timeout === "number") out.timeout = o.timeout;
    if (o.authenticatorSelection) out.authenticatorSelection = o.authenticatorSelection;
    if (o.attestation) out.attestation = o.attestation;
    return out;
  }
  function assertionJSON(c) {
    const r = c.response;
    const response = {
      clientDataJSON: toB64url(r.clientDataJSON),
      authenticatorData: toB64url(r.authenticatorData),
      signature: toB64url(r.signature)
    };
    if (r.userHandle && r.userHandle.byteLength > 0) response.userHandle = toB64url(r.userHandle);
    return { id: c.id, rawId: toB64url(c.rawId), type: c.type, response };
  }
  function attestationJSON(c) {
    const r = c.response;
    const response = {
      clientDataJSON: toB64url(r.clientDataJSON),
      attestationObject: toB64url(r.attestationObject)
    };
    if (typeof r.getTransports === "function") response.transports = r.getTransports();
    const out = { id: c.id, rawId: toB64url(c.rawId), type: c.type, response };
    if (c.authenticatorAttachment) out.authenticatorAttachment = c.authenticatorAttachment;
    return out;
  }
  function publicKeyOf(client) {
    if (!client || typeof client !== "object") return null;
    const pk = client.publicKey;
    return pk && typeof pk === "object" ? pk : null;
  }

  // src/dialog.ts
  var TIER_WORDS = {
    1: "Confirm on this device",
    2: "Touch your security key",
    3: "Approve on your phone"
  };
  var ADVISORY = "This step must be completed by a person.";
  var POLL_MS = 1500;
  var SVG_START = /^\s*<svg[\s>]/;
  var CODE_REJECTED = "That code was not accepted. Check the message and try again.";
  function wantsCode(client) {
    return !!client && typeof client === "object" && client.input === "code";
  }
  function approveName(a, message) {
    let prefix;
    switch (a.kind) {
      case "webauthn":
        prefix = "Approve with passkey";
        break;
      case "webauthn-key":
        prefix = "Approve with security key";
        break;
      case "phone":
        prefix = "Approve on your phone";
        break;
      default:
        prefix = "Approve with " + (a.label || a.kind);
    }
    return prefix + ": " + message;
  }
  function notReadyHint(kind) {
    switch (kind) {
      case "webauthn":
        return "Not ready: no passkey is set up for your account, or a new one is still in its waiting period.";
      case "webauthn-key":
        return "Not ready: no security key is set up for your account, or a new one is still in its waiting period.";
      case "phone":
        return "Not ready: no phone is set up for your account, or a new one is still in its waiting period.";
      default:
        return "Not available for your account.";
    }
  }
  function refusalText(e) {
    if (!(e instanceof WetsignError)) return "Something went wrong. Nothing was done.";
    switch (e.code) {
      case "not_enrolled":
        return "This way of approving is not set up for your account yet.";
      case "cooling_down":
        return "Your new credential cannot approve yet: it is still in its waiting period.";
      case "tier_too_low":
        return "This way of approving is not strong enough for this action.";
      case "attempt_rejected":
        return "That approval was not accepted. Nothing was done; you can try again.";
      case "denied":
        return "The approval was refused. Nothing was done.";
      case "not_pending":
        return "This approval is no longer pending. Nothing was done.";
      case "rate_limited":
        return "Too many approval requests. Wait a minute, then try again.";
      default:
        return e.detail || "The request was refused. Nothing was done.";
    }
  }
  var css = baseCSS + `
dialog {
  box-sizing: border-box;
  width: min(34rem, calc(100vw - 2rem));
  max-height: calc(100vh - 2rem);
  overflow: auto;
  padding: 1.25rem 1.5rem;
  border: 1px solid var(--_border);
  border-radius: calc(var(--_radius) * 1.5);
  background: var(--_bg);
  color: var(--_fg);
  box-shadow: 0 12px 40px rgb(0 0 0 / 0.3);
}
dialog::backdrop { background: rgb(0 0 0 / 0.45); }
.site { margin: 0; font-size: 0.9em; color: var(--_muted); }
h2 { margin: 0.25rem 0 0.75rem; font-size: 1.35em; line-height: 1.25; }
h2:focus { outline: none; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; margin: 0 0 0.75rem; }
dt { color: var(--_muted); }
dd { margin: 0; font-weight: 600; overflow-wrap: anywhere; }
.tier { margin: 0 0 0.25rem; }
.advisory { margin: 0 0 1rem; font-weight: 600; }
ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 0.5rem; }
li button { width: 100%; }
.hint { display: block; font-size: 0.85em; color: var(--_muted); margin-top: 0.2rem; }
.status:empty { display: none; }
.status { margin: 0.75rem 0 0; }
.footer { display: flex; justify-content: space-between; align-items: center; gap: 1rem; margin-top: 1rem; flex-wrap: wrap; }
.countdown { font-size: 0.9em; color: var(--_muted); font-variant-numeric: tabular-nums; }
.screen > * + * { margin-top: 0.75rem; }
.screen p { margin-bottom: 0; }
.code-form { display: grid; gap: 0.5rem; }
.code-form label { font-weight: 600; }
.code-form input {
  font: inherit;
  font-size: 1.4em;
  letter-spacing: 0.2em;
  font-variant-numeric: tabular-nums;
  width: 12ch;
  padding: 0.35em 0.5em;
  border: 1px solid var(--_border);
  border-radius: var(--_radius);
  background: var(--_bg);
  color: var(--_fg);
}
.code-actions { display: flex; gap: 0.5rem; flex-wrap: wrap; }
.code-error:empty { display: none; }
.code-error { margin: 0; }
`;
  var WetsignDialog = class extends HTMLElement {
    #dialog;
    #site;
    #message;
    #fields;
    #tier;
    #screen;
    #status;
    #countdown;
    #cancel;
    #approval;
    #client;
    #enrollUrl = "";
    #resolve;
    #reject;
    #settled = true;
    #final;
    #timer;
    #attempt;
    constructor() {
      super();
      const root = this.attachShadow({ mode: "open" });
      applyStyles(root, css);
      this.#site = h("p", { class: "site", id: "wetsign-site" });
      this.#message = h("h2", { id: "wetsign-message", tabindex: "-1", autofocus: true });
      this.#fields = h("dl", { id: "wetsign-fields" });
      this.#tier = h("p", { class: "tier", id: "wetsign-tier" });
      const advisory = h("p", { class: "advisory", id: "wetsign-advisory" }, ADVISORY);
      this.#screen = h("div", { class: "screen", id: "wetsign-screen" });
      this.#status = h("p", { class: "status", id: "wetsign-status", role: "status", "aria-live": "polite" });
      this.#countdown = h("span", { class: "countdown", id: "wetsign-countdown" });
      this.#cancel = h("button", { type: "button", id: "wetsign-cancel" }, "Cancel: do nothing");
      this.#cancel.addEventListener("click", () => void this.#onCancel());
      this.#dialog = h(
        "dialog",
        { "aria-labelledby": "wetsign-message", "aria-describedby": "wetsign-advisory" },
        this.#site,
        this.#message,
        this.#fields,
        this.#tier,
        advisory,
        this.#screen,
        this.#status,
        h("div", { class: "footer" }, this.#countdown, this.#cancel)
      );
      this.#dialog.addEventListener("close", () => void this.#onCancel());
      root.append(this.#dialog);
    }
    /** Shows the approval and runs it. Resolves with the retry token. */
    run(approval, opts) {
      if (!this.#settled) return Promise.reject(new WetsignError("busy", "An approval is already in progress."));
      this.#approval = approval;
      this.#client = opts.client;
      this.#enrollUrl = opts.enrollUrl || "";
      this.#settled = false;
      this.#final = void 0;
      const promise = new Promise((resolve, reject) => {
        this.#resolve = resolve;
        this.#reject = reject;
      });
      this.#renderSummary(approval);
      this.#showChoice();
      if (typeof this.#dialog.showModal === "function" && this.isConnected) {
        if (!this.#dialog.open) this.#dialog.showModal();
      } else {
        this.#dialog.setAttribute("open", "");
      }
      this.#message.focus();
      this.#tick();
      this.#timer = setInterval(() => this.#tick(), 1e3);
      return promise;
    }
    /** The approval this dialog is showing. */
    get approval() {
      return this.#approval;
    }
    #renderSummary(a) {
      const s = a.summary;
      this.#site.textContent = s.site || location.host;
      this.#message.textContent = s.message;
      this.#fields.replaceChildren();
      for (const f of s.fields || []) {
        this.#fields.append(h("dt", {}, String(f.label)), h("dd", {}, String(f.value)));
      }
      this.#fields.hidden = !(s.fields && s.fields.length);
      const words = TIER_WORDS[a.required?.tier] || "Approve";
      this.#tier.textContent = "Required: " + words + (a.required?.verified_separation ? " (a registered, attested key)" : "");
    }
    #tick() {
      const a = this.#approval;
      if (!a || this.#settled || this.#final) return;
      const left = Math.max(0, Math.round(a.expires_at - Date.now() / 1e3));
      const m = Math.floor(left / 60);
      const s = String(left % 60).padStart(2, "0");
      this.#countdown.textContent = `Expires in ${m}:${s}`;
      if (left <= 0) this.#showFinal({ message: "This approval expired. Nothing was done.", error: new WetsignError("expired", "The approval expired.") });
    }
    #stopAttempt() {
      this.#attempt?.abort();
      this.#attempt = void 0;
    }
    #cleanup() {
      this.#stopAttempt();
      if (this.#timer !== void 0) clearInterval(this.#timer);
      this.#timer = void 0;
    }
    #close() {
      this.#settled = true;
      this.#cleanup();
      if (this.#dialog.open) this.#dialog.close();
    }
    #finish(token) {
      if (this.#settled) return;
      this.#close();
      this.#resolve?.(token);
    }
    #fail(e) {
      if (this.#settled) return;
      this.#close();
      this.#reject?.(e);
    }
    async #onCancel() {
      if (this.#settled) return;
      if (this.#final) return this.#fail(this.#final.error);
      const a = this.#approval;
      this.#settled = true;
      this.#cleanup();
      if (this.#dialog.open) this.#dialog.close();
      try {
        if (a && this.#client) await this.#client.cancel(a.id);
      } catch {
      }
      this.#reject?.(new WetsignError("cancelled", "The approval was cancelled. Nothing was done."));
    }
    #setStatus(text, error = false) {
      this.#status.textContent = text;
      this.#status.classList.toggle("error", error);
    }
    #showFinal(f) {
      if (this.#settled) return;
      this.#stopAttempt();
      if (this.#timer !== void 0) clearInterval(this.#timer);
      this.#timer = void 0;
      this.#final = f;
      this.#screen.replaceChildren();
      this.#countdown.textContent = "";
      this.#setStatus(f.message, true);
      this.#status.setAttribute("role", "alert");
      this.#cancel.textContent = "Close";
      this.#cancel.focus();
    }
    #showChoice(note = "", error = false) {
      const a = this.#approval;
      if (!a || this.#settled || this.#final) return;
      this.#stopAttempt();
      this.#status.setAttribute("role", "status");
      this.#cancel.textContent = "Cancel: do nothing";
      const list = h("ul", { "aria-label": "Ways to approve" });
      const usable = a.approvers.filter((x) => x.usable);
      const unusable = a.approvers.filter((x) => !x.usable);
      for (const ap of usable) {
        const b = h("button", { type: "button", class: "primary", "data-approver": ap.id }, approveName(ap, a.summary.message));
        b.addEventListener("click", () => void this.#begin(ap));
        list.append(h("li", {}, b));
      }
      for (const ap of unusable) {
        const hintId = "wetsign-hint-" + ap.id.replace(/[^A-Za-z0-9_-]/g, "_");
        const b = h("button", { type: "button", disabled: true, "aria-describedby": hintId, "data-approver": ap.id }, approveName(ap, a.summary.message));
        const hint = h("span", { class: "hint", id: hintId }, notReadyHint(ap.kind));
        if (this.#enrollUrl) {
          hint.append(" ", h("a", { href: this.#enrollUrl, target: "_blank", rel: "noopener" }, "Set up a way to approve"));
        }
        list.append(h("li", {}, b, hint));
      }
      const children = [];
      if (a.approvers.length === 0) children.push(h("p", {}, "No way of approving this action is available."));
      else if (usable.length === 0) children.push(h("p", {}, "None of the ways to approve this action is ready for your account."));
      children.push(list);
      this.#screen.replaceChildren(...children);
      this.#setStatus(note, error);
    }
    #showWaiting(...children) {
      const back = h("button", { type: "button" }, "Choose another way");
      back.addEventListener("click", () => this.#showChoice());
      this.#screen.replaceChildren(...children, back);
    }
    async #begin(ap) {
      const a = this.#approval;
      const client = this.#client;
      if (!a || !client || this.#settled) return;
      this.#stopAttempt();
      const ctrl = new AbortController();
      this.#attempt = ctrl;
      this.#showWaiting(h("p", {}, "Starting…"));
      this.#setStatus("");
      let started;
      try {
        started = await client.start(a.id, ap.id);
      } catch (e) {
        if (!ctrl.signal.aborted) this.#onRefusal(e);
        return;
      }
      if (ctrl.signal.aborted) return;
      if (wantsCode(started.client)) return this.#code(a, ap, started.client, ctrl);
      switch (ap.kind) {
        case "webauthn":
        case "webauthn-key":
          return this.#webauthn(a, ap, started.client, ctrl);
        case "phone":
          return this.#phone(a, started.client, ctrl);
        case "oidc":
          return this.#popup(a, started.client, ctrl);
        default:
          return this.#outOfBand(a, ap, started.client, ctrl);
      }
    }
    #onRefusal(e) {
      const code = e instanceof WetsignError ? e.code : "protocol";
      if (code === "denied" || code === "not_pending") {
        const err = e instanceof WetsignError ? e : new WetsignError(code, refusalText(e));
        return this.#showFinal({ message: refusalText(e), error: err });
      }
      this.#showChoice(refusalText(e), true);
    }
    async #webauthn(a, ap, client, ctrl) {
      const pk = publicKeyOf(client);
      if (!pk) return this.#showChoice("The approval service sent no request for your passkey or key.", true);
      if (typeof navigator === "undefined" || !navigator.credentials) {
        return this.#showChoice("This browser cannot use passkeys or security keys.", true);
      }
      const what = ap.kind === "webauthn-key" ? "Touch your security key when it blinks." : "Confirm with your passkey in the browser’s prompt.";
      this.#showWaiting(h("p", {}, what));
      let cred;
      try {
        cred = await navigator.credentials.get({ publicKey: requestOptions(pk), signal: ctrl.signal });
      } catch (e) {
        if (ctrl.signal.aborted) return;
        const name = e instanceof Error ? e.name : "";
        if (name === "NotAllowedError" || name === "AbortError") return this.#showChoice("Nothing was approved. Choose a way to approve, or cancel.");
        return this.#showChoice("The browser could not use this passkey or key. Nothing was approved.", true);
      }
      if (ctrl.signal.aborted) return;
      if (!cred) return this.#showChoice("Nothing was approved.");
      let res;
      try {
        res = await this.#client.complete(a.id, ap.id, assertionJSON(cred));
      } catch (e) {
        if (!ctrl.signal.aborted) this.#onRefusal(e);
        return;
      }
      if (ctrl.signal.aborted) return;
      if (res.state === "approved" && typeof res.retry_token === "string" && res.retry_token) return this.#finish(res.retry_token);
      if (res.state === "denied") return this.#showFinal({ message: refusalText(new WetsignError("denied", "")), error: new WetsignError("denied", "The approval was refused.") });
      this.#showChoice("That approval was not accepted. Nothing was done; you can try again.", true);
    }
    async #phone(a, client, ctrl) {
      const c = client || {};
      if (typeof c.qr_svg !== "string" || !SVG_START.test(c.qr_svg)) {
        return this.#showChoice("The approval service sent no code for your phone.", true);
      }
      const img = h("img", { class: "qr", alt: "QR code to approve on your phone", width: "220", height: "220" });
      img.src = "data:image/svg+xml;base64," + utf8ToB64(c.qr_svg);
      this.#showWaiting(
        h("p", {}, "Scan this code with your phone’s camera. Your phone shows the action: check it, then approve or refuse it there."),
        img,
        h("p", { class: "muted" }, "Waiting for your phone…")
      );
      await this.#poll(a, ctrl, "Refused on your phone. Nothing was done.");
    }
    async #popup(a, client, ctrl) {
      const url = client?.url;
      let target;
      try {
        target = typeof url === "string" ? new URL(url, location.href) : null;
      } catch {
        target = null;
      }
      if (!target || target.protocol !== "https:" && target.protocol !== "http:") {
        return this.#showChoice("The approval service sent no sign-in address.", true);
      }
      const win = window.open(target.href, "wetsign-approval", "popup=yes,width=520,height=680");
      if (!win) return this.#showChoice("The sign-in window was blocked. Allow pop-ups for this site, then try again.", true);
      ctrl.signal.addEventListener("abort", () => {
        try {
          if (!win.closed) win.close();
        } catch {
        }
      });
      this.#showWaiting(h("p", {}, "Continue in the sign-in window that opened. This dialog continues by itself when you are done."));
      let closedTicks = 0;
      await this.#poll(a, ctrl, "The approval was refused. Nothing was done.", () => {
        if (!win.closed) return true;
        if (++closedTicks < 2) return true;
        this.#showChoice("The sign-in window was closed before the approval finished.");
        return false;
      });
    }
    /** The code view: the person types the code a message brought them; the gate checks it. */
    #code(a, ap, client, ctrl, note = "") {
      if (ctrl.signal.aborted || this.#settled || this.#final) return;
      const c = client || {};
      const digits = typeof c.digits === "number" && Number.isInteger(c.digits) && c.digits >= 4 && c.digits <= 12 ? c.digits : 0;
      const parts = [h("p", {}, typeof c.message === "string" && c.message ? c.message : "Enter the code sent to you.")];
      if (typeof c.ref === "string" && c.ref) parts.push(h("p", {}, "Reference in the message: ", h("strong", {}, c.ref)));
      const input = h("input", {
        id: "wetsign-code",
        name: "code",
        type: "text",
        inputmode: "numeric",
        autocomplete: "one-time-code",
        pattern: "[0-9]*",
        maxlength: digits ? String(digits) : void 0,
        required: true,
        spellcheck: "false",
        "aria-describedby": "wetsign-code-error"
      });
      const error = h("p", { class: "code-error error", id: "wetsign-code-error", role: "alert" });
      const submit = h("button", { type: "submit", class: "primary" }, "Confirm with code: " + a.summary.message);
      const resend = h("button", { type: "button" }, "Send a new code");
      const form = h(
        "form",
        { class: "code-form", novalidate: true },
        h("label", { for: "wetsign-code" }, "Code from your phone"),
        input,
        error,
        h("div", { class: "code-actions" }, submit, resend)
      );
      const busy = (on) => {
        submit.disabled = on;
        resend.disabled = on;
        input.readOnly = on;
      };
      const showError = (text) => {
        error.textContent = text;
        input.setAttribute("aria-invalid", text ? "true" : "false");
      };
      form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        void (async () => {
          const code = input.value.replace(/\s+/g, "");
          if (!/^[0-9]+$/.test(code) || digits && code.length !== digits) {
            showError(digits ? `Enter the ${digits}-digit code from the message.` : "Enter the code from the message, digits only.");
            input.focus();
            return;
          }
          showError("");
          busy(true);
          let res;
          try {
            res = await this.#client.complete(a.id, ap.id, { code });
          } catch (e) {
            if (ctrl.signal.aborted || this.#settled) return;
            busy(false);
            const ecode = e instanceof WetsignError ? e.code : "";
            if (ecode === "denied" || ecode === "not_pending") return this.#onRefusal(e);
            showError(ecode === "attempt_rejected" ? CODE_REJECTED : refusalText(e));
            input.select();
            input.focus();
            return;
          }
          if (ctrl.signal.aborted || this.#settled) return;
          if (res.state === "approved" && typeof res.retry_token === "string" && res.retry_token) return this.#finish(res.retry_token);
          if (res.state === "denied") return this.#showFinal({ message: refusalText(new WetsignError("denied", "")), error: new WetsignError("denied", "The approval was refused.") });
          busy(false);
          showError(CODE_REJECTED);
          input.select();
          input.focus();
        })();
      });
      resend.addEventListener("click", () => {
        void (async () => {
          showError("");
          busy(true);
          let started;
          try {
            started = await this.#client.start(a.id, ap.id);
          } catch (e) {
            if (ctrl.signal.aborted || this.#settled) return;
            busy(false);
            const ecode = e instanceof WetsignError ? e.code : "";
            if (ecode === "denied" || ecode === "not_pending") return this.#onRefusal(e);
            showError(ecode === "rate_limited" && e instanceof WetsignError && e.detail ? e.detail : refusalText(e));
            return;
          }
          if (ctrl.signal.aborted || this.#settled) return;
          this.#code(a, ap, started.client, ctrl, "A new code was sent. The earlier code no longer works.");
        })();
      });
      this.#showWaiting(...parts, form);
      this.#setStatus(note);
      input.focus();
    }
    async #outOfBand(a, ap, client, ctrl) {
      const c = client || {};
      const parts = [h("p", {}, typeof c.message === "string" && c.message ? c.message : `Approve with ${ap.label || ap.kind} to continue.`)];
      if (typeof c.code === "string" && c.code) parts.push(h("p", {}, "Code: ", h("strong", {}, c.code)));
      if (typeof c.qr_svg === "string" && SVG_START.test(c.qr_svg)) {
        const img = h("img", { class: "qr", alt: "QR code to approve this action", width: "220", height: "220" });
        img.src = "data:image/svg+xml;base64," + utf8ToB64(c.qr_svg);
        parts.push(img);
      }
      if (typeof c.reference === "string" && c.reference) parts.push(h("p", {}, "Reference: ", h("strong", {}, c.reference)));
      parts.push(h("p", { class: "muted" }, "Waiting for your approval…"));
      this.#showWaiting(...parts);
      await this.#poll(a, ctrl, "The approval was refused. Nothing was done.");
    }
    /** Polls the approval until it leaves the pending state, the attempt is abandoned, or onTick says stop. */
    async #poll(a, ctrl, deniedText, onTick) {
      let failures = 0;
      while (!ctrl.signal.aborted && !this.#settled) {
        if (!await sleep(POLL_MS, ctrl.signal)) return;
        let v;
        try {
          v = await this.#client.status(a.id, ctrl.signal);
          failures = 0;
        } catch (e) {
          if (ctrl.signal.aborted) return;
          if (e instanceof WetsignError && e.code === "not_pending") {
            return this.#showFinal({ message: "This approval is no longer pending. Nothing was done.", error: e });
          }
          if (++failures >= 5) return this.#showChoice("The approval service is not answering. Nothing was done.", true);
          continue;
        }
        if (ctrl.signal.aborted) return;
        switch (v.state) {
          case "approved":
            if (typeof v.retry_token === "string" && v.retry_token) return this.#finish(v.retry_token);
            return this.#showFinal({
              message: "The approval was given, but not to this page. Nothing was done; start again.",
              error: new WetsignError("protocol", "No retry token was issued to this page.")
            });
          case "denied":
            return this.#showFinal({ message: deniedText, error: new WetsignError("denied", deniedText) });
          case "cancelled":
            return this.#showFinal({ message: "This approval was cancelled. Nothing was done.", error: new WetsignError("cancelled", "The approval was cancelled.") });
          case "expired":
            return this.#showFinal({ message: "This approval expired. Nothing was done.", error: new WetsignError("expired", "The approval expired.") });
          case "pending":
            break;
          default:
            return this.#showFinal({ message: "This approval cannot be used any more. Nothing was done.", error: new WetsignError("protocol", "Unexpected approval state.") });
        }
        if (onTick && !onTick()) return;
      }
    }
  };

  // src/fetch.ts
  function retryHeader(ch) {
    return /^[A-Za-z0-9-]{1,64}$/.test(ch.retry_header) ? ch.retry_header : DEFAULT_RETRY_HEADER;
  }
  async function approve(ch, options = {}) {
    const endpoint = options.endpoint ? normalizeEndpoint(options.endpoint) : normalizeEndpoint(ch.endpoint, true);
    const client = new GateClient(endpoint, options.fetch);
    if (typeof customElements !== "undefined" && !customElements.get("wetsign-dialog")) {
      customElements.define("wetsign-dialog", WetsignDialog);
    }
    const dialog = document.createElement("wetsign-dialog");
    (options.container || document.body).append(dialog);
    try {
      return await dialog.run(ch.approval, { client, enrollUrl: options.enrollUrl });
    } finally {
      dialog.remove();
    }
  }
  async function wetsignFetch(input, init, options = {}) {
    const f = options.fetch ?? ((i, n) => globalThis.fetch(i, n));
    const req = await prepare(input, init);
    const first = await f(req.url, initFor(req));
    const ch = await readChallenge(first);
    if (!ch) return first;
    const token = await approve(ch, options);
    const second = await f(req.url, initFor(req, { [retryHeader(ch)]: token }));
    if (second.ok) return second;
    if (await readChallenge(second) !== null) {
      throw new WetsignError("approval_required", "The action asked for another approval after it was approved. Nothing was done.", {
        status: second.status,
        response: second
      });
    }
    const p = await readProblem(second);
    if (p && p.type === PROBLEM_REFUSED) throw problemError(p, second);
    return second;
  }

  // src/action.ts
  var GENERIC_LABEL = /^(submit|ok|okay|continue|next|confirm|yes|go|proceed|send|done)$/i;
  function submitButton(form) {
    return form.querySelector('button[type="submit"], button:not([type]), input[type="submit"]');
  }
  function entries(form, submitter) {
    const out = [];
    const fd = submitter ? new FormData(form, submitter) : new FormData(form);
    for (const [k, v] of fd.entries()) {
      if (typeof v !== "string") throw new WetsignError("unsupported_body", "Files cannot be sent with an approved action.");
      const el = form.elements.namedItem(k);
      out.push([k, v, el instanceof Element ? el : null]);
    }
    return out;
  }
  function toJSON(list) {
    const obj = {};
    for (const [k, v, el] of list) {
      let value = v;
      if (el instanceof HTMLInputElement && (el.type === "number" || el.type === "range") && v.trim() !== "" && Number.isFinite(Number(v))) {
        value = Number(v);
      }
      if (Object.prototype.hasOwnProperty.call(obj, k)) {
        const cur = obj[k];
        obj[k] = Array.isArray(cur) ? [...cur, value] : [cur, value];
      } else {
        obj[k] = value;
      }
    }
    return JSON.stringify(obj);
  }
  var WetsignAction = class extends HTMLElement {
    static observedAttributes = ["label", "risk"];
    #observer;
    #busy = false;
    #warned = "";
    #onSubmit = (ev) => void this.#submit(ev);
    connectedCallback() {
      this.addEventListener("submit", this.#onSubmit);
      this.#apply();
      if (typeof MutationObserver !== "undefined") {
        this.#observer = new MutationObserver(() => this.#apply());
        this.#observer.observe(this, { childList: true, subtree: true });
      }
    }
    disconnectedCallback() {
      this.removeEventListener("submit", this.#onSubmit);
      this.#observer?.disconnect();
      this.#observer = void 0;
    }
    attributeChangedCallback() {
      if (this.isConnected) this.#apply();
    }
    get form() {
      return this.querySelector("form");
    }
    #apply() {
      const label = (this.getAttribute("label") || "").trim();
      const problem = !label ? "missing-label" : GENERIC_LABEL.test(label) ? "generic-label" : "";
      if (problem) {
        if (this.getAttribute("data-wetsign-warning") !== problem) this.setAttribute("data-wetsign-warning", problem);
        if (this.#warned !== problem + label) {
          this.#warned = problem + label;
          console.warn(
            problem === "missing-label" ? '<wetsign-action> needs a label attribute: the plain, risk-worded name of the action, such as "Pay ₹5,000 to Acme Ltd".' : `<wetsign-action> label "${label}" does not say what the action does. Use its risk-worded name, such as "Delete account permanently".`
          );
        }
      } else if (this.hasAttribute("data-wetsign-warning")) {
        this.removeAttribute("data-wetsign-warning");
      }
      const risk = (this.getAttribute("risk") || "").trim();
      if (risk) {
        if (this.getAttribute("data-wetsign-risk") !== risk) this.setAttribute("data-wetsign-risk", risk);
      } else if (this.hasAttribute("data-wetsign-risk")) {
        this.removeAttribute("data-wetsign-risk");
      }
      const form = this.form;
      const button = form ? submitButton(form) : null;
      if (!button || !label) return;
      if (button instanceof HTMLButtonElement) {
        if (button.textContent?.trim() === "" || button.hasAttribute("data-wetsign-text")) {
          if (button.textContent !== label) button.textContent = label;
          if (!button.hasAttribute("data-wetsign-text")) button.setAttribute("data-wetsign-text", "");
        }
      } else if (!button.value || button.hasAttribute("data-wetsign-text")) {
        if (button.value !== label) button.value = label;
        if (!button.hasAttribute("data-wetsign-text")) button.setAttribute("data-wetsign-text", "");
      }
      if (button.getAttribute("aria-label") !== label) button.setAttribute("aria-label", label);
      if (risk && button.getAttribute("data-wetsign-risk") !== risk) button.setAttribute("data-wetsign-risk", risk);
    }
    #emit(name, detail) {
      this.dispatchEvent(new CustomEvent(name, { detail, bubbles: true, composed: true }));
    }
    async #submit(ev) {
      const form = ev.target;
      if (!(form instanceof HTMLFormElement) || !this.contains(form)) return;
      ev.preventDefault();
      if (this.#busy) return;
      const button = submitButton(form);
      this.#busy = true;
      this.setAttribute("aria-busy", "true");
      if (button) button.disabled = true;
      try {
        const s = ev.submitter;
        const submitter = (s instanceof HTMLButtonElement || s instanceof HTMLInputElement) && s.form === form ? s : null;
        const method = (submitter?.getAttribute("formmethod") || form.getAttribute("method") || "get").toUpperCase();
        const url = new URL(submitter?.getAttribute("formaction") || form.getAttribute("action") || location.href, location.href);
        const list = entries(form, submitter);
        const init = { method, credentials: "same-origin", headers: { Accept: "application/json" } };
        if (method === "GET" || method === "HEAD") {
          url.search = new URLSearchParams(list.map(([k, v]) => [k, v])).toString();
        } else if (this.hasAttribute("json")) {
          init.headers = { Accept: "application/json", "Content-Type": "application/json" };
          init.body = toJSON(list);
        } else {
          init.headers = { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" };
          init.body = new URLSearchParams(list.map(([k, v]) => [k, v])).toString();
        }
        const res = await wetsignFetch(url.href, init, {
          endpoint: this.getAttribute("endpoint") || void 0,
          enrollUrl: this.getAttribute("enroll-url") || void 0
        });
        if (res.ok) {
          this.#emit("wetsign-success", { response: res });
          return;
        }
        const p = await readProblem(res);
        const code = p && p.type === PROBLEM_REFUSED && typeof p.wetsign?.code === "string" && p.wetsign.code || "http_" + res.status;
        const detail = p && typeof p.detail === "string" && p.detail || res.statusText || "The request was refused.";
        this.#emit("wetsign-refused", { code, detail });
      } catch (e) {
        if (e instanceof WetsignError && e.code === "cancelled") {
          this.#emit("wetsign-cancelled");
        } else if (e instanceof WetsignError) {
          this.#emit("wetsign-refused", { code: e.code, detail: e.detail });
        } else {
          this.#emit("wetsign-refused", { code: "network", detail: "The request could not be sent." });
        }
      } finally {
        this.#busy = false;
        this.removeAttribute("aria-busy");
        if (button) button.disabled = false;
      }
    }
  };

  // src/enroll.ts
  var MODE_NAMES = { passkey: "passkey", key: "security key", phone: "phone" };
  function modeName(mode) {
    return MODE_NAMES[mode] || mode;
  }
  function capital(s) {
    return s.charAt(0).toUpperCase() + s.slice(1);
  }
  function when(ts) {
    try {
      return new Date(ts * 1e3).toLocaleString(void 0, { dateStyle: "medium", timeStyle: "short" });
    } catch {
      return new Date(ts * 1e3).toISOString();
    }
  }
  var css2 = baseCSS + `
:host { display: block; }
ul.creds { list-style: none; padding: 0; margin: 0 0 1rem; display: grid; gap: 0.5rem; }
ul.creds li { display: flex; flex-wrap: wrap; gap: 0.25rem 1rem; align-items: center; justify-content: space-between;
  padding: 0.6rem 0.8rem; border: 1px solid var(--_border); border-radius: var(--_radius); }
.name { font-weight: 600; }
.meta { display: block; font-size: 0.9em; color: var(--_muted); }
.add { display: flex; flex-wrap: wrap; gap: 0.5rem; margin: 0.75rem 0; }
label { display: block; margin: 0.75rem 0 0.25rem; }
input { font: inherit; padding: 0.4em 0.6em; border-radius: var(--_radius); border: 1px solid var(--_border);
  background: var(--_bg); color: var(--_fg); width: min(20rem, 100%); box-sizing: border-box; }
.phone { margin: 1rem 0; padding: 1rem; border: 1px dashed var(--_border); border-radius: var(--_radius); }
.phone > * + * { margin-top: 0.75rem; }
.msg:empty { display: none; }
`;
  var WetsignEnroll = class extends HTMLElement {
    #list;
    #empty;
    #msg;
    #name;
    #addPasskey;
    #addKey;
    #addPhone;
    #phone;
    #phoneCtrl;
    #busy = false;
    #last;
    constructor() {
      super();
      const root = this.attachShadow({ mode: "open" });
      applyStyles(root, css2);
      this.#msg = h("p", { class: "msg", role: "status", "aria-live": "polite" });
      this.#list = h("ul", { class: "creds", "aria-label": "Your ways to approve" });
      this.#empty = h("p", { class: "muted" }, "No way to approve is set up yet.");
      this.#name = h("input", { id: "wetsign-name", type: "text", maxlength: "40", autocomplete: "off" });
      this.#addPasskey = h("button", { type: "button", class: "primary" }, "Add a passkey on this device");
      this.#addKey = h("button", { type: "button", hidden: true }, "Add a security key");
      this.#addPhone = h("button", { type: "button", hidden: true }, "Add a phone");
      this.#phone = h("div", { class: "phone", hidden: true });
      this.#addPasskey.addEventListener("click", () => void this.#addWebAuthn("passkey"));
      this.#addKey.addEventListener("click", () => void this.#addWebAuthn("key"));
      this.#addPhone.addEventListener("click", () => void this.#addPhoneFlow());
      root.append(
        this.#msg,
        this.#list,
        this.#empty,
        h("label", { for: "wetsign-name" }, "Name for a new one (optional)"),
        this.#name,
        h("div", { class: "add" }, this.#addPasskey, this.#addKey, this.#addPhone),
        this.#phone
      );
    }
    connectedCallback() {
      void this.refresh();
    }
    disconnectedCallback() {
      this.#phoneCtrl?.abort();
    }
    get #client() {
      return new GateClient(this.getAttribute("endpoint") || "/.wetsign/");
    }
    #emit(name, detail) {
      this.dispatchEvent(new CustomEvent(name, { detail, bubbles: true, composed: true }));
    }
    #say(text, error = false) {
      this.#msg.replaceChildren(text);
      this.#msg.classList.toggle("error", error);
    }
    #sayError(e) {
      if (e instanceof WetsignError) {
        this.#say(e.detail || "That did not work.", true);
        const signIn = this.getAttribute("sign-in-url");
        if (e.code === "fresh_sign_in_required" && signIn) {
          this.#msg.append(" ", h("a", { href: signIn }, "Sign in again"));
        }
        return;
      }
      this.#say("That did not work. Nothing was changed.", true);
    }
    /** Reloads the list from the server. */
    async refresh() {
      try {
        const data = await this.#client.call("GET", "x/builtin/credentials");
        this.#render(data);
        return data;
      } catch (e) {
        this.#sayError(e);
        return void 0;
      }
    }
    #render(data) {
      this.#last = data;
      const now = Date.now() / 1e3;
      const items = (data.credentials || []).map((c) => {
        const kind = modeName(c.mode);
        const label = c.label || capital(kind);
        const ready = c.usable_from <= now ? "Can approve now" : "Can approve from " + when(c.usable_from);
        const meta = capital(kind) + (c.attested ? " (attested)" : "") + " · added " + when(c.created_at) + " · " + ready;
        const remove = h("button", { type: "button" }, `Remove ${kind}: ${label}`);
        remove.addEventListener("click", () => void this.#remove(c, label));
        return h("li", { "data-mode": c.mode, "data-id": c.id }, h("span", {}, h("span", { class: "name" }, label), h("span", { class: "meta" }, meta)), remove);
      });
      this.#list.replaceChildren(...items);
      this.#list.hidden = items.length === 0;
      this.#empty.hidden = items.length !== 0;
      const modes = data.modes || [];
      this.#addPasskey.hidden = !modes.includes("passkey");
      this.#addKey.hidden = !modes.includes("key");
      this.#addPhone.hidden = !modes.includes("phone");
    }
    async #run(fn) {
      if (this.#busy) return;
      this.#busy = true;
      for (const b of [this.#addPasskey, this.#addKey, this.#addPhone]) b.disabled = true;
      try {
        await fn();
      } finally {
        this.#busy = false;
        for (const b of [this.#addPasskey, this.#addKey, this.#addPhone]) b.disabled = false;
      }
    }
    #addWebAuthn(mode) {
      return this.#run(async () => {
        const kind = modeName(mode);
        this.#say(mode === "key" ? "Insert your security key and touch it when it blinks." : "Follow your browser’s prompt to create a passkey.");
        let begin;
        try {
          begin = await this.#client.call("POST", "x/builtin/credentials/begin", { mode, label: this.#name.value.trim() });
        } catch (e) {
          return this.#sayError(e);
        }
        const pk = publicKeyOf(begin.options);
        if (!pk || !navigator.credentials) return this.#say("This browser cannot create a passkey or use a security key.", true);
        let cred;
        try {
          cred = await navigator.credentials.create({ publicKey: creationOptions(pk) });
        } catch (e) {
          const name = e instanceof Error ? e.name : "";
          if (name === "InvalidStateError") return this.#say(`This ${kind} is already set up.`, true);
          return this.#say(`Nothing was added.`, name !== "NotAllowedError");
        }
        if (!cred) return this.#say("Nothing was added.");
        try {
          await this.#client.call("POST", "x/builtin/credentials/finish", { session: begin.session, credential: attestationJSON(cred) });
        } catch (e) {
          return this.#sayError(e);
        }
        this.#name.value = "";
        const data = await this.refresh();
        this.#say(`Your ${kind} was added.` + this.#coolDownNote(data));
        this.#emit("wetsign-enrolled", { mode });
      });
    }
    #coolDownNote(data) {
      const s = data?.cool_down_seconds ?? 0;
      if (s <= 0) return "";
      const hours = Math.round(s / 3600);
      return hours >= 1 ? ` It can approve after a waiting period of ${hours} hour${hours === 1 ? "" : "s"}.` : " It can approve after a short waiting period.";
    }
    #addPhoneFlow() {
      return this.#run(async () => {
        this.#phoneCtrl?.abort();
        const ctrl = new AbortController();
        this.#phoneCtrl = ctrl;
        let begin;
        try {
          begin = await this.#client.call("POST", "x/builtin/phone/enrol/begin", { label: this.#name.value.trim() });
        } catch (e) {
          return this.#sayError(e);
        }
        if (typeof begin.qr_svg !== "string" || !/^\s*<svg[\s>]/.test(begin.qr_svg)) return this.#say("No code was received for your phone.", true);
        const known = new Set((this.#last?.credentials || []).map((c) => c.id));
        const img = h("img", { class: "qr", alt: "QR code to add your phone", width: "220", height: "220" });
        img.src = "data:image/svg+xml;base64," + utf8ToB64(begin.qr_svg);
        const stop = h("button", { type: "button" }, "Stop waiting for the phone");
        stop.addEventListener("click", () => ctrl.abort());
        this.#phone.replaceChildren(
          h("p", {}, "Scan this code with your phone’s camera and follow the steps on the phone."),
          img,
          h("p", { class: "muted" }, "Waiting for your phone…"),
          stop
        );
        this.#phone.hidden = false;
        this.#say("");
        const expires = typeof begin.expires_at === "number" ? begin.expires_at : Date.now() / 1e3 + 300;
        try {
          while (!ctrl.signal.aborted) {
            if (!await sleep(1500, ctrl.signal)) break;
            if (Date.now() / 1e3 >= expires) {
              this.#say("The code expired. Choose “Add a phone” again for a new one.", true);
              break;
            }
            const data = await this.refresh();
            const added = data?.credentials.find((c) => c.mode === "phone" && !known.has(c.id));
            if (added) {
              this.#say("Your phone was added." + this.#coolDownNote(data));
              this.#emit("wetsign-enrolled", { mode: "phone" });
              break;
            }
          }
        } finally {
          this.#phone.hidden = true;
          this.#phone.replaceChildren();
          if (this.#phoneCtrl === ctrl) this.#phoneCtrl = void 0;
        }
      });
    }
    #remove(c, label) {
      return this.#run(async () => {
        try {
          await this.#client.call("DELETE", "x/builtin/credentials/" + encodeURIComponent(c.id));
        } catch (e) {
          return this.#sayError(e);
        }
        await this.refresh();
        this.#say(`Removed ${modeName(c.mode)}: ${label}.`);
        this.#emit("wetsign-removed", { mode: c.mode });
      });
    }
  };

  // src/index.ts
  function defineElements() {
    if (typeof customElements === "undefined") return;
    const all = [
      ["wetsign-dialog", WetsignDialog],
      ["wetsign-action", WetsignAction],
      ["wetsign-enroll", WetsignEnroll]
    ];
    for (const [name, ctor] of all) {
      if (!customElements.get(name)) customElements.define(name, ctor);
    }
  }
  defineElements();

  // src/global.ts
  if (typeof window !== "undefined" && !window.wetsign) {
    window.wetsign = Object.freeze({ fetch: wetsignFetch, approve, WetsignError });
  }
})();
