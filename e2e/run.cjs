#!/usr/bin/env node
// End-to-end tests of the Seva demo portal in Chromium. Each person (and each phone) is a separate browser context
// with its own CDP virtual WebAuthn authenticator, so real WebAuthn ceremonies run against the real gate.
//
//   node e2e/run.cjs              uses bin/wetsign (make build)
//   WETSIGN_BIN=/path/to/wetsign node e2e/run.cjs
//
// It prints one line per scenario and exits non-zero if any fails. Screenshots of failures go to e2e/out/.
'use strict';

const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { chromium } = require('playwright');

const root = path.resolve(__dirname, '..');
const bin = path.resolve(root, process.env.WETSIGN_BIN || 'bin/wetsign');
const outDir = path.join(__dirname, 'out');

// ---- small helpers ----

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

function eq(actual, expected, msg) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a !== e) throw new Error(`${msg}: got ${a}, want ${e}`);
}

/** Polls fn until it returns a truthy value. */
async function until(fn, msg, timeout = 15000) {
  const end = Date.now() + timeout;
  let last;
  for (;;) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) {
      last = e;
    }
    if (Date.now() > end) throw new Error(`timed out: ${msg}${last ? ` (${last.message})` : ''}`);
    await sleep(100);
  }
}

// ---- the server ----

async function startServer() {
  if (!fs.existsSync(bin)) throw new Error(`no binary at ${bin}: run make build, or set WETSIGN_BIN`);
  const port = await freePort();
  const base = `http://localhost:${port}`;
  const child = spawn(bin, ['demo', '-addr', `127.0.0.1:${port}`, '-origin', base], { stdio: ['ignore', 'pipe', 'pipe'] });
  const logs = { out: '', err: '' };
  child.stdout.on('data', (d) => (logs.out += d));
  child.stderr.on('data', (d) => (logs.err += d));
  let exited = null;
  child.on('exit', (code) => (exited = code));
  await until(async () => {
    if (exited !== null) throw new Error(`the demo exited with ${exited}: ${logs.err}`);
    const res = await fetch(`http://127.0.0.1:${port}/login`);
    return res.status === 200;
  }, 'the demo to start');
  return { base, child, logs };
}

// ---- people and their browsers ----

async function person(browser, base, problems) {
  const ctx = await browser.newContext({ baseURL: base });
  const page = await ctx.newPage();
  page.setDefaultTimeout(15000);
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (/Content Security Policy|Refused to/i.test(m.text())) problems.push(`console: ${m.text()}`);
  });
  return { ctx, page, cdp, authenticatorId };
}

async function signIn(page, name) {
  await page.goto('/login');
  await page.getByLabel('User name').fill(name);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.waitForURL((u) => !u.pathname.startsWith('/login'));
}

async function addPasskey(page) {
  await page.goto('/security');
  await page.getByRole('button', { name: 'Add a passkey on this computer' }).click();
  await page.getByText('Your passkey was added.').waitFor();
  await page.getByRole('button', { name: /^Remove passkey: / }).waitFor();
}

function state(page) {
  return page.evaluate(() => fetch('/api/state', { cache: 'no-store' }).then((r) => r.json()));
}

function result(page, id) {
  return page.locator(`[data-result-for="${id}"]`);
}

async function resultText(page, id, re, msg) {
  return until(async () => {
    const t = (await result(page, id).textContent()) || '';
    return re.test(t) ? t : null;
  }, msg);
}

/** Sends the given request again from the page, as a script would, and returns status and body. */
function resend(page, req) {
  return page.evaluate(
    ({ url, body, ct, token }) =>
      fetch(url, { method: 'POST', headers: { 'Content-Type': ct, 'Wetsign-Approval': token }, body }).then(async (r) => ({
        status: r.status,
        body: await r.json().catch(() => null),
      })),
    req,
  );
}

/** Opens a URL in the phone's own tab. A full navigation each time: the page reads its fragment once on load. */
async function phoneOpen(phone, url) {
  await phone.page.goto('about:blank');
  await phone.page.goto(url);
}

async function enrolPhone(desktop, phone) {
  const { page } = desktop;
  await page.goto('/security');
  const begin = page.waitForResponse((r) => r.url().endsWith('/x/builtin/phone/enrol/begin') && r.request().method() === 'POST');
  await page.getByRole('button', { name: 'Add a phone' }).click();
  const { url } = await (await begin).json();
  assert(typeof url === 'string' && url.includes('/x/builtin/phone#e.'), `phone enrolment URL: ${url}`);
  await page.getByRole('img', { name: 'QR code to add your phone' }).waitFor();
  await phoneOpen(phone, url);
  await phone.page.getByRole('button', { name: 'Add this phone' }).click();
  await phone.page.getByRole('heading', { name: 'Phone added' }).waitFor();
  await phone.page.getByText('This phone was added.').waitFor();
  await page.getByText('Your phone was added.').waitFor();
  await page.getByRole('button', { name: /^Remove phone: / }).waitFor();
}

/** Starts the filing on the desktop and chooses the phone. Returns the approval URL the gate gave the dialog. */
async function fileWithPhone(desktop) {
  const { page } = desktop;
  await page.goto('/');
  await page.getByRole('button', { name: 'Submit GSTR-3B for 2026-11', exact: true }).click();
  const dlg = page.getByRole('dialog', { name: 'Submit GSTR-3B for 2026-11' });
  await dlg.waitFor();
  const start = page.waitForResponse((r) => /\/approvals\/[^/]+\/start$/.test(r.url()) && r.request().method() === 'POST');
  await dlg.getByRole('button', { name: 'Approve on your phone: Submit GSTR-3B for 2026-11' }).click();
  const res = await start;
  assert(res.status() === 200, `phone start: ${res.status()}`);
  const body = await res.json();
  await dlg.getByRole('img', { name: 'QR code to approve on your phone' }).waitFor();
  return { dlg, url: body.client.url };
}

async function dialogFields(dlg) {
  return dlg.locator('dt, dd').allTextContents();
}

// ---- scenarios ----

const scenarios = [];
const scenario = (name, fn) => scenarios.push({ name, fn });

scenario('passkey: sign in, add a passkey, pay once', async (t) => {
  const p = await t.person();
  t.shared.asha = p;
  await signIn(p.page, 'asha');
  await addPasskey(p.page);
  await p.page.goto('/');
  await p.page.getByRole('button', { name: 'Pay ₹5,000 to Acme Ltd', exact: true }).click();
  const dlg = p.page.getByRole('dialog', { name: 'Pay ₹5,000 to Acme Ltd' });
  await dlg.waitFor();
  eq(await dialogFields(dlg), ['Payee', 'Acme Ltd', 'Amount', '₹5,000'], 'dialog fields');
  const text = await dlg.textContent();
  for (const s of ['Seva demo portal', 'This action needs a passkey on this computer, or a stronger way to approve.', 'This step must be completed by a person.']) {
    assert(text.includes(s), `dialog lacks "${s}"`);
  }
  const approve = dlg.getByRole('button', { name: /^Approve with passkey: / });
  const name = await approve.getAttribute('aria-label') || (await approve.textContent());
  assert(name.includes('Pay ₹5,000 to Acme Ltd'), `approve button name: ${name}`);
  await approve.click();
  await resultText(p.page, 'pay', /^Paid ₹5,000 to Acme Ltd — approved with passkey, tier 1$/, 'payment result');
  await dlg.waitFor({ state: 'hidden' });
  const st = await state(p.page);
  eq(st.log.filter((e) => e.text.startsWith('Paid ₹5,000 to Acme Ltd')).length, 1, 'payments logged');
  await until(async () => (await p.page.locator('#log li').count()) === 1, 'the log on the page');
  eq([st.receipt.tier, st.receipt.binding, st.receipt.separation], [1, 'verified', 'none'], 'receipt grade');
  await p.page.getByText('What just happened').waitFor();
});

scenario('tampering: a changed amount on the retry is refused, and so is the original after it', async (t) => {
  const p = await t.person();
  await signIn(p.page, 'bina');
  await addPasskey(p.page);
  await p.page.goto('/');
  let captured = null;
  await p.page.route('**/api/pay', async (route) => {
    const req = route.request();
    const token = req.headers()['wetsign-approval'];
    if (!token) return route.continue();
    captured = { url: '/api/pay', body: req.postData(), ct: req.headers()['content-type'], token };
    return route.continue({ postData: req.postData().replace('amount=5000', 'amount=5001') });
  });
  await p.page.getByRole('button', { name: 'Pay ₹5,000 to Acme Ltd', exact: true }).click();
  await p.page.getByRole('dialog').getByRole('button', { name: 'Approve with passkey: Pay ₹5,000 to Acme Ltd' }).click();
  await resultText(p.page, 'pay', /^Refused \(action_changed\)/, 'the tampered retry to be refused');
  await p.page.unroute('**/api/pay');
  assert(captured && captured.body === 'payee=Acme+Ltd&amount=5000', `captured retry: ${JSON.stringify(captured)}`);
  const again = await resend(p.page, captured);
  eq([again.status, again.body && again.body.wetsign.code], [403, 'invalid_approval'], 'original request with the same token');
  eq((await state(p.page)).log.length, 0, 'entries logged');
});

scenario('replay: the same request with a used retry token is refused', async (t) => {
  const p = await t.person();
  await signIn(p.page, 'chitra');
  await addPasskey(p.page);
  await p.page.goto('/');
  let captured = null;
  await p.page.route('**/api/pay', async (route) => {
    const req = route.request();
    const token = req.headers()['wetsign-approval'];
    if (token) captured = { url: '/api/pay', body: req.postData(), ct: req.headers()['content-type'], token };
    return route.continue();
  });
  await p.page.getByRole('button', { name: 'Pay ₹5,000 to Acme Ltd', exact: true }).click();
  await p.page.getByRole('dialog').getByRole('button', { name: 'Approve with passkey: Pay ₹5,000 to Acme Ltd' }).click();
  await resultText(p.page, 'pay', /^Paid ₹5,000 to Acme Ltd/, 'the payment');
  await p.page.unroute('**/api/pay');
  assert(captured, 'no retry was seen');
  const replay = await resend(p.page, captured);
  eq([replay.status, replay.body && replay.body.wetsign.code], [403, 'invalid_approval'], 'replayed request');
  eq((await state(p.page)).log.length, 1, 'entries logged');
});

scenario('phone: enrol a phone, file on the desktop, approve on the phone', async (t) => {
  const desktop = await t.person();
  const phone = await t.person(); // a separate browser: no cookies, its own authenticator
  await signIn(desktop.page, 'dev');
  await enrolPhone(desktop, phone);
  assert((await phone.ctx.cookies()).length === 0, 'the phone carries a session cookie');
  const { dlg, url } = await fileWithPhone(desktop);
  assert(url.includes('/x/builtin/phone#a.'), `approval URL: ${url}`);
  await phoneOpen(phone, url);
  await phone.page.getByRole('heading', { name: 'Submit GSTR-3B for 2026-11' }).waitFor();
  eq(await phone.page.locator('#fields').locator('dt, dd').allTextContents(), await dialogFields(dlg), 'phone and desktop show the same fields');
  eq(await dialogFields(dlg), ['Form', 'GSTR-3B (Monthly summary return)', 'Period', 'November 2026', 'Tax payable', '₹1,200'], 'filing fields');
  await phone.page.getByRole('button', { name: 'Approve: Submit GSTR-3B for 2026-11' }).click();
  await phone.page.getByRole('heading', { name: 'Approved', exact: true }).waitFor();
  await phone.page.getByText('Go back to your computer.').waitFor();
  // The desktop finishes by itself.
  await resultText(desktop.page, 'filing', /^Submitted GSTR-3B for 2026-11 — approved with phone, tier 3$/, 'the filing');
  const st = await state(desktop.page);
  eq(st.log.length, 1, 'entries logged');
  eq([st.receipt.tier, st.receipt.separation, st.receipt.display], [3, 'asserted', 'asserted'], 'phone receipt grade');
});

scenario('phone refuse: a refusal on the phone is reported and nothing happens', async (t) => {
  const desktop = await t.person();
  const phone = await t.person();
  await signIn(desktop.page, 'esha');
  await enrolPhone(desktop, phone);
  const { dlg, url } = await fileWithPhone(desktop);
  await phoneOpen(phone, url);
  await phone.page.getByRole('button', { name: 'Refuse' }).click();
  await phone.page.getByRole('heading', { name: 'Refused', exact: true }).waitFor();
  await phone.page.getByText('Nothing was done.').waitFor();
  await dlg.getByRole('alert').filter({ hasText: 'Refused on your phone. Nothing was done.' }).waitFor();
  await dlg.getByRole('button', { name: 'Close' }).click();
  await resultText(desktop.page, 'filing', /^Refused \(denied\)/, 'the refusal on the page');
  eq((await state(desktop.page)).log.length, 0, 'entries logged');
});

scenario('delete account without hardware keys: refused with no_approver', async (t) => {
  const p = t.shared.asha || (await t.person());
  if (!t.shared.asha) await signIn(p.page, 'asha2');
  await p.page.goto('/');
  const before = (await state(p.page)).log.length;
  const res = p.page.waitForResponse((r) => r.url().endsWith('/api/delete-account'));
  await p.page.getByRole('button', { name: 'Delete account permanently', exact: true }).click();
  eq((await res).status(), 403, 'delete status');
  await resultText(p.page, 'delete', /^Refused \(no_approver\)/, 'the refusal');
  assert(!(await p.page.getByRole('dialog').isVisible()), 'a dialog opened');
  eq((await state(p.page)).log.length, before, 'entries logged');
});

scenario('cancel: the dialog sends DELETE and nothing happens', async (t) => {
  const p = t.shared.asha;
  assert(p, 'needs the first scenario');
  await p.page.goto('/');
  const before = (await state(p.page)).log.length;
  await p.page.getByRole('button', { name: 'Pay ₹5,000 to Acme Ltd', exact: true }).click();
  const dlg = p.page.getByRole('dialog', { name: 'Pay ₹5,000 to Acme Ltd' });
  await dlg.waitFor();
  const del = p.page.waitForResponse((r) => /\/\.wetsign\/approvals\/[^/]+$/.test(r.url()) && r.request().method() === 'DELETE');
  await dlg.getByRole('button', { name: 'Cancel: do nothing' }).click();
  eq((await del).status(), 204, 'DELETE status');
  await resultText(p.page, 'pay', /^Cancelled\. Nothing was done\.$/, 'the cancellation');
  await dlg.waitFor({ state: 'hidden' });
  eq((await state(p.page)).log.length, before, 'entries logged');
});

scenario('accessibility: a named modal dialog, risk-worded buttons, the advisory', async (t) => {
  const p = t.shared.asha;
  assert(p, 'needs the first scenario');
  await p.page.goto('/');
  const pay = p.page.getByRole('button', { name: 'Pay ₹5,000 to Acme Ltd', exact: true });
  eq(await pay.getAttribute('data-wetsign-risk'), 'payment', 'risk on the pay button');
  await p.page.getByRole('button', { name: 'Delete account permanently', exact: true }).waitFor();
  await p.page.getByRole('button', { name: 'Submit GSTR-3B for 2026-11', exact: true }).waitFor();
  // The label follows the form.
  await p.page.getByLabel('Amount in rupees').fill('125000');
  await p.page.getByRole('button', { name: 'Pay ₹1,25,000 to Acme Ltd', exact: true }).waitFor();
  await p.page.getByLabel('Amount in rupees').fill('5000');
  assert(!(await p.page.locator('[data-wetsign-warning]').count()), 'an action has a generic label');
  await pay.click();
  const dlg = p.page.getByRole('dialog', { name: 'Pay ₹5,000 to Acme Ltd' });
  await dlg.waitFor();
  assert(await dlg.evaluate((d) => d.matches(':modal') && d.open), 'the dialog is not modal');
  await dlg.getByText('This step must be completed by a person.').waitFor();
  const describedBy = await dlg.evaluate((d) => d.getRootNode().getElementById(d.getAttribute('aria-describedby')).textContent);
  eq(describedBy, 'This step must be completed by a person.', 'dialog description');
  const names = await dlg.getByRole('button').evaluateAll((bs) => bs.map((b) => b.getAttribute('aria-label') || b.textContent.trim()));
  for (const n of names) assert(n && !/^(ok|yes|submit|continue|confirm|approve)$/i.test(n), `generic button name "${n}"`);
  for (const n of names.filter((x) => x.startsWith('Approve'))) assert(n.endsWith(': Pay ₹5,000 to Acme Ltd'), `approve button "${n}"`);
  assert(names.includes('Cancel: do nothing'), `no cancel button in ${JSON.stringify(names)}`);
  const focused = await p.page.evaluate(() => {
    const host = document.activeElement;
    return host && host.localName === 'wetsign-dialog' ? host.shadowRoot.activeElement && host.shadowRoot.activeElement.localName : null;
  });
  assert(focused, 'focus is not inside the dialog');
  // Escape cancels, with a DELETE like the button.
  const del = p.page.waitForResponse((r) => /\/\.wetsign\/approvals\/[^/]+$/.test(r.url()) && r.request().method() === 'DELETE');
  await p.page.keyboard.press('Escape');
  eq((await del).status(), 204, 'DELETE after Escape');
  await resultText(p.page, 'pay', /^Cancelled/, 'the cancellation by Escape');
});

// ---- the attestation probe: information only, never a pass or a fail ----

function cbor(buf) {
  let p = 0;
  const len = (ai) => {
    if (ai < 24) return ai;
    if (ai === 24) return buf[p++];
    if (ai === 25) { const v = buf.readUInt16BE(p); p += 2; return v; }
    if (ai === 26) { const v = buf.readUInt32BE(p); p += 4; return v; }
    throw new Error('unsupported CBOR length');
  };
  const item = () => {
    const b = buf[p++];
    const mt = b >> 5;
    const n = len(b & 31);
    switch (mt) {
      case 0: return n;
      case 1: return -1 - n;
      case 2: { const v = buf.subarray(p, p + n); p += n; return v; }
      case 3: { const v = buf.subarray(p, p + n).toString('utf8'); p += n; return v; }
      case 4: return Array.from({ length: n }, item);
      case 5: { const m = {}; for (let i = 0; i < n; i++) { const k = item(); m[k] = item(); } return m; }
      case 7: return (b & 31) === 21;
      default: throw new Error('unsupported CBOR type');
    }
  };
  return item();
}

async function attestationProbe(browser, base) {
  const certs = [];
  let info = null;
  for (let i = 0; i < 2; i++) {
    const ctx = await browser.newContext({ baseURL: base });
    try {
      const page = await ctx.newPage();
      const cdp = await ctx.newCDPSession(page);
      await cdp.send('WebAuthn.enable');
      await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: false, hasUserVerification: false, automaticPresenceSimulation: true },
      });
      await page.goto('/login');
      const att = await page.evaluate(async () => {
        const c = await navigator.credentials.create({
          publicKey: {
            challenge: crypto.getRandomValues(new Uint8Array(32)),
            rp: { name: 'probe' },
            user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'probe', displayName: 'probe' },
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            attestation: 'direct',
            authenticatorSelection: { authenticatorAttachment: 'cross-platform', userVerification: 'discouraged' },
          },
        });
        return Array.from(new Uint8Array(c.response.attestationObject));
      });
      const obj = cbor(Buffer.from(att));
      const x5c = obj.attStmt.x5c || [];
      const aaguid = Buffer.from(obj.authData.subarray(37, 53)).toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-');
      const cert = x5c[0] ? new crypto.X509Certificate(Buffer.from(x5c[0])) : null;
      info = { fmt: obj.fmt, x5c: x5c.length, aaguid, flags: obj.authData[32] };
      if (cert) {
        info.subject = cert.subject.replace(/\n/g, ', ');
        info.selfSigned = cert.verify(cert.publicKey);
        info.ca = cert.ca;
        certs.push({ der: crypto.createHash('sha256').update(x5c[0]).digest('hex'), key: cert.publicKey.export({ type: 'spki', format: 'der' }).toString('hex') });
      }
    } finally {
      await ctx.close();
    }
  }
  const stableDER = certs.length === 2 && certs[0].der === certs[1].der;
  const stableKey = certs.length === 2 && certs[0].key === certs[1].key;
  return `fmt=${info.fmt} x5c=${info.x5c} aaguid=${info.aaguid} flags=0x${info.flags.toString(16)} cert="${info.subject}" self-signed=${info.selfSigned} CA=${info.ca} same-certificate-across-contexts=${stableDER} same-key=${stableKey}`;
}

// ---- main ----

async function main() {
  const server = await startServer();
  const browser = await chromium.launch();
  const shared = {};
  let failed = 0;
  try {
    for (const [i, s] of scenarios.entries()) {
      const problems = [];
      const contexts = [];
      const t = {
        shared,
        person: async () => {
          const p = await person(browser, server.base, problems);
          contexts.push(p);
          return p;
        },
      };
      const started = Date.now();
      try {
        await s.fn(t);
        if (problems.length) throw new Error(problems.join('; '));
        console.log(`ok   ${i + 1} ${s.name} (${Date.now() - started} ms)`);
      } catch (e) {
        failed++;
        console.log(`FAIL ${i + 1} ${s.name}: ${e.message.split('\n')[0]}`);
        fs.mkdirSync(outDir, { recursive: true });
        for (const [j, c] of contexts.entries()) {
          await c.page.screenshot({ path: path.join(outDir, `scenario-${i + 1}-${j}.png`) }).catch(() => undefined);
        }
      }
    }
    try {
      console.log(`info virtual authenticator attestation (usb, direct): ${await attestationProbe(browser, server.base)}`);
    } catch (e) {
      console.log(`info virtual authenticator attestation probe did not run: ${e.message.split('\n')[0]}`);
    }
  } finally {
    await browser.close().catch(() => undefined);
    server.child.kill('SIGTERM');
  }
  console.log(`${scenarios.length - failed} passed, ${failed} failed`);
  if (failed) {
    console.log('--- demo stderr ---\n' + server.logs.err.split('\n').slice(-20).join('\n'));
    process.exitCode = 1;
  }
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
