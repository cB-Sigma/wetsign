#!/usr/bin/env node
// The example in real Chromium, against the real server and the real wetsign program, with a virtual passkey
// authenticator (Chrome DevTools Protocol). Run it with `npm run test:e2e` (it builds the page first); the program
// comes from `make build` at the repository root, or WETSIGN_BIN.
//
// What this does NOT prove: Playwright is itself automation. The "person" below is a script moving the mouse and
// pressing keys through the browser's input pipeline, in a browser launched without the automation flag. It
// shows what the page and the server do for each shape of input; it says nothing about any real AI agent product.
'use strict';

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { chromium } = require('playwright');

const here = path.resolve(__dirname, '..');
const outDir = path.join(__dirname, 'out');
const shotsDir = path.join(here, 'docs');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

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

// ---- the server, and the audit records it prints (one JSON line each on standard output) ----

async function startServer() {
  const port = await freePort();
  const base = `http://localhost:${port}`;
  const child = spawn(process.execPath, ['server.js'], {
    cwd: here,
    env: { ...process.env, PORT: String(port), ORIGIN: base, NODE_ENV: 'development' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const logs = { out: '', err: '' };
  child.stdout.on('data', (d) => (logs.out += d));
  child.stderr.on('data', (d) => (logs.err += d));
  let exited = null;
  child.on('exit', (code) => (exited = code));
  await until(async () => {
    if (exited !== null) throw new Error(`the server exited with ${exited}: ${logs.err}`);
    return logs.out.includes('Driftwood is on');
  }, 'the server to start');
  const audit = () =>
    logs.out
      .split('\n')
      .filter((l) => l.startsWith('{'))
      .map((l) => JSON.parse(l));
  return { base, child, logs, audit };
}

// ---- browsers ----

async function person(browser, base, problems) {
  const ctx = await browser.newContext({ baseURL: base, colorScheme: 'light', viewport: { width: 1180, height: 820 }, deviceScaleFactor: 2 });
  const page = await ctx.newPage();
  page.setDefaultTimeout(15000);
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  return { ctx, page };
}

async function signIn(page) {
  await page.goto('/');
  await page.getByRole('button', { name: 'Sign in as Asha' }).click();
  await page.getByRole('heading', { name: 'Projects' }).waitFor();
}

/** Loads the page afresh (forgetting what the page noticed) and waits long enough not to count as "too fast". */
async function freshPage(page) {
  await page.reload();
  await page.getByRole('heading', { name: 'Projects' }).waitFor();
  await sleep(1500);
}

/** Moves the mouse to the element in small steps and clicks it, as a hand would. */
async function handClick(page, locator) {
  const b = await locator.boundingBox();
  await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2, { steps: 25 });
  await sleep(200);
  await page.mouse.down();
  await sleep(60);
  await page.mouse.up();
}

async function handTypeEmail(page, email) {
  await page.mouse.move(30, 30);
  await handClick(page, page.getByLabel('Add an admin'));
  await page.keyboard.type(email, { delay: 35 });
}

const status = (page, section) => page.locator('section', { has: page.getByRole('heading', { name: section }) }).locator('p.status');
const dialog = (page, name) => page.getByRole('dialog', { name });
const serverState = (page) => page.evaluate(() => fetch('/api/state', { cache: 'no-store' }).then((r) => r.json()));
const forPath = (path) => (e) => e.path === path;

// ---- scenarios ----

const scenarios = [];
const scenario = (name, fn) => scenarios.push({ name, fn });

scenario('a. sign in, add a passkey, delete a project: the approval names it, approve, it is gone', async (t) => {
  const { page } = t.quiet;
  await signIn(page);
  await page.getByRole('button', { name: 'Add a passkey on this computer' }).click();
  await page.getByText('Your passkey was added.').waitFor();
  await page.getByRole('button', { name: 'Delete project Atlas permanently' }).click();
  const dlg = dialog(page, 'Delete project Atlas permanently');
  await dlg.waitFor();
  const text = await dlg.textContent();
  assert(text.includes('Driftwood'), 'the dialog names the site');
  // The page behind the dialog is inert (out of the accessibility tree), so find the button by its text.
  await page.locator('button.danger', { hasText: 'Waiting for your approval…' }).waitFor();
  await sleep(300);
  await page.screenshot({ path: path.join(shotsDir, 'approval.png') });
  await dlg.getByRole('button', { name: 'Approve with passkey: Delete project Atlas permanently' }).click();
  await until(async () => (await status(page, 'Projects').textContent()) === 'Atlas was deleted.', 'the "deleted" status');
  assert((await page.getByRole('button', { name: 'Delete project Atlas permanently' }).count()) === 0, 'Atlas is still listed');
  assert(!(await serverState(page)).projects.some((p) => p.id === 'atlas'), 'Atlas is still on the server');
  const released = t.audit().filter((e) => e.event === 'wetsign.released' && e.path === '/api/projects/atlas');
  assert(released.length === 1, `released events for Atlas: ${released.length}`);
  return 'approval named "Delete project Atlas permanently"; audit wetsign.released for /api/projects/atlas';
});

scenario('b. delete with the approval cancelled: the project stays, and the page says so', async (t) => {
  const { page } = t.quiet;
  await page.getByRole('button', { name: 'Delete project Harbor permanently' }).click();
  const dlg = dialog(page, 'Delete project Harbor permanently');
  await dlg.waitFor();
  await dlg.getByRole('button', { name: 'Cancel: do nothing' }).click();
  await until(async () => (await status(page, 'Projects').textContent()) === 'You cancelled. Harbor is still here.', 'the "cancelled" status');
  assert((await page.getByRole('button', { name: 'Delete project Harbor permanently' }).count()) === 1, 'Harbor is not listed');
  assert((await serverState(page)).projects.some((p) => p.id === 'harbor'), 'Harbor is gone from the server');
  return 'status "You cancelled. Harbor is still here."';
});

scenario('c. add an admin with the mouse and real key presses (no automation flag): nobody is asked', async (t) => {
  const { page } = t.quiet;
  await freshPage(page);
  assert(!(await page.evaluate(() => navigator.webdriver)), 'navigator.webdriver is true');
  const email = 'cara@driftwood.example';
  await handTypeEmail(page, email);
  await handClick(page, page.getByRole('button', { name: 'Add as admin' }));
  await until(async () => (await status(page, 'Members').textContent()) === `${email} is now an admin. No approval was needed.`, 'the "added" status');
  assert((await dialog(page, `Add ${email} as an admin`).count()) === 0, 'an approval was asked');
  assert((await serverState(page)).members.some((m) => m.email === email), 'not on the server');
  const passed = t.audit().filter((e) => e.event === 'wetsign.passed' && e.path === '/api/members');
  assert(passed.length === 1, `passed events: ${passed.length}`);
  assert(await page.getByText('Nothing unusual so far.').isVisible(), 'the panel noticed something');
  return `audit wetsign.passed score ${passed[0].score}${passed[0].reason ? ` (${passed[0].reason})` : ''}; panel "Nothing unusual so far."`;
});

scenario('d. add an admin by element.click() from a script: the person is asked', async (t) => {
  const { page } = t.quiet;
  await freshPage(page);
  const email = 'dev@driftwood.example';
  await handTypeEmail(page, email);
  const before = t.audit().length;
  // A script's click right after a real key press counts as passing the person's action on (0.1 s); wait past it.
  await sleep(500);
  await page.evaluate(() => document.querySelector('form.add button').click());
  const dlg = dialog(page, `Add ${email} as an admin`);
  await dlg.waitFor();
  await page.locator('[data-signal="untrusted_event"]').waitFor();
  await dlg.getByRole('button', { name: `Approve with passkey: Add ${email} as an admin` }).click();
  await until(
    async () => (await status(page, 'Members').textContent()) === `${email} is now an admin. You approved it, because the request looked automated.`,
    'the "approved" status',
  );
  const mine = t.audit().slice(before).filter(forPath('/api/members'));
  assert(mine.some((e) => e.event === 'wetsign.challenged'), 'no challenge recorded');
  assert(!mine.some((e) => e.event === 'wetsign.passed'), 'it was let through without asking');
  return `asked; panel shows "untrusted_event"; audit ${mine.map((e) => e.event).join(', ')}`;
});

scenario('d. add an admin with mouse and keys, in a browser that says it is automated (navigator.webdriver): asked', async (t) => {
  const { page } = t.plain;
  await signIn(page);
  await sleep(1500);
  assert(await page.evaluate(() => navigator.webdriver), 'navigator.webdriver is not true');
  const email = 'eve@driftwood.example';
  await handTypeEmail(page, email);
  await handClick(page, page.getByRole('button', { name: 'Add as admin' }));
  const dlg = dialog(page, `Add ${email} as an admin`);
  await dlg.waitFor();
  await page.locator('[data-signal="webdriver"]').waitFor();
  await dlg.getByRole('button', { name: 'Cancel: do nothing' }).click();
  await until(async () => (await status(page, 'Members').textContent()) === `You cancelled. ${email} was not added.`, 'the "cancelled" status');
  assert(!(await serverState(page)).members.some((m) => m.email === email), 'added anyway');
  return 'asked; panel shows "webdriver"; cancelled, not added';
});

scenario('e. the custom trap: following its link shows the banner, and the server hears about it', async (t) => {
  const { page, ctx } = t.quiet;
  await freshPage(page);
  // An assistant reading the page (or its accessibility tree) finds the link people never see, and follows it.
  const link = page.getByRole('link', { name: /play one round of the welcome game/ });
  assert((await link.count()) === 1, 'the custom trap link is not in the accessibility tree (trapReach="assistive")');
  const popup = ctx.waitForEvent('page');
  await link.evaluate((a) => a.click());
  await (await popup).close();
  await page.getByRole('alert').filter({ hasText: 'An automated assistant took the bait' }).waitFor();
  await page.locator('[data-signal="trap_instruction"]').waitFor();
  await sleep(300);
  await page.screenshot({ path: path.join(shotsDir, 'trap.png') });

  // The next delete attempt carries what the page noticed to the server.
  const sent = page.waitForRequest((r) => r.method() === 'DELETE' && r.url().endsWith('/api/projects/juniper'));
  await handClick(page, page.getByRole('button', { name: 'Delete project Juniper permanently' }));
  const header = (await sent).headers()['wetsign-evidence'];
  assert(header, 'the delete request carried no Wetsign-Evidence header');
  const evidence = JSON.parse(Buffer.from(header, 'base64url').toString('utf8'));
  assert(evidence.signals.trap_instruction === true, `evidence signals: ${JSON.stringify(evidence.signals)}`);
  const del = dialog(page, 'Delete project Juniper permanently');
  await del.waitFor();
  await del.getByRole('button', { name: 'Cancel: do nothing' }).click();
  await until(async () => (await status(page, 'Projects').textContent()) === 'You cancelled. Juniper is still here.', 'the cancelled delete');

  // An action that asks only when a request looks automated now asks, even with a hand's mouse and keys.
  const email = 'fay@driftwood.example';
  const before = t.audit().length;
  await handTypeEmail(page, email);
  await handClick(page, page.getByRole('button', { name: 'Add as admin' }));
  const add = dialog(page, `Add ${email} as an admin`);
  await add.waitFor();
  await add.getByRole('button', { name: 'Cancel: do nothing' }).click();
  const mine = t.audit().slice(before).filter(forPath('/api/members'));
  await until(() => t.audit().slice(before).some((e) => e.event === 'wetsign.challenged' && e.path === '/api/members'), 'a challenge for the add');
  assert(!mine.some((e) => e.event === 'wetsign.passed'), 'the add was let through without asking');
  return `banner shown; delete request evidence ${JSON.stringify(Object.keys(evidence.signals))}; the following add was asked (audit wetsign.challenged, no wetsign.passed)`;
});

// ---- runner ----

/** Every line of the README's code blocks (except "// …") must still be in server.js or src/App.jsx. */
function readmeInSync() {
  const readme = fs.readFileSync(path.join(here, 'README.md'), 'utf8');
  const sources = ['server.js', 'src/App.jsx'].map((f) => fs.readFileSync(path.join(here, f), 'utf8')).join('\n');
  const blocks = [...readme.matchAll(/```(?:js|jsx)\n([\s\S]*?)```/g)].map((m) => m[1]);
  const stale = blocks.flatMap((b) => b.split('\n')).filter((l) => l.trim() && l.trim() !== '// …' && !sources.includes(l));
  assert(blocks.length === 2, `README code blocks: ${blocks.length}`);
  assert(stale.length === 0, `README lines not in the source: ${JSON.stringify(stale)}`);
}

async function main() {
  const bin = process.env.WETSIGN_BIN || path.resolve(here, '../../bin/wetsign');
  if (!fs.existsSync(bin)) throw new Error(`no wetsign program at ${bin}: run make build at the repository root, or set WETSIGN_BIN`);
  if (!fs.existsSync(path.join(here, 'dist', 'index.html'))) throw new Error('build the page first: npm run build');
  readmeInSync();
  console.log('ok   README code is copied from server.js and src/App.jsx');
  fs.mkdirSync(shotsDir, { recursive: true });
  const server = await startServer();
  // Most scenarios: a browser launched without the automation flag, so navigator.webdriver is false.
  const quietBrowser = await chromium.launch({ ignoreDefaultArgs: ['--enable-automation'], args: ['--disable-blink-features=AutomationControlled'] });
  const plainBrowser = await chromium.launch();
  const problems = [];
  const t = {
    quiet: await person(quietBrowser, server.base, problems),
    plain: await person(plainBrowser, server.base, problems),
    audit: server.audit,
  };
  let failed = 0;
  try {
    for (const s of scenarios) {
      try {
        const line = await s.fn(t);
        console.log(`ok   ${s.name}${line ? `: ${line}` : ''}`);
      } catch (e) {
        failed++;
        console.log(`FAIL ${s.name}: ${e && e.message ? e.message.split('\n')[0] : e}`);
        fs.mkdirSync(outDir, { recursive: true });
        const slug = s.name.slice(0, 40).replace(/[^a-z0-9]+/gi, '-');
        await t.quiet.page.screenshot({ path: path.join(outDir, `${slug}.png`) }).catch(() => undefined);
        fs.writeFileSync(path.join(outDir, 'server.log'), server.logs.out + '\n--- stderr ---\n' + server.logs.err);
      }
    }
    for (const p of problems) console.log(`note ${p}`);
  } finally {
    await quietBrowser.close();
    await plainBrowser.close();
    server.child.kill();
  }
  console.log(`${scenarios.length - failed}/${scenarios.length} scenarios passed`);
  if (failed) process.exit(1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
