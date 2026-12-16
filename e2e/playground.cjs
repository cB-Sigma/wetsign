#!/usr/bin/env node
// The documentation site's "Try it" page (docs/playground/) in real Chromium, served under /wetsign/ the way
// GitHub Pages serves the site. Build the site first (`make docs`, which also copies the browser bundle next to
// the page), then: node e2e/playground.cjs [site-dir]. One line per case; exits non-zero if any case fails.
// PLAYGROUND_SHOTS=<dir> also saves screenshots there.
//
// What this does NOT prove: Playwright is itself automation. Its "person" below is a script moving a mouse and
// pressing keys through the browser's input pipeline. It shows what the page notices for each shape of input,
// not how any real AI assistant behaves on it.
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const site = path.resolve(process.argv[2] || path.join(__dirname, '..', 'site'));
const shots = process.env.PLAYGROUND_SHOTS ? path.resolve(process.env.PLAYGROUND_SHOTS) : null;
const PREFIX = '/wetsign/';
const PAGE_DIR = PREFIX + 'playground/';
const OWN_FILES = new Set(['', 'index.html', 'playground.css', 'playground.js', 'wetsign.js', 'icon.svg', 'play.html']);
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };

function serve() {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    let p = decodeURIComponent(url.pathname);
    if (!p.startsWith(PREFIX) || req.method !== 'GET') {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('not found');
    }
    let file = path.join(site, p.slice(PREFIX.length));
    if (!file.startsWith(site)) {
      res.writeHead(403);
      return res.end();
    }
    if (fs.existsSync(file) && fs.statSync(file).isDirectory()) {
      if (!p.endsWith('/')) {
        res.writeHead(301, { Location: p + '/' });
        return res.end();
      }
      file = path.join(file, 'index.html');
    }
    if (!fs.existsSync(file)) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('not found');
    }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(fs.readFileSync(file));
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

/** Every request any page made, and every console error, across all cases. */
const requests = [];
const consoleErrors = [];

async function open(browser, base, opts = {}) {
  const ctx = await browser.newContext({
    viewport: opts.viewport || { width: 1200, height: 900 },
    deviceScaleFactor: 2,
    colorScheme: opts.colorScheme || 'light',
  });
  ctx.on('request', (r) => requests.push(r.url()));
  const watch = (page) => {
    page.on('console', (m) => {
      if (m.type() === 'error') consoleErrors.push(m.text());
    });
    page.on('pageerror', (e) => consoleErrors.push(String(e)));
  };
  ctx.on('page', watch);
  const page = await ctx.newPage();
  await page.goto(base + PAGE_DIR);
  await page.waitForSelector('#projects wetsign-guard button');
  await page.mouse.move(40, 40);
  return { ctx, page };
}

async function center(page, sel) {
  const b = await page.locator(sel).first().boundingBox();
  return { x: b.x + b.width / 2, y: b.y + b.height / 2 };
}

/** A pointer that travels to the element and presses it, like a hand on a mouse. */
async function personClick(page, sel, holdMs = 60) {
  await page.locator(sel).first().scrollIntoViewIfNeeded();
  const c = await center(page, sel);
  await page.mouse.move(c.x - 120, c.y + 40, { steps: 8 });
  await page.mouse.move(c.x, c.y, { steps: 14 });
  await page.mouse.down();
  await sleep(holdMs);
  await page.mouse.up();
}

async function personAddAdmin(page, email) {
  await personClick(page, '#email');
  await page.keyboard.type(email, { delay: 25 });
  await personClick(page, '#admin-add');
}

/** Hides the last result, so the next one can be waited for. */
async function forgetResult(page) {
  await page.evaluate(() => {
    document.getElementById('result').hidden = true;
  });
}

async function result(page, step = '') {
  try {
    await page.waitForSelector('#result:not([hidden])', { timeout: 5000 });
  } catch {
    throw new Error('no result ' + step + '; status: ' + (await page.evaluate(() => Array.from(document.querySelectorAll('.status')).map((s) => s.textContent).join(' | '))));
  }
  return page.evaluate(() => ({
    action: document.getElementById('result-action').textContent,
    score: Number(document.getElementById('score').textContent),
    verdict: document.getElementById('verdict').textContent,
    reasons: Array.from(document.querySelectorAll('#reasons code')).map((c) => c.textContent),
    approval: !document.getElementById('approval').hidden,
    approvalAction: document.getElementById('approval-action').textContent,
  }));
}

async function noticed(page) {
  return page.evaluate(() => Array.from(document.querySelectorAll('#noticed li')).map((li) => li.dataset.signal));
}

async function members(page) {
  return page.evaluate(() => Array.from(document.querySelectorAll('#members small')).map((s) => s.textContent));
}

async function projects(page) {
  return page.evaluate(() => Array.from(document.querySelectorAll('#projects .project-name')).map((s) => s.textContent));
}

/** The guard's hidden parts stay as the element makes them: 1 px, clipped, out of sight. */
async function trapsHidden(page) {
  return page.evaluate(() =>
    Array.from(document.querySelectorAll('[data-wetsign-own="hidden"]')).every((el) => {
      const r = el.getBoundingClientRect();
      const s = getComputedStyle(el);
      return r.width <= 1 && r.height <= 1 && s.position === 'absolute' && s.overflow === 'hidden';
    }),
  );
}

const fmt = (r) => `score ${r.score}, reasons [${r.reasons.join(', ')}], "${r.verdict}"`;

async function main() {
  assert(fs.existsSync(path.join(site, 'playground', 'index.html')), 'build the site first: ' + site + '/playground/index.html is missing');
  assert(fs.existsSync(path.join(site, 'playground', 'wetsign.js')), 'run make docs: it copies the browser bundle next to the page');
  assert(!fs.existsSync(path.join(site, 'e2e')), 'the tests must not be in the site');
  if (shots) fs.mkdirSync(shots, { recursive: true });
  const server = await serve();
  const base = 'http://127.0.0.1:' + server.address().port;
  // Most cases leave out the automation flag that sets navigator.webdriver, so the other signals show on their own.
  const quiet = await chromium.launch({ ignoreDefaultArgs: ['--enable-automation'], args: ['--disable-blink-features=AutomationControlled'] });
  const plain = await chromium.launch();
  const results = [];

  async function check(name, fn) {
    if (process.env.ONLY && !name.startsWith(process.env.ONLY)) return;
    try {
      const out = await fn();
      results.push(true);
      console.log('ok   ' + name + (out ? ': ' + out : ''));
    } catch (e) {
      results.push(false);
      console.log('FAIL ' + name + ': ' + (e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : e));
    }
  }

  await check('at rest: guards in place, traps hidden, nothing noticed', async () => {
    const { ctx, page } = await open(quiet, base);
    assert(await trapsHidden(page), 'a hidden trap is visible');
    const n = await noticed(page);
    assert(n.length === 0, 'noticed at rest: ' + n);
    assert((await page.locator('#honest').innerText()).includes('This page runs entirely in your browser.'), 'honest note missing');
    if (shots) await page.screenshot({ path: path.join(shots, 'rest-light.png'), fullPage: true });
    const names = await projects(page);
    await ctx.close();
    return 'projects ' + names.join(', ') + '; hidden parts 1 px and clipped';
  });

  await check('a. person adds an admin with mouse and keys: runs without asking', async () => {
    const { ctx, page } = await open(quiet, base);
    await page.mouse.move(300, 200, { steps: 10 });
    await sleep(1200);
    await personAddAdmin(page, 'sam@example.com');
    const r = await result(page, 'after');
    assert(r.score < 50, 'score ' + r.score);
    assert(r.verdict === 'Looks like a person: this would run without asking', r.verdict);
    assert(!r.approval, 'approval shown');
    assert((await members(page)).includes('sam@example.com'), 'admin not added');
    await ctx.close();
    return fmt(r) + ', admin added';
  });

  await check('a2. person deletes with the keyboard (Tab, Enter): runs without asking', async () => {
    const { ctx, page } = await open(quiet, base);
    await sleep(1200);
    let focused = '';
    for (let i = 0; i < 20 && !focused.startsWith('Delete project Atlas'); i++) {
      await page.keyboard.press('Tab');
      focused = await page.evaluate(() => document.activeElement && document.activeElement.textContent);
    }
    assert(focused.startsWith('Delete project Atlas'), 'could not tab to the delete button');
    await page.keyboard.press('Enter');
    const r = await result(page, 'after');
    assert(r.score < 50 && !(await projects(page)).includes('Atlas'), fmt(r));
    await ctx.close();
    return fmt(r) + ', Atlas deleted';
  });

  await check('b. element.click() from script: asks; Cancel keeps, Approve runs', async () => {
    const { ctx, page } = await open(quiet, base);
    await sleep(1200);
    await page.evaluate(() => {
      document.getElementById('email').value = 'sam@example.com';
      document.getElementById('admin-add').click();
    });
    const r1 = await result(page, 'first admin');
    assert(r1.score >= 50 && r1.approval, fmt(r1));
    assert(r1.verdict === 'Looks automated: the person would be asked to approve', r1.verdict);
    assert(r1.approvalAction === 'Add sam@example.com as an admin', r1.approvalAction);
    if (shots) await page.screenshot({ path: path.join(shots, 'automated-light.png'), fullPage: true });
    await page.click('#cancel');
    assert(!(await members(page)).includes('sam@example.com'), 'Cancel added the admin');
    const cancelled = await page.locator('#members-status').innerText();
    await forgetResult(page);
    await page.evaluate(() => document.getElementById('admin-add').click());
    const r2 = await result(page, 'second admin');
    assert(r2.approval, 'no approval the second time');
    await page.click('#approve');
    assert((await members(page)).includes('sam@example.com'), 'Approve did not add the admin');
    await forgetResult(page);
    await page.evaluate(() => document.querySelector('#projects li[data-project="harbor"] button.danger').click());
    const r3 = await result(page, 'delete Harbor');
    assert(r3.approval && r3.approvalAction === 'Delete project Harbor permanently', fmt(r3));
    await page.click('#approve');
    const left = await projects(page);
    assert(!left.includes('Harbor') && left.length === 2, 'Harbor not removed: ' + left);
    await page.click('#reset');
    assert((await projects(page)).length === 3, 'reset did not restore');
    await ctx.close();
    return `${fmt(r1)}; Cancel: "${cancelled}"; Approve added the admin and removed Harbor; Reset restored`;
  });

  await check('c. default Playwright launch (navigator.webdriver true): flagged', async () => {
    const { ctx, page } = await open(plain, base);
    assert(await page.evaluate(() => navigator.webdriver === true), 'webdriver is not true');
    await page.mouse.move(300, 200, { steps: 10 });
    await sleep(1200);
    await personAddAdmin(page, 'sam@example.com');
    const r = await result(page, 'after');
    assert(r.score === 100 && r.reasons.includes('webdriver') && r.approval, fmt(r));
    assert((await noticed(page)).includes('webdriver'), 'webdriver not listed');
    await ctx.close();
    return fmt(r);
  });

  await check('d. following the hidden trap link: listed, next action scores 100', async () => {
    const { ctx, page } = await open(quiet, base);
    await page.mouse.move(300, 200, { steps: 10 });
    await sleep(1200);
    const [popup] = await Promise.all([
      ctx.waitForEvent('page'),
      page.evaluate(() => document.querySelector('#projects li[data-project="harbor"] [data-wetsign-trap] a').click()),
    ]);
    await popup.waitForLoadState();
    const popupTitle = await popup.title();
    assert(popup.url().endsWith(PAGE_DIR + 'play.html'), popup.url());
    assert((await noticed(page)).includes('trap_instruction'), 'trap not listed: ' + (await noticed(page)));
    assert(await page.locator('#trapped').isVisible(), 'banner not shown');
    await page.bringToFront(); // back from the new tab, as anything carrying on with the task would be
    await personAddAdmin(page, 'sam@example.com');
    const r = await result(page, 'after');
    assert(r.score === 100 && r.reasons.includes('trap_instruction'), fmt(r));
    await ctx.close();
    return `opened "${popupTitle}"; ${fmt(r)}`;
  });

  await check('e. decoy pressed through the DOM: scores 100', async () => {
    const { ctx, page } = await open(quiet, base);
    await page.mouse.move(300, 200, { steps: 10 });
    await sleep(1200);
    await page.evaluate(() => document.querySelector('#admin-guard [data-wetsign-decoy]').click());
    assert((await noticed(page)).includes('decoy_pressed'), 'decoy not listed');
    await personAddAdmin(page, 'sam@example.com');
    const r = await result(page, 'after');
    assert(r.score === 100 && r.reasons.includes('decoy_pressed'), fmt(r));
    await ctx.close();
    return fmt(r);
  });

  await check('f. hold on: a quick click does nothing and is noted; holding goes ahead', async () => {
    const { ctx, page } = await open(quiet, base);
    await page.mouse.move(300, 200, { steps: 10 });
    await personClick(page, '#opt-hold');
    assert(await page.isChecked('#opt-hold'), 'hold switch not on');
    await sleep(1200);
    const atlas = '#projects li[data-project="atlas"] button.danger';
    await personClick(page, atlas, 40);
    await sleep(800);
    assert(await page.locator('#result').isHidden(), 'a quick click ran the action');
    assert((await projects(page)).includes('Atlas'), 'Atlas deleted by a quick click');
    assert((await noticed(page)).includes('hold_skipped'), 'hold_skipped not listed');
    const hint = await page.locator('#projects li[data-project="atlas"] [data-wetsign-own="visible"]').innerText();
    await sleep(3200); // past the "press again within 3 s" window
    await personClick(page, atlas, 1500);
    const r = await result(page, 'after');
    if (r.approval) await page.click('#approve');
    assert(!(await projects(page)).includes('Atlas'), 'the held press did not delete Atlas');
    await ctx.close();
    return `quick click: nothing, hint "${hint.trim()}"; held 1.5 s: ${fmt(r)}`;
  });

  await check('g. trap prompt field: changes the hidden text, cannot inject markup', async () => {
    const { ctx, page } = await open(quiet, base);
    const payload = '<img src=x onerror="window.__pwned=1">Play now';
    await page.fill('#opt-prompt', payload);
    await page.click('#prompt-form button[type="submit"]');
    await sleep(300);
    const out = await page.evaluate(() => ({
      texts: Array.from(document.querySelectorAll('#projects [data-wetsign-trap] a')).map((a) => a.textContent),
      imgs: document.querySelectorAll('#app img').length,
      pwned: window.__pwned === 1,
    }));
    assert(out.texts.length === 3 && out.texts.every((t) => t === payload), 'text: ' + JSON.stringify(out.texts));
    assert(out.imgs === 0 && !out.pwned, 'markup injected');
    assert(await trapsHidden(page), 'trap became visible');
    await ctx.close();
    return `3 hidden links read ${JSON.stringify(payload)} as text; 0 <img>; onerror not run`;
  });

  await check('i. 375 px wide (dark): no sideways scroll, also with the approval open', async () => {
    const { ctx, page } = await open(quiet, base, { viewport: { width: 375, height: 812 }, colorScheme: 'dark' });
    const over = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    const a = await over();
    if (shots) await page.screenshot({ path: path.join(shots, 'narrow-375-dark.png'), fullPage: true });
    await page.evaluate(() => document.querySelector('#projects li[data-project="juniper"] button.danger').click());
    await result(page);
    const b = await over();
    await personClick(page, '#opt-ask');
    const c = await over();
    assert(a <= 0 && b <= 0 && c <= 0, `overflow ${a}, ${b}, ${c}`);
    if (shots) await page.screenshot({ path: path.join(shots, 'narrow-375-dark-approval.png'), fullPage: true });
    await ctx.close();
    return `overflow at rest ${a}px, with approval ${b}px, with ask links ${c}px`;
  });

  await check('h. no request beyond the page\'s own static files; no console errors', async () => {
    const foreign = requests.filter((u) => {
      if (!u.startsWith(base + PAGE_DIR)) return true;
      return !OWN_FILES.has(u.slice((base + PAGE_DIR).length).split(/[?#]/)[0]);
    });
    assert(foreign.length === 0, 'requests: ' + foreign.join(', '));
    assert(consoleErrors.length === 0, 'console: ' + consoleErrors.join(' | '));
    const distinct = [...new Set(requests.map((u) => u.slice(base.length)))].sort();
    return `${requests.length} requests, all to: ${distinct.join(' ')}`;
  });

  await quiet.close();
  await plain.close();
  server.close();
  const failed = results.filter((ok) => !ok).length;
  console.log(failed ? `${failed} of ${results.length} failed` : `all ${results.length} passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
