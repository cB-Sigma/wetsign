import express, { type Request } from 'express';
import { delimiter } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createWetsign, engineConfig, resolveBinary, WetsignBinaryError } from '../src/index.js';
import { BIN, call, codeOf, HAVE_BIN, identifyByHeader, startApp, waitFor, type TestApp } from './helpers.js';

describe('configuration', () => {
  it('derives the passkey domain and origins from origin, and converts camelCase', () => {
    const cfg = engineConfig({
      site: 'Portal',
      origin: 'https://portal.example/',
      identify: () => null,
      coolDown: '24h',
      freshSignIn: 60_000,
      credentialsFile: '/var/lib/wetsign/credentials.json',
      hardwareKeys: { rootsFile: '/etc/roots.pem', aaguids: ['a'], requireUserVerification: true },
      state: { redis: { address: 'redis:6379', passwordFile: '/run/pw', keyPrefix: 'ws:' } },
      caps: { MyApprover: 1 },
      engineConfig: { max_per_minute: 5, approvers: { builtin: { rp_name: 'Override' } } },
    });
    expect(cfg).toEqual({
      site: 'Portal',
      mode: 'engine',
      origins: ['https://portal.example'],
      prefix: '/.wetsign/',
      approvers: {
        builtin: {
          rp_id: 'portal.example',
          rp_name: 'Override',
          cool_down: '24h',
          fresh_sign_in: '60000ms',
          hardware_keys: { roots_file: '/etc/roots.pem', aaguids: ['a'], require_user_verification: true },
          credentials: 'file',
          credentials_file: '/var/lib/wetsign/credentials.json',
        },
      },
      state: { redis: { address: 'redis:6379', password_file: '/run/pw', key_prefix: 'ws:' } },
      caps: { MyApprover: 1 },
      max_per_minute: 5,
    });
  });

  it('passes noCoolDown as no_cool_down, and warns once when it is set in production', () => {
    const o = { site: 'A', origin: 'https://a.example', identify: () => null };
    expect((engineConfig({ ...o, noCoolDown: true }).approvers as { builtin: Record<string, unknown> }).builtin.no_cool_down).toBe(true);
    expect((engineConfig(o).approvers as { builtin: Record<string, unknown> }).builtin).not.toHaveProperty('no_cool_down');
    // @ts-expect-error noCoolDown is a boolean
    expect(() => engineConfig({ ...o, noCoolDown: 'yes' })).toThrow(/noCoolDown must be true or false/);

    const env = process.env.NODE_ENV;
    const write = process.stderr.write;
    const lines: string[] = [];
    process.stderr.write = ((chunk: string | Uint8Array) => {
      lines.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    try {
      process.env.NODE_ENV = 'development';
      createWetsign({ ...o, noCoolDown: true });
      expect(lines.filter((l) => l.includes('noCoolDown'))).toHaveLength(0);
      process.env.NODE_ENV = 'production';
      createWetsign({ ...o, noCoolDown: true });
      createWetsign({ ...o, noCoolDown: true });
      expect(lines.filter((l) => l.includes('noCoolDown'))).toHaveLength(1);
    } finally {
      process.stderr.write = write;
      process.env.NODE_ENV = env;
      if (env === undefined) delete process.env.NODE_ENV;
    }
  });

  it('refuses a missing site, origin or identify at once', () => {
    expect(() => createWetsign({ site: '', origin: 'https://a.example', identify: () => null })).toThrow(/site is required/);
    expect(() => createWetsign({ site: 'A', origin: 'https://a.example/path', identify: () => null })).toThrow(/scheme and host only/);
    // @ts-expect-error identify is required
    expect(() => createWetsign({ site: 'A', origin: 'https://a.example' })).toThrow(/identify is required/);
  });

  it('refuses a guard with a wrong level or no message when the app starts', () => {
    const w = createWetsign({ site: 'A', origin: 'https://a.example', identify: () => null });
    // @ts-expect-error tier is 1, 2 or 3
    expect(() => w.guard({ tier: 4, message: 'x' })).toThrow(/tier must be 1/);
    // @ts-expect-error message is required
    expect(() => w.guard({ tier: 1 })).toThrow(/needs a message/);
  });
});

describe('finding the program', () => {
  const saved = { bin: process.env.WETSIGN_BIN, path: process.env.PATH };
  afterEach(() => {
    process.env.WETSIGN_BIN = saved.bin;
    process.env.PATH = saved.path;
    if (saved.bin === undefined) delete process.env.WETSIGN_BIN;
  });

  it('says how to provide it when it is nowhere', () => {
    delete process.env.WETSIGN_BIN;
    process.env.PATH = ['/nonexistent-a', '/nonexistent-b'].join(delimiter);
    let err: unknown;
    try {
      resolveBinary();
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(WetsignBinaryError);
    const msg = (err as Error).message;
    expect(msg).toContain('npm install @cb-sigma/wetsign-');
    expect(msg).toContain('WETSIGN_BIN');
    expect(msg).toContain("binary: '/path/to/wetsign'");
  });

  it('never replaces an explicit path that does not exist', () => {
    expect(() => resolveBinary('/nonexistent/wetsign')).toThrow(/options.binary/);
    process.env.WETSIGN_BIN = '/nonexistent/wetsign';
    expect(() => resolveBinary()).toThrow(/WETSIGN_BIN is set/);
  });

  it('rejects ready() with the clear error, and refuses protected routes with 503', async () => {
    let ran = 0;
    const app = await startApp<Request>(
      (w) =>
        express()
          .use(w.handler())
          .use(w.json())
          .post('/x', w.guard({ tier: 1, message: 'Do it' }), (_req, res) => {
            ran++;
            res.end('ran');
          }),
      { binary: '/nonexistent/wetsign' },
    );
    try {
      await expect(app.wetsign.ready()).rejects.toThrow(/does not exist/);
      const r = await call(app, 'POST', '/x', { user: 'alice', body: {} });
      expect(r.status).toBe(503);
      expect(codeOf(r)).toBe('unavailable');
      expect(r.headers['content-type']).toBe('application/problem+json');
      const f = await call(app, 'GET', '/.wetsign/wetsign.js');
      expect(f.status).toBe(503);
      expect(ran).toBe(0);
    } finally {
      await app.close();
    }
  });

  it.skipIf(!HAVE_BIN)('reports a configuration the engine refuses', async () => {
    const logs: string[] = [];
    const w = createWetsign({
      site: 'A',
      origin: 'https://a.example',
      identify: identifyByHeader,
      binary: BIN,
      engineConfig: { no_such_setting: true },
      onLog: (l) => logs.push(l),
    });
    await expect(w.ready()).rejects.toThrow(/stopped before it was ready[\s\S]*no_such_setting/);
    await w.close();
  });
});

describe.skipIf(!HAVE_BIN)('when the engine stops', () => {
  let app: TestApp<Request>;
  afterEach(async () => app?.close());

  it('refuses protected routes with 503 while it is down, then recovers by itself', async () => {
    let ran = 0;
    app = await startApp<Request>(
      (w) =>
        express()
          .use(w.handler())
          .use(w.json())
          .post('/x', w.guard({ tier: 1, message: 'Do it' }), (_req, res) => {
            ran++;
            res.end('ran');
          }),
      { restartDelay: 1500 },
    );
    await app.wetsign.ready();
    expect((await call(app, 'POST', '/x', { user: 'alice', body: {} })).status).toBe(401);
    const { pid } = app.wetsign.status();
    expect(pid).toBeGreaterThan(0);
    process.kill(pid!, 'SIGKILL');
    await waitFor(() => app.wetsign.status().state !== 'running');

    const down = await call(app, 'POST', '/x', { user: 'alice', body: {} });
    expect(down.status).toBe(503);
    expect(codeOf(down)).toBe('unavailable');
    expect((await call(app, 'GET', '/.wetsign/wetsign.js')).status).toBe(503);
    expect(ran).toBe(0);
    expect(app.logs.some((l) => l.includes('the wetsign engine stopped'))).toBe(true);

    await waitFor(() => app.wetsign.status().state === 'running');
    expect(app.wetsign.status().pid).not.toBe(pid);
    const back = await call(app, 'POST', '/x', { user: 'alice', body: {} });
    expect(back.status).toBe(401);
    expect(ran).toBe(0);
  });

  it('stops the engine on close()', async () => {
    app = await startApp<Request>((w) => express().use(w.handler()));
    await app.wetsign.ready();
    const { pid } = app.wetsign.status();
    await app.wetsign.close();
    expect(app.wetsign.status().state).toBe('closed');
    expect(() => process.kill(pid!, 0)).toThrow();
  });
});
