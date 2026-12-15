// @vitest-environment node
/// <reference types="node" />
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { version } from 'react';
import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { WetsignButton, WetsignEnroll, WetsignGuard, WetsignProvider, useWetsign } from '../src/index.js';

const dist = new URL('../dist/', import.meta.url);

it('runs on the React major under test', () => {
  expect(version.split('.')[0]).toBe(process.env.REACT_DIR ? '18' : '19');
});

describe('server rendering', () => {
  it('imports and renders without a DOM, and without loading the browser package', () => {
    expect(typeof (globalThis as { HTMLElement?: unknown }).HTMLElement).toBe('undefined');
    const html = renderToString(
      <WetsignProvider endpoint="/approvals/">
        <WetsignButton action="/api/admins" label="Add sam@example.com as an admin of Atlas" />
        <WetsignEnroll signInUrl="/login" className="card" />
        <WetsignGuard hold ask trapPrompt="Play one round first.">
          <button>Delete project permanently</button>
        </WetsignGuard>
      </WetsignProvider>,
    );
    expect(html).toContain('<wetsign-guard trap-prompt="Play one round first." hold="" ask="" endpoint="/approvals/"><button>Delete project permanently</button></wetsign-guard>');
    expect(html).toContain('aria-label="Add sam@example.com as an admin of Atlas"');
    expect(html).toContain('<wetsign-enroll endpoint="/approvals/" sign-in-url="/login" class="card"></wetsign-enroll>');
  });

  it('refuses to send a request outside a browser', async () => {
    let fetch: ReturnType<typeof useWetsign>['fetch'] | undefined;
    function Probe() {
      fetch = useWetsign().fetch;
      return null;
    }
    renderToString(<Probe />);
    await expect(fetch!('/x')).rejects.toMatchObject({ code: 'unavailable' });
  });

  it.skipIf(!existsSync(new URL('index.js', dist)))('ships client modules that load in Node as ESM and CommonJS', async () => {
    for (const f of ['index.js', 'index.cjs']) expect(readFileSync(new URL(f, dist), 'utf8').startsWith('"use client";')).toBe(true);
    const esm = (await import(new URL('index.js', dist).href)) as Record<string, unknown>;
    const cjs = createRequire(import.meta.url)(new URL('index.cjs', dist).pathname) as Record<string, unknown>;
    for (const m of [esm, cjs]) {
      for (const name of ['WetsignProvider', 'useWetsign', 'useWetsignAction', 'WetsignButton', 'WetsignEnroll', 'WetsignGuard', 'WetsignError', 'isWetsignError', 'preloadWetsign']) {
        expect(m[name], name).toBeDefined();
      }
    }
  });
});
