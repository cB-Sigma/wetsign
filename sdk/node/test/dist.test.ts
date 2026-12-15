// The built package, as installed: both module formats load and export the same API. Runs after `npm run build`.
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const built = existsSync(resolve(root, 'dist', 'esm', 'index.js')) && existsSync(resolve(root, 'dist', 'cjs', 'index.js'));

describe.skipIf(!built)('the built package', () => {
  it('loads as an ES module and as CommonJS', async () => {
    const esm = await import(pathToFileURL(resolve(root, 'dist', 'esm', 'index.js')).href);
    const cjs = createRequire(import.meta.url)(resolve(root, 'dist', 'cjs', 'index.js'));
    for (const m of [esm, cjs]) {
      expect(typeof m.createWetsign).toBe('function');
      expect(typeof m.keepRawBody).toBe('function');
      expect(typeof m.sendDenial).toBe('function');
      const w = m.createWetsign({ site: 'A', origin: 'https://a.example', identify: () => null });
      expect(typeof w.guard).toBe('function');
      expect(w.status().state).toBe('idle');
    }
    expect(Object.keys(esm).sort()).toEqual(Object.keys(cjs).filter((k) => k !== '__esModule').sort());
  });
});
