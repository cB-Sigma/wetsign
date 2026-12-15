// @vitest-environment node
// Importing the package where there is no DOM (server rendering) must not throw.
import { existsSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const built = new URL('../dist/wetsign.js', import.meta.url);

describe('on a server', () => {
  it('imports the source without a DOM', async () => {
    expect(typeof (globalThis as { HTMLElement?: unknown }).HTMLElement).toBe('undefined');
    const m = await import('../src/index.js');
    expect(typeof m.wetsignFetch).toBe('function');
    expect(typeof m.WetsignGuard).toBe('function');
    expect(new m.WetsignError('denied', 'no')).toBeInstanceOf(Error);
    expect(m.collectEvidence().counts).toEqual({ pointer_moves: 0, key_downs: 0, touches: 0 });
    expect(await m.prepareEvidence()).toBe(false);
  });

  it.skipIf(!existsSync(built))('imports the built file without a DOM', async () => {
    const m = (await import(built.href)) as Record<string, unknown>;
    for (const name of ['wetsignFetch', 'WetsignError', 'WetsignGuard', 'WetsignAction', 'collectEvidence', 'defineElements']) {
      expect(m[name], name).toBeDefined();
    }
  });
});
