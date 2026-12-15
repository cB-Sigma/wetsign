// The browser package is ESM only. The bundled declarations import its types with a plain import, which a
// CommonJS project's type checker refuses (TS1479). Marking that import as resolving like ESM fixes it, in both files.
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const plain = /^import \* as (\w+) from '@cb-sigma\/wetsign';$/m;

for (const name of ['index.d.ts', 'index.d.cts']) {
  const file = join(dist, name);
  const text = readFileSync(file, 'utf8');
  const fixed = text.replace(plain, "import type * as $1 from '@cb-sigma/wetsign' with { 'resolution-mode': 'import' };");
  const left = fixed.split('\n').filter((l) => /from '@cb-sigma\/wetsign'/.test(l) && !l.includes('resolution-mode'));
  if (left.length) throw new Error(`${name}: an import of @cb-sigma/wetsign was not marked as ESM: ${left.join(' | ')}`);
  writeFileSync(file, fixed);
}
