// Builds dist/esm (ES module) and dist/cjs (CommonJS), each with its type declarations.
import { build } from 'esbuild';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, 'dist');

rmSync(dist, { recursive: true, force: true });

const common = {
  entryPoints: [join(here, 'src', 'index.ts')],
  bundle: true,
  platform: 'node',
  target: 'node20',
  packages: 'external',
  legalComments: 'none',
  charset: 'utf8',
  logLevel: 'warning',
};

// The platform package is found relative to this package's own file, which each format names its own way.
await build({ ...common, format: 'esm', outfile: join(dist, 'esm', 'index.js'), define: { WETSIGN_SELF: 'import.meta.url' } });
await build({ ...common, format: 'cjs', outfile: join(dist, 'cjs', 'index.js'), define: { WETSIGN_SELF: '__filename' } });
writeFileSync(join(dist, 'cjs', 'package.json'), '{ "type": "commonjs" }\n');

execFileSync(process.execPath, [join(here, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', join(here, 'tsconfig.build.json')], {
  stdio: 'inherit',
});
for (const format of ['esm', 'cjs']) {
  mkdirSync(join(dist, format), { recursive: true });
  cpSync(join(dist, 'types'), join(dist, format), { recursive: true });
}
rmSync(join(dist, 'types'), { recursive: true, force: true });
