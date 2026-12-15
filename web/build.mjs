// Builds the package (dist/) and the script the Go gate embeds (../gate/assets/wetsign.js).
// The embedded script is committed, so its output must be deterministic: no source maps, no timestamps.
import { build } from 'esbuild';
import { execFileSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, 'dist');
const asset = join(here, '..', 'gate', 'assets', 'wetsign.js');

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });

const common = {
  bundle: true,
  target: 'es2022',
  platform: 'browser',
  legalComments: 'none',
  charset: 'utf8',
  logLevel: 'warning',
};

await build({ ...common, entryPoints: [join(here, 'src', 'index.ts')], format: 'esm', outfile: join(dist, 'wetsign.js') });

await build({
  ...common,
  entryPoints: [join(here, 'src', 'global.ts')],
  format: 'iife',
  outfile: asset,
  banner: { js: '// wetsign web component. Generated from web/ by `make web`: do not edit.' },
});

// Declarations: tsc writes one file per module; dist/wetsign.d.ts re-exports the entry point.
execFileSync(process.execPath, [join(here, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', join(here, 'tsconfig.build.json')], {
  stdio: 'inherit',
});
writeFileSync(join(dist, 'wetsign.d.ts'), "export * from './types/index.js';\n");
