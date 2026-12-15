// Runs the test suite and the type check against React 18. React 18 is installed into
// node_modules/.cache/react18 (not saved to package.json), with its own copy of the testing library; the tests
// point at that folder through REACT_DIR (see vitest.config.ts).
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = join(dirname(fileURLToPath(import.meta.url)), '..');
const dir = join(here, 'node_modules', '.cache', 'react18');
const modules = join(dir, 'node_modules');
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const pkgs = [
  'react@18.3.1',
  'react-dom@18.3.1',
  '@types/react@18.3.33',
  '@types/react-dom@18.3.7',
  // A second copy of the testing library, so that it loads React 18 too.
  '@testing-library/react@16.3.3',
  '@testing-library/dom@10.4.2',
];

if (!existsSync(join(modules, '@testing-library', 'react', 'package.json'))) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'package.json'), '{ "private": true }\n');
  execFileSync(npm, ['install', '--no-audit', '--no-fund', '--no-package-lock', '--prefix', dir, ...pkgs], { stdio: 'inherit' });
}

const run = (cmd, args, env = {}) => execFileSync(cmd, args, { cwd: here, stdio: 'inherit', env: { ...process.env, ...env } });

// Types: the same sources, compiled against React 18's type definitions.
const tsconfig = join(dir, 'tsconfig.json');
writeFileSync(
  tsconfig,
  JSON.stringify(
    {
      extends: join(here, 'tsconfig.json'),
      compilerOptions: {
        noEmit: true,
        typeRoots: [join(here, 'node_modules', '@types')],
        paths: {
          react: [join(modules, '@types', 'react')],
          'react/*': [join(modules, '@types', 'react', '*')],
          'react-dom': [join(modules, '@types', 'react-dom')],
          'react-dom/*': [join(modules, '@types', 'react-dom', '*')],
        },
      },
      include: [join(here, 'src'), join(here, 'test')],
    },
    null,
    2,
  ),
);
run(process.execPath, [join(here, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', tsconfig]);

run(process.execPath, [join(here, 'node_modules', 'vitest', 'vitest.mjs'), 'run'], { REACT_DIR: modules });
