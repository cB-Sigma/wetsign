#!/usr/bin/env node
// Assembles the six platform packages (@cb-sigma/wetsign-<platform>-<arch>) from GoReleaser's output, ready for
// `npm publish`, and sets the main package's version and adds them to its optionalDependencies at the same version.
//
//   node sdk/node/scripts/pack-platform.mjs <goreleaser-dist-dir> <version> [out-dir]
//
// <goreleaser-dist-dir> is the directory `goreleaser release` wrote (dist/). The binaries are taken from its
// artifacts.json when present, else from its build directories (wetsign_linux_amd64_v1/wetsign, ...), else from the
// release archives (wetsign_<version>_linux_amd64.tar.gz, ..._windows_amd64.zip). Every platform must be found.
// [out-dir] defaults to sdk/node/npm-out; each package lands in <out-dir>/<platform>-<arch>.
import { execFileSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, '..');
const repo = resolve(pkgDir, '..', '..');

const PLATFORMS = [
  { key: 'linux-x64', goos: 'linux', goarch: 'amd64' },
  { key: 'linux-arm64', goos: 'linux', goarch: 'arm64' },
  { key: 'darwin-x64', goos: 'darwin', goarch: 'amd64' },
  { key: 'darwin-arm64', goos: 'darwin', goarch: 'arm64' },
  { key: 'win32-x64', goos: 'windows', goarch: 'amd64' },
  { key: 'win32-arm64', goos: 'windows', goarch: 'arm64' },
];

function die(msg) {
  console.error(`pack-platform: ${msg}`);
  process.exit(1);
}

const [distArg, versionArg, outArg] = process.argv.slice(2);
if (!distArg || !versionArg) die('usage: pack-platform.mjs <goreleaser-dist-dir> <version> [out-dir]');
const dist = resolve(distArg);
const version = versionArg.replace(/^v/, '');
if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) die(`"${versionArg}" is not a version such as 1.2.3 or 1.2.3-rc.1`);
if (!existsSync(dist)) die(`${dist} does not exist`);
const out = resolve(outArg ?? join(pkgDir, 'npm-out'));

const isFile = (p) => existsSync(p) && statSync(p).isFile();
const exeName = (goos) => (goos === 'windows' ? 'wetsign.exe' : 'wetsign');

// 1. artifacts.json: GoReleaser's own list of what it built. Paths in it are relative to the project root.
function fromArtifacts({ goos, goarch }) {
  const file = join(dist, 'artifacts.json');
  if (!isFile(file)) return undefined;
  const list = JSON.parse(readFileSync(file, 'utf8'));
  const a = list.find((x) => x.type === 'Binary' && x.goos === goos && x.goarch === goarch && (x.name === exeName(goos) || x.extra?.Binary === 'wetsign'));
  if (!a) return undefined;
  for (const p of [a.path, join(dirname(dist), a.path), join(dist, a.path)]) {
    const abs = isAbsolute(p) ? p : resolve(p);
    if (isFile(abs)) return abs;
  }
  return undefined;
}

// 2. Build directories: wetsign_<goos>_<goarch>[_<variant>]/wetsign[.exe].
function fromBuildDir({ goos, goarch }) {
  const re = new RegExp(`^wetsign_${goos}_${goarch}(_.*)?$`);
  for (const d of readdirSync(dist)) {
    const p = join(dist, d, exeName(goos));
    if (re.test(d) && isFile(p)) return p;
  }
  return undefined;
}

// 3. Release archives.
function fromArchive({ goos, goarch }) {
  const base = `wetsign_${version}_${goos}_${goarch}`;
  const tgz = join(dist, `${base}.tar.gz`);
  const zip = join(dist, `${base}.zip`);
  const tmp = mkdtempSync(join(tmpdir(), 'wetsign-pack-'));
  try {
    if (isFile(tgz)) execFileSync('tar', ['-xzf', tgz, '-C', tmp]);
    else if (isFile(zip)) {
      try {
        execFileSync('unzip', ['-q', '-o', zip, '-d', tmp]);
      } catch {
        execFileSync('tar', ['-xf', zip, '-C', tmp]);
      }
    } else return undefined;
  } catch (e) {
    die(`could not extract ${base}: ${e.message}`);
  }
  const p = join(tmp, exeName(goos));
  return isFile(p) ? p : undefined;
}

const made = [];
for (const plat of PLATFORMS) {
  const bin = fromArtifacts(plat) ?? fromBuildDir(plat) ?? fromArchive(plat);
  if (!bin) die(`no ${plat.goos}/${plat.goarch} binary in ${dist}`);
  const template = join(pkgDir, 'npm', plat.key);
  const dest = join(out, plat.key);
  rmSync(dest, { recursive: true, force: true });
  mkdirSync(join(dest, 'bin'), { recursive: true });
  const manifest = JSON.parse(readFileSync(join(template, 'package.json'), 'utf8'));
  manifest.version = version;
  writeFileSync(join(dest, 'package.json'), JSON.stringify(manifest, null, 2) + '\n');
  copyFileSync(join(template, 'README.md'), join(dest, 'README.md'));
  for (const f of ['LICENSE', 'NOTICE']) if (isFile(join(repo, f))) copyFileSync(join(repo, f), join(dest, f));
  const target = join(dest, 'bin', exeName(plat.goos));
  copyFileSync(bin, target);
  chmodSync(target, 0o755);
  made.push(dest);
}

// The main package depends on exactly this version of each platform package.
const mainFile = join(pkgDir, 'package.json');
const main = JSON.parse(readFileSync(mainFile, 'utf8'));
main.version = version;
// Added here, at release, and not kept in the repository: until they are published `npm ci` could not resolve them.
main.optionalDependencies ??= {};
for (const plat of PLATFORMS) main.optionalDependencies[`@cb-sigma/wetsign-${plat.key}`] = version;
writeFileSync(mainFile, JSON.stringify(main, null, 2) + '\n');

console.log(`pack-platform: ${made.length} packages for ${version}:`);
for (const d of made) console.log(`  ${d}`);
console.log(`pack-platform: ${mainFile} set to ${version}`);
