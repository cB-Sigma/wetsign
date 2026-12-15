import { accessSync, constants, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { delimiter, join } from 'node:path';

/**
 * This file's own location, for finding the platform package next to it: replaced at build time with
 * import.meta.url in the ES module build and __filename in the CommonJS build. Unbuilt (in tests) it is undefined.
 */
declare const WETSIGN_SELF: string | undefined;

/** The platforms a binary package is published for, as `${process.platform}-${process.arch}`. */
export const PLATFORMS = ['linux-x64', 'linux-arm64', 'darwin-x64', 'darwin-arm64', 'win32-x64', 'win32-arm64'] as const;

export class WetsignBinaryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WetsignBinaryError';
  }
}

function exe(platform: string): string {
  return platform === 'win32' ? 'wetsign.exe' : 'wetsign';
}

function isFile(p: string): boolean {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
}

function isExecutable(p: string): boolean {
  if (!isFile(p)) return false;
  if (process.platform === 'win32') return true;
  try {
    accessSync(p, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** The name of the optional package that carries the binary for this computer. */
export function platformPackage(platform: string = process.platform, arch: string = process.arch): string {
  return `@cb-sigma/wetsign-${platform}-${arch}`;
}

function fromPlatformPackage(): string | undefined {
  const key = `${process.platform}-${process.arch}`;
  if (!(PLATFORMS as readonly string[]).includes(key)) return undefined;
  try {
    const req = createRequire(typeof WETSIGN_SELF === 'string' ? WETSIGN_SELF : join(process.cwd(), 'index.js'));
    return req.resolve(`${platformPackage()}/bin/${exe(process.platform)}`);
  } catch {
    return undefined;
  }
}

function fromPath(): string | undefined {
  const dirs = (process.env.PATH ?? '').split(delimiter).filter(Boolean);
  for (const d of dirs) {
    const p = join(d, exe(process.platform));
    if (isExecutable(p)) return p;
  }
  return undefined;
}

/**
 * Finds the wetsign program: options.binary, then WETSIGN_BIN, then the platform package, then PATH. A path given
 * explicitly must exist: it is never silently replaced by another copy.
 */
export function resolveBinary(explicit?: string): string {
  if (explicit) {
    if (!isExecutable(explicit)) throw new WetsignBinaryError(`wetsign: the program given as options.binary (${explicit}) does not exist or cannot be run.`);
    return explicit;
  }
  const env = process.env.WETSIGN_BIN;
  if (env) {
    if (!isExecutable(env)) throw new WetsignBinaryError(`wetsign: WETSIGN_BIN is set to ${env}, which does not exist or cannot be run.`);
    return env;
  }
  const pkg = fromPlatformPackage();
  if (pkg && isExecutable(pkg)) return pkg;
  const onPath = fromPath();
  if (onPath) return onPath;
  const key = `${process.platform}-${process.arch}`;
  const supported = (PLATFORMS as readonly string[]).includes(key);
  throw new WetsignBinaryError(
    [
      'wetsign: the wetsign program was not found. Provide it in one of three ways:',
      supported
        ? `  1. Install the package for this computer: npm install ${platformPackage()} (npm installs it on its own unless optional dependencies were left out, for example with --omit=optional).`
        : `  1. (No ready-made package exists for ${key}; build the program from https://github.com/cB-Sigma/wetsign with \`make build\`.)`,
      '  2. Set the environment variable WETSIGN_BIN to the path of the program.',
      "  3. Pass it to createWetsign: { binary: '/path/to/wetsign' }.",
      'The program is on https://github.com/cB-Sigma/wetsign/releases, or put it on your PATH as "wetsign".',
    ].join('\n'),
  );
}
