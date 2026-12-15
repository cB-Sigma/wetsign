import { spawn, type ChildProcess } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { Agent, request, type IncomingHttpHeaders, type IncomingMessage, type OutgoingHttpHeaders } from 'node:http';
import { createInterface } from 'node:readline';
import { resolveBinary } from './binary.js';
import type { AuditEvent } from './options.js';

export class EngineUnavailableError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'EngineUnavailableError';
  }
}

export interface EngineSettings {
  config: Record<string, unknown>;
  binary?: string;
  onAudit: (event: AuditEvent, line: string) => void;
  onLog: (line: string) => void;
  timeout: number;
  startTimeout: number;
  restartDelay: number;
}

export type EngineState = 'idle' | 'starting' | 'running' | 'down' | 'closed';

interface Endpoint {
  host: string;
  port: number;
}

export interface EngineResponse {
  status: number;
  headers: IncomingHttpHeaders;
  body: Buffer;
}

const MAX_RESPONSE = 64 << 20;

function unref(s: unknown): void {
  (s as { unref?: () => void } | null)?.unref?.();
}

function parseListen(listen: string): Endpoint | undefined {
  const i = listen.lastIndexOf(':');
  if (i <= 0) return undefined;
  const host = listen.slice(0, i).replace(/^\[|\]$/g, '');
  const port = Number(listen.slice(i + 1));
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return undefined;
  return { host, port };
}

/**
 * The engine: the wetsign program running as a child process, bound to the loopback interface, holding a secret
 * only this process knows. It is started on first use; if it stops, it is started again after a growing delay, and
 * every call made while it is down fails (so the caller refuses the request).
 */
export class Engine {
  readonly #s: EngineSettings;
  readonly #secret = randomBytes(32).toString('hex');
  readonly #agent = new Agent({ keepAlive: true, maxSockets: 64 });
  #state: EngineState = 'idle';
  #child: ChildProcess | undefined;
  #endpoint: Endpoint | undefined;
  #starting: Promise<Endpoint> | undefined;
  #failures = 0;
  #nextAttempt = 0;
  #lastError: Error | undefined;
  #timer: NodeJS.Timeout | undefined;
  #everRan = false;

  constructor(settings: EngineSettings) {
    this.#s = settings;
  }

  get state(): EngineState {
    return this.#state;
  }

  get pid(): number | undefined {
    return this.#state === 'running' ? this.#child?.pid : undefined;
  }

  /** Resolves once the engine answers; starts it if needed. Rejects while it is down and waiting to restart. */
  async ensure(): Promise<Endpoint> {
    switch (this.#state) {
      case 'running':
        return this.#endpoint!;
      case 'starting':
        return this.#starting!;
      case 'closed':
        throw new EngineUnavailableError('wetsign: the engine was closed');
      case 'down':
        if (Date.now() < this.#nextAttempt) {
          throw new EngineUnavailableError('wetsign: the engine is not running; it will be restarted shortly', { cause: this.#lastError });
        }
        return this.#start();
      default:
        return this.#start();
    }
  }

  #start(): Promise<Endpoint> {
    if (this.#timer) {
      clearTimeout(this.#timer);
      this.#timer = undefined;
    }
    this.#state = 'starting';
    const p = new Promise<Endpoint>((resolve, reject) => {
      let bin: string;
      try {
        bin = resolveBinary(this.#s.binary);
      } catch (e) {
        reject(e);
        return;
      }
      let child: ChildProcess;
      try {
        child = spawn(bin, ['engine', '-config', '-'], {
          env: { ...process.env, WETSIGN_ENGINE_SECRET: this.#secret },
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        });
      } catch (e) {
        reject(e instanceof Error ? e : new Error(String(e)));
        return;
      }
      this.#child = child;
      let ready = false;
      let settled = false;
      const tail: string[] = [];
      const timer = setTimeout(() => {
        fail(new EngineUnavailableError(`wetsign: the engine did not start within ${this.#s.startTimeout} ms`));
        child.kill('SIGKILL');
      }, this.#s.startTimeout);
      unref(timer);
      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      };

      createInterface({ input: child.stdout! }).on('line', (line) => {
        if (!ready) {
          let ev: { event?: unknown; listen?: unknown } | undefined;
          try {
            ev = JSON.parse(line) as typeof ev;
          } catch {
            ev = undefined;
          }
          const ep = ev?.event === 'wetsign.engine.ready' && typeof ev.listen === 'string' ? parseListen(ev.listen) : undefined;
          if (!ep) {
            this.#s.onLog(line);
            return;
          }
          ready = true;
          settled = true;
          clearTimeout(timer);
          // While it starts, the engine keeps this process alive (so `await wetsign.ready()` at the top of a
          // script waits for it). Once it is ready it does not: the app's own server does that.
          child.unref();
          unref(child.stdin);
          unref(child.stdout);
          unref(child.stderr);
          resolve(ep);
          return;
        }
        this.#audit(line);
      });
      createInterface({ input: child.stderr! }).on('line', (line) => {
        tail.push(line);
        if (tail.length > 20) tail.shift();
        this.#s.onLog(line);
      });
      child.on('error', (err) => fail(new EngineUnavailableError(`wetsign: the engine could not be started (${bin}): ${err.message}`, { cause: err })));
      child.on('close', (code, signal) => {
        if (!ready) {
          const why = tail.length ? `:\n${tail.join('\n')}` : '';
          fail(new EngineUnavailableError(`wetsign: the engine stopped before it was ready (exit ${code ?? signal})${why}`));
          return;
        }
        this.#exited(child, code, signal);
      });
      child.stdin!.on('error', () => {
        /* the engine is gone; 'close' reports it */
      });
      // The configuration is one line of JSON. Standard input then stays open: the engine stops when it closes,
      // which also happens when this process dies, however it dies.
      child.stdin!.write(JSON.stringify(this.#s.config) + '\n');
    });
    this.#starting = p.then(
      (ep) => {
        if (this.#state === 'closed') throw new EngineUnavailableError('wetsign: the engine was closed');
        this.#state = 'running';
        this.#endpoint = ep;
        this.#failures = 0;
        this.#everRan = true;
        this.#lastError = undefined;
        return ep;
      },
      (err: Error) => {
        this.#child = undefined;
        if (this.#state !== 'closed') {
          this.#down(err);
        }
        throw err;
      },
    );
    // A start nobody awaits must not become an unhandled rejection.
    this.#starting.catch(() => undefined);
    return this.#starting;
  }

  #down(err: Error): void {
    this.#state = 'down';
    this.#endpoint = undefined;
    this.#lastError = err;
    const delay = Math.min(this.#s.restartDelay * 2 ** this.#failures, 30_000);
    this.#failures++;
    this.#nextAttempt = Date.now() + delay;
    // Once the engine has run, it is brought back without waiting for traffic.
    if (this.#everRan) {
      this.#timer = setTimeout(() => {
        this.#timer = undefined;
        if (this.#state === 'down') this.#start().catch(() => undefined);
      }, delay);
      unref(this.#timer);
    }
  }

  #exited(child: ChildProcess, code: number | null, signal: NodeJS.Signals | null): void {
    if (this.#child !== child || this.#state === 'closed') return;
    this.#child = undefined;
    this.#s.onLog(
      JSON.stringify({
        level: 'ERROR',
        msg: 'the wetsign engine stopped; protected routes are refused until it is back, and approvals in progress are lost',
        exit: code ?? signal,
      }),
    );
    this.#down(new EngineUnavailableError(`wetsign: the engine stopped (exit ${code ?? signal})`));
  }

  #audit(line: string): void {
    let ev: AuditEvent;
    try {
      const parsed: unknown = JSON.parse(line);
      ev = parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as AuditEvent) : { event: 'wetsign.engine.output', line };
    } catch {
      ev = { event: 'wetsign.engine.output', line };
    }
    try {
      this.#s.onAudit(ev, line);
    } catch (e) {
      this.#s.onLog(JSON.stringify({ level: 'ERROR', msg: 'onAudit threw', error: String(e) }));
    }
  }

  /** Sends one request to the engine and returns its response, headers and body. */
  async open(method: string, path: string, headers: OutgoingHttpHeaders, body?: Buffer): Promise<IncomingMessage> {
    const ep = await this.ensure();
    return new Promise<IncomingMessage>((resolve, reject) => {
      const req = request({
        host: ep.host,
        port: ep.port,
        method,
        path,
        agent: this.#agent,
        headers: { ...headers, authorization: `Bearer ${this.#secret}`, 'content-length': String(body?.length ?? 0) },
        timeout: this.#s.timeout,
      });
      req.on('timeout', () => req.destroy(new EngineUnavailableError(`wetsign: the engine did not answer within ${this.#s.timeout} ms`)));
      req.on('error', (err) => reject(err instanceof EngineUnavailableError ? err : new EngineUnavailableError(`wetsign: the engine could not be reached: ${err.message}`, { cause: err })));
      req.on('response', (res) => {
        res.setTimeout(this.#s.timeout, () => res.destroy(new EngineUnavailableError('wetsign: the engine stopped answering')));
        resolve(res);
      });
      req.end(body);
    });
  }

  /** Like open, with the whole body read. */
  async call(method: string, path: string, headers: OutgoingHttpHeaders, body?: Buffer): Promise<EngineResponse> {
    const res = await this.open(method, path, headers, body);
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of res as AsyncIterable<Buffer>) {
      size += chunk.length;
      if (size > MAX_RESPONSE) {
        res.destroy();
        throw new EngineUnavailableError('wetsign: the engine sent an oversized answer');
      }
      chunks.push(chunk);
    }
    return { status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks) };
  }

  /** Stops the engine. Safe to call more than once. */
  async close(): Promise<void> {
    this.#state = 'closed';
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = undefined;
    this.#agent.destroy();
    const child = this.#child;
    this.#child = undefined;
    this.#endpoint = undefined;
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    await new Promise<void>((resolve) => {
      const kill = setTimeout(() => child.kill('SIGKILL'), 5000);
      child.once('close', () => {
        clearTimeout(kill);
        resolve();
      });
      child.stdin?.end();
    });
  }
}
