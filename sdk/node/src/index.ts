import type { IncomingMessage } from 'node:http';
import { Wetsign, type AnyRequest } from './express.js';
import type { WetsignOptions } from './options.js';

/**
 * Starts wetsign for your app. The engine (the wetsign program) runs as a child process on the loopback
 * interface; it is started on the first request, or now with `await wetsign.ready()`.
 *
 * ```js
 * const wetsign = createWetsign({
 *   site: 'Example portal',
 *   origin: 'https://portal.example',
 *   identify: (req) => (req.session.user ? { subject: req.session.user.id, authTime: req.session.signedInAt } : null),
 * });
 * app.use(wetsign.handler());
 * app.use(wetsign.json());
 * app.delete('/api/projects/:id', wetsign.guard({ tier: 1, risk: 'delete', message: (req) => `Delete project ${req.params.id} permanently` }), deleteProject);
 * ```
 */
export function createWetsign<Req extends IncomingMessage = AnyRequest>(options: WetsignOptions<Req>): Wetsign<Req> {
  return new Wetsign<Req>(options);
}

export { Wetsign, keepRawBody } from './express.js';
export type { AnyRequest, GuardOptions, Middleware, Next, ParserOptions } from './express.js';
export { CAPTCHA_HEADER, EVIDENCE_HEADER, WetsignCore, sendDenial } from './core.js';
export type { Approved, CheckResult, EngineStatus, Field, Level, Release, Risk, Route, When } from './core.js';
export { EngineUnavailableError } from './engine.js';
export type { EngineState } from './engine.js';
export { WetsignBinaryError, PLATFORMS, platformPackage, resolveBinary } from './binary.js';
export { BodyError, parseBody, rawBodyOf as readRawBody } from './body.js';
export type { AuditEvent, Duration, Identity, IdentifyFn, ScoreOptions, ScoreSource, WetsignOptions } from './options.js';
export { engineConfig } from './options.js';
export type { Denial } from './problem.js';
