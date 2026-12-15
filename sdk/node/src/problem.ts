/** A response to send instead of running the action. */
export interface Denial {
  status: number;
  headers: Record<string, string[]>;
  body: Buffer;
}

/**
 * A refusal in the engine's own format (application/problem+json), for the cases the engine cannot answer itself:
 * it is not running, it did not answer, or the application is set up wrongly. The browser package reads `code`.
 */
export function problem(status: number, code: string, detail: string): Denial {
  const body = JSON.stringify({
    type: 'urn:wetsign:problem:refused',
    title: 'Refused',
    status,
    detail,
    wetsign: { version: '1', code },
  });
  return {
    status,
    headers: {
      'content-type': ['application/problem+json'],
      'cache-control': ['no-store'],
      'x-content-type-options': ['nosniff'],
    },
    body: Buffer.from(body),
  };
}

export const unavailable = (detail = 'the approval service is not available; nothing was done'): Denial =>
  problem(503, 'unavailable', detail);
