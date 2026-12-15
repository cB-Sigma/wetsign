// A software WebAuthn authenticator for tests: it answers the engine's creation and request options with the same
// JSON a browser would post back, using a P-256 key and "none" attestation (the passkey on this computer). It is
// test equipment only.
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';

const b64u = (b: Buffer): string => b.toString('base64url');
const sha256 = (b: Buffer | string): Buffer => createHash('sha256').update(b).digest();

// ---- a minimal CBOR encoder: unsigned and negative integers, byte and text strings, maps ----

type Cbor = number | string | Buffer | Map<Cbor, Cbor> | { [k: string]: Cbor };

function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
  if (n < 0x10000) {
    const b = Buffer.alloc(3);
    b[0] = (major << 5) | 25;
    b.writeUInt16BE(n, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = (major << 5) | 26;
  b.writeUInt32BE(n, 1);
  return b;
}

export function cbor(v: Cbor): Buffer {
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') {
    const s = Buffer.from(v, 'utf8');
    return Buffer.concat([head(3, s.length), s]);
  }
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  const entries: [Cbor, Cbor][] = v instanceof Map ? [...v.entries()] : Object.entries(v);
  return Buffer.concat([head(5, entries.length), ...entries.flatMap(([k, val]) => [cbor(k), cbor(val)])]);
}

// ---- the authenticator ----

const UP = 0x01;
const UV = 0x04;
const BE = 0x08;
const BS = 0x10;
const AT = 0x40;

interface CreationOptions {
  publicKey: { challenge: string; rp: { id: string } };
}
interface RequestOptions {
  publicKey: { challenge: string; rpId: string; allowCredentials?: { id: string }[] };
}

export class SoftAuthenticator {
  readonly origin: string;
  /** A synced passkey: user present and verified, backup eligible and backed up. */
  readonly flags = UP | UV | BE | BS;
  readonly aaguid = Buffer.alloc(16);
  readonly #creds = new Map<string, KeyObject>();
  #counter = 0;

  constructor(origin: string) {
    this.origin = origin;
  }

  #clientData(type: string, challenge: string): Buffer {
    return Buffer.from(JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }));
  }

  /** navigator.credentials.create */
  create(options: CreationOptions): Record<string, unknown> {
    const o = options.publicKey;
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = publicKey.export({ format: 'jwk' });
    const id = randomBytes(32);
    this.#creds.set(b64u(id), privateKey);
    const cose = cbor(
      new Map<Cbor, Cbor>([
        [1, 2], // kty: EC2
        [3, -7], // alg: ES256
        [-1, 1], // crv: P-256
        [-2, Buffer.from(jwk.x!, 'base64url')],
        [-3, Buffer.from(jwk.y!, 'base64url')],
      ]),
    );
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.#counter);
    const idLen = Buffer.alloc(2);
    idLen.writeUInt16BE(id.length);
    const authData = Buffer.concat([sha256(o.rp.id), Buffer.from([this.flags | AT]), counter, this.aaguid, idLen, id, cose]);
    const attestationObject = cbor({ fmt: 'none', attStmt: {}, authData });
    return {
      id: b64u(id),
      rawId: b64u(id),
      type: 'public-key',
      response: { clientDataJSON: b64u(this.#clientData('webauthn.create', o.challenge)), attestationObject: b64u(attestationObject) },
    };
  }

  /** navigator.credentials.get */
  get(options: RequestOptions): Record<string, unknown> {
    const o = options.publicKey;
    const allowed = (o.allowCredentials ?? []).map((c) => c.id).find((id) => this.#creds.has(id));
    if (!allowed) throw new Error('softauthn: no credential on this device is allowed');
    const key = this.#creds.get(allowed)!;
    this.#counter++;
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.#counter);
    const authenticatorData = Buffer.concat([sha256(o.rpId), Buffer.from([this.flags]), counter]);
    const clientDataJSON = this.#clientData('webauthn.get', o.challenge);
    const signature = sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), { key, dsaEncoding: 'der' });
    return {
      id: allowed,
      rawId: allowed,
      type: 'public-key',
      response: { clientDataJSON: b64u(clientDataJSON), authenticatorData: b64u(authenticatorData), signature: b64u(signature) },
    };
  }
}
