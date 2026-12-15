// Conversions between the server's JSON (base64url strings) and the WebAuthn API (ArrayBuffers). Only the fields
// the ceremony needs are copied: nothing unknown from the server reaches the authenticator.

import { fromB64url, toB64url } from './b64.js';

interface JSONDescriptor {
  type?: string;
  id: string;
  transports?: string[];
}

export interface JSONRequestOptions {
  challenge: string;
  rpId?: string;
  timeout?: number;
  userVerification?: string;
  allowCredentials?: JSONDescriptor[];
}

export interface JSONCreationOptions {
  challenge: string;
  rp: { id?: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: { type: string; alg: number }[];
  timeout?: number;
  excludeCredentials?: JSONDescriptor[];
  authenticatorSelection?: {
    authenticatorAttachment?: string;
    residentKey?: string;
    requireResidentKey?: boolean;
    userVerification?: string;
  };
  attestation?: string;
}

function descriptor(c: JSONDescriptor): PublicKeyCredentialDescriptor {
  const d: PublicKeyCredentialDescriptor = { type: 'public-key', id: fromB64url(c.id) };
  if (Array.isArray(c.transports)) d.transports = c.transports as AuthenticatorTransport[];
  return d;
}

export function requestOptions(o: JSONRequestOptions): PublicKeyCredentialRequestOptions {
  if (!o || typeof o.challenge !== 'string') throw new TypeError('wetsign: no WebAuthn challenge');
  const out: PublicKeyCredentialRequestOptions = {
    challenge: fromB64url(o.challenge),
    allowCredentials: (o.allowCredentials || []).map(descriptor),
  };
  if (o.rpId) out.rpId = o.rpId;
  if (typeof o.timeout === 'number') out.timeout = o.timeout;
  if (o.userVerification) out.userVerification = o.userVerification as UserVerificationRequirement;
  return out;
}

export function creationOptions(o: JSONCreationOptions): PublicKeyCredentialCreationOptions {
  if (!o || typeof o.challenge !== 'string' || !o.user || !o.rp) throw new TypeError('wetsign: incomplete creation options');
  const out: PublicKeyCredentialCreationOptions = {
    challenge: fromB64url(o.challenge),
    rp: o.rp.id ? { id: o.rp.id, name: o.rp.name } : { name: o.rp.name },
    user: { id: fromB64url(o.user.id), name: o.user.name, displayName: o.user.displayName },
    pubKeyCredParams: (o.pubKeyCredParams || []).map((p) => ({ type: 'public-key', alg: p.alg })),
    excludeCredentials: (o.excludeCredentials || []).map(descriptor),
  };
  if (typeof o.timeout === 'number') out.timeout = o.timeout;
  if (o.authenticatorSelection) out.authenticatorSelection = o.authenticatorSelection as AuthenticatorSelectionCriteria;
  if (o.attestation) out.attestation = o.attestation as AttestationConveyancePreference;
  return out;
}

/** An assertion as the JSON the gate verifies. */
export function assertionJSON(c: PublicKeyCredential): Record<string, unknown> {
  const r = c.response as AuthenticatorAssertionResponse;
  const response: Record<string, string> = {
    clientDataJSON: toB64url(r.clientDataJSON),
    authenticatorData: toB64url(r.authenticatorData),
    signature: toB64url(r.signature),
  };
  if (r.userHandle && r.userHandle.byteLength > 0) response.userHandle = toB64url(r.userHandle);
  return { id: c.id, rawId: toB64url(c.rawId), type: c.type, response };
}

/** A new credential as the JSON the enrolment endpoint verifies. */
export function attestationJSON(c: PublicKeyCredential): Record<string, unknown> {
  const r = c.response as AuthenticatorAttestationResponse;
  const response: Record<string, unknown> = {
    clientDataJSON: toB64url(r.clientDataJSON),
    attestationObject: toB64url(r.attestationObject),
  };
  if (typeof r.getTransports === 'function') response.transports = r.getTransports();
  const out: Record<string, unknown> = { id: c.id, rawId: toB64url(c.rawId), type: c.type, response };
  if (c.authenticatorAttachment) out.authenticatorAttachment = c.authenticatorAttachment;
  return out;
}

/** The publicKey member of a server answer ({publicKey: {...}}), or null. */
export function publicKeyOf<T>(client: unknown): T | null {
  if (!client || typeof client !== 'object') return null;
  const pk = (client as { publicKey?: unknown }).publicKey;
  return pk && typeof pk === 'object' ? (pk as T) : null;
}
