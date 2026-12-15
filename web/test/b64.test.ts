import { describe, expect, it } from 'vitest';
import { fromB64url, toB64url } from '../src/index.js';
import { utf8ToB64 } from '../src/b64.js';

describe('base64url', () => {
  it('round-trips every byte value', () => {
    const all = new Uint8Array(256).map((_, i) => i);
    const s = toB64url(all);
    expect(s).not.toMatch(/[+/=]/);
    expect(Array.from(fromB64url(s))).toEqual(Array.from(all));
  });

  it('matches known vectors and accepts padding', () => {
    expect(toB64url(new Uint8Array([0xfb, 0xff]))).toBe('-_8');
    expect(Array.from(fromB64url('-_8'))).toEqual([0xfb, 0xff]);
    expect(Array.from(fromB64url('-_8='))).toEqual([0xfb, 0xff]);
    expect(toB64url(new Uint8Array([]))).toBe('');
    expect(toB64url(new TextEncoder().encode('hello').buffer)).toBe('aGVsbG8');
  });

  it('encodes a view of part of a buffer only', () => {
    const buf = new Uint8Array([1, 2, 3, 4, 5]);
    expect(toB64url(buf.subarray(1, 3))).toBe(toB64url(new Uint8Array([2, 3])));
  });

  it('rejects characters outside the alphabet', () => {
    expect(() => fromB64url('ab+/')).toThrow();
    expect(() => fromB64url('a b')).toThrow();
  });

  it('encodes UTF-8 for data URLs', () => {
    expect(atob(utf8ToB64('₹'))).toBe('\xe2\x82\xb9');
  });
});
