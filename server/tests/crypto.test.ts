import { describe, expect, it } from 'vitest';
import { generateCaptureKey, seal, open } from '../src/crypto/seal.js';
import { generateSignKey, sign, verify } from '../src/crypto/sign.js';

describe('seal (ML-KEM-1024 + AES-256-GCM)', () => {
  it('round-trips payloads of various sizes', () => {
    const kp = generateCaptureKey();
    for (const pt of [
      new Uint8Array(0),
      new TextEncoder().encode('hello aperture'),
      new Uint8Array(65536).fill(0xab),
    ]) {
      const blob = seal(kp.publicKey, pt);
      expect(open(kp.privateSeed, blob)).toEqual(pt);
    }
  });

  it('uses a fresh encapsulation per call', () => {
    const kp = generateCaptureKey();
    const pt = new TextEncoder().encode('same');
    expect(seal(kp.publicKey, pt)).not.toEqual(seal(kp.publicKey, pt));
  });

  it('fails closed on wrong key, tampering, truncation', () => {
    const kp = generateCaptureKey();
    const other = generateCaptureKey();
    const blob = seal(kp.publicKey, new TextEncoder().encode('secret'));

    expect(() => open(other.privateSeed, blob)).toThrow();

    const tampered = Uint8Array.from(blob);
    tampered[tampered.length - 1] ^= 0xff;
    expect(() => open(kp.privateSeed, tampered)).toThrow();

    const badSuite = Uint8Array.from(blob);
    badSuite[5] = 0x02;
    expect(() => open(kp.privateSeed, badSuite)).toThrow();

    expect(() => open(kp.privateSeed, blob.subarray(0, 10))).toThrow();
  });
});

describe('sign (ML-DSA)', () => {
  for (const p of [65, 87] as const) {
    it(`ML-DSA-${p}: sign/verify, deterministic, fail-closed`, () => {
      const kp = generateSignKey(p);
      const msg = new TextEncoder().encode('policy bundle v1');
      const sig = sign(p, kp.privateSeed, msg);
      expect(verify(p, kp.publicKey, msg, sig)).toBe(true);
      expect(sign(p, kp.privateSeed, msg)).toEqual(sig);

      expect(verify(p, kp.publicKey, new TextEncoder().encode('other'), sig)).toBe(false);
      const bad = Uint8Array.from(sig);
      bad[0] ^= 0xff;
      expect(verify(p, kp.publicKey, msg, bad)).toBe(false);
      const other = generateSignKey(p);
      expect(verify(p, other.publicKey, msg, sig)).toBe(false);
    });
  }
});
