/**
 * Aperture seal format v1 — PQC-only payload sealing (plan §6).
 * ML-KEM-1024 (FIPS 203) + HKDF-SHA-384 + AES-256-GCM.
 *
 * Wire format (byte-identical to sensor/crypto/seal.go):
 *   magic "APR1" (4) | version 0x01 (1) | suite 0x01 (1) |
 *   kemCT (1568) | nonce (12) | AES-GCM ciphertext+tag
 * AAD = all header bytes. Fail-closed: any parse/auth error throws.
 *
 * NO classical asymmetric primitives — X25519-style sealing is deliberately
 * not used (harvest-now-decrypt-later). See docs/HOUSE-RULES.md.
 */
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384 } from '@noble/hashes/sha2.js';
import { randomBytes } from 'node:crypto';
import { createCipheriv, createDecipheriv } from 'node:crypto';

const MAGIC = Uint8Array.from([0x41, 0x50, 0x52, 0x31]); // "APR1"
const VERSION = 0x01;
const SUITE_MLKEM1024 = 0x01;
const HKDF_INFO = new TextEncoder().encode('aperture/seal/v1/mlkem1024-aes256gcm');
const KEM_CT_LEN = 1568;
const NONCE_LEN = 12;
const HEADER_LEN = 4 + 1 + 1 + KEM_CT_LEN + NONCE_LEN;
const TAG_LEN = 16;

export interface CaptureKeyPair {
  /** 1568-byte encapsulation (public) key. */
  publicKey: Uint8Array;
  /**
   * 64-byte decapsulation seed (d||z) — the canonical FIPS 203 private
   * form, byte-identical to Go's DecapsulationKey.Bytes(). Vault-only.
   */
  privateSeed: Uint8Array;
}

/** Generate an ML-KEM-1024 capture keypair. */
export function generateCaptureKey(): CaptureKeyPair {
  const seed = Uint8Array.from(randomBytes(64));
  const { secretKey, publicKey } = ml_kem1024.keygen(seed);
  void secretKey; // expanded form is derived on demand from the seed
  return { publicKey, privateSeed: seed };
}

/** Expand a 64-byte seed to noble's internal expanded secret key. */
function expandSeed(privateSeed: Uint8Array): Uint8Array {
  if (privateSeed.length !== 64) throw new Error('seal: private seed must be 64 bytes');
  return ml_kem1024.keygen(privateSeed).secretKey;
}

function deriveAesKey(sharedSecret: Uint8Array): Uint8Array {
  return hkdf(sha384, sharedSecret, undefined, HKDF_INFO, 32);
}

/** Seal plaintext to an ML-KEM-1024 public key (fresh encapsulation per call). */
export function seal(publicKey: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey);
  const key = deriveAesKey(sharedSecret);
  const nonce = randomBytes(NONCE_LEN);

  const header = new Uint8Array(HEADER_LEN);
  header.set(MAGIC, 0);
  header[4] = VERSION;
  header[5] = SUITE_MLKEM1024;
  header.set(cipherText, 6);
  header.set(nonce, 6 + KEM_CT_LEN);

  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(header);
  const body = Uint8Array.from(Buffer.concat([cipher.update(plaintext), cipher.final()]));
  const tag = Uint8Array.from(cipher.getAuthTag());

  const out = new Uint8Array(HEADER_LEN + body.length + TAG_LEN);
  out.set(header, 0);
  out.set(body, HEADER_LEN);
  out.set(tag, HEADER_LEN + body.length);
  return out;
}

/** Open a seal-v1 blob with the decapsulation seed. Fail-closed. */
export function open(privateSeed: Uint8Array, blob: Uint8Array): Uint8Array {
  if (blob.length < HEADER_LEN + TAG_LEN) throw new Error('seal: blob too short');
  for (let i = 0; i < 4; i++) {
    if (blob[i] !== MAGIC[i]) throw new Error('seal: bad magic');
  }
  if (blob[4] !== VERSION) throw new Error(`seal: unsupported version ${blob[4]}`);
  if (blob[5] !== SUITE_MLKEM1024) throw new Error(`seal: unsupported suite ${blob[5]}`);

  const header = blob.subarray(0, HEADER_LEN);
  const kemCt = blob.subarray(6, 6 + KEM_CT_LEN);
  const nonce = blob.subarray(6 + KEM_CT_LEN, HEADER_LEN);
  const body = blob.subarray(HEADER_LEN, blob.length - TAG_LEN);
  const tag = blob.subarray(blob.length - TAG_LEN);

  const sharedSecret = ml_kem1024.decapsulate(kemCt, expandSeed(privateSeed));
  const key = deriveAesKey(sharedSecret);
  const decipher = createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(header);
  decipher.setAuthTag(tag);
  return Uint8Array.from(Buffer.concat([decipher.update(body), decipher.final()]));
}
