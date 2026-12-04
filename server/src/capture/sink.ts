/**
 * Sealed capture sink (plan §6.2) — opt-in full transcripts/config
 * snapshots, sealed with ML-KEM-1024 + AES-256-GCM BEFORE storage.
 *
 * Fail-closed contract:
 *  - no capture public key configured ⇒ capture disabled (never plaintext)
 *  - the relational DB stores only the ledger (locator, key id, bytes) —
 *    NEVER content; blobs live in the sink (local dir or S3-compatible)
 *  - decryption requires the private seed from an authorized vault;
 *    retrieval is owner/admin-scoped and audit-logged
 *
 * Iris's X25519 sealing is deliberately NOT reused (PQC-only rule).
 */
import { mkdirSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { seal, open } from '../crypto/seal.js';

export interface CaptureConfig {
  /** 1568-byte ML-KEM-1024 capture public key (base64 in env). */
  publicKey: Uint8Array | undefined;
  /** Key id for rotation (blob header records which key sealed it). */
  keyId: string;
  /** Local sink directory. S3 lands via the same interface later. */
  dir: string;
}

export function captureConfigFromEnv(): CaptureConfig {
  const pub = process.env['APERTURE_CAPTURE_PUBLIC_KEY'];
  return {
    publicKey: pub ? Uint8Array.from(Buffer.from(pub, 'base64')) : undefined,
    keyId: process.env['APERTURE_CAPTURE_KEY_ID'] ?? 'capture-key-1',
    dir: process.env['APERTURE_CAPTURE_DIR'] ?? join(process.env['HOME'] ?? '.', '.aperture', 'capture'),
  };
}

export interface SealedBlob {
  locator: string;
  bytes: number;
  keyId: string;
}

/** Seal + store. Throws when capture is not configured (fail closed). */
export function storeSealed(cfg: CaptureConfig, sessionId: string, kind: string, plaintext: Uint8Array): SealedBlob {
  if (!cfg.publicKey) {
    throw new Error('capture disabled: no public key configured (fail closed)');
  }
  const blob = seal(cfg.publicKey, plaintext);
  const id = 'cap_' + createHash('sha256').update(`${sessionId}|${kind}`).digest('hex').slice(0, 32);
  mkdirSync(cfg.dir, { recursive: true, mode: 0o700 });
  const locator = join(cfg.dir, `${id}.aprs`);
  writeFileSync(locator, blob, { mode: 0o600 });
  return { locator, bytes: blob.length, keyId: cfg.keyId };
}

/** Open a stored blob with the vault-provided private seed. */
export function openSealed(privateSeed: Uint8Array, locator: string): Uint8Array {
  if (!existsSync(locator)) throw new Error('capture blob not found');
  return open(privateSeed, Uint8Array.from(readFileSync(locator)));
}

export function ledgerId(sessionId: string, kind: string): string {
  return 'cap_' + createHash('sha256').update(`${sessionId}|${kind}`).digest('hex').slice(0, 32);
}
