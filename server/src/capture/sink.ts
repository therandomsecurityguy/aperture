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
 * Classical X25519-style sealing is deliberately NOT used (PQC-only rule).
 */
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { seal, open } from '../crypto/seal.js';
import { sinkFromConfig, localSink } from './backends.js';
import type { CaptureSink, SinkConfig } from './backends.js';

export interface CaptureConfig {
  /** 1568-byte ML-KEM-1024 capture public key (base64 in env). */
  publicKey: Uint8Array | undefined;
  /** Key id for rotation (blob header records which key sealed it). */
  keyId: string;
  /** Local sink directory (used when no S3 bucket is configured). */
  dir: string;
  /** Sink backend config; defaults to local. */
  sink?: SinkConfig;
}

export function captureConfigFromEnv(): CaptureConfig {
  const pub = process.env['APERTURE_CAPTURE_PUBLIC_KEY'];
  const bucket = process.env['APERTURE_CAPTURE_S3_BUCKET'];
  return {
    publicKey: pub ? Uint8Array.from(Buffer.from(pub, 'base64')) : undefined,
    keyId: process.env['APERTURE_CAPTURE_KEY_ID'] ?? 'capture-key-1',
    dir: process.env['APERTURE_CAPTURE_DIR'] ?? join(process.env['HOME'] ?? '.', '.aperture', 'capture'),
    sink: bucket
      ? {
          kind: 's3',
          dir: '',
          bucket,
          prefix: process.env['APERTURE_CAPTURE_S3_PREFIX'] ?? 'aperture-capture',
          region: process.env['APERTURE_CAPTURE_S3_REGION'] ?? process.env['AWS_REGION'] ?? 'us-east-1',
          endpoint: process.env['APERTURE_CAPTURE_S3_ENDPOINT'],
        }
      : undefined,
  };
}

export function sinkFor(cfg: CaptureConfig): CaptureSink {
  return cfg.sink ? sinkFromConfig(cfg.sink) : localSink(cfg.dir);
}

export interface SealedBlob {
  locator: string;
  bytes: number;
  keyId: string;
}

/** Seal + store. Throws when capture is not configured (fail closed). */
export async function storeSealed(cfg: CaptureConfig, sessionId: string, kind: string, plaintext: Uint8Array): Promise<SealedBlob> {
  if (!cfg.publicKey) {
    throw new Error('capture disabled: no public key configured (fail closed)');
  }
  const blob = seal(cfg.publicKey, plaintext);
  const id = ledgerId(sessionId, kind);
  const locator = await sinkFor(cfg).put(id, blob);
  return { locator, bytes: blob.length, keyId: cfg.keyId };
}

/** Open a stored blob with the vault-provided private seed. */
export async function openSealed(cfg: CaptureConfig, privateSeed: Uint8Array, locator: string): Promise<Uint8Array> {
  const blob = await sinkFor(cfg).get(locator);
  return open(privateSeed, blob);
}

export function ledgerId(sessionId: string, kind: string): string {
  return 'cap_' + createHash('sha256').update(`${sessionId}|${kind}`).digest('hex').slice(0, 32);
}
