/**
 * Capture sink backends: local directory (default) or S3-compatible
 * object storage. The DB ledger stores only the locator — never content.
 *
 * S3 uses SigV4 via the AWS SDK when configured; blobs are ALREADY
 * sealed (ML-KEM + AES-256-GCM) before they reach any sink, so the sink
 * is untrusted storage by design. Server-side encryption is an extra
 * layer, not a substitute.
 *
 * Locators:
 *   local:  /abs/path/cap_<id>.aprs
 *   s3:     s3://<bucket>/<prefix>/cap_<id>.aprs
 */
import { mkdirSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import type { S3Client, PutObjectCommand, GetObjectCommand } from '@aws-sdk/client-s3';

type S3Module = {
  S3Client: typeof S3Client;
  PutObjectCommand: typeof PutObjectCommand;
  GetObjectCommand: typeof GetObjectCommand;
};

export interface SinkConfig {
  kind: 'local' | 's3';
  dir: string; // local dir
  bucket?: string;
  prefix?: string;
  region?: string;
  endpoint?: string; // S3-compatible (MinIO etc.)
}

export function sinkConfigFromEnv(): SinkConfig {
  const bucket = process.env['APERTURE_CAPTURE_S3_BUCKET'];
  if (bucket) {
    return {
      kind: 's3',
      dir: process.env['APERTURE_CAPTURE_DIR'] ?? '',
      bucket,
      prefix: process.env['APERTURE_CAPTURE_S3_PREFIX'] ?? 'aperture-capture',
      region: process.env['APERTURE_CAPTURE_S3_REGION'] ?? process.env['AWS_REGION'] ?? 'us-east-1',
      endpoint: process.env['APERTURE_CAPTURE_S3_ENDPOINT'],
    };
  }
  return {
    kind: 'local',
    dir: process.env['APERTURE_CAPTURE_DIR'] ?? join(process.env['HOME'] ?? '.', '.aperture', 'capture'),
  };
}

export interface CaptureSink {
  /** Store an already-sealed blob; returns the locator. */
  put(id: string, blob: Uint8Array): Promise<string>;
  /** Fetch a sealed blob by locator. */
  get(locator: string): Promise<Uint8Array>;
}

export function localSink(dir: string): CaptureSink {
  return {
    put: async (id, blob) => {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const locator = join(dir, `${id}.aprs`);
      writeFileSync(locator, blob, { mode: 0o600 });
      return locator;
    },
    get: async (locator) => {
      if (!existsSync(locator)) throw new Error('capture blob not found');
      return Uint8Array.from(readFileSync(locator));
    },
  };
}

/** S3-compatible sink. The SDK is loaded lazily so local-only deployments
 * never pay the dependency cost. Credentials come from the standard AWS
 * chain (env / profile / IRSA) — never stored by Aperture. */
export function s3Sink(cfg: SinkConfig): CaptureSink {
  if (!cfg.bucket) throw new Error('s3 sink: bucket required');
  const bucket = cfg.bucket;
  const prefix = cfg.prefix ?? 'aperture-capture';

  async function sdk(): Promise<S3Module> {
    return import('@aws-sdk/client-s3');
  }
  let clientPromise: Promise<S3Client> | undefined;
  async function client(): Promise<S3Client> {
    if (!clientPromise) {
      clientPromise = sdk().then((s) => new s.S3Client({
        region: cfg.region ?? 'us-east-1',
        ...(cfg.endpoint ? { endpoint: cfg.endpoint, forcePathStyle: true } : {}),
      }));
    }
    return clientPromise;
  }

  const keyOf = (id: string): string => `${prefix}/${id}.aprs`;

  return {
    put: async (id, blob) => {
      const s = await sdk();
      const c = await client();
      await c.send(new s.PutObjectCommand({
        Bucket: bucket,
        Key: keyOf(id),
        Body: blob,
        ContentType: 'application/octet-stream',
        // Extra layer at rest; the blob is already sealed regardless.
        ServerSideEncryption: 'AES256',
      }));
      return `s3://${bucket}/${keyOf(id)}`;
    },
    get: async (locator) => {
      const m = /^s3:\/\/([^/]+)\/(.+)$/.exec(locator);
      if (!m || m[1] !== bucket) throw new Error('capture blob locator invalid for this sink');
      const s = await sdk();
      const c = await client();
      const res = await c.send(new s.GetObjectCommand({ Bucket: bucket, Key: m[2] }));
      if (!res.Body) throw new Error('capture blob not found');
      return res.Body.transformToByteArray();
    },
  };
}

export function sinkFromConfig(cfg: SinkConfig): CaptureSink {
  return cfg.kind === 's3' ? s3Sink(cfg) : localSink(cfg.dir);
}
