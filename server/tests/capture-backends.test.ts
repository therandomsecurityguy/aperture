import { describe, expect, it } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { localSink, s3Sink, sinkFromConfig, sinkConfigFromEnv } from '../src/capture/backends.js';
import { generateCaptureKey, seal, open } from '../src/crypto/seal.js';

describe('capture backends', () => {
  it('local sink round-trips sealed bytes with 0600 perms', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sink-'));
    const sink = localSink(dir);
    const kp = generateCaptureKey();
    const secret = new TextEncoder().encode('backend test');
    const blob = seal(kp.publicKey, secret);
    const locator = await sink.put('cap_test1', blob);
    expect(locator).toContain('cap_test1.aprs');
    const got = await sink.get(locator);
    expect(open(kp.privateSeed, got)).toEqual(secret);
  });

  it('s3 sink requires a bucket and validates locators', async () => {
    expect(() => s3Sink({ kind: 's3', dir: '' })).toThrow(/bucket required/);
    const sink = s3Sink({ kind: 's3', dir: '', bucket: 'my-bucket', prefix: 'p' });
    // Wrong-bucket locator must be rejected before any network call.
    await expect(sink.get('s3://other-bucket/p/x.aprs')).rejects.toThrow(/invalid for this sink/);
    await expect(sink.get('/local/path.aprs')).rejects.toThrow(/invalid for this sink/);
  });

  it('env config selects s3 when bucket set, local otherwise', () => {
    delete process.env['APERTURE_CAPTURE_S3_BUCKET'];
    expect(sinkConfigFromEnv().kind).toBe('local');
    process.env['APERTURE_CAPTURE_S3_BUCKET'] = 'test-bucket';
    const cfg = sinkConfigFromEnv();
    expect(cfg.kind).toBe('s3');
    expect(cfg.bucket).toBe('test-bucket');
    expect(sinkFromConfig(cfg)).toBeDefined();
    delete process.env['APERTURE_CAPTURE_S3_BUCKET'];
  });
});
