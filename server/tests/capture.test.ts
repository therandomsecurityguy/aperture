import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { generateCaptureKey, seal } from '../src/crypto/seal.js';
import { storeSealed, openSealed, captureConfigFromEnv } from '../src/capture/sink.js';
import { captureRoutes } from '../src/capture/api.js';
import { sessions } from '../src/db/schema.js';
import { captureBlobs } from '../src/db/schema5.js';
import { auditLog } from '../src/db/schema2.js';

describe('capture sink (pure)', () => {
  it('fails closed without a public key', async () => {
    const cfg = { publicKey: undefined, keyId: 'k', dir: mkdtempSync(join(tmpdir(), 'cap-')) };
    await expect(storeSealed(cfg, 's', 'transcript', new Uint8Array([1]))).rejects.toThrow(/fail closed/);
  });

  it('stores ciphertext only; retrieval needs the seed', async () => {
    const kp = generateCaptureKey();
    const dir = mkdtempSync(join(tmpdir(), 'cap-'));
    const cfg = { publicKey: kp.publicKey, keyId: 'k1', dir };
    const secret = new TextEncoder().encode('transcript content');
    const stored = await storeSealed(cfg, 'sess_a', 'transcript', secret);
    const onDisk = readFileSync(stored.locator);
    expect(Buffer.from(onDisk).includes(Buffer.from(secret))).toBe(false);
    expect(await openSealed(cfg, kp.privateSeed, stored.locator)).toEqual(secret);
    await expect(openSealed(cfg, generateCaptureKey().privateSeed, stored.locator)).rejects.toThrow();
  });

  it('env config defaults to disabled', () => {
    delete process.env['APERTURE_CAPTURE_PUBLIC_KEY'];
    expect(captureConfigFromEnv().publicKey).toBeUndefined();
  });
});

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('capture API', () => {
  let db: Db;
  let close: () => Promise<void>;
  const kp = generateCaptureKey();
  const dir = mkdtempSync(join(tmpdir(), 'cap-api-'));
  const sid = 'sess_' + 'f'.repeat(32);
  const owner = `cap-${process.pid}@example.com`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(captureBlobs).where(eq(captureBlobs.sessionId, sid));
    await db.delete(sessions).where(eq(sessions.id, sid));
    await db.insert(sessions).values({
      id: sid, externalSessionId: 'cap-1', toolSlug: 'opencode', agentId: 'opencode:build',
      userEmail: owner, machineId: `m_cap_${process.pid}`, hostname: 'fx',
      startedAt: new Date(),
    });
  }, 30_000);

  afterAll(async () => { await close?.(); });

  function app(withSeed = true) {
    return captureRoutes({
      db,
      cfg: { publicKey: kp.publicKey, keyId: 'k1', dir },
      authenticate: async (h) => {
        if (h === 'Bearer owner') return { userId: 'u', email: owner, role: 'viewer' };
        if (h === 'Bearer admin') return { userId: 'a', email: 'admin@example.com', role: 'admin' };
        if (h === 'Bearer other') return { userId: 'o', email: 'other@example.com', role: 'viewer' };
        return null;
      },
      retrievalSeed: withSeed ? kp.privateSeed : undefined,
    });
  }

  it('accepts sealed blobs, rejects plaintext, enforces ownership', async () => {
    const a = app();
    const secret = new TextEncoder().encode('full transcript');
    const sealed = seal(kp.publicKey, secret);
    const ok = await a.request('/api/v1/capture', {
      method: 'POST',
      headers: { Authorization: 'Bearer owner', 'X-Aperture-Session-Id': sid, 'X-Aperture-Capture-Kind': 'transcript' },
      body: sealed,
    });
    expect(ok.status).toBe(200);

    const plain = await a.request('/api/v1/capture', {
      method: 'POST',
      headers: { Authorization: 'Bearer owner', 'X-Aperture-Session-Id': sid, 'X-Aperture-Capture-Kind': 'transcript' },
      body: secret,
    });
    expect(plain.status).toBe(422); // plaintext never accepted

    const foreign = await a.request('/api/v1/capture', {
      method: 'POST',
      headers: { Authorization: 'Bearer other', 'X-Aperture-Session-Id': sid, 'X-Aperture-Capture-Kind': 'transcript' },
      body: sealed,
    });
    expect(foreign.status).toBe(403);
  });

  it('retrieval is owner/admin-scoped, audit-logged, and needs the vault seed', async () => {
    const [row] = await db.select().from(captureBlobs).where(eq(captureBlobs.sessionId, sid));
    const a = app();
    const denied = await a.request(`/api/v1/capture/${row!.id}`, { headers: { Authorization: 'Bearer other' } });
    expect(denied.status).toBe(403);

    const ok = await a.request(`/api/v1/capture/${row!.id}`, { headers: { Authorization: 'Bearer owner' } });
    expect(ok.status).toBe(200);
    expect(new TextDecoder().decode(await ok.arrayBuffer())).toBe('full transcript');

    const audit = await db.select().from(auditLog).where(eq(auditLog.target, row!.id));
    expect(audit.some((x) => x.action === 'capture.retrieve' && x.actor === owner)).toBe(true);

    const noSeed = app(false);
    const disabled = await noSeed.request(`/api/v1/capture/${row!.id}`, { headers: { Authorization: 'Bearer admin' } });
    expect(disabled.status).toBe(503);
  });
});
