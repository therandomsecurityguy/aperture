import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, sql } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { persistBatch } from '../src/db/persist.js';
import { credentialFindings } from '../src/db/schema.js';
import { findings } from '../src/db/schema2.js';
import { runDetections } from '../src/findings/engine.js';
import type { IngestBatch } from '../src/schema/events.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('secret_in_prompt (critical)', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_prompt_${process.pid}`;
  const sid = 'sess_' + String(process.pid).padStart(32, '7');

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(credentialFindings).where(eq(credentialFindings.machineId, machine));
    await db.delete(findings).where(eq(findings.machineId, machine));
  }, 30_000);

  afterAll(async () => { await close?.(); });

  function batch(id: string): IngestBatch {
    return {
      batchId: id,
      schemaVersion: 1,
      attribution: { userEmail: 'jane@example.com', machineId: machine, hostname: 'fx', agentId: 'claude-code:default', toolSlug: 'claude-code' },
      pushedAt: new Date().toISOString(),
      sessions: [{
        sessionId: sid,
        externalSessionId: `ps-${process.pid}`,
        attribution: { userEmail: 'jane@example.com', machineId: machine, hostname: 'fx', agentId: 'claude-code:default', toolSlug: 'claude-code' },
        startedAt: new Date().toISOString(),
        turns: [],
        actions: [],
        promptSecrets: [{ pattern: 'anthropic_api_key', redacted: 'sk-ant…z4f2' }],
      }],
    } as IngestBatch;
  }

  it('persists prompt exposure as credential evidence and raises CRITICAL finding', async () => {
    await persistBatch(db, batch(`batch_ps_${process.pid}_1`));
    const creds = await db.select().from(credentialFindings).where(eq(credentialFindings.machineId, machine));
    expect(creds).toHaveLength(1);
    expect(creds[0]?.source).toContain('prompt:');
    expect(creds[0]?.redacted).toContain('…');

    await runDetections(db);
    const f = (await db.select().from(findings)).filter((r) => r.machineId === machine);
    expect(f.some((r) => r.rule === 'secret_in_prompt' && r.severity === 'critical')).toBe(true);
    expect(f.some((r) => r.rule === 'secret_in_prompt' && r.title.includes('rotate'))).toBe(true);
  });

  it('recurrence updates the same rows, never duplicates', async () => {
    await persistBatch(db, batch(`batch_ps_${process.pid}_2`));
    await runDetections(db);
    const creds = await db.select().from(credentialFindings).where(eq(credentialFindings.machineId, machine));
    expect(creds).toHaveLength(1);
    expect(creds[0]?.occurrenceCount).toBeGreaterThanOrEqual(2);
    const f = (await db.select().from(findings)).filter((r) => r.machineId === machine && r.rule === 'secret_in_prompt');
    expect(f).toHaveLength(1);
    void sql;
  });
});
