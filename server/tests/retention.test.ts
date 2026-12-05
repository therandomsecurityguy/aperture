import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, sql } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { sessions, turns, actionEvents } from '../src/db/schema.js';
import { auditLog } from '../src/db/schema2.js';
import { runRetention } from '../src/jobs/retention.js';
import { DATASETS, toJson } from '../src/api/export.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('retention', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_ret_${process.pid}`;
  const sid = 'sess_' + String(process.pid).padStart(32, '9');
  const evt1 = 'evt_' + String(process.pid).padStart(31, 'b') + '1';
  const evt2 = 'evt_' + String(process.pid).padStart(31, 'b') + '2';
  const turn1 = 'turn_' + String(process.pid).padStart(31, 'b') + '1';
  const turn2 = 'turn_' + String(process.pid).padStart(31, 'b') + '2';

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(actionEvents).where(eq(actionEvents.sessionId, sid));
    await db.delete(turns).where(eq(turns.sessionId, sid));
    await db.delete(sessions).where(eq(sessions.id, sid));
    await db.insert(sessions).values({
      id: sid, externalSessionId: `ret-${process.pid}`, toolSlug: 'opencode', agentId: 'opencode:build',
      userEmail: 'jane@example.com', machineId: machine, hostname: 'fx',
      startedAt: new Date(),
    });
    const old = new Date(Date.now() - 120 * 86_400_000);
    const fresh = new Date();
    await db.insert(actionEvents).values([
      { id: evt1, sessionId: sid, seq: 0, ts: old, toolName: 'Bash', kind: 'bash', toolClass: 'write', userEmail: 'jane@example.com', machineId: machine, agentId: 'opencode:build' },
      { id: evt2, sessionId: sid, seq: 1, ts: fresh, toolName: 'Read', kind: 'read', toolClass: 'read', userEmail: 'jane@example.com', machineId: machine, agentId: 'opencode:build' },
    ]);
    await db.insert(turns).values([
      { id: turn1, sessionId: sid, externalTurnId: 'old', ts: old },
      { id: turn2, sessionId: sid, externalTurnId: 'fresh', ts: fresh },
    ]);
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('prunes aged rows, keeps fresh ones and sessions, audit-logs the run', async () => {
    const stats = await runRetention(db, { actionDays: 90, turnDays: 90, decisionDays: 30 });
    expect(stats.actionsPruned).toBeGreaterThanOrEqual(1);
    expect(stats.turnsPruned).toBeGreaterThanOrEqual(1);
    const remaining = await db.select().from(actionEvents).where(eq(actionEvents.machineId, machine));
    expect(remaining).toHaveLength(1); // fresh survives
    const sess = await db.select().from(sessions).where(eq(sessions.id, sid));
    expect(sess).toHaveLength(1); // sessions are kept
    const audit = await db.select().from(auditLog).where(sql`${auditLog.action} = 'retention.run'`);
    expect(audit.length).toBeGreaterThanOrEqual(1);
  });
});

describe('export registry additions', () => {
  it('holds/reviews/posture datasets exist with declared columns', () => {
    for (const name of ['holds', 'access_reviews', 'posture']) {
      expect(DATASETS[name]).toBeDefined();
      expect(DATASETS[name]!.columns.length).toBeGreaterThan(3);
    }
    // Posture allowlist: only declared fields leave.
    const row = { machineId: 'm', score: 42, grade: 'C', credentials: 1, worldReadable: 0, agedOver30d: 0, inlineMcpSecrets: 0, remoteScriptHooks: 0, secretExtra: 'LEAK' };
    const out = toJson(DATASETS['posture']!, [row]);
    expect(out[0]).not.toHaveProperty('secretExtra');
    expect(out[0]?.['grade']).toBe('C');
  });
});
