import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { credentialRisk, machineScore, credentialPosture, machinePosture } from '../src/analytics/posture.js';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { credentialFindings, mcpServers, agentHooks } from '../src/db/schema.js';

describe('posture scoring (pure, deterministic)', () => {
  it('credential risk: world-readable or aged ⇒ high', () => {
    expect(credentialRisk(false, 1)).toBe('low');
    expect(credentialRisk(false, 45)).toBe('medium');
    expect(credentialRisk(false, 100)).toBe('high');
    expect(credentialRisk(true, 0)).toBe('high');
  });

  it('machine score is weighted, capped, explainable', () => {
    const clean = machineScore({ machineId: 'm', credentials: 0, worldReadable: 0, agedOver30d: 0, inlineMcpSecrets: 0, remoteScriptHooks: 0 });
    expect(clean).toEqual({ score: 0, grade: 'A' });
    const worst = machineScore({ machineId: 'm', credentials: 50, worldReadable: 20, agedOver30d: 20, inlineMcpSecrets: 10, remoteScriptHooks: 10 });
    expect(worst.score).toBe(100);
    expect(worst.grade).toBe('F');
    const mid = machineScore({ machineId: 'm', credentials: 2, worldReadable: 1, agedOver30d: 0, inlineMcpSecrets: 1, remoteScriptHooks: 0 });
    // 2*5 + 1*10 + 1*8 = 28 → C
    expect(mid.score).toBe(28);
    expect(mid.grade).toBe('C');
  });
});

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('posture over persisted data', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_posture_${process.pid}`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(credentialFindings).where(eq(credentialFindings.machineId, machine));
    await db.delete(mcpServers).where(eq(mcpServers.machineId, machine));
    await db.delete(agentHooks).where(eq(agentHooks.machineId, machine));
    const old = new Date(Date.now() - 45 * 86_400_000);
    await db.insert(credentialFindings).values({
      id: `cred_posture_${process.pid}`, machineId: machine, source: '/fx/.env',
      pattern: 'aws_access_key_id', redacted: 'AKIA…MPLE', worldReadable: true,
      firstSeenAt: old, occurrenceCount: 3,
    });
    await db.insert(mcpServers).values({
      id: `mcp_posture_${process.pid}`, machineId: machine, tool: 'cursor', name: 'x',
      transport: 'http', hasInlineSecret: true, source: '/fx/mcp.json',
    });
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('credential age + risk derived from first_seen', async () => {
    const rows = (await credentialPosture(db)).filter((r) => r.machineId === machine);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.ageDays).toBeGreaterThanOrEqual(44);
    expect(rows[0]?.risk).toBe('high');
    expect(rows[0]?.occurrenceCount).toBe(3);
  });

  it('machine posture aggregates all signals, worst-first', async () => {
    const rows = await machinePosture(db);
    const mine = rows.find((r) => r.machineId === machine);
    expect(mine?.credentials).toBe(1);
    expect(mine?.worldReadable).toBe(1);
    expect(mine?.agedOver30d).toBe(1);
    expect(mine?.inlineMcpSecrets).toBe(1);
    // 5 + 10 + 3 + 8 = 26 → C
    expect(mine?.score).toBe(26);
    expect(mine?.grade).toBe('C');
    // Sorted worst-first.
    for (let i = 1; i < rows.length; i++) {
      expect(rows[i - 1]!.score).toBeGreaterThanOrEqual(rows[i]!.score);
    }
  });
});
