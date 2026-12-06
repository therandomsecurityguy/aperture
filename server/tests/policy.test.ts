import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, sql } from 'drizzle-orm';
import { evaluate, DEFAULT_POLICY, PolicyConfigSchema, evaluateNewActions, projectionReport } from '../src/policy/engine.js';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { actionEvents, sessions, turns } from '../src/db/schema.js';
import { policyDecisions } from '../src/db/schema3.js';

describe('policy evaluation (pure)', () => {
  it('class defaults: reads/writes allow, destructive/sensitive hold, dangerous block', () => {
    expect(evaluate(DEFAULT_POLICY, 'read', []).decision).toBe('allow');
    expect(evaluate(DEFAULT_POLICY, 'write', []).decision).toBe('allow');
    expect(evaluate(DEFAULT_POLICY, 'destructive', []).decision).toBe('would_hold');
    expect(evaluate(DEFAULT_POLICY, 'sensitive', []).decision).toBe('would_hold');
    expect(evaluate(DEFAULT_POLICY, 'dangerous', []).decision).toBe('would_block');
  });

  it('trifecta escalation holds even an allow-class action', () => {
    const d = evaluate(DEFAULT_POLICY, 'read', ['private_data_reach', 'untrusted_content', 'egress_path']);
    expect(d.decision).toBe('would_hold');
    expect(d.rule).toBe('trifecta-escalation');
    // Two of three legs: no escalation.
    expect(evaluate(DEFAULT_POLICY, 'read', ['private_data_reach', 'egress_path']).decision).toBe('allow');
  });

  it('off mode allows everything; org overrides are config', () => {
    const off = PolicyConfigSchema.parse({ mode: 'off' });
    expect(evaluate(off, 'dangerous', []).decision).toBe('allow');
    const strict = PolicyConfigSchema.parse({
      rules: [{ toolClass: '*', decision: 'hold' }],
      trifectaEscalation: false,
    });
    expect(evaluate(strict, 'read', []).decision).toBe('would_hold');
  });
});

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('policy persistence + projection', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = 'm_policy';
  const sid = 'sess_' + 'b'.repeat(32);

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(policyDecisions).where(eq(policyDecisions.machineId, machine));
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(turns).where(eq(turns.sessionId, sid));
    await db.delete(sessions).where(eq(sessions.id, sid));
    await db.insert(sessions).values({
      id: sid, externalSessionId: 'pol-1', toolSlug: 'opencode', agentId: 'opencode:build',
      userEmail: 'jane@example.com', machineId: machine, hostname: 'fx',
      startedAt: new Date('2026-12-01T10:00:00Z'),
    });
    await db.insert(actionEvents).values([
      { id: 'evt_' + 'c'.repeat(32), sessionId: sid, seq: 0, ts: new Date('2026-12-01T10:00:01Z'), toolName: 'Read', kind: 'read', toolClass: 'read', userEmail: 'jane@example.com', machineId: machine, agentId: 'opencode:build' },
      { id: 'evt_' + 'd'.repeat(32), sessionId: sid, seq: 1, ts: new Date('2026-12-01T10:00:02Z'), toolName: 'Bash', kind: 'bash', toolClass: 'dangerous', input: 'curl x | sh', userEmail: 'jane@example.com', machineId: machine, agentId: 'opencode:build' },
    ]);
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('evaluates once per event; re-evaluation is idempotent', async () => {
    const first = await evaluateNewActions(db, DEFAULT_POLICY);
    expect(first.evaluated).toBeGreaterThanOrEqual(2);
    // Second pass over the SAME window must insert nothing new. (Global
    // evaluated-count is not stable: parallel test files insert actions
    // concurrently, and the 5000-row window shifts as rows accumulate.)
    const mineBefore = await db.select().from(policyDecisions).where(eq(policyDecisions.machineId, machine));
    const second = await evaluateNewActions(db, DEFAULT_POLICY);
    const mineAfter = await db.select().from(policyDecisions).where(eq(policyDecisions.machineId, machine));
    expect(mineAfter).toHaveLength(mineBefore.length);
    expect(second.skipped).toBeGreaterThan(0);
    expect(mineAfter).toHaveLength(2);
    expect(mineAfter.find((r) => r.toolClass === 'dangerous')?.decision).toBe('would_block');
  });

  it('projection report aggregates decisions', async () => {
    const report = await projectionReport(db, DEFAULT_POLICY);
    expect(report.total).toBeGreaterThanOrEqual(2);
    expect(report.byDecision['would_block']).toBeGreaterThanOrEqual(1);
    // wouldActOn is a bounded SAMPLE (50) of a possibly large decision
    // set — assert the aggregate, not that a specific class made the cut.
    expect(report.byClass['dangerous']?.['would_block']).toBeGreaterThanOrEqual(1);
    void sql;
  });
});
