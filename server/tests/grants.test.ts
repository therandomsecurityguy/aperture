import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { holds } from '../src/db/schema5.js';
import { policyGrants } from '../src/db/schema6.js';
import { auditLog } from '../src/db/schema2.js';
import { decideHold } from '../src/governance/holds.js';
import { enforceRoutes } from '../src/api/enforce.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('hold approval → time-boxed grant → policy bundle', () => {
  let db: Db;
  let close: () => Promise<void>;
  const holdId = `hold_grant_${process.pid}`;
  const agent = `grant-agent-${process.pid}`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(policyGrants).where(eq(policyGrants.holdId, holdId));
    await db.delete(holds).where(eq(holds.id, holdId));
    await db.insert(holds).values({
      id: holdId, sourceKind: 'policy_decision', sourceId: `evt_${process.pid}`,
      agentId: agent, title: 'would block Bash (destructive)',
      context: { toolClass: 'destructive', toolName: 'Bash' },
    });
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('approve creates a scoped 4h grant, audit-logged, in the bundle', async () => {
    const result = await decideHold(db, holdId, 'approve', 'owner@example.com');
    expect(result.ok).toBe(true);

    const [grant] = await db.select().from(policyGrants).where(eq(policyGrants.holdId, holdId));
    expect(grant?.agentId).toBe(agent);
    expect(grant?.toolClass).toBe('destructive');
    const ttlH = (grant!.expiresAt.getTime() - Date.now()) / 3_600_000;
    expect(ttlH).toBeGreaterThan(3.9);
    expect(ttlH).toBeLessThanOrEqual(4);

    const audit = await db.select().from(auditLog).where(eq(auditLog.target, `grant_${holdId}`));
    expect(audit.some((a) => a.action === 'grant.create' && a.actor === 'owner@example.com')).toBe(true);

    const app = enforceRoutes({
      db,
      authenticate: async (h) => (h === 'Bearer tok' ? { userId: 's', email: 's@m', role: 'admin' } : null),
    });
    const res = await app.request('/api/v1/enforce/policy', { headers: { Authorization: 'Bearer tok' } });
    const bundle = (await res.json()) as { grants: { agentId: string; toolClass: string }[] };
    expect(bundle.grants.some((g) => g.agentId === agent && g.toolClass === 'destructive')).toBe(true);
  });

  it('deny creates no grant', async () => {
    const denyId = `hold_deny_${process.pid}`;
    await db.insert(holds).values({
      id: denyId, sourceKind: 'policy_decision', sourceId: `evt_deny_${process.pid}`,
      agentId: agent, title: 'x', context: { toolClass: 'dangerous' },
    });
    await decideHold(db, denyId, 'deny', 'owner@example.com');
    const grants = await db.select().from(policyGrants).where(eq(policyGrants.holdId, denyId));
    expect(grants).toHaveLength(0);
    await db.delete(holds).where(eq(holds.id, denyId));
  });
});
