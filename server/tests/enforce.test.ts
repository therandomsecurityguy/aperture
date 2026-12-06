import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { enforceRoutes } from '../src/api/enforce.js';
import { revocations } from '../src/db/schema6.js';
import { auditLog } from '../src/db/schema2.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('enforcement control plane', () => {
  let db: Db;
  let close: () => Promise<void>;
  const agent = `sync-agent-${process.pid}`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(revocations).where(eq(revocations.agentId, agent));
  }, 30_000);

  afterAll(async () => { await close?.(); });

  function app() {
    return enforceRoutes({
      db,
      authenticate: async (h) => {
        if (h === 'Bearer admin') return { userId: 'a', email: 'admin@example.com', role: 'admin' };
        if (h === 'Bearer sensor') return { userId: 'sensor-token', email: 'sensor@machine', role: 'admin', kind: 'sensor' as const };
        if (h === 'Bearer viewer') return { userId: 'v', email: 'v@example.com', role: 'viewer' };
        return null;
      },
    });
  }

  it('revoke → policy bundle carries it → lift removes it; audit-logged', async () => {
    const a = app();
    const rev = await a.request('/api/v1/enforce/revoke', {
      method: 'POST',
      headers: { Authorization: 'Bearer admin', 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: agent, reason: 'test' }),
    });
    expect(rev.status).toBe(200);
    const { id } = (await rev.json()) as { id: string };

    const bundle = await a.request('/api/v1/enforce/policy', { headers: { Authorization: 'Bearer sensor' } });
    const policy = (await bundle.json()) as { revokedAgents: string[]; classDecisions: Record<string, string>; ttlSeconds: number };
    expect(policy.revokedAgents).toContain(agent);
    expect(policy.classDecisions['dangerous']).toBe('block');
    expect(policy.ttlSeconds).toBeLessThanOrEqual(60);

    const lift = await a.request('/api/v1/enforce/lift', {
      method: 'POST',
      headers: { Authorization: 'Bearer admin', 'Content-Type': 'application/json' },
      body: JSON.stringify({ id }),
    });
    expect(lift.status).toBe(200);
    const bundle2 = await a.request('/api/v1/enforce/policy', { headers: { Authorization: 'Bearer sensor' } });
    expect(((await bundle2.json()) as { revokedAgents: string[] }).revokedAgents).not.toContain(agent);

    const audit = await db.select().from(auditLog).where(eq(auditLog.target, id));
    expect(audit.some((x) => x.action === 'enforce.revoke')).toBe(true);
    expect(audit.some((x) => x.action === 'enforce.lift')).toBe(true);
  });

  it('global halt appears in the bundle; viewer cannot revoke', async () => {
    const a = app();
    const denied = await a.request('/api/v1/enforce/revoke', {
      method: 'POST',
      headers: { Authorization: 'Bearer viewer', 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: '*' }),
    });
    expect(denied.status).toBe(403);

    const halt = await a.request('/api/v1/enforce/revoke', {
      method: 'POST',
      headers: { Authorization: 'Bearer admin', 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: '*', reason: 'drill' }),
    });
    const { id } = (await halt.json()) as { id: string };
    const bundle = await a.request('/api/v1/enforce/policy', { headers: { Authorization: 'Bearer sensor' } });
    expect(((await bundle.json()) as { globalHalt: boolean }).globalHalt).toBe(true);
    // Lift immediately so other tests/runs aren't halted.
    await a.request('/api/v1/enforce/lift', {
      method: 'POST',
      headers: { Authorization: 'Bearer admin', 'Content-Type': 'application/json' },
      body: JSON.stringify({ id }),
    });
  });
});
