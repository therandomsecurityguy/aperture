/**
 * Enforcement control API + sensor policy bundle.
 *
 * GET  /api/v1/enforce/policy   sensor fetch: class rules + active
 *                               revocations + global halt (bearer)
 * POST /api/v1/enforce/revoke   admin: revoke an agent (or '*' = halt)
 * POST /api/v1/enforce/lift     admin: lift a revocation
 *
 * Every revoke/lift is audit-logged. The sensor applies revocations
 * mid-flight; lifting restores the next call.
 */
import { Hono } from 'hono';
import { randomUUID } from 'node:crypto';
import { and, eq, isNull } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { revocations, policyGrants } from '../db/schema6.js';
import { holds } from '../db/schema5.js';
import { auditLog } from '../db/schema2.js';
import { requireRole } from '../auth/auth.js';
import type { Principal } from '../auth/auth.js';
import { DEFAULT_POLICY } from '../policy/engine.js';

export interface EnforceApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
}

export function enforceRoutes(opts: EnforceApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;
  const principal = (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  // Sensor-facing bundle: the decision endpoint's authoritative input.
  app.get('/api/v1/enforce/policy', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const active = await db.select().from(revocations).where(eq(revocations.active, true)).limit(1000);
    const machineId = c.req.query('machine');
    const relevant = active.filter((r) => !r.machineId || !machineId || r.machineId === machineId);
    const classDecisions: Record<string, string> = {};
    for (const r of DEFAULT_POLICY.rules) {
      if (r.toolClass !== '*') classDecisions[r.toolClass] = r.decision;
    }
    // Approved-hold grants: time-boxed per-agent class overrides.
    const grants = await db.select().from(policyGrants).where(eq(policyGrants.active, true)).limit(500);
    const nowMs = Date.now();
    const liveGrants = grants
      .filter((g) => g.expiresAt.getTime() > nowMs)
      .map((g) => ({ agentId: g.agentId, toolClass: g.toolClass, expiresAt: g.expiresAt.toISOString() }));
    return c.json({
      mode: 'enforce',
      classDecisions,
      trifectaEscalation: DEFAULT_POLICY.trifectaEscalation,
      revokedAgents: relevant.filter((r) => r.agentId !== '*').map((r) => r.agentId),
      globalHalt: relevant.some((r) => r.agentId === '*'),
      grants: liveGrants,
      ttlSeconds: 60, // short cadence: revocation stops the NEXT call
    });
  });

  app.get('/api/v1/enforce/revocations', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const rows = await db.select().from(revocations).where(eq(revocations.active, true)).limit(200);
    return c.json({ revocations: rows });
  });

  app.post('/api/v1/enforce/revoke', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { agentId?: string; machineId?: string; reason?: string };
    if (!body.agentId) return c.json({ error: 'agentId required (use * for global halt)' }, 422);
    const id = 'rev_' + randomUUID().replace(/-/g, '').slice(0, 24);
    await db.insert(revocations).values({
      id,
      agentId: body.agentId,
      machineId: body.machineId ?? null,
      reason: body.reason ?? 'manual revocation',
      revokedBy: p.email,
    }).onConflictDoUpdate({
      target: revocations.id,
      set: { active: true, liftedAt: null, reason: body.reason ?? 'manual revocation', revokedBy: p.email },
    });
    await db.insert(auditLog).values({
      id: randomUUID(), actor: p.email,
      action: body.agentId === '*' ? 'enforce.halt' : 'enforce.revoke',
      target: id, detail: { agentId: body.agentId, machineId: body.machineId ?? null },
    });
    return c.json({ id, agentId: body.agentId, active: true });
  });

  app.post('/api/v1/enforce/lift', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { id?: string };
    if (!body.id) return c.json({ error: 'id required' }, 422);
    const rows = await db.update(revocations)
      .set({ active: false, liftedAt: new Date() })
      .where(and(eq(revocations.id, body.id), eq(revocations.active, true)))
      .returning({ id: revocations.id, agentId: revocations.agentId });
    if (rows.length === 0) return c.json({ error: 'not found or already lifted' }, 404);
    await db.insert(auditLog).values({
      id: randomUUID(), actor: p.email, action: 'enforce.lift', target: body.id,
      detail: { agentId: rows[0]!.agentId },
    });
    return c.json({ id: body.id, active: false });
  });

  void isNull;
  return app;
}
