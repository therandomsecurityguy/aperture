/**
 * Agent identity + reach graph, derived from persisted telemetry.
 *
 * Agents are upserted from session attribution (owner = the attributed
 * human). Reach edges are typed with method/confidence so the graph is
 * explainable: owns (attribution), runs_on (attribution), uses_mcp
 * (config on the same machine), touches_host (action trail).
 */
import { createHash } from 'node:crypto';
import { eq, sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { sessions, actionEvents, mcpServers } from '../db/schema.js';
import { agents, identityEdges } from '../db/schema2.js';

function hashId(prefix: string, ...parts: string[]): string {
  return `${prefix}_${createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 32)}`;
}

async function upsertEdge(
  db: Db,
  kind: string,
  fromId: string,
  toId: string,
  method: string,
  confidence: 'high' | 'medium' | 'low',
): Promise<void> {
  await db
    .insert(identityEdges)
    .values({ id: hashId('edge', kind, fromId, toId), kind, fromId, toId, method, confidence })
    .onConflictDoUpdate({ target: identityEdges.id, set: { lastSeenAt: sql`now()` } });
}

/** Rebuild agent rows + reach edges from current telemetry. Idempotent. */
export async function rebuildIdentityGraph(db: Db): Promise<{ agents: number; edges: number }> {
  let edgeCount = 0;
  const sessRows = await db.select().from(sessions).limit(5000);

  const byAgent = new Map<string, { sessions: number; actions: number; row: (typeof sessRows)[number] }>();
  for (const s of sessRows) {
    const key = `${s.machineId}|${s.agentId}`;
    const agg = byAgent.get(key) ?? { sessions: 0, actions: 0, row: s };
    agg.sessions++;
    byAgent.set(key, agg);
  }

  for (const [key, agg] of byAgent) {
    const s = agg.row;
    const id = hashId('agent', s.machineId, s.agentId);
    const [countRow] = await db
      .select({ n: sql<number>`count(*)::int` })
      .from(actionEvents)
      .where(eq(actionEvents.agentId, s.agentId));
    agg.actions = countRow?.n ?? 0;

    await db
      .insert(agents)
      .values({
        id,
        agentId: s.agentId,
        toolSlug: s.toolSlug,
        machineId: s.machineId,
        hostname: s.hostname,
        ownerEmail: s.userEmail,
        sessionCount: agg.sessions,
        actionCount: agg.actions,
      })
      .onConflictDoUpdate({
        target: agents.id,
        set: {
          lastSeenAt: sql`now()`,
          ownerEmail: s.userEmail,
          sessionCount: agg.sessions,
          actionCount: agg.actions,
        },
      });

    // owns: human → agent (attribution, high)
    await upsertEdge(db, 'owns', `user:${s.userEmail}`, id, 'attribution', 'high');
    edgeCount++;
    // runs_on: agent → machine (attribution, high)
    await upsertEdge(db, 'runs_on', id, `machine:${s.machineId}`, 'attribution', 'high');
    edgeCount++;

    // uses_mcp: agent → MCP servers configured on its machine (config,
    // medium — machine-level association, not per-agent proof).
    const mcps = await db.select().from(mcpServers).where(eq(mcpServers.machineId, s.machineId)).limit(200);
    for (const m of mcps) {
      await upsertEdge(db, 'uses_mcp', id, m.id, 'config', 'medium');
      edgeCount++;
    }

    // touches_host: agent → egress hosts from the action trail (high).
    const hosts = await db
      .selectDistinct({ host: actionEvents.targetHost })
      .from(actionEvents)
      .where(eq(actionEvents.agentId, s.agentId))
      .limit(100);
    for (const h of hosts) {
      if (!h.host) continue;
      await upsertEdge(db, 'touches_host', id, `host:${h.host}`, 'action-trail', 'high');
      edgeCount++;
    }
    void key;
  }

  return { agents: byAgent.size, edges: edgeCount };
}

/** Agent 360: identity + counters + reach + recent actions. */
export async function agent360(db: Db, agentRowId: string) {
  const [agent] = await db.select().from(agents).where(eq(agents.id, agentRowId)).limit(1);
  if (!agent) return undefined;
  const edges = await db.select().from(identityEdges).where(eq(identityEdges.fromId, agentRowId)).limit(500);
  const recentActions = await db
    .select()
    .from(actionEvents)
    .where(eq(actionEvents.agentId, agent.agentId))
    .orderBy(sql`${actionEvents.ts} DESC`)
    .limit(50);
  const reach = {
    mcpServers: edges.filter((e) => e.kind === 'uses_mcp').map((e) => e.toId),
    hosts: edges.filter((e) => e.kind === 'touches_host').map((e) => e.toId.replace(/^host:/, '')),
    machines: edges.filter((e) => e.kind === 'runs_on').map((e) => e.toId.replace(/^machine:/, '')),
  };
  return { agent, reach, edges, recentActions };
}
