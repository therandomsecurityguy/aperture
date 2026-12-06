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

/** Rebuild agent rows + reach edges from current telemetry. Idempotent.
 * Bulk operations: per-row round-trips time out on large shared DBs. */
export async function rebuildIdentityGraph(db: Db): Promise<{ agents: number; edges: number }> {
  const sessRows = await db.select().from(sessions).limit(5000);

  const byAgent = new Map<string, { sessions: number; row: (typeof sessRows)[number] }>();
  for (const s of sessRows) {
    const key = `${s.machineId}|${s.agentId}`;
    const agg = byAgent.get(key) ?? { sessions: 0, row: s };
    agg.sessions++;
    byAgent.set(key, agg);
  }
  if (byAgent.size === 0) return { agents: 0, edges: 0 };

  // One grouped count query instead of per-agent counts.
  const actionCounts = await db
    .select({ agentId: actionEvents.agentId, n: sql<number>`count(*)::int` })
    .from(actionEvents)
    .groupBy(actionEvents.agentId);
  const countByAgent = new Map(actionCounts.map((r) => [r.agentId, r.n]));

  const agentRows = [...byAgent.values()].map((agg) => {
    const s = agg.row;
    return {
      id: hashId('agent', s.machineId, s.agentId),
      agentId: s.agentId,
      toolSlug: s.toolSlug,
      machineId: s.machineId,
      hostname: s.hostname,
      ownerEmail: s.userEmail,
      sessionCount: agg.sessions,
      actionCount: countByAgent.get(s.agentId) ?? 0,
    };
  });
  await db.insert(agents).values(agentRows).onConflictDoUpdate({
    target: agents.id,
    set: {
      lastSeenAt: sql`now()`,
      ownerEmail: sql`EXCLUDED.owner_email`,
      sessionCount: sql`EXCLUDED.session_count`,
      actionCount: sql`EXCLUDED.action_count`,
    },
  });

  // Collect ALL edges, then bulk-upsert once.
  const mcps = await db.select().from(mcpServers).limit(2000);
  const mcpsByMachine = new Map<string, typeof mcps>();
  for (const m of mcps) {
    const list = mcpsByMachine.get(m.machineId) ?? [];
    list.push(m);
    mcpsByMachine.set(m.machineId, list);
  }
  const hostRows = await db
    .selectDistinct({ agentId: actionEvents.agentId, host: actionEvents.targetHost })
    .from(actionEvents)
    .where(sql`${actionEvents.targetHost} IS NOT NULL`)
    .limit(5000);
  const hostsByAgent = new Map<string, string[]>();
  for (const h of hostRows) {
    if (!h.host) continue;
    const list = hostsByAgent.get(h.agentId) ?? [];
    list.push(h.host);
    hostsByAgent.set(h.agentId, list);
  }

  const edges: { id: string; kind: string; fromId: string; toId: string; method: string; confidence: string }[] = [];
  const addEdge = (kind: string, fromId: string, toId: string, method: string, confidence: string): void => {
    edges.push({ id: hashId('edge', kind, fromId, toId), kind, fromId, toId, method, confidence });
  };
  for (const a of agentRows) {
    addEdge('owns', `user:${a.ownerEmail}`, a.id, 'attribution', 'high');
    addEdge('runs_on', a.id, `machine:${a.machineId}`, 'attribution', 'high');
    for (const m of (mcpsByMachine.get(a.machineId) ?? []).slice(0, 200)) {
      addEdge('uses_mcp', a.id, m.id, 'config', 'medium');
    }
    for (const host of (hostsByAgent.get(a.agentId) ?? []).slice(0, 100)) {
      addEdge('touches_host', a.id, `host:${host}`, 'action-trail', 'high');
    }
  }
  // Chunk bulk upserts (Postgres parameter limits).
  for (let i = 0; i < edges.length; i += 500) {
    await db.insert(identityEdges).values(edges.slice(i, i + 500)).onConflictDoUpdate({
      target: identityEdges.id,
      set: { lastSeenAt: sql`now()` },
    });
  }
  return { agents: agentRows.length, edges: edges.length };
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
