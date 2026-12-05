/**
 * Policy engine — small reviewable config, observe mode first.
 *
 * Defaults follow the five-class taxonomy: reads/searches proceed;
 * writes proceed; destructive/sensitive would HOLD for approval;
 * dangerous would BLOCK. Trifecta co-occurrence escalates any class to
 * would_hold. Org overrides are config, reviewable in git.
 *
 * Observe mode never changes execution — it records the decision the
 * policy WOULD have made (projection evidence for the enforcement
 * conversation). Decisions are keyed by event id: re-evaluation is
 * idempotent.
 */
import { z } from 'zod';
import { sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { actionEvents } from '../db/schema.js';
import { policyDecisions } from '../db/schema3.js';

export const PolicyRuleSchema = z.object({
  /** Tool class this rule applies to ('*' = any). */
  toolClass: z.enum(['read', 'write', 'destructive', 'sensitive', 'dangerous', '*']),
  decision: z.enum(['allow', 'hold', 'block']),
});

export const PolicyConfigSchema = z.object({
  mode: z.enum(['off', 'observe']).default('observe'), // enforce lands Phase 4
  rules: z.array(PolicyRuleSchema).max(20).default([
    { toolClass: 'read', decision: 'allow' },
    { toolClass: 'write', decision: 'allow' },
    { toolClass: 'destructive', decision: 'hold' },
    { toolClass: 'sensitive', decision: 'hold' },
    { toolClass: 'dangerous', decision: 'block' },
  ]),
  /** Escalate to hold when all three trifecta signals co-occur on the action. */
  trifectaEscalation: z.boolean().default(true),
});
export type PolicyConfig = z.infer<typeof PolicyConfigSchema>;

export const DEFAULT_POLICY: PolicyConfig = PolicyConfigSchema.parse({});

export interface Decision {
  decision: 'allow' | 'would_hold' | 'would_block';
  rule: string;
}

const TRIFECTA = ['private_data_reach', 'untrusted_content', 'egress_path'];

/** Pure evaluation — deterministic, testable without a DB. */
export function evaluate(
  policy: PolicyConfig,
  toolClass: string,
  riskSignals: string[],
): Decision {
  if (policy.mode === 'off') return { decision: 'allow', rule: 'policy-off' };
  if (policy.trifectaEscalation && TRIFECTA.every((s) => riskSignals.includes(s))) {
    return { decision: 'would_hold', rule: 'trifecta-escalation' };
  }
  const rule =
    policy.rules.find((r) => r.toolClass === toolClass) ??
    policy.rules.find((r) => r.toolClass === '*');
  if (!rule) return { decision: 'allow', rule: 'no-match' };
  const decision =
    rule.decision === 'allow' ? 'allow' : rule.decision === 'hold' ? 'would_hold' : 'would_block';
  return { decision, rule: `class:${rule.toolClass}` };
}

export interface EvaluateStats {
  evaluated: number;
  skipped: number;
}

/** Evaluate persisted actions not yet decided. Idempotent (event-id key). */
export async function evaluateNewActions(db: Db, policy: PolicyConfig): Promise<EvaluateStats> {
  const stats: EvaluateStats = { evaluated: 0, skipped: 0 };
  if (policy.mode === 'off') return stats;
  const rows = await db
    .select()
    .from(actionEvents)
    .orderBy(sql`${actionEvents.ts} DESC`)
    .limit(5000);
  if (rows.length === 0) return stats;
  // Bulk insert (one round-trip) — per-row inserts time out on large
  // shared databases; ON CONFLICT DO NOTHING keeps idempotence.
  const inserted = await db
    .insert(policyDecisions)
    .values(rows.map((a) => {
      const d = evaluate(policy, a.toolClass, a.riskSignals ?? []);
      return {
        id: a.id,
        eventId: a.id,
        sessionId: a.sessionId,
        agentId: a.agentId,
        machineId: a.machineId,
        toolName: a.toolName,
        toolClass: a.toolClass,
        mode: policy.mode,
        decision: d.decision,
        rule: d.rule,
        riskSignals: a.riskSignals,
        ts: a.ts,
      };
    }))
    .onConflictDoNothing()
    .returning({ id: policyDecisions.id });
  stats.evaluated = inserted.length;
  stats.skipped = rows.length - inserted.length;
  return stats;
}

export interface Projection {
  mode: string;
  total: number;
  byDecision: Record<string, number>;
  byClass: Record<string, Record<string, number>>;
  wouldActOn: { eventId: string; toolName: string; toolClass: string; decision: string; agentId: string }[];
}

/** The projection report: "4,000 reads allowed, 11 destructive held". */
export async function projectionReport(db: Db, policy: PolicyConfig): Promise<Projection> {
  const rows = await db.select().from(policyDecisions).limit(20_000);
  const byDecision: Record<string, number> = {};
  const byClass: Record<string, Record<string, number>> = {};
  const wouldActOn: Projection['wouldActOn'] = [];
  for (const r of rows) {
    byDecision[r.decision] = (byDecision[r.decision] ?? 0) + 1;
    const cls = (byClass[r.toolClass] ??= {});
    cls[r.decision] = (cls[r.decision] ?? 0) + 1;
    if (r.decision !== 'allow' && wouldActOn.length < 50) {
      wouldActOn.push({
        eventId: r.eventId, toolName: r.toolName, toolClass: r.toolClass,
        decision: r.decision, agentId: r.agentId,
      });
    }
  }
  return { mode: policy.mode, total: rows.length, byDecision, byClass, wouldActOn };
}
