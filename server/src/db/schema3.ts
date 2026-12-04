/**
 * Phase-2 policy plane: observe-mode decisions.
 *
 * Observe mode records the decision a policy WOULD have made while
 * execution proceeds unchanged (plan U8). A block is an audit event,
 * not a finding to triage. Enforcement arrives in Phase 4.
 */
import { pgTable, text, integer, timestamp, jsonb, index } from 'drizzle-orm/pg-core';

export const policyDecisions = pgTable(
  'policy_decisions',
  {
    id: text('id').primaryKey(), // evt id — one decision per action event
    eventId: text('event_id').notNull(),
    sessionId: text('session_id').notNull(),
    agentId: text('agent_id').notNull(),
    machineId: text('machine_id').notNull(),
    toolName: text('tool_name').notNull(),
    toolClass: text('tool_class').notNull(),
    mode: text('mode').notNull(), // observe | enforce
    decision: text('decision').notNull(), // allow | would_hold | would_block | hold | block
    rule: text('rule').notNull(), // policy rule id that fired
    riskSignals: jsonb('risk_signals').$type<string[]>(),
    ts: timestamp('ts', { withTimezone: true }).notNull(),
    evaluatedAt: timestamp('evaluated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('policy_decisions_decision_idx').on(t.decision),
    index('policy_decisions_agent_idx').on(t.agentId),
  ],
);
