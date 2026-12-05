/**
 * Enforcement control plane: revocations + policy distribution.
 *
 * The sensor's decision endpoint caches policy; this plane is the
 * authoritative source. Revoking an agent's scope must stop its NEXT
 * call — the sensor fetches revocations on a short cadence and applies
 * them mid-flight. A global halt is one control for every agent.
 */
import { pgTable, text, timestamp, boolean, uniqueIndex } from 'drizzle-orm/pg-core';

export const revocations = pgTable(
  'revocations',
  {
    id: text('id').primaryKey(), // rev_<random>
    /** Agent id (harness:profile) or '*' for a global halt. */
    agentId: text('agent_id').notNull(),
    machineId: text('machine_id'), // optional machine scoping
    reason: text('reason').notNull(),
    revokedBy: text('revoked_by').notNull(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }).notNull().defaultNow(),
    liftedAt: timestamp('lifted_at', { withTimezone: true }),
    active: boolean('active').notNull().default(true),
  },
  (t) => [uniqueIndex('revocations_agent_machine_uq').on(t.agentId, t.machineId)],
);

/** Temporary class overrides granted by an approved hold (plan U9→U10
 * linkage): an approval lets a specific agent run a held class until
 * expiry — scoped, time-boxed, audit-logged, never a blanket allow. */
export const policyGrants = pgTable(
  'policy_grants',
  {
    id: text('id').primaryKey(), // grant_<hold id>
    holdId: text('hold_id').notNull(),
    agentId: text('agent_id').notNull(),
    toolClass: text('tool_class').notNull(),
    grantedBy: text('granted_by').notNull(),
    grantedAt: timestamp('granted_at', { withTimezone: true }).notNull().defaultNow(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    active: boolean('active').notNull().default(true),
  },
  (t) => [uniqueIndex('policy_grants_hold_uq').on(t.holdId)],
);
