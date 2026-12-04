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
