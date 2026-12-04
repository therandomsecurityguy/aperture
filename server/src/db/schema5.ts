/**
 * Phase-3 governance schema: approval holds, decoy credentials,
 * access reviews, and the sealed-capture ledger.
 */
import {
  pgTable,
  text,
  integer,
  boolean,
  timestamp,
  jsonb,
  index,
  uniqueIndex,
} from 'drizzle-orm/pg-core';

// ── approval holds (human-in-the-loop, plan U9) ────────────────────────

export const holds = pgTable(
  'holds',
  {
    id: text('id').primaryKey(), // hold_<hash(source kind, source id)>
    sourceKind: text('source_kind').notNull(), // finding | policy_decision
    sourceId: text('source_id').notNull(),
    machineId: text('machine_id'),
    agentId: text('agent_id'),
    ownerEmail: text('owner_email'),
    title: text('title').notNull(),
    context: jsonb('context').$type<Record<string, unknown>>().notNull(),
    status: text('status').notNull().default('pending'), // pending | approved | denied | expired
    decidedBy: text('decided_by'),
    decidedAt: timestamp('decided_at', { withTimezone: true }),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('holds_source_uq').on(t.sourceKind, t.sourceId),
    index('holds_status_idx').on(t.status),
  ],
);

// ── decoy credentials (honeytokens, plan U16) ──────────────────────────

export const decoys = pgTable(
  'decoys',
  {
    id: text('id').primaryKey(), // decoy_<random>
    machineId: text('machine_id').notNull(),
    path: text('path').notNull(), // where the canary was planted
    pattern: text('pattern').notNull(), // credential shape it mimics
    /** Salted fingerprint of the canary value — never the value itself. */
    fingerprint: text('fingerprint').notNull(),
    plantedBy: text('planted_by').notNull(),
    plantedAt: timestamp('planted_at', { withTimezone: true }).notNull().defaultNow(),
    touchedAt: timestamp('touched_at', { withTimezone: true }),
    active: boolean('active').notNull().default(true),
  },
  (t) => [
    uniqueIndex('decoys_fingerprint_uq').on(t.fingerprint),
    index('decoys_machine_idx').on(t.machineId),
  ],
);

// ── access reviews (scope attestation cadence, plan U20) ───────────────

export const accessReviews = pgTable(
  'access_reviews',
  {
    id: text('id').primaryKey(), // review_<hash(agent, period)>
    agentRowId: text('agent_row_id').notNull(),
    agentId: text('agent_id').notNull(),
    ownerEmail: text('owner_email').notNull(),
    periodStart: timestamp('period_start', { withTimezone: true }).notNull(),
    periodEnd: timestamp('period_end', { withTimezone: true }).notNull(),
    /** Reach snapshot at review creation (MCP ids, hosts, tool classes). */
    scopeSnapshot: jsonb('scope_snapshot').$type<Record<string, unknown>>().notNull(),
    status: text('status').notNull().default('pending'), // pending | attested | revoked
    attestedBy: text('attested_by'),
    attestedAt: timestamp('attested_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('access_reviews_agent_period_uq').on(t.agentRowId, t.periodStart),
    index('access_reviews_status_idx').on(t.status),
  ],
);

// ── sealed capture ledger (plan §6.2; blobs live in the sealed sink) ───

export const captureBlobs = pgTable(
  'capture_blobs',
  {
    id: text('id').primaryKey(), // cap_<hash(session, kind)>
    sessionId: text('session_id').notNull(),
    machineId: text('machine_id').notNull(),
    kind: text('kind').notNull(), // transcript | config_snapshot
    /** Storage locator in the sealed sink — never plaintext content. */
    locator: text('locator').notNull(),
    sealVersion: integer('seal_version').notNull().default(1),
    keyId: text('key_id').notNull(), // capture public-key id (rotation)
    bytes: integer('bytes').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('capture_blobs_session_idx').on(t.sessionId)],
);
