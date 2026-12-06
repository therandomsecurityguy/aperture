/**
 * Provider billing schema: billed spend from provider admin APIs, kept
 * SEPARATE from device-estimated usage (never summed — two cost planes).
 * Dedup key: (provider, day, model, line_item).
 */
import {
  pgTable,
  text,
  bigint,
  doublePrecision,
  timestamp,
  uniqueIndex,
  index,
} from 'drizzle-orm/pg-core';

export const providerSpend = pgTable(
  'provider_spend',
  {
    id: text('id').primaryKey(), // spend_<hash(provider, day, model, line)>
    provider: text('provider').notNull(), // anthropic | openai
    day: text('day').notNull(), // YYYY-MM-DD (UTC)
    model: text('model'), // null for unparsed line items
    lineItem: text('line_item'), // cost description when not a model
    costUsd: doublePrecision('cost_usd').notNull().default(0),
    inputTokens: bigint('input_tokens', { mode: 'number' }).notNull().default(0),
    outputTokens: bigint('output_tokens', { mode: 'number' }).notNull().default(0),
    cacheReadTokens: bigint('cache_read_tokens', { mode: 'number' }).notNull().default(0),
    cacheWriteTokens: bigint('cache_write_tokens', { mode: 'number' }).notNull().default(0),
    syncedAt: timestamp('synced_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('provider_spend_uq').on(t.provider, t.day, t.model, t.lineItem),
    index('provider_spend_day_idx').on(t.day),
  ],
);

export const providerSyncRuns = pgTable('provider_sync_runs', {
  id: text('id').primaryKey(),
  provider: text('provider').notNull(),
  startedAt: timestamp('started_at', { withTimezone: true }).notNull().defaultNow(),
  finishedAt: timestamp('finished_at', { withTimezone: true }),
  rowsUpserted: bigint('rows_upserted', { mode: 'number' }).notNull().default(0),
  error: text('error'),
});
