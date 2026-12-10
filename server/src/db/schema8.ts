/**
 * App accounts: which identity each AI app is signed into per machine.
 * Identity metadata only — never tokens. Dedup: (machine, app, email).
 */
import { pgTable, text, timestamp, uniqueIndex, index } from 'drizzle-orm/pg-core';

export const appAccounts = pgTable(
  'app_accounts',
  {
    id: text('id').primaryKey(), // acct_<hash(machine, app, email)>
    machineId: text('machine_id').notNull(),
    app: text('app').notNull(),
    accountEmail: text('account_email').notNull(),
    plan: text('plan'),
    orgId: text('org_id'),
    source: text('source').notNull(),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('app_accounts_uq').on(t.machineId, t.app, t.accountEmail),
    index('app_accounts_machine_idx').on(t.machineId),
  ],
);
