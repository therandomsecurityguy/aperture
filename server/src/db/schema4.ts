/**
 * Phase-2 auth plane: users, roles, scoped tokens, OIDC identities.
 *
 * RBAC model (plan §4): viewer (own data), analyst (team/all read),
 * admin (everything + mutations). Sensor tokens stay separate machine
 * credentials; human users get role-scoped API tokens. OIDC attaches an
 * external identity to a user row (generic OIDC, not vendor-specific).
 */
import {
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  index,
} from 'drizzle-orm/pg-core';

export const users = pgTable(
  'users',
  {
    id: text('id').primaryKey(), // usr_<hash(email)>
    email: text('email').notNull(),
    role: text('role').notNull().default('viewer'), // viewer | analyst | admin
    oidcSub: text('oidc_sub'), // external IdP subject when federated
    oidcIssuer: text('oidc_issuer'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('users_email_uq').on(t.email),
    uniqueIndex('users_oidc_uq').on(t.oidcIssuer, t.oidcSub),
  ],
);

export const userTokens = pgTable(
  'user_tokens',
  {
    id: text('id').primaryKey(), // tok_<random>
    userId: text('user_id').notNull(),
    tokenHash: text('token_hash').notNull(), // sha256 — never the raw token
    label: text('label').notNull().default('api'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
  },
  (t) => [
    uniqueIndex('user_tokens_hash_uq').on(t.tokenHash),
    index('user_tokens_user_idx').on(t.userId),
  ],
);
