/**
 * Auth: users, roles, hashed API tokens, and row-scoping.
 *
 * Contract:
 *  - raw tokens are shown ONCE at mint; only sha256 hashes persist
 *  - viewer rows are scoped to their own email; analyst/admin see all
 *  - every route that returns user data accepts the scoped filter
 *  - sensor (machine) tokens are a separate credential class and never
 *    grant human-role access
 */
import { createHash, randomBytes } from 'node:crypto';
import { and, eq, isNull, sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { users, userTokens } from '../db/schema4.js';

export type Role = 'viewer' | 'analyst' | 'admin';
const ROLES: Role[] = ['viewer', 'analyst', 'admin'];

export interface Principal {
  userId: string;
  email: string;
  role: Role;
  /** Machine credential (sensor token): ingest/checkin/capture-upload
   * only. NEVER human-management, governance decisions, or enforcement
   * control — a compromised endpoint must not mint admin tokens or
   * lift its own revocations. */
  kind?: 'human' | 'sensor';
}

/** True when the principal is a machine credential. */
export function isSensor(p: Principal): boolean {
  return p.kind === 'sensor';
}

function hashToken(raw: string): string {
  return createHash('sha256').update(raw).digest('hex');
}

function userId(email: string): string {
  return 'usr_' + createHash('sha256').update(email.toLowerCase()).digest('hex').slice(0, 32);
}

export async function addUser(db: Db, email: string, role: Role): Promise<{ id: string }> {
  if (!ROLES.includes(role)) throw new Error(`invalid role ${role}`);
  const id = userId(email);
  await db
    .insert(users)
    .values({ id, email: email.toLowerCase(), role })
    .onConflictDoUpdate({ target: users.id, set: { role } });
  return { id };
}

/** Mint a scoped API token. The RAW token is returned once, never stored. */
export async function mintToken(db: Db, email: string, label = 'api'): Promise<{ token: string }> {
  const [user] = await db.select().from(users).where(eq(users.email, email.toLowerCase())).limit(1);
  if (!user) throw new Error(`unknown user ${email}`);
  const raw = 'apt_' + randomBytes(32).toString('hex');
  await db.insert(userTokens).values({
    id: 'tok_' + randomBytes(12).toString('hex'),
    userId: user.id,
    tokenHash: hashToken(raw),
    label,
  });
  return { token: raw };
}

export async function revokeToken(db: Db, tokenId: string): Promise<boolean> {
  const rows = await db
    .update(userTokens)
    .set({ revokedAt: sql`now()` })
    .where(and(eq(userTokens.id, tokenId), isNull(userTokens.revokedAt)))
    .returning({ id: userTokens.id });
  return rows.length > 0;
}

/** Resolve a bearer token to a principal (null = not a user token). */
export async function resolvePrincipal(db: Db, bearer: string): Promise<Principal | null> {
  if (!bearer.startsWith('apt_')) return null;
  const [row] = await db
    .select({ userId: users.id, email: users.email, role: users.role })
    .from(userTokens)
    .innerJoin(users, eq(userTokens.userId, users.id))
    .where(and(eq(userTokens.tokenHash, hashToken(bearer)), isNull(userTokens.revokedAt)))
    .limit(1);
  if (!row) return null;
  await db.update(users).set({ lastSeenAt: sql`now()` }).where(eq(users.id, row.userId));
  return { userId: row.userId, email: row.email, role: row.role as Role };
}

/**
 * Row-scoping: viewers are pinned to their own email regardless of what
 * they request; analysts/admins may query anyone. Every user-data route
 * MUST pass its requested filter through this.
 */
export function scopedEmail(p: Principal, requested?: string): string | undefined {
  if (p.role === 'viewer') return p.email;
  return requested;
}

export function requireRole(p: Principal, minimum: Role): boolean {
  // Machine credentials never satisfy human-role requirements,
  // regardless of the role field carried for legacy read access.
  if (isSensor(p)) return false;
  return ROLES.indexOf(p.role) >= ROLES.indexOf(minimum);
}

/** JIT-provision a federated OIDC identity (generic issuer/subject). */
export async function upsertOidcUser(
  db: Db,
  issuer: string,
  sub: string,
  email: string,
  role: Role = 'viewer',
): Promise<Principal> {
  const id = userId(email);
  await db
    .insert(users)
    .values({ id, email: email.toLowerCase(), role, oidcIssuer: issuer, oidcSub: sub })
    .onConflictDoUpdate({
      target: users.id,
      set: { oidcIssuer: issuer, oidcSub: sub, lastSeenAt: sql`now()` },
    });
  return { userId: id, email: email.toLowerCase(), role };
}
