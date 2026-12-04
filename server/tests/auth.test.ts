import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { addUser, mintToken, resolvePrincipal, revokeToken, scopedEmail, requireRole, upsertOidcUser } from '../src/auth/auth.js';
import { userTokens, users } from '../src/db/schema4.js';
import { DATASETS, toCsv, toJson } from '../src/api/export.js';

describe('row-scoping + roles (pure)', () => {
  const viewer = { userId: 'u1', email: 'v@example.com', role: 'viewer' as const };
  const analyst = { userId: 'u2', email: 'a@example.com', role: 'analyst' as const };
  const admin = { userId: 'u3', email: 'x@example.com', role: 'admin' as const };

  it('viewer is pinned to own email regardless of request', () => {
    expect(scopedEmail(viewer)).toBe('v@example.com');
    expect(scopedEmail(viewer, 'someone@else.com')).toBe('v@example.com');
    expect(scopedEmail(analyst, 'someone@else.com')).toBe('someone@else.com');
    expect(scopedEmail(admin)).toBeUndefined();
  });

  it('role ordering', () => {
    expect(requireRole(viewer, 'viewer')).toBe(true);
    expect(requireRole(viewer, 'analyst')).toBe(false);
    expect(requireRole(analyst, 'viewer')).toBe(true);
    expect(requireRole(admin, 'admin')).toBe(true);
  });
});

describe('export registry (pure)', () => {
  it('CSV escapes and JSON allowlists declared columns only', () => {
    const ds = DATASETS['credentials']!;
    const row = { id: 'c1', machineId: 'm1', source: '/a,b', pattern: 'p', redacted: 'AK…LE', worldReadable: true, occurrenceCount: 2, secretExtra: 'SHOULD NOT LEAK' };
    const csv = toCsv(ds, [row]);
    expect(csv.split('\n')[0]).toBe('id,machineId,source,pattern,redacted,worldReadable,occurrenceCount');
    expect(csv).toContain('"/a,b"');
    expect(csv).not.toContain('SHOULD NOT LEAK');
    const json = toJson(ds, [row]);
    expect(json[0]).not.toHaveProperty('secretExtra');
  });
});

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('auth persistence', () => {
  let db: Db;
  let close: () => Promise<void>;
  const email = `auth-test-${process.pid}@example.com`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    const [u] = await db.select().from(users).where(eq(users.email, email));
    if (u) {
      await db.delete(userTokens).where(eq(userTokens.userId, u.id));
      await db.delete(users).where(eq(users.id, u.id));
    }
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('mint → resolve → revoke lifecycle; raw token never stored', async () => {
    await addUser(db, email, 'analyst');
    const { token } = await mintToken(db, email);
    expect(token.startsWith('apt_')).toBe(true);

    const p = await resolvePrincipal(db, token);
    expect(p?.email).toBe(email);
    expect(p?.role).toBe('analyst');

    // Only the hash persists.
    const rows = await db.select().from(userTokens).where(eq(userTokens.userId, p!.userId));
    expect(rows.every((r) => r.tokenHash !== token)).toBe(true);

    expect(await revokeToken(db, rows[0]!.id)).toBe(true);
    expect(await resolvePrincipal(db, token)).toBeNull();
    expect(await revokeToken(db, rows[0]!.id)).toBe(false); // idempotent
  });

  it('sensor tokens are not user tokens', async () => {
    expect(await resolvePrincipal(db, 'e2e-sensor-token')).toBeNull();
    expect(await resolvePrincipal(db, 'apt_wrong')).toBeNull();
  });

  it('OIDC JIT provisioning attaches issuer/subject', async () => {
    const oidcEmail = `oidc-${process.pid}@example.com`;
    const p = await upsertOidcUser(db, 'https://idp.example.com', 'sub-123', oidcEmail);
    expect(p.role).toBe('viewer');
    const again = await upsertOidcUser(db, 'https://idp.example.com', 'sub-123', oidcEmail);
    expect(again.userId).toBe(p.userId); // idempotent
    await db.delete(users).where(eq(users.email, oidcEmail));
  });
});
