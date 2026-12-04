/**
 * User administration API (admin-only) + whoami.
 * Sensor tokens remain machine credentials; user tokens are role-scoped.
 */
import { Hono } from 'hono';
import { desc } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { users, userTokens } from '../db/schema4.js';
import { addUser, mintToken, revokeToken, requireRole } from './auth.js';
import type { Principal, Role } from './auth.js';

export interface AuthApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
}

export function authRoutes(opts: AuthApiOptions): Hono {
  const app = new Hono();
  const principal = (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  app.get('/api/v1/me', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    return c.json({ email: p.email, role: p.role });
  });

  app.get('/api/v1/users', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    if (!requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    const rows = await opts.db
      .select({ id: users.id, email: users.email, role: users.role, oidcIssuer: users.oidcIssuer, lastSeenAt: users.lastSeenAt })
      .from(users)
      .orderBy(desc(users.lastSeenAt))
      .limit(500);
    return c.json({ users: rows });
  });

  app.post('/api/v1/users', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    if (!requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { email?: string; role?: string };
    if (!body.email || !body.email.includes('@')) return c.json({ error: 'email required' }, 422);
    const role = (body.role ?? 'viewer') as Role;
    if (!['viewer', 'analyst', 'admin'].includes(role)) return c.json({ error: 'invalid role' }, 422);
    const { id } = await addUser(opts.db, body.email, role);
    return c.json({ id, email: body.email.toLowerCase(), role });
  });

  app.post('/api/v1/users/:email/token', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    if (!requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    try {
      // Raw token shown ONCE here; only its hash persists.
      const { token } = await mintToken(opts.db, c.req.param('email'));
      return c.json({ token, note: 'store now — only the hash is kept' });
    } catch (e) {
      return c.json({ error: String(e) }, 404);
    }
  });

  app.post('/api/v1/tokens/:id/revoke', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    if (!requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    const ok = await revokeToken(opts.db, c.req.param('id'));
    return ok ? c.json({ revoked: true }) : c.json({ error: 'not found or already revoked' }, 404);
  });

  app.get('/api/v1/tokens', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    if (!requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    const rows = await opts.db
      .select({ id: userTokens.id, userId: userTokens.userId, label: userTokens.label, createdAt: userTokens.createdAt, revokedAt: userTokens.revokedAt })
      .from(userTokens)
      .limit(500);
    return c.json({ tokens: rows }); // hashes never leave the DB layer
  });

  return app;
}
