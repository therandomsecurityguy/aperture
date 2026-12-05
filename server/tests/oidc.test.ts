import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { oidcRoutes } from '../src/auth/oidc.js';
import type { OidcConfig } from '../src/auth/oidc.js';
import { users } from '../src/db/schema4.js';
import { userTokens } from '../src/db/schema4.js';

const url = process.env['APERTURE_TEST_DB_URL'];

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

describe.skipIf(!url)('OIDC browser flow (mock IdP)', () => {
  let db: Db;
  let close: () => Promise<void>;
  let idp: { issuer: string; stop: () => void; idToken: () => string };
  const email = `oidc-flow-${process.pid}@example.com`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    const [u] = await db.select().from(users).where(eq(users.email, email));
    if (u) {
      await db.delete(userTokens).where(eq(userTokens.userId, u.id));
      await db.delete(users).where(eq(users.id, u.id));
    }

    // Mock IdP: discovery + token endpoint via a local Hono server.
    const { Hono } = await import('hono');
    const { serve } = await import('@hono/node-server');
    const idpApp = new Hono();
    let port = 0;
    let nonceSeen = '';
    idpApp.get('/.well-known/openid-configuration', (c) =>
      c.json({
        authorization_endpoint: `http://127.0.0.1:${port}/authorize`,
        token_endpoint: `http://127.0.0.1:${port}/token`,
        jwks_uri: `http://127.0.0.1:${port}/jwks`,
      }),
    );
    idpApp.post('/token', (c) => {
      const claims = {
        iss: `http://127.0.0.1:${port}`,
        sub: 'sub-flow-1',
        email,
        nonce: nonceSeen,
        aud: 'test-client',
        exp: Math.floor(Date.now() / 1000) + 300,
      };
      return c.json({ id_token: `${b64url({ alg: 'none' })}.${b64url(claims)}.sig` });
    });
    const server = serve({ fetch: idpApp.fetch, port: 0 }, (info) => { port = info.port; });
    await new Promise((r) => setTimeout(r, 100));
    idp = {
      issuer: `http://127.0.0.1:${port}`,
      stop: () => server.close(),
      idToken: () => '',
    };
    // Capture the nonce by intercepting the login redirect.
    const cfg: OidcConfig = {
      issuer: idp.issuer, clientId: 'test-client', clientSecret: 's3cret',
      redirectUri: 'http://127.0.0.1:8788/auth/oidc/callback',
    };
    const app = oidcRoutes(db, cfg);
    const login = await app.request('/auth/oidc/login');
    const loc = login.headers.get('location') ?? '';
    nonceSeen = new URL(loc).searchParams.get('nonce') ?? '';
    (globalThis as Record<string, unknown>)['__oidcApp'] = app;
    (globalThis as Record<string, unknown>)['__oidcState'] = new URL(loc).searchParams.get('state');
  }, 30_000);

  afterAll(async () => {
    idp?.stop();
    await close?.();
  });

  it('login redirects to the IdP with state+nonce; callback provisions a user + token', async () => {
    const app = (globalThis as Record<string, unknown>)['__oidcApp'] as ReturnType<typeof oidcRoutes>;
    const state = (globalThis as Record<string, unknown>)['__oidcState'] as string;
    expect(state).toBeTruthy();

    const cb = await app.request(`/auth/oidc/callback?code=abc&state=${state}`);
    expect(cb.status).toBe(302);
    const loc = cb.headers.get('location') ?? '';
    expect(loc).toContain('/app#token=apt_');

    const [u] = await db.select().from(users).where(eq(users.email, email));
    expect(u?.oidcSub).toBe('sub-flow-1');

    // Replay of the same state must fail (single-use).
    const replay = await app.request(`/auth/oidc/callback?code=abc&state=${state}`);
    expect(replay.status).toBe(400);
  });

  it('rejects unknown state and missing params', async () => {
    const app = (globalThis as Record<string, unknown>)['__oidcApp'] as ReturnType<typeof oidcRoutes>;
    expect((await app.request('/auth/oidc/callback?code=x&state=bogus')).status).toBe(400);
    expect((await app.request('/auth/oidc/callback')).status).toBe(400);
  });
});
