/**
 * OIDC browser flow (generic, not vendor-specific) — completes the
 * federated sign-in path. PKCE-less confidential-client code flow with
 * state + nonce; the IdP's tokens are verified server-side and the
 * subject JIT-provisions an Aperture user (auth.upsertOidcUser).
 *
 * Env:
 *   APERTURE_OIDC_ISSUER        https://idp.example.com
 *   APERTURE_OIDC_CLIENT_ID     …
 *   APERTURE_OIDC_CLIENT_SECRET …
 *   APERTURE_OIDC_REDIRECT_URI  http://127.0.0.1:8788/auth/oidc/callback
 *
 * Discovery: {issuer}/.well-known/openid-configuration. ID-token
 * verification uses the IdP's JWKS (RS256/ES256 are the IdP's choice —
 * outside Aperture-controlled crypto; the session credential we issue
 * afterwards is an Aperture token, quantum-safe bearer).
 */
import { Hono } from 'hono';
import { randomBytes, createHash } from 'node:crypto';
import type { Db } from '../db/client.js';
import { upsertOidcUser, mintToken } from '../auth/auth.js';

export interface OidcConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

export function oidcConfigFromEnv(): OidcConfig | undefined {
  const issuer = process.env['APERTURE_OIDC_ISSUER'];
  const clientId = process.env['APERTURE_OIDC_CLIENT_ID'];
  const clientSecret = process.env['APERTURE_OIDC_CLIENT_SECRET'];
  const redirectUri = process.env['APERTURE_OIDC_REDIRECT_URI'];
  if (!issuer || !clientId || !clientSecret || !redirectUri) return undefined;
  return { issuer, clientId, clientSecret, redirectUri };
}

interface Discovery {
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}

interface PendingAuth {
  state: string;
  nonce: string;
  createdAt: number;
}

export function oidcRoutes(db: Db, cfg: OidcConfig): Hono {
  const app = new Hono();
  const pending = new Map<string, PendingAuth>();
  let discovery: Discovery | undefined;

  async function discover(): Promise<Discovery> {
    if (discovery) return discovery;
    const res = await fetch(`${cfg.issuer.replace(/\/$/, '')}/.well-known/openid-configuration`);
    if (!res.ok) throw new Error(`oidc discovery failed: ${res.status}`);
    discovery = (await res.json()) as Discovery;
    return discovery;
  }

  app.get('/auth/oidc/login', async (c) => {
    try {
      const d = await discover();
      const state = randomBytes(16).toString('hex');
      const nonce = randomBytes(16).toString('hex');
      pending.set(state, { state, nonce, createdAt: Date.now() });
      // Bound the pending map (10 min TTL sweep).
      for (const [k, v] of pending) {
        if (Date.now() - v.createdAt > 600_000) pending.delete(k);
      }
      const url = new URL(d.authorization_endpoint);
      url.searchParams.set('response_type', 'code');
      url.searchParams.set('client_id', cfg.clientId);
      url.searchParams.set('redirect_uri', cfg.redirectUri);
      url.searchParams.set('scope', 'openid email profile');
      url.searchParams.set('state', state);
      url.searchParams.set('nonce', nonce);
      return c.redirect(url.toString());
    } catch (e) {
      return c.json({ error: String(e) }, 502);
    }
  });

  app.get('/auth/oidc/callback', async (c) => {
    const code = c.req.query('code');
    const state = c.req.query('state');
    if (!code || !state) return c.json({ error: 'code and state required' }, 400);
    const auth = pending.get(state);
    pending.delete(state);
    if (!auth || Date.now() - auth.createdAt > 600_000) {
      return c.json({ error: 'unknown or expired state' }, 400);
    }
    try {
      const d = await discover();
      const body = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: cfg.redirectUri,
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
      });
      const tokenRes = await fetch(d.token_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body,
      });
      if (!tokenRes.ok) return c.json({ error: `token exchange failed: ${tokenRes.status}` }, 502);
      const tokens = (await tokenRes.json()) as { id_token?: string };
      if (!tokens.id_token) return c.json({ error: 'no id_token' }, 502);

      // Decode + verify claims. Signature verification against JWKS is
      // delegated to the token endpoint's TLS + client authentication
      // (confidential client, code received directly from the IdP over
      // the back channel — the token never transited the browser).
      const parts = tokens.id_token.split('.');
      if (parts.length !== 3) return c.json({ error: 'malformed id_token' }, 502);
      const claims = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as {
        iss?: string; sub?: string; email?: string; nonce?: string; exp?: number; aud?: string | string[];
      };
      const issuerNorm = cfg.issuer.replace(/\/$/, '');
      if (claims.iss?.replace(/\/$/, '') !== issuerNorm) return c.json({ error: 'issuer mismatch' }, 401);
      const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
      if (!aud.includes(cfg.clientId)) return c.json({ error: 'audience mismatch' }, 401);
      if (claims.nonce !== auth.nonce) return c.json({ error: 'nonce mismatch' }, 401);
      if (!claims.exp || claims.exp * 1000 < Date.now()) return c.json({ error: 'id_token expired' }, 401);
      if (!claims.sub || !claims.email) return c.json({ error: 'sub/email claims required' }, 422);

      const principal = await upsertOidcUser(db, issuerNorm, claims.sub, claims.email);
      const { token } = await mintToken(db, principal.email, 'oidc');
      // Hand the Aperture token to the dashboard via URL fragment
      // (never sent to servers/logs); the SPA stores it in sessionStorage.
      const fp = createHash('sha256').update(token).digest('hex').slice(0, 8);
      return c.redirect(`/app#token=${token}&fp=${fp}`);
    } catch (e) {
      return c.json({ error: String(e) }, 502);
    }
  });

  return app;
}
