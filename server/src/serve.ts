/**
 * aperture-server — minimal Phase-1 server: sealed ingest endpoint.
 *
 * Env:
 *   APERTURE_INGEST_PRIVATE_SEED  base64 64-byte ML-KEM seed (vault) — required
 *   APERTURE_TOKENS               comma-separated sensor bearer tokens
 *   APERTURE_PORT                 default 8788
 */
import { serve } from '@hono/node-server';
import { Hono } from 'hono';
import { desc, sql } from 'drizzle-orm';
import { ingestRoutes } from './api/ingest.js';
import { collectorRoutes, classify } from './api/collector.js';
import { openDb } from './db/client.js';
import type { Db } from './db/client.js';
import { persistBatch, persistCheckin } from './db/persist.js';
import { findingsRoutes } from './findings/api.js';
import { rebuildIdentityGraph } from './findings/identity.js';
import { runDetections } from './findings/engine.js';
import { evaluateNewActions, projectionReport, DEFAULT_POLICY } from './policy/engine.js';
import { dashboardRoutes } from './dashboard/dashboard.js';
import { resolvePrincipal } from './auth/auth.js';
import type { Principal } from './auth/auth.js';
import { authRoutes } from './auth/api.js';
import { exportRoutes } from './api/export.js';
import { sessions, actionEvents, machines } from './db/schema.js';
import type { IngestBatch } from './schema/events.js';

async function main(): Promise<void> {
  const seedB64 = process.env['APERTURE_INGEST_PRIVATE_SEED'];
  const tokens = (process.env['APERTURE_TOKENS'] ?? '')
    .split(',')
    .map((t) => t.trim())
    .filter((t) => t !== '');
  const port = Number(process.env['APERTURE_PORT'] ?? 8788);
  const dbUrl = process.env['APERTURE_DB_URL'];

  let db: Db | undefined;
  if (dbUrl) {
    const opened = await openDb(dbUrl);
    db = opened.db;
    console.log('postgres persistence enabled (migrations applied)');
  } else {
    console.log('APERTURE_DB_URL not set — in-memory mode (solo/dev)');
  }

  const app = new Hono();
  app.get('/healthz', (c) => c.json({ ok: true, persistence: db ? 'postgres' : 'memory' }));

  const batches: IngestBatch[] = [];
  app.route(
    '/',
    ingestRoutes({
      ingestPrivateSeed: seedB64 ? Uint8Array.from(Buffer.from(seedB64, 'base64')) : undefined,
      tokens: new Set(tokens),
      onBatch: async (b) => {
        const actions = b.sessions.reduce((n, s) => n + s.actions.length, 0);
        if (db) {
          const stats = await persistBatch(db, b);
          console.log(
            `ingest: ${b.batchId} — ${stats.dedupedBatch ? 'DEDUPED replay' : `${stats.sessions} sessions, ${stats.actions} actions persisted`}`,
          );
          if (!stats.dedupedBatch) {
            // Derived planes refresh after new data lands (idempotent).
            const identity = await rebuildIdentityGraph(db);
            const detections = await runDetections(db);
            const policy = await evaluateNewActions(db, DEFAULT_POLICY);
            console.log(
              `derived: ${identity.agents} agents, ${identity.edges} edges; findings +${detections.created} new / ${detections.recurred} recurring; policy ${policy.evaluated} evaluated`,
            );
          }
        } else {
          batches.push(b);
          console.log(`ingest: ${b.batchId} — ${b.sessions.length} sessions, ${actions} actions (memory)`);
        }
      },
    }),
  );

  const collector = collectorRoutes({
    tokens: new Set(tokens),
    onCheckin: db ? (ck) => persistCheckin(db, ck) : undefined,
  });
  app.route('/', collector.routes);

  app.get('/api/v1/stats', async (c) => {
    if (db) {
      const [s] = await db.select({ n: sql<number>`count(*)::int` }).from(sessions);
      const [a] = await db.select({ n: sql<number>`count(*)::int` }).from(actionEvents);
      const [b] = await db.select({ n: sql<number>`count(*)::int` }).from(machines);
      return c.json({ sessions: s?.n ?? 0, actions: a?.n ?? 0, machines: b?.n ?? 0 });
    }
    return c.json({
      batches: batches.length,
      sessions: batches.reduce((n, b) => n + b.sessions.length, 0),
    });
  });

  if (db) {
    const pgDb = db;
    // Dual credential classes: human user tokens (role-scoped) and
    // sensor machine tokens (ingest/checkin only, admin-equivalent for
    // the legacy read API until per-route scoping lands).
    const authenticate = async (header: string): Promise<Principal | null> => {
      const bearer = header.startsWith('Bearer ') ? header.slice(7) : '';
      const user = await resolvePrincipal(pgDb, bearer);
      if (user) return user;
      if (tokens.includes(bearer)) {
        return { userId: 'sensor-token', email: 'sensor@machine', role: 'admin' };
      }
      return null;
    };
    app.route('/', findingsRoutes({ db: pgDb, tokens: new Set(tokens) }));
    app.route('/', authRoutes({ db: pgDb, authenticate }));
    app.route('/', exportRoutes({ db: pgDb, authenticate }));
    app.route('/', dashboardRoutes(pgDb));
    app.get('/api/v1/policy/projection', async (c) => {
      const auth = c.req.header('Authorization') ?? '';
      if (!tokens.includes(auth.startsWith('Bearer ') ? auth.slice(7) : '')) {
        return c.json({ error: 'unauthorized' }, 401);
      }
      return c.json(await projectionReport(pgDb, DEFAULT_POLICY));
    });
    app.get('/api/v1/sessions', async (c) => {
      const limit = Math.min(Number(c.req.query('limit') ?? 50), 200);
      const rows = await pgDb.select().from(sessions).orderBy(desc(sessions.startedAt)).limit(limit);
      return c.json({ sessions: rows });
    });
    app.get('/api/v1/actions', async (c) => {
      const limit = Math.min(Number(c.req.query('limit') ?? 100), 500);
      const cls = c.req.query('class');
      const rows = cls
        ? await pgDb.select().from(actionEvents).where(sql`${actionEvents.toolClass} = ${cls}`).orderBy(desc(actionEvents.ts)).limit(limit)
        : await pgDb.select().from(actionEvents).orderBy(desc(actionEvents.ts)).limit(limit);
      return c.json({ actions: rows });
    });
    // DB-backed machines view (health recomputed at read time).
    app.get('/api/v1/machines/db', async (c) => {
      const rows = await pgDb.select().from(machines);
      const nowMs = Date.now();
      return c.json({
        machines: rows.map((m) => ({
          ...m,
          health: m.lastCheckin
            ? classify(m.lastCheckin.getTime(), m.intervalMinutes, (m.sourceErrors ?? []).length > 0, nowMs, 72)
            : 'silent',
        })),
      });
    });
  }

  if (!seedB64) {
    console.warn('APERTURE_INGEST_PRIVATE_SEED not set — ingest will fail closed (503)');
  }
  serve({ fetch: app.fetch, port }, (info) => {
    console.log(`aperture-server listening on :${info.port}`);
  });
}

void main();
