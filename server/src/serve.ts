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
import { ingestRoutes } from './api/ingest.js';
import { collectorRoutes } from './api/collector.js';
import type { IngestBatch } from './schema/events.js';

function main(): void {
  const seedB64 = process.env['APERTURE_INGEST_PRIVATE_SEED'];
  const tokens = (process.env['APERTURE_TOKENS'] ?? '')
    .split(',')
    .map((t) => t.trim())
    .filter((t) => t !== '');
  const port = Number(process.env['APERTURE_PORT'] ?? 8788);

  const app = new Hono();
  app.get('/healthz', (c) => c.json({ ok: true }));

  const batches: IngestBatch[] = [];
  app.route(
    '/',
    ingestRoutes({
      ingestPrivateSeed: seedB64 ? Uint8Array.from(Buffer.from(seedB64, 'base64')) : undefined,
      tokens: new Set(tokens),
      onBatch: (b) => {
        batches.push(b);
        const actions = b.sessions.reduce((n, s) => n + s.actions.length, 0);
        console.log(
          `ingest: ${b.batchId} — ${b.sessions.length} sessions, ${actions} actions, ` +
            `${b.mcpServers?.length ?? 0} mcp, ${b.secretExposures?.length ?? 0} credential exposures`,
        );
      },
    }),
  );
  app.get('/api/v1/stats', (c) =>
    c.json({
      batches: batches.length,
      sessions: batches.reduce((n, b) => n + b.sessions.length, 0),
    }),
  );
  const collector = collectorRoutes({ tokens: new Set(tokens) });
  app.route('/', collector.routes);

  if (!seedB64) {
    console.warn('APERTURE_INGEST_PRIVATE_SEED not set — ingest will fail closed (503)');
  }
  serve({ fetch: app.fetch, port }, (info) => {
    console.log(`aperture-server listening on :${info.port}`);
  });
}

main();
