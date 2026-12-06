import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, sql } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { fetchAnthropicSpend, fetchOpenAISpend, persistSpend, syncProvider } from '../src/providers/billing.js';
import type { SpendRecord } from '../src/providers/billing.js';
import { providerSpend, providerSyncRuns } from '../src/db/schema7.js';
import { providersRoutes } from '../src/providers/api.js';

// Mock provider APIs via a local HTTP server; the connectors accept the
// real endpoints, so we test parsing/persistence with fixture records
// and the fetchers against a stubbed global fetch.

describe('Anthropic cost parsing (cents → USD)', () => {
  it('converts decimal-string cents and splits model vs line-item', async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (url: string | URL | Request) => {
      const u = String(url);
      if (u.includes('cost_report')) {
        return new Response(JSON.stringify({
          data: [{
            starting_at: '2026-12-01T00:00:00Z',
            results: [
              { amount: '1234.56', description: 'claude-sonnet-4-5' },
              { amount: '99', description: 'web_search' },
            ],
          }],
          has_more: false, next_page: null,
        }));
      }
      return new Response(JSON.stringify({ data: [], has_more: false, next_page: null }));
    }) as typeof fetch;
    try {
      const records = await fetchAnthropicSpend('sk-ant-admin-test', '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z');
      const model = records.find((r) => r.model === 'claude-sonnet-4-5');
      const line = records.find((r) => r.lineItem === 'web_search');
      expect(model?.costUsd).toBeCloseTo(12.3456);
      expect(line?.costUsd).toBeCloseTo(0.99);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe('OpenAI usage cache split', () => {
  it('subtracts cached from input, never negative', async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (url: string | URL | Request) => {
      const u = String(url);
      if (u.includes('/costs')) {
        return new Response(JSON.stringify({ data: [], has_more: false, next_page: null }));
      }
      return new Response(JSON.stringify({
        data: [{
          start_time: 1796000000,
          results: [{ model: 'gpt-5', input_tokens: 1000, input_cached_tokens: 800, output_tokens: 100 }],
        }],
        has_more: false, next_page: null,
      }));
    }) as typeof fetch;
    try {
      const records = await fetchOpenAISpend('sk-admin-test', 1796000000, 1796086400);
      const r = records.find((x) => x.model === 'gpt-5');
      expect(r?.inputTokens).toBe(200);
      expect(r?.cacheReadTokens).toBe(800);
      expect(r?.outputTokens).toBe(100);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('spend persistence + sync state', () => {
  let db: Db;
  let close: () => Promise<void>;
  const day = '2026-12-01';

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(providerSpend).where(eq(providerSpend.day, day));
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('upserts dedup by (provider, day, model, line); re-sync overwrites', async () => {
    const rec: SpendRecord = { provider: 'anthropic', day, model: 'claude-test-x', costUsd: 1.5, inputTokens: 100 };
    await persistSpend(db, [rec]);
    await persistSpend(db, [{ ...rec, costUsd: 2.5 }]);
    const rows = await db.select().from(providerSpend)
      .where(sql`${providerSpend.day} = ${day} AND ${providerSpend.model} = 'claude-test-x'`);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.costUsd).toBeCloseTo(2.5);
    await db.delete(providerSpend).where(eq(providerSpend.day, day));
  });

  it('missing admin key skips cleanly with durable run state', async () => {
    delete process.env['APERTURE_ANTHROPIC_ADMIN_KEY'];
    const r = await syncProvider(db, 'anthropic');
    expect(r.rows).toBe(0);
    expect(r.error).toContain('skipped');
  });

  it('reconciliation compares planes, never sums', async () => {
    const app = providersRoutes({
      db,
      authenticate: async (h) => (h === 'Bearer admin' ? { userId: 'a', email: 'a@x.com', role: 'admin' } : null),
    });
    const res = await app.request('/api/v1/providers/reconciliation?days=7', { headers: { Authorization: 'Bearer admin' } });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { note: string; rows: unknown[] };
    expect(body.note).toContain('never summed');
  });
});
