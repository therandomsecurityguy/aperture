/**
 * Provider billing connectors — Anthropic + OpenAI admin APIs.
 *
 * Contract (from the reference architecture's hard-won lessons):
 *  - billed spend is a SEPARATE plane from device-estimated usage;
 *    never sum them (reconciliation compares, never merges)
 *  - Anthropic cost amounts are decimal strings in CENTS
 *  - durable sync state: every run records itself; partial fetches
 *    never mark data absent
 *  - degrade with warnings: usage_report failure still yields costs
 *  - rate limits: honor retry-after, back off in seconds
 */
import { createHash, randomUUID } from 'node:crypto';
import { sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { providerSpend, providerSyncRuns } from '../db/schema7.js';

export interface SpendRecord {
  provider: 'anthropic' | 'openai';
  day: string;
  model?: string;
  lineItem?: string;
  costUsd: number;
  inputTokens?: number;
  outputTokens?: number;
  cacheReadTokens?: number;
  cacheWriteTokens?: number;
}

const MAX_RETRIES = 3;

async function fetchJson<T>(url: string, headers: Record<string, string>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(url, { headers });
    if (res.ok) return (await res.json()) as T;
    const retryable = res.status === 429 || res.status >= 500;
    if (retryable && attempt < MAX_RETRIES) {
      const seconds = Number(res.headers.get('retry-after'));
      const delayMs = Number.isFinite(seconds) && seconds > 0
        ? seconds * 1000
        : Math.min(30_000, 5_000 * 2 ** attempt);
      await new Promise((r) => setTimeout(r, delayMs));
      continue;
    }
    throw new Error(`${url}: ${res.status} ${(await res.text()).slice(0, 200)}`);
  }
}

interface Paged<T> { data: T[]; has_more: boolean; next_page: string | null }

async function fetchPaged<T>(base: string, path: string, params: URLSearchParams, headers: Record<string, string>): Promise<T[]> {
  const out: T[] = [];
  let page: string | undefined;
  for (let i = 0; i < 40; i++) {
    const qs = new URLSearchParams(params);
    if (page) qs.set('page', page);
    const body = await fetchJson<Paged<T>>(`${base}${path}?${qs}`, headers);
    out.push(...body.data);
    if (!body.has_more || !body.next_page) break;
    page = body.next_page;
  }
  return out;
}

// ── Anthropic ──────────────────────────────────────────────────────────

interface AnthropicCostBucket {
  starting_at: string;
  results: { amount: string; description?: string | null; model?: string | null }[];
}
interface AnthropicUsageBucket {
  starting_at: string;
  results: {
    model?: string | null;
    uncached_input_tokens?: number;
    cache_read_input_tokens?: number;
    cache_creation_input_tokens?: number;
    output_tokens?: number;
  }[];
}

export async function fetchAnthropicSpend(adminKey: string, startISO: string, endISO: string): Promise<SpendRecord[]> {
  const headers = { 'x-api-key': adminKey, 'anthropic-version': '2023-06-01' };
  const base = 'https://api.anthropic.com';
  const costBuckets = await fetchPaged<AnthropicCostBucket>(base, '/v1/organizations/cost_report',
    new URLSearchParams({ starting_at: startISO, ending_at: endISO, bucket_width: '1d', 'group_by[]': 'description', limit: '31' }), headers);
  let usageBuckets: AnthropicUsageBucket[] = [];
  try {
    usageBuckets = await fetchPaged<AnthropicUsageBucket>(base, '/v1/organizations/usage_report/messages',
      new URLSearchParams({ starting_at: startISO, ending_at: endISO, bucket_width: '1d', 'group_by[]': 'model', limit: '31' }), headers);
  } catch {
    // Degrade: costs without usage detail are still valuable.
  }

  const byKey = new Map<string, SpendRecord>();
  const keyOf = (day: string, model?: string, line?: string): string => `${day}|${model ?? ''}|${line ?? ''}`;

  for (const bucket of costBuckets) {
    const day = bucket.starting_at.slice(0, 10);
    for (const r of bucket.results) {
      // Amounts are decimal strings in CENTS.
      const usd = Number(r.amount) / 100;
      if (!Number.isFinite(usd)) continue;
      const desc = r.description ?? r.model ?? '';
      const looksLikeModel = /^(claude|anthropic)/i.test(desc);
      const k = keyOf(day, looksLikeModel ? desc : undefined, looksLikeModel ? undefined : desc || 'unspecified');
      const rec = byKey.get(k) ?? { provider: 'anthropic' as const, day, model: looksLikeModel ? desc : undefined, lineItem: looksLikeModel ? undefined : desc || 'unspecified', costUsd: 0 };
      rec.costUsd += usd;
      byKey.set(k, rec);
    }
  }
  for (const bucket of usageBuckets) {
    const day = bucket.starting_at.slice(0, 10);
    for (const r of bucket.results) {
      if (!r.model) continue;
      const k = keyOf(day, r.model);
      const rec = byKey.get(k) ?? { provider: 'anthropic' as const, day, model: r.model, costUsd: 0 };
      rec.inputTokens = (rec.inputTokens ?? 0) + (r.uncached_input_tokens ?? 0);
      rec.outputTokens = (rec.outputTokens ?? 0) + (r.output_tokens ?? 0);
      rec.cacheReadTokens = (rec.cacheReadTokens ?? 0) + (r.cache_read_input_tokens ?? 0);
      rec.cacheWriteTokens = (rec.cacheWriteTokens ?? 0) + (r.cache_creation_input_tokens ?? 0);
      byKey.set(k, rec);
    }
  }
  return [...byKey.values()];
}

// ── OpenAI ─────────────────────────────────────────────────────────────

interface OpenAICostBucket {
  start_time: number;
  results: { amount?: { value?: number; currency?: string }; line_item?: string | null; project_id?: string | null }[];
}
interface OpenAIUsageBucket {
  start_time: number;
  results: { input_tokens?: number; output_tokens?: number; input_cached_tokens?: number; model?: string | null }[];
}

export async function fetchOpenAISpend(adminKey: string, startUnix: number, endUnix: number): Promise<SpendRecord[]> {
  const headers = { Authorization: `Bearer ${adminKey}` };
  const base = 'https://api.openai.com';
  const costBuckets = await fetchPaged<OpenAICostBucket>(base, '/v1/organization/costs',
    new URLSearchParams({ start_time: String(startUnix), end_time: String(endUnix), bucket_width: '1d', limit: '31' }), headers);
  let usageBuckets: OpenAIUsageBucket[] = [];
  try {
    usageBuckets = await fetchPaged<OpenAIUsageBucket>(base, '/v1/organization/usage/completions',
      new URLSearchParams({ start_time: String(startUnix), end_time: String(endUnix), bucket_width: '1d', 'group_by[]': 'model', limit: '31' }), headers);
  } catch {
    // Degrade with costs only.
  }

  const byKey = new Map<string, SpendRecord>();
  for (const bucket of costBuckets) {
    const day = new Date(bucket.start_time * 1000).toISOString().slice(0, 10);
    for (const r of bucket.results) {
      const usd = r.amount?.value ?? 0;
      const line = r.line_item ?? 'unspecified';
      const k = `${day}||${line}`;
      const rec = byKey.get(k) ?? { provider: 'openai' as const, day, lineItem: line, costUsd: 0 };
      rec.costUsd += usd;
      byKey.set(k, rec);
    }
  }
  for (const bucket of usageBuckets) {
    const day = new Date(bucket.start_time * 1000).toISOString().slice(0, 10);
    for (const r of bucket.results) {
      if (!r.model) continue;
      const k = `${day}|${r.model}|`;
      const rec = byKey.get(k) ?? { provider: 'openai' as const, day, model: r.model, costUsd: 0 };
      rec.inputTokens = (rec.inputTokens ?? 0) + Math.max(0, (r.input_tokens ?? 0) - (r.input_cached_tokens ?? 0));
      rec.outputTokens = (rec.outputTokens ?? 0) + (r.output_tokens ?? 0);
      rec.cacheReadTokens = (rec.cacheReadTokens ?? 0) + (r.input_cached_tokens ?? 0);
      byKey.set(k, rec);
    }
  }
  return [...byKey.values()];
}

// ── persistence (dedup by design) ──────────────────────────────────────

function spendId(r: SpendRecord): string {
  return 'spend_' + createHash('sha256')
    .update(`${r.provider}|${r.day}|${r.model ?? ''}|${r.lineItem ?? ''}`)
    .digest('hex').slice(0, 32);
}

export async function persistSpend(db: Db, records: SpendRecord[]): Promise<number> {
  if (records.length === 0) return 0;
  await db.insert(providerSpend).values(records.map((r) => ({
    id: spendId(r),
    provider: r.provider,
    day: r.day,
    model: r.model ?? null,
    lineItem: r.lineItem ?? null,
    costUsd: r.costUsd,
    inputTokens: r.inputTokens ?? 0,
    outputTokens: r.outputTokens ?? 0,
    cacheReadTokens: r.cacheReadTokens ?? 0,
    cacheWriteTokens: r.cacheWriteTokens ?? 0,
  }))).onConflictDoUpdate({
    target: providerSpend.id,
    set: {
      costUsd: sql`EXCLUDED.cost_usd`,
      inputTokens: sql`EXCLUDED.input_tokens`,
      outputTokens: sql`EXCLUDED.output_tokens`,
      cacheReadTokens: sql`EXCLUDED.cache_read_tokens`,
      cacheWriteTokens: sql`EXCLUDED.cache_write_tokens`,
      syncedAt: sql`now()`,
    },
  });
  return records.length;
}

export interface SyncResult {
  provider: string;
  rows: number;
  error?: string;
}

/** Run one provider sync with durable run state. Missing key ⇒ skipped. */
export async function syncProvider(db: Db, provider: 'anthropic' | 'openai', days = 7): Promise<SyncResult> {
  const key = provider === 'anthropic'
    ? process.env['APERTURE_ANTHROPIC_ADMIN_KEY']
    : process.env['APERTURE_OPENAI_ADMIN_KEY'];
  if (!key) return { provider, rows: 0, error: 'no admin key configured (skipped)' };

  const runId = 'psync_' + randomUUID().replace(/-/g, '').slice(0, 24);
  await db.insert(providerSyncRuns).values({ id: runId, provider });
  try {
    const end = new Date();
    const start = new Date(end.getTime() - days * 86_400_000);
    const records = provider === 'anthropic'
      ? await fetchAnthropicSpend(key, start.toISOString(), end.toISOString())
      : await fetchOpenAISpend(key, Math.floor(start.getTime() / 1000), Math.floor(end.getTime() / 1000));
    const rows = await persistSpend(db, records);
    await db.update(providerSyncRuns)
      .set({ finishedAt: sql`now()`, rowsUpserted: rows })
      .where(sql`${providerSyncRuns.id} = ${runId}`);
    return { provider, rows };
  } catch (e) {
    const error = String(e).slice(0, 500);
    await db.update(providerSyncRuns)
      .set({ finishedAt: sql`now()`, error })
      .where(sql`${providerSyncRuns.id} = ${runId}`);
    return { provider, rows: 0, error };
  }
}
