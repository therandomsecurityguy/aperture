/**
 * DB-backed integration tests — run only when APERTURE_TEST_DB_URL points
 * at a disposable Postgres (house rule: never point at a real database).
 * Skipped otherwise so the unit tier stays I/O-free.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { persistBatch, persistCheckin } from '../src/db/persist.js';
import { sessions, turns, actionEvents, credentialFindings, ingestBatches } from '../src/db/schema.js';
import { count, eq } from 'drizzle-orm';
import type { IngestBatch } from '../src/schema/events.js';

const url = process.env['APERTURE_TEST_DB_URL'];
const fixture = JSON.parse(
  readFileSync(join(import.meta.dirname, '../../contract/events/batch-valid-001.json'), 'utf8'),
) as IngestBatch;

describe.skipIf(!url)('postgres persistence (dedup by design)', () => {
  let db: Db;
  let close: () => Promise<void>;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    // Disposable DB: clear fixture rows between runs (batch ledger too —
    // otherwise a rerun sees the fixture batch as a replay).
    await db.delete(actionEvents);
    await db.delete(turns);
    await db.delete(sessions);
    await db.delete(credentialFindings);
    await db.delete(ingestBatches);
  }, 30_000);

  afterAll(async () => {
    await close?.();
  });

  it('persists a batch and dedups the replay', async () => {
    // Scope assertions to THIS fixture's machine — the disposable DB is
    // shared with other test files running in parallel.
    const machine = fixture.attribution.machineId;
    const first = await persistBatch(db, fixture);
    expect(first.dedupedBatch).toBe(false);
    expect(first.sessions).toBe(1);
    expect(first.actions).toBe(4);

    const replay = await persistBatch(db, fixture);
    expect(replay.dedupedBatch).toBe(true);

    const [s] = await db.select({ n: count() }).from(sessions).where(eq(sessions.machineId, machine));
    const [a] = await db.select({ n: count() }).from(actionEvents).where(eq(actionEvents.machineId, machine));
    expect(s?.n).toBe(1);
    expect(a?.n).toBe(4);
  });

  it('re-upload under a NEW batch id merges, never duplicates', async () => {
    const machine = fixture.attribution.machineId;
    const rebatch = { ...fixture, batchId: 'batch_replay_new_id' };
    const stats = await persistBatch(db, rebatch);
    expect(stats.dedupedBatch).toBe(false);
    const [s] = await db.select({ n: count() }).from(sessions).where(eq(sessions.machineId, machine));
    const [a] = await db.select({ n: count() }).from(actionEvents).where(eq(actionEvents.machineId, machine));
    const sessionRows = await db.select({ id: sessions.id }).from(sessions).where(eq(sessions.machineId, machine));
    const turnCounts = await Promise.all(
      sessionRows.map((r) => db.select({ n: count() }).from(turns).where(eq(turns.sessionId, r.id))),
    );
    expect(s?.n).toBe(1);
    expect(turnCounts[0]?.[0]?.n).toBe(2);
    expect(a?.n).toBe(4);
  });

  it('credential recurrence updates the same row', async () => {
    const machine = fixture.attribution.machineId;
    await persistBatch(db, { ...fixture, batchId: 'batch_cred_2' });
    const rows = await db.select().from(credentialFindings).where(eq(credentialFindings.machineId, machine));
    expect(rows).toHaveLength(1);
    expect(rows[0]?.occurrenceCount).toBeGreaterThanOrEqual(2);
  });

  it('checkin upserts one machine row', async () => {
    const ck = {
      machineId: 'm_fixture', hostname: 'fixture', userEmail: 'jane@example.com',
      intervalMinutes: 30, pushedAt: new Date().toISOString(),
      batchesAcked: 1, sessionsShipped: 1, durationMs: 100, sourcesPresent: ['opencode'],
    };
    await persistCheckin(db, ck);
    await persistCheckin(db, { ...ck, sessionsShipped: 2 });
    const { machines } = await import('../src/db/schema.js');
    const rows = await db.select().from(machines);
    const mine = rows.filter((m) => m.machineId === 'm_fixture');
    expect(mine).toHaveLength(1);
    expect(mine[0]?.sessionsShipped).toBe(2);
  });
});
