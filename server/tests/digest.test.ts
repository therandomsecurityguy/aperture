import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { buildDigest, sendWeeklyDigest } from '../src/alerts/digest.js';
import { memorySink } from '../src/alerts/alerts.js';
import { auditLog } from '../src/db/schema2.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('weekly digest', () => {
  let db: Db;
  let close: () => Promise<void>;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('builds a digest with all sections', async () => {
    const text = await buildDigest(db);
    expect(text).toContain('weekly digest');
    expect(text).toContain('sessions');
    expect(text).toContain('new findings');
    expect(text).toContain('fleet:');
    expect(text).toContain('awaiting humans');
  });

  it('posts once per ISO week; second call dedups', async () => {
    const sink = memorySink();
    // Fixed Monday so the week key is deterministic.
    const monday = new Date('2026-12-07T09:00:00Z');
    const first = await sendWeeklyDigest(db, sink, monday);
    expect(first).toBe('sent');
    const second = await sendWeeklyDigest(db, sink, monday);
    expect(second).toBe('deduped');
    expect(sink.sent).toHaveLength(1);
    // Cleanup only THIS digest's dedup row (other test files share the DB).
    const text = sink.sent[0] ?? '';
    const weekMatch = /\((\d{4}-W\d{2})\)/.exec(text);
    if (weekMatch?.[1]) {
      await db.delete(auditLog).where(eq(auditLog.target, `digest:${weekMatch[1]}`));
    }
  });
});
