import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { persistBatch } from '../src/db/persist.js';
import { machines } from '../src/db/schema.js';
import { appAccounts } from '../src/db/schema8.js';
import { findings } from '../src/db/schema2.js';
import { runDetections } from '../src/findings/engine.js';
import type { IngestBatch } from '../src/schema/events.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('app accounts + personal_account rule', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_acct_${process.pid}`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(appAccounts).where(eq(appAccounts.machineId, machine));
    await db.delete(findings).where(eq(findings.machineId, machine));
    await db.delete(machines).where(eq(machines.machineId, machine));
    await db.insert(machines).values({
      machineId: machine, hostname: 'fx', userEmail: 'owner@corp.example.com',
    });
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('persists accounts, flags foreign login, keeps owner login quiet', async () => {
    const batch = {
      batchId: `batch_acct_${process.pid}`,
      schemaVersion: 1,
      attribution: { userEmail: 'owner@corp.example.com', machineId: machine, hostname: 'fx', agentId: 'x', toolSlug: 'x' },
      pushedAt: new Date().toISOString(),
      sessions: [],
      appAccounts: [
        { app: 'cursor', accountEmail: 'personal@gmail.com', source: '/fx/state.vscdb' },
        { app: 'codex', accountEmail: 'owner@corp.example.com', source: '/fx/auth.json' },
      ],
    } as IngestBatch;
    await persistBatch(db, batch);
    const accounts = await db.select().from(appAccounts).where(eq(appAccounts.machineId, machine));
    expect(accounts).toHaveLength(2);

    await runDetections(db);
    const f = (await db.select().from(findings)).filter((r) => r.machineId === machine);
    const personal = f.filter((r) => r.rule === 'personal_account');
    expect(personal).toHaveLength(1);
    expect(personal[0]?.title).toContain('personal@gmail.com');
    expect(personal[0]?.ownerEmail).toBe('owner@corp.example.com');

    // Re-push: dedup, no duplicate findings.
    await persistBatch(db, { ...batch, batchId: `batch_acct_${process.pid}_2` });
    await runDetections(db);
    const f2 = (await db.select().from(findings)).filter((r) => r.machineId === machine && r.rule === 'personal_account');
    expect(f2).toHaveLength(1);
  });
});
