/**
 * Decoy credentials (honeytokens, plan U16).
 *
 * The server mints canary values that mimic real credential shapes and
 * belong to NO legitimate workload. The sensor plants them in credential
 * homes; any read/use is observable. Only a SALTED FINGERPRINT of the
 * canary persists server-side — the value itself exists only in the
 * plant response (shown once) and on the endpoint.
 *
 * Detection: the sensor's credential scanner reports redacted excerpts;
 * a canary match is flagged by fingerprint comparison, raising a
 * critical `decoy_touch` finding.
 */
import { createHash, randomBytes } from 'node:crypto';
import { eq } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { decoys } from '../db/schema5.js';
import { upsertFinding } from '../findings/engine.js';

const SALT = 'aperture-decoy-v1';

/** Fingerprint a canary value (salted sha256 — never reversible to it). */
export function decoyFingerprint(value: string): string {
  return createHash('sha256').update(`${SALT}|${value}`).digest('hex');
}

export interface MintedDecoy {
  id: string;
  /** The canary value — shown ONCE, plant it, never store it server-side. */
  value: string;
  fingerprint: string;
}

/** Mint a canary shaped like a GitHub PAT (recognizable to attackers). */
export async function mintDecoy(
  db: Db,
  machineId: string,
  path: string,
  plantedBy: string,
): Promise<MintedDecoy> {
  const value = 'ghp_' + randomBytes(27).toString('base64url').slice(0, 36);
  const fingerprint = decoyFingerprint(value);
  const id = 'decoy_' + randomBytes(12).toString('hex');
  await db.insert(decoys).values({
    id, machineId, path, pattern: 'github_pat', fingerprint, plantedBy,
  });
  return { id, value, fingerprint };
}

/**
 * Check a redacted credential observation against active decoys.
 * The sensor reports the FULL canary match through a dedicated channel
 * (it knows the planted value locally); here we accept a fingerprint.
 */
export async function checkDecoyTouch(
  db: Db,
  fingerprint: string,
  machineId: string,
  observedPath: string,
): Promise<{ touched: boolean; decoyId?: string }> {
  const [row] = await db
    .select()
    .from(decoys)
    .where(eq(decoys.fingerprint, fingerprint))
    .limit(1);
  if (!row || !row.active) return { touched: false };
  await db.update(decoys).set({ touchedAt: new Date() }).where(eq(decoys.id, row.id));
  await upsertFinding(db, {
    rule: 'decoy_touch',
    severity: 'critical',
    anchor: row.id,
    machineId,
    ownerEmail: row.plantedBy,
    title: `Decoy credential touched: ${row.path}`,
    evidence: { decoyId: row.id, plantedPath: row.path, observedPath, pattern: row.pattern },
  });
  return { touched: true, decoyId: row.id };
}
