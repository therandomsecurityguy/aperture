/**
 * Weekly digest (plan §8): a scheduled Slack summary of fleet posture —
 * sessions/actions in the window, new findings by severity, machine
 * health, pending holds/reviews, and the policy projection. Deduped
 * through the audit log (one per ISO week) so replicas never double-post.
 */
import { sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { sessions, actionEvents, machines } from '../db/schema.js';
import { findings } from '../db/schema2.js';
import { holds, accessReviews } from '../db/schema5.js';
import { deliverAlert } from '../alerts/alerts.js';
import type { AlertSink } from '../alerts/alerts.js';
import { classify } from '../api/collector.js';

function isoWeekKey(now: Date): string {
  // ISO week: year + week number. Simple deterministic approximation:
  // Thursday-based week count from epoch (stable across replicas).
  const thursday = new Date(now);
  thursday.setUTCDate(thursday.getUTCDate() - ((thursday.getUTCDay() + 6) % 7) + 3);
  const yearStart = new Date(Date.UTC(thursday.getUTCFullYear(), 0, 4));
  const week = 1 + Math.round(((thursday.getTime() - yearStart.getTime()) / 86_400_000 - 3 + ((yearStart.getUTCDay() + 6) % 7)) / 7);
  return `${thursday.getUTCFullYear()}-W${String(week).padStart(2, '0')}`;
}

export async function buildDigest(db: Db, now = new Date()): Promise<string> {
  const weekAgo = new Date(now.getTime() - 7 * 86_400_000);
  const [s] = await db.select({ n: sql<number>`count(*)::int` }).from(sessions).where(sql`${sessions.startedAt} >= ${weekAgo.toISOString()}`);
  const [a] = await db.select({ n: sql<number>`count(*)::int` }).from(actionEvents).where(sql`${actionEvents.ts} >= ${weekAgo.toISOString()}`);
  const newFindings = await db.select().from(findings).where(sql`${findings.firstSeenAt} >= ${weekAgo.toISOString()}`).limit(1000);
  const bySev: Record<string, number> = {};
  for (const f of newFindings) bySev[f.severity] = (bySev[f.severity] ?? 0) + 1;
  const machineRows = await db.select().from(machines).limit(1000);
  const health: Record<string, number> = { ok: 0, failing: 0, late: 0, silent: 0 };
  for (const m of machineRows) {
    const h = m.lastCheckin
      ? classify(m.lastCheckin.getTime(), m.intervalMinutes, (m.sourceErrors ?? []).length > 0, now.getTime(), 72)
      : 'silent';
    health[h] = (health[h] ?? 0) + 1;
  }
  const [pendHolds] = await db.select({ n: sql<number>`count(*)::int` }).from(holds).where(sql`${holds.status} = 'pending'`);
  const [pendReviews] = await db.select({ n: sql<number>`count(*)::int` }).from(accessReviews).where(sql`${accessReviews.status} = 'pending'`);

  const sevLine = Object.entries(bySev).map(([k, v]) => `${k}: ${v}`).join(' · ') || 'none';
  return [
    `:bar_chart: *Aperture weekly digest* (${isoWeekKey(now)})`,
    `• ${s?.n ?? 0} sessions, ${a?.n ?? 0} actions in the last 7 days`,
    `• new findings — ${sevLine}`,
    `• fleet: ${health['ok']} ok · ${health['failing']} failing · ${health['late']} late · ${health['silent']} silent`,
    `• awaiting humans: ${pendHolds?.n ?? 0} holds, ${pendReviews?.n ?? 0} access reviews`,
  ].join('\n');
}

/** Post the digest once per ISO week (audit-log dedup). */
export async function sendWeeklyDigest(db: Db, sink: AlertSink, now = new Date()): Promise<'sent' | 'deduped' | 'failed'> {
  return deliverAlert(db, sink, {
    key: `digest:${isoWeekKey(now)}`,
    text: await buildDigest(db, now),
  });
}
