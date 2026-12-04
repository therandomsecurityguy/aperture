/**
 * Alert delivery — Slack webhook with audit-log dedup.
 *
 * Contract (plan §8): a critical finding alerts immediately, ONCE per
 * episode; recurrence never re-alerts. Silent sensors alert once per
 * silence episode. Dedup keys live in the audit log so replicas never
 * double-post. Delivery failure is a warning, never a failed ingest.
 */
import { createHash } from 'node:crypto';
import { randomUUID } from 'node:crypto';
import { eq, and } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { auditLog } from '../db/schema2.js';

export interface Alert {
  /** Dedup key — stable per episode (finding id, machine silence, …). */
  key: string;
  text: string;
}

export interface AlertSink {
  send(text: string): Promise<void>;
}

/** Slack incoming-webhook sink. */
export function slackSink(webhookUrl: string): AlertSink {
  return {
    async send(text: string): Promise<void> {
      const res = await fetch(webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text }),
      });
      if (!res.ok) throw new Error(`slack webhook ${res.status}`);
    },
  };
}

/** In-memory sink for tests/dev. */
export function memorySink(): AlertSink & { sent: string[] } {
  const sent: string[] = [];
  return { sent, send: async (t) => { sent.push(t); } };
}

function dedupId(key: string): string {
  return 'alert_' + createHash('sha256').update(key).digest('hex').slice(0, 32);
}

/**
 * Deliver an alert unless its dedup key was already delivered.
 * Returns 'sent' | 'deduped' | 'failed'. The audit row is written BEFORE
 * delivery so a crash mid-send can't double-post on retry (at-most-once,
 * the right trade for notifications).
 */
export async function deliverAlert(db: Db, sink: AlertSink, alert: Alert): Promise<'sent' | 'deduped' | 'failed'> {
  const id = dedupId(alert.key);
  const [prior] = await db.select().from(auditLog).where(eq(auditLog.id, id)).limit(1);
  if (prior) return 'deduped';
  await db.insert(auditLog).values({
    id,
    actor: 'system',
    action: 'alert.deliver',
    target: alert.key,
    detail: { text: alert.text.slice(0, 500) },
  }).onConflictDoNothing();
  try {
    await sink.send(alert.text);
    return 'sent';
  } catch {
    return 'failed';
  }
}

/** Reset a dedup episode (e.g. a sensor came back; next silence re-alerts). */
export async function resetAlertEpisode(db: Db, key: string): Promise<void> {
  await db.delete(auditLog).where(and(eq(auditLog.id, dedupId(key)), eq(auditLog.action, 'alert.deliver')));
}

export interface CriticalFinding {
  id: string;
  rule: string;
  severity: string;
  title: string;
  machineId: string | null;
  ownerEmail: string | null;
}

/** Alert on newly-created high/critical findings (one per finding id). */
export async function alertNewFindings(
  db: Db,
  sink: AlertSink,
  created: CriticalFinding[],
): Promise<{ sent: number; deduped: number }> {
  let sent = 0, deduped = 0;
  for (const f of created) {
    if (f.severity !== 'high' && f.severity !== 'critical') continue;
    const result = await deliverAlert(db, sink, {
      key: `finding:${f.id}`,
      text: `:rotating_light: *Aperture ${f.severity}* — ${f.title}\nrule: \`${f.rule}\` · machine: ${f.machineId ?? '?'} · owner: ${f.ownerEmail ?? 'unassigned'}`,
    });
    if (result === 'sent') sent++;
    else if (result === 'deduped') deduped++;
  }
  return { sent, deduped };
}

void randomUUID;
