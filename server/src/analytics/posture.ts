/**
 * Credential posture analytics (plan U12 observation side).
 *
 * Aperture observes credential posture — it is not a vault. Derived
 * from the persisted discovery surfaces:
 *   - exposure counts by pattern/machine, world-readable share
 *   - credential AGE (first_seen → now): long-lived plaintext is risk
 *   - recurrence trends (occurrence_count): persistent vs transient
 *   - inline MCP secrets and remote-script hooks as posture signals
 *   - per-machine posture score (deterministic, explainable)
 */
import { sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { credentialFindings, mcpServers, agentHooks } from '../db/schema.js';

export interface CredentialPostureRow {
  id: string;
  machineId: string;
  source: string;
  pattern: string;
  worldReadable: boolean;
  ageDays: number;
  occurrenceCount: number;
  risk: 'low' | 'medium' | 'high';
}

export interface MachinePosture {
  machineId: string;
  credentials: number;
  worldReadable: number;
  agedOver30d: number;
  inlineMcpSecrets: number;
  remoteScriptHooks: number;
  score: number; // 0 (clean) … 100 (worst); deterministic weights below
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
}

/** Deterministic per-credential risk: world-readable or aged ⇒ high. */
export function credentialRisk(worldReadable: boolean, ageDays: number): 'low' | 'medium' | 'high' {
  if (worldReadable || ageDays > 90) return 'high';
  if (ageDays > 30) return 'medium';
  return 'low';
}

/**
 * Machine score: weighted, capped, explainable.
 *   plaintext credential      +5 each (cap 40)
 *   world-readable            +10 each (cap 30)
 *   aged > 30d                +3 each (cap 15)
 *   inline MCP secret         +8 each (cap 24)
 *   remote-script hook        +15 each (cap 30)
 * Total capped at 100. Grade: A<10 B<25 C<45 D<70 F≥70.
 */
export function machineScore(p: Omit<MachinePosture, 'score' | 'grade'>): { score: number; grade: MachinePosture['grade'] } {
  const score = Math.min(100,
    Math.min(p.credentials * 5, 40) +
    Math.min(p.worldReadable * 10, 30) +
    Math.min(p.agedOver30d * 3, 15) +
    Math.min(p.inlineMcpSecrets * 8, 24) +
    Math.min(p.remoteScriptHooks * 15, 30));
  const grade = score < 10 ? 'A' : score < 25 ? 'B' : score < 45 ? 'C' : score < 70 ? 'D' : 'F';
  return { score, grade };
}

export async function credentialPosture(db: Db, nowMs = Date.now()): Promise<CredentialPostureRow[]> {
  const rows = await db.select().from(credentialFindings).limit(2000);
  return rows.map((r) => {
    const ageDays = Math.floor((nowMs - r.firstSeenAt.getTime()) / 86_400_000);
    return {
      id: r.id, machineId: r.machineId, source: r.source, pattern: r.pattern,
      worldReadable: r.worldReadable, ageDays, occurrenceCount: r.occurrenceCount,
      risk: credentialRisk(r.worldReadable, ageDays),
    };
  });
}

export async function machinePosture(db: Db, nowMs = Date.now()): Promise<MachinePosture[]> {
  const creds = await credentialPosture(db, nowMs);
  const mcps = await db.select().from(mcpServers).limit(2000);
  const hooks = await db.select().from(agentHooks).limit(2000);
  const machines = new Set<string>([
    ...creds.map((c) => c.machineId),
    ...mcps.map((m) => m.machineId),
    ...hooks.map((h) => h.machineId),
  ]);
  const out: MachinePosture[] = [];
  for (const machineId of machines) {
    const mc = creds.filter((c) => c.machineId === machineId);
    const base = {
      machineId,
      credentials: mc.length,
      worldReadable: mc.filter((c) => c.worldReadable).length,
      agedOver30d: mc.filter((c) => c.ageDays > 30).length,
      inlineMcpSecrets: mcps.filter((m) => m.machineId === machineId && m.hasInlineSecret).length,
      remoteScriptHooks: hooks.filter((h) => h.machineId === machineId && h.remoteScript).length,
    };
    out.push({ ...base, ...machineScore(base) });
  }
  return out.sort((a, b) => b.score - a.score);
}

void sql;
