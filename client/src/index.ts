/**
 * @aperture/client — zero-dependency TypeScript SDK for the Aperture
 * API. Resolves server/token from arguments, env (APERTURE_SERVER_URL /
 * APERTURE_TOKEN), or ~/.aperture/config.json — same contract as the
 * sensor CLI.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export interface ApertureClientOptions {
  serverUrl?: string;
  token?: string;
}

interface FileConfig {
  remote?: { url?: string; token?: string };
}

function fileConfig(): FileConfig {
  try {
    const home = process.env['HOME'] ?? process.env['USERPROFILE'] ?? '.';
    return JSON.parse(readFileSync(join(home, '.aperture', 'config.json'), 'utf8')) as FileConfig;
  } catch {
    return {};
  }
}

export class ApertureClient {
  private readonly base: string;
  private readonly token: string;

  constructor(opts: ApertureClientOptions = {}) {
    const fc = fileConfig();
    this.base = (opts.serverUrl ?? process.env['APERTURE_SERVER_URL'] ?? fc.remote?.url ?? '').replace(/\/$/, '');
    this.token = opts.token ?? process.env['APERTURE_TOKEN'] ?? fc.remote?.token ?? '';
    if (!this.base) throw new Error('ApertureClient: serverUrl required (arg, env, or ~/.aperture/config.json)');
  }

  private async get<T>(path: string): Promise<T> {
    const res = await fetch(this.base + path, { headers: { Authorization: `Bearer ${this.token}` } });
    if (!res.ok) throw new Error(`${path}: ${res.status} ${(await res.text()).slice(0, 200)}`);
    return (await res.json()) as T;
  }

  private async post<T>(path: string, body: unknown): Promise<T> {
    const res = await fetch(this.base + path, {
      method: 'POST',
      headers: { Authorization: `Bearer ${this.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`${path}: ${res.status} ${(await res.text()).slice(0, 200)}`);
    return (await res.json()) as T;
  }

  health(): Promise<{ ok: boolean; persistence: string }> { return this.get('/healthz'); }
  stats(): Promise<{ sessions: number; actions: number; machines: number }> { return this.get('/api/v1/stats'); }
  findings(opts: { status?: string; severity?: string } = {}): Promise<{ findings: unknown[] }> {
    const qs = new URLSearchParams(Object.entries(opts).filter(([, v]) => v) as [string, string][]);
    return this.get(`/api/v1/findings${qs.size ? `?${qs}` : ''}`);
  }
  agents(): Promise<{ agents: unknown[] }> { return this.get('/api/v1/agents'); }
  agent360(id: string): Promise<unknown> { return this.get(`/api/v1/agents/${encodeURIComponent(id)}`); }
  actions(opts: { class?: string; limit?: number } = {}): Promise<{ actions: unknown[] }> {
    const qs = new URLSearchParams();
    if (opts.class) qs.set('class', opts.class);
    if (opts.limit) qs.set('limit', String(opts.limit));
    return this.get(`/api/v1/actions${qs.size ? `?${qs}` : ''}`);
  }
  machines(): Promise<{ machines: unknown[] }> { return this.get('/api/v1/machines/db'); }
  posture(): Promise<unknown> { return this.get('/api/v1/posture'); }
  projection(): Promise<unknown> { return this.get('/api/v1/policy/projection'); }
  holds(status = 'pending'): Promise<{ holds: unknown[] }> { return this.get(`/api/v1/holds?status=${status}`); }
  decideHold(id: string, decision: 'approve' | 'deny'): Promise<unknown> { return this.post(`/api/v1/holds/${id}/decide`, { decision }); }
  exportDataset(dataset: string, format: 'json' | 'csv' = 'json'): Promise<unknown> { return this.get(`/api/v1/export/${dataset}?format=${format}`); }
  spend(days = 30): Promise<unknown> { return this.get(`/api/v1/providers/spend?days=${days}`); }
  reconciliation(days = 7): Promise<unknown> { return this.get(`/api/v1/providers/reconciliation?days=${days}`); }
  openapi(): Promise<unknown> { return this.get('/api/openapi.json'); }
}
