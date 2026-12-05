/**
 * Minimal dashboard — server-rendered HTML over the existing JSON API.
 * Read-only views: overview, findings queue, agents, machines, policy
 * projection. The React dashboard (plan §8) replaces this in a later
 * slice; this keeps the single-pane-of-glass usable today with zero
 * build tooling.
 */
import { Hono } from 'hono';
import { html, raw } from 'hono/html';
import type { Db } from '../db/client.js';
import { desc, sql } from 'drizzle-orm';
import { sessions, actionEvents, machines } from '../db/schema.js';
import { findings, agents } from '../db/schema2.js';
import { projectionReport, DEFAULT_POLICY } from '../policy/engine.js';
import { classify } from '../api/collector.js';
import { machinePosture, credentialPosture } from '../analytics/posture.js';
import { holds, accessReviews } from '../db/schema5.js';
import type { Principal } from '../auth/auth.js';

function page(title: string, body: ReturnType<typeof html>): ReturnType<typeof html> {
  return html`<!doctype html>
<html>
<head>
<meta charset="utf-8"><title>${title} — Aperture</title>
<style>
  body { font-family: ui-monospace, monospace; margin: 2rem; background: #0d1117; color: #e6edf3; }
  a { color: #58a6ff; text-decoration: none; } nav a { margin-right: 1rem; }
  table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
  th, td { text-align: left; padding: .4rem .8rem; border-bottom: 1px solid #21262d; font-size: .85rem; }
  th { color: #8b949e; } .sev-critical { color: #f85149; font-weight: bold; }
  .sev-high { color: #ff7b72; } .sev-warn { color: #d29922; } .sev-info { color: #8b949e; }
  .ok { color: #3fb950; } .failing { color: #d29922; } .late { color: #ff7b72; } .silent { color: #f85149; }
  .kpi { display: inline-block; margin-right: 2rem; } .kpi b { font-size: 1.6rem; display: block; }
</style>
</head>
<body>
<nav><a href="/">overview</a><a href="/findings">findings</a><a href="/agents">agents</a><a href="/machines">machines</a><a href="/policy">policy</a><a href="/posture">posture</a><a href="/governance">governance</a></nav>
<h1>${title}</h1>
${body}
</body></html>`;
}

export function dashboardRoutes(db: Db, authenticate?: (bearer: string) => Promise<Principal | null>): Hono {
  const app = new Hono();

  // Dashboard auth gate: when an authenticator is provided (Postgres
  // mode), every page requires a valid token via cookie or query param
  // (the SPA links carry ?token=). Solo/memory mode stays open for
  // localhost development. Scoped to page paths so mounted API routes
  // are never intercepted.
  if (authenticate) {
    const auth = authenticate;
    const gate = async (c: { req: { header: (n: string) => string | undefined; query: (n: string) => string | undefined }; html: (h: string, s?: number) => Response; header: (n: string, v: string) => void }, next: () => Promise<void>): Promise<Response | void> => {
      const cookie = c.req.header('Cookie') ?? '';
      const m = /aperture_token=([^;]+)/.exec(cookie);
      const bearer = c.req.query('token') ?? (m?.[1] ? decodeURIComponent(m[1]) : '');
      const p = bearer ? await auth(bearer) : null;
      if (!p) {
        return c.html(
          '<!doctype html><meta charset="utf-8"><title>Aperture</title>' +
          '<body style="font-family:monospace;background:#0d1117;color:#e6edf3;display:grid;place-items:center;height:100vh">' +
          '<form method="get" style="background:#161b22;padding:2rem;border:1px solid #21262d">' +
          '<h1>Aperture</h1><p>Enter an API token to view the dashboard.</p>' +
          '<input name="token" type="password" style="width:100%;padding:.5rem;background:#0d1117;color:#e6edf3;border:1px solid #21262d">' +
          '<p><button type="submit">Sign in</button></p></form></body>',
          401,
        );
      }
      // Persist the token as a cookie so subsequent navigation works.
      if (c.req.query('token')) {
        c.header('Set-Cookie', `aperture_token=${encodeURIComponent(bearer)}; Path=/; HttpOnly; SameSite=Strict`);
      }
      return next();
    };
    // Page paths only — never intercept mounted /api or /auth routes.
    for (const p of ['/', '/findings', '/agents', '/agents/*', '/machines', '/policy', '/posture', '/governance']) {
      app.use(p, gate as never);
    }
  }

  app.get('/', async (c) => {
    const [s] = await db.select({ n: sql<number>`count(*)::int` }).from(sessions);
    const [a] = await db.select({ n: sql<number>`count(*)::int` }).from(actionEvents);
    const [ag] = await db.select({ n: sql<number>`count(*)::int` }).from(agents);
    const [f] = await db.select({ n: sql<number>`count(*)::int` }).from(findings);
    const open = await db.select().from(findings).where(sql`${findings.status} = 'open'`).orderBy(desc(findings.lastSeenAt)).limit(10);
    return c.html(page('Overview', html`
      <div>
        <span class="kpi"><b>${s?.n ?? 0}</b>sessions</span>
        <span class="kpi"><b>${a?.n ?? 0}</b>actions</span>
        <span class="kpi"><b>${ag?.n ?? 0}</b>agents</span>
        <span class="kpi"><b>${f?.n ?? 0}</b>findings</span>
      </div>
      <h2>Latest open findings</h2>
      <table><tr><th>severity</th><th>rule</th><th>title</th><th>seen</th></tr>
      ${open.map((r) => html`<tr><td class="sev-${r.severity}">${r.severity}</td><td>${r.rule}</td><td>${r.title}</td><td>×${r.occurrenceCount}</td></tr>`)}
      </table>`));
  });

  app.get('/findings', async (c) => {
    const rows = await db.select().from(findings).orderBy(desc(findings.lastSeenAt)).limit(200);
    return c.html(page('Findings', html`
      <p>Findings are leads for a human, not proof. Lifecycle actions via the API.</p>
      <table><tr><th>severity</th><th>rule</th><th>status</th><th>title</th><th>machine</th><th>×</th></tr>
      ${rows.map((r) => html`<tr><td class="sev-${r.severity}">${r.severity}</td><td>${r.rule}</td><td>${r.status}</td><td>${r.title}</td><td>${r.machineId ?? ''}</td><td>${r.occurrenceCount}</td></tr>`)}
      </table>`));
  });

  app.get('/agents', async (c) => {
    const rows = await db.select().from(agents).orderBy(desc(agents.actionCount)).limit(200);
    return c.html(page('Agents', html`
      <table><tr><th>agent</th><th>owner</th><th>machine</th><th>sessions</th><th>actions</th></tr>
      ${rows.map((r) => html`<tr><td><a href="/agents/${r.id}">${r.agentId}</a></td><td>${r.ownerEmail}</td><td>${r.hostname}</td><td>${r.sessionCount}</td><td>${r.actionCount}</td></tr>`)}
      </table>`));
  });

  app.get('/agents/:id', async (c) => {
    const { agent360 } = await import('../findings/identity.js');
    const view = await agent360(db, c.req.param('id'));
    if (!view) return c.text('not found', 404);
    return c.html(page(`Agent ${view.agent.agentId}`, html`
      <p>owner: ${view.agent.ownerEmail} · machine: ${view.agent.hostname}</p>
      <h2>Reach</h2>
      <p>hosts: ${view.reach.hosts.join(', ') || '—'}</p>
      <p>mcp servers: ${view.reach.mcpServers.length}</p>
      <h2>Recent actions</h2>
      <table><tr><th>ts</th><th>tool</th><th>class</th><th>input</th></tr>
      ${view.recentActions.map((a) => html`<tr><td>${a.ts.toISOString()}</td><td>${a.toolName}</td><td class="sev-${a.toolClass === 'dangerous' || a.toolClass === 'destructive' ? 'high' : 'info'}">${a.toolClass}</td><td>${(a.input ?? '').slice(0, 120)}</td></tr>`)}
      </table>`));
  });

  app.get('/machines', async (c) => {
    const rows = await db.select().from(machines);
    const nowMs = Date.now();
    return c.html(page('Machines', html`
      <table><tr><th>health</th><th>hostname</th><th>owner</th><th>interval</th><th>last checkin</th><th>sources</th></tr>
      ${rows.map((m) => {
        const health = m.lastCheckin
          ? classify(m.lastCheckin.getTime(), m.intervalMinutes, (m.sourceErrors ?? []).length > 0, nowMs, 72)
          : 'silent';
        return html`<tr><td class="${health}">${health}</td><td>${m.hostname}</td><td>${m.userEmail}</td><td>${m.intervalMinutes}m</td><td>${m.lastCheckin?.toISOString() ?? 'never'}</td><td>${(m.sourcesPresent ?? []).join(', ')}</td></tr>`;
      })}
      </table>`));
  });

  app.get('/policy', async (c) => {
    const report = await projectionReport(db, DEFAULT_POLICY);
    return c.html(page('Policy — observe mode', html`
      <p>Observe mode records what the policy <b>would</b> do; execution is unchanged. This projection is the evidence for the enforcement conversation.</p>
      <div>
        ${Object.entries(report.byDecision).map(([d, n]) => html`<span class="kpi"><b>${n}</b>${d}</span>`)}
      </div>
      <h2>By class</h2>
      <table><tr><th>class</th><th>decisions</th></tr>
      ${Object.entries(report.byClass).map(([cls, ds]) => html`<tr><td>${cls}</td><td>${Object.entries(ds).map(([d, n]) => `${d}: ${n}`).join(' · ')}</td></tr>`)}
      </table>
      <h2>Would act on (sample)</h2>
      <table><tr><th>decision</th><th>tool</th><th>class</th><th>agent</th></tr>
      ${report.wouldActOn.map((r) => html`<tr><td class="sev-high">${r.decision}</td><td>${r.toolName}</td><td>${r.toolClass}</td><td>${r.agentId}</td></tr>`)}
      </table>`));
  });

  app.get('/posture', async (c) => {
    const machines = await machinePosture(db);
    const creds = await credentialPosture(db);
    const high = creds.filter((r) => r.risk === 'high');
    return c.html(page('Credential posture', html`
      <p>Aperture observes credential posture — age, exposure, recurrence. It is not a vault; vaulting is a deliberate external action.</p>
      <h2>Machines (worst first)</h2>
      <table><tr><th>grade</th><th>score</th><th>machine</th><th>creds</th><th>world-readable</th><th>&gt;30d</th><th>inline MCP</th><th>remote hooks</th></tr>
      ${machines.map((m) => html`<tr><td class="sev-${m.grade === 'A' || m.grade === 'B' ? 'info' : m.grade === 'C' ? 'warn' : 'high'}">${m.grade}</td><td>${m.score}</td><td>${m.machineId}</td><td>${m.credentials}</td><td>${m.worldReadable}</td><td>${m.agedOver30d}</td><td>${m.inlineMcpSecrets}</td><td>${m.remoteScriptHooks}</td></tr>`)}
      </table>
      <h2>High-risk credentials (${high.length})</h2>
      <table><tr><th>pattern</th><th>source</th><th>age (days)</th><th>world-readable</th><th>seen</th></tr>
      ${high.slice(0, 50).map((r) => html`<tr><td>${r.pattern}</td><td>${r.source}</td><td>${r.ageDays}</td><td>${r.worldReadable ? 'yes' : 'no'}</td><td>×${r.occurrenceCount}</td></tr>`)}
      </table>`));
  });

  app.get('/governance', async (c) => {
    const pendingHolds = await db.select().from(holds).where(sql`${holds.status} = 'pending'`).limit(50);
    const pendingReviews = await db.select().from(accessReviews).where(sql`${accessReviews.status} = 'pending'`).limit(50);
    return c.html(page('Governance', html`
      <h2>Pending approval holds (${pendingHolds.length})</h2>
      <p>Decisions via POST /api/v1/holds/:id/decide — recorded in the system of record.</p>
      <table><tr><th>source</th><th>title</th><th>owner</th><th>expires</th></tr>
      ${pendingHolds.map((h) => html`<tr><td>${h.sourceKind}</td><td>${h.title}</td><td>${h.ownerEmail ?? 'unassigned'}</td><td>${h.expiresAt?.toISOString() ?? '—'}</td></tr>`)}
      </table>
      <h2>Pending access reviews (${pendingReviews.length})</h2>
      <table><tr><th>agent</th><th>owner</th><th>period</th><th>scope</th></tr>
      ${pendingReviews.map((r) => {
        const snap = r.scopeSnapshot as { hosts?: string[]; mcpServers?: string[] };
        return html`<tr><td>${r.agentId}</td><td>${r.ownerEmail}</td><td>${r.periodStart.toISOString().slice(0, 10)} → ${r.periodEnd.toISOString().slice(0, 10)}</td><td>${(snap.hosts ?? []).length} hosts · ${(snap.mcpServers ?? []).length} mcp</td></tr>`;
      })}
      </table>`));
  });

  void raw;
  return app;
}
