/**
 * Aperture MCP server — read-only security questions for agents
 * (plan §8). Streamable HTTP at /mcp; bearer-gated with the same
 * principal model as the REST API. Tools are READ-ONLY by design:
 * an agent can ask about findings/reach/posture, never decide them.
 */
import { Hono } from 'hono';
import { desc, eq, sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { findings, agents } from '../db/schema2.js';
import { actionEvents } from '../db/schema.js';
import { agent360 } from '../findings/identity.js';
import { machinePosture } from '../analytics/posture.js';
import { projectionReport, DEFAULT_POLICY } from '../policy/engine.js';
import type { Principal } from '../auth/auth.js';

interface McpTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  run: (args: Record<string, unknown>) => Promise<unknown>;
}

function tools(db: Db): McpTool[] {
  return [
    {
      name: 'aperture_findings',
      description: 'List security findings (leads for humans, not proof). Filter by status/severity.',
      inputSchema: { type: 'object', properties: { status: { type: 'string' }, severity: { type: 'string' }, limit: { type: 'number' } } },
      run: async (args) => {
        let q = db.select().from(findings).$dynamic();
        if (typeof args['status'] === 'string') q = q.where(eq(findings.status, args['status']));
        if (typeof args['severity'] === 'string') q = q.where(eq(findings.severity, args['severity']));
        const rows = await q.orderBy(desc(findings.lastSeenAt)).limit(Math.min(Number(args['limit'] ?? 20), 100));
        return { findings: rows.map((f) => ({ id: f.id, rule: f.rule, severity: f.severity, status: f.status, title: f.title, machineId: f.machineId, occurrenceCount: f.occurrenceCount })) };
      },
    },
    {
      name: 'aperture_agents',
      description: 'List agent identities with owners and activity counts.',
      inputSchema: { type: 'object', properties: { limit: { type: 'number' } } },
      run: async (args) => {
        const rows = await db.select().from(agents).orderBy(desc(agents.actionCount)).limit(Math.min(Number(args['limit'] ?? 20), 100));
        return { agents: rows };
      },
    },
    {
      name: 'aperture_agent_reach',
      description: 'Agent 360: what an agent can reach (MCP servers, egress hosts) and recent actions.',
      inputSchema: { type: 'object', properties: { agentRowId: { type: 'string' } }, required: ['agentRowId'] },
      run: async (args) => {
        const view = await agent360(db, String(args['agentRowId'] ?? ''));
        if (!view) return { error: 'agent not found' };
        return { agent: view.agent, reach: view.reach, recentActions: view.recentActions.slice(0, 20) };
      },
    },
    {
      name: 'aperture_action_search',
      description: 'Search the action audit trail by tool class (read|write|destructive|sensitive|dangerous).',
      inputSchema: { type: 'object', properties: { toolClass: { type: 'string' }, limit: { type: 'number' } } },
      run: async (args) => {
        const limit = Math.min(Number(args['limit'] ?? 20), 100);
        const cls = args['toolClass'];
        const rows = typeof cls === 'string'
          ? await db.select().from(actionEvents).where(eq(actionEvents.toolClass, cls)).orderBy(desc(actionEvents.ts)).limit(limit)
          : await db.select().from(actionEvents).orderBy(desc(actionEvents.ts)).limit(limit);
        return { actions: rows.map((a) => ({ id: a.id, ts: a.ts, toolName: a.toolName, toolClass: a.toolClass, input: a.input, agentId: a.agentId, riskSignals: a.riskSignals })) };
      },
    },
    {
      name: 'aperture_posture',
      description: 'Machine credential-posture grades (deterministic, worst first).',
      inputSchema: { type: 'object', properties: {} },
      run: async () => ({ machines: (await machinePosture(db)).slice(0, 20) }),
    },
    {
      name: 'aperture_policy_projection',
      description: 'Observe-mode policy projection: what enforcement WOULD do.',
      inputSchema: { type: 'object', properties: {} },
      run: async () => projectionReport(db, DEFAULT_POLICY),
    },
  ];
}

export interface McpOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
}

export function mcpRoutes(opts: McpOptions): Hono {
  const app = new Hono();
  const toolset = tools(opts.db);

  app.post('/mcp', async (c) => {
    const p = await opts.authenticate(c.req.header('Authorization') ?? '');
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const req = (await c.req.json().catch(() => ({}))) as { jsonrpc?: string; id?: unknown; method?: string; params?: Record<string, unknown> };
    const id = req.id ?? null;
    const reply = (result: unknown): Response => c.json({ jsonrpc: '2.0', id, result });
    const err = (code: number, message: string): Response => c.json({ jsonrpc: '2.0', id, error: { code, message } });

    switch (req.method) {
      case 'initialize':
        return reply({ protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'aperture', version: '0.6.0' } });
      case 'tools/list':
        return reply({ tools: toolset.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })) });
      case 'tools/call': {
        const name = String(req.params?.['name'] ?? '');
        const tool = toolset.find((t) => t.name === name);
        if (!tool) return err(-32602, `unknown tool: ${name}`);
        try {
          const result = await tool.run((req.params?.['arguments'] as Record<string, unknown>) ?? {});
          return reply({ content: [{ type: 'text', text: JSON.stringify(result) }], isError: false });
        } catch (e) {
          return reply({ content: [{ type: 'text', text: String(e) }], isError: true });
        }
      }
      case 'ping':
        return reply({});
      default:
        return err(-32601, `method not found: ${req.method}`);
    }
  });

  void sql;
  return app;
}
