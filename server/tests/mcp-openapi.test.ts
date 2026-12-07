import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { openapiSpec } from '../src/api/openapi.js';
import { mcpRoutes } from '../src/mcp/server.js';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';

describe('OpenAPI spec', () => {
  it('is a valid 3.1 document covering the core surface', () => {
    const spec = openapiSpec() as { openapi: string; paths: Record<string, unknown> };
    expect(spec.openapi).toBe('3.1.0');
    for (const path of ['/api/v1/ingest/batch', '/api/v1/findings', '/api/v1/enforce/policy', '/api/v1/export/{dataset}', '/api/v1/providers/reconciliation']) {
      expect(spec.paths[path]).toBeDefined();
    }
  });
});

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('MCP server (read-only tools)', () => {
  let db: Db;
  let close: () => Promise<void>;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
  }, 30_000);

  afterAll(async () => { await close?.(); });

  function app() {
    return mcpRoutes({
      db,
      authenticate: async (h) => (h === 'Bearer tok' ? { userId: 'u', email: 'u@x.com', role: 'analyst' } : null),
    });
  }

  async function rpc(method: string, params?: Record<string, unknown>, token = 'tok') {
    const res = await app().request('/mcp', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  }

  it('rejects unauthenticated calls', async () => {
    const { status } = await rpc('tools/list', undefined, 'bad');
    expect(status).toBe(401);
  });

  it('initialize + tools/list expose only read-only tools', async () => {
    const init = await rpc('initialize');
    expect((init.body['result'] as Record<string, unknown>)['serverInfo']).toBeDefined();
    const list = await rpc('tools/list');
    const tools = (list.body['result'] as { tools: { name: string }[] }).tools;
    const names = tools.map((t) => t.name);
    expect(names).toContain('aperture_findings');
    expect(names).toContain('aperture_agent_reach');
    expect(names).toContain('aperture_posture');
    // No mutation tools — agents ask, humans decide.
    expect(names.some((n) => /resolve|revoke|decide|approve|delete/.test(n))).toBe(false);
  });

  it('tools/call runs a read tool and rejects unknown tools', async () => {
    const ok = await rpc('tools/call', { name: 'aperture_posture', arguments: {} });
    const result = ok.body['result'] as { content: { text: string }[]; isError: boolean };
    expect(result.isError).toBe(false);
    expect(JSON.parse(result.content[0]!.text)).toHaveProperty('machines');
    const bad = await rpc('tools/call', { name: 'aperture_revoke_everything', arguments: {} });
    expect(bad.body['error']).toBeDefined();
  });
});
