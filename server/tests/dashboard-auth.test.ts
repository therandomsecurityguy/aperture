/**
 * Live-assessment regression tests: the two auth gaps found by the
 * localhost security probe (unauthenticated read APIs + open dashboard).
 */
import { describe, expect, it } from 'vitest';
import { dashboardRoutes } from '../src/dashboard/dashboard.js';
import type { Db } from '../src/db/client.js';

// The dashboard gate is testable without a DB: unauthenticated requests
// must be rejected before any query runs.
describe('dashboard auth gate', () => {
  const fakeDb = {} as Db;
  const app = dashboardRoutes(fakeDb, async (bearer) =>
    bearer === 'good' ? { userId: 'u', email: 'u@example.com', role: 'admin' } : null,
  );

  it('rejects unauthenticated page requests with a sign-in form', async () => {
    for (const path of ['/', '/findings', '/agents', '/machines', '/posture', '/policy', '/governance']) {
      const res = await app.request(path);
      expect(res.status).toBe(401);
      expect(await res.text()).toContain('Enter an API token');
    }
  });

  it('rejects a bad token', async () => {
    const res = await app.request('/?token=bad');
    expect(res.status).toBe(401);
  });

  it('does not intercept mounted API paths (gate is page-scoped)', async () => {
    // /api/* is not a dashboard page; the gate must not 401 it with HTML.
    const res = await app.request('/api/v1/stats');
    expect(res.status).toBe(404); // no such dashboard route — not a 401 HTML page
  });
});
