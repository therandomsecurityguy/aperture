import { describe, expect, it } from 'vitest';
import { intParam } from '../src/api/params.js';
import { providersRoutes } from '../src/providers/api.js';
import type { Db } from '../src/db/client.js';

describe('intParam (fail-safe numeric query parsing)', () => {
  it('non-finite input falls back to default, never NaN', () => {
    expect(intParam("7' OR '1'='1", 30, 1, 365)).toBe(30);
    expect(intParam('abc', 7, 1, 90)).toBe(7);
    expect(intParam(undefined, 50, 1, 200)).toBe(50);
    expect(intParam('Infinity', 30, 1, 365)).toBe(30);
    expect(intParam('NaN', 30, 1, 365)).toBe(30);
    expect(intParam('', 30, 1, 365)).toBe(30);
  });

  it('clamps and truncates valid numbers', () => {
    expect(intParam('999999', 30, 1, 365)).toBe(365);
    expect(intParam('-5', 30, 1, 365)).toBe(1);
    expect(intParam('7.9', 30, 1, 365)).toBe(7);
    expect(intParam('0', 30, 1, 365)).toBe(1);
  });
});

// Regression for the live-assessment finding: ?days=<non-numeric> used
// to produce NaN → Invalid time value → 500. The route must answer 200
// with the default window even with a garbage param. DB-less: the fake
// db's select chain resolves to empty arrays.
describe('providers spend route survives garbage days param', () => {
  it('returns 200 with default days for injection-shaped input', async () => {
    const chain = {
      from: () => chain,
      where: () => chain,
      orderBy: () => chain,
      limit: () => Promise.resolve([]),
      groupBy: () => Promise.resolve([]),
      innerJoin: () => chain,
    };
    const fakeDb = { select: () => chain } as unknown as Db;
    const app = providersRoutes({
      db: fakeDb,
      authenticate: async () => ({ userId: 'u', email: 'u@x.com', role: 'admin' }),
    });
    const res = await app.request("/api/v1/providers/spend?days=7'%20OR%20'1'='1");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { days: number };
    expect(body.days).toBe(30);
  });
});
