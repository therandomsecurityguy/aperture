import { describe, expect, it } from 'vitest';
import { classify, collectorRoutes } from '../src/api/collector.js';
import type { Checkin } from '../src/api/collector.js';

const NOW = Date.parse('2026-12-03T12:00:00Z');

function checkin(overrides: Partial<Checkin> = {}): Checkin {
  return {
    machineId: 'm_1',
    hostname: 'host-1',
    userEmail: 'jane@example.com',
    intervalMinutes: 30,
    pushedAt: new Date(NOW).toISOString(),
    batchesAcked: 1,
    sessionsShipped: 5,
    durationMs: 1200,
    sourcesPresent: ['opencode'],
    ...overrides,
  };
}

describe('health classification (vs the machine OWN interval)', () => {
  it('ok / failing / late / silent', () => {
    expect(classify(NOW, 30, false, NOW, 72)).toBe('ok');
    expect(classify(NOW, 30, true, NOW, 72)).toBe('failing');
    expect(classify(NOW - 91 * 60_000, 30, false, NOW, 72)).toBe('late');
    expect(classify(NOW - 73 * 3_600_000, 30, false, NOW, 72)).toBe('silent');
    // A slow-interval machine is NOT late at 91 minutes.
    expect(classify(NOW - 91 * 60_000, 240, false, NOW, 72)).toBe('ok');
  });
});

describe('checkin endpoint', () => {
  function app(now = () => NOW) {
    return collectorRoutes({ tokens: new Set(['tok']), now });
  }

  it('records checkins and lists machines', async () => {
    const { routes } = app();
    const res = await routes.request('/api/v1/collector/checkin', {
      method: 'POST',
      headers: { Authorization: 'Bearer tok', 'Content-Type': 'application/json' },
      body: JSON.stringify(checkin()),
    });
    expect(res.status).toBe(200);
    const list = await routes.request('/api/v1/machines');
    const body = (await list.json()) as { machines: { machineId: string; health: string }[] };
    expect(body.machines).toHaveLength(1);
    expect(body.machines[0]?.health).toBe('ok');
  });

  it('rejects bad tokens and invalid payloads', async () => {
    const { routes } = app();
    const bad = await routes.request('/api/v1/collector/checkin', {
      method: 'POST',
      headers: { Authorization: 'Bearer wrong', 'Content-Type': 'application/json' },
      body: JSON.stringify(checkin()),
    });
    expect(bad.status).toBe(401);
    const invalid = await routes.request('/api/v1/collector/checkin', {
      method: 'POST',
      headers: { Authorization: 'Bearer tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({ machineId: 'm_1' }),
    });
    expect(invalid.status).toBe(422);
  });

  it('transitions to silent at read time without a new checkin', async () => {
    let clock = NOW;
    const { routes } = app(() => clock);
    await routes.request('/api/v1/collector/checkin', {
      method: 'POST',
      headers: { Authorization: 'Bearer tok', 'Content-Type': 'application/json' },
      body: JSON.stringify(checkin()),
    });
    clock = NOW + 73 * 3_600_000;
    const list = await routes.request('/api/v1/machines');
    const body = (await list.json()) as { machines: { health: string }[] };
    expect(body.machines[0]?.health).toBe('silent');
  });
});
