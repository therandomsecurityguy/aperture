import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { IngestBatchSchema } from '../src/schema/events.js';

const fixtureDir = join(import.meta.dirname, '../../contract/events');

function load(name: string): unknown {
  return JSON.parse(readFileSync(join(fixtureDir, name), 'utf8'));
}

describe('shared contract fixtures (Go sensor validates the same files)', () => {
  it('accepts the valid batch', () => {
    const result = IngestBatchSchema.safeParse(load('batch-valid-001.json'));
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data.sessions).toHaveLength(1);
      expect(result.data.sessions[0]?.actions).toHaveLength(4);
    }
  });

  it('rejects an out-of-taxonomy action kind', () => {
    expect(IngestBatchSchema.safeParse(load('batch-invalid-kind.json')).success).toBe(false);
  });

  it('rejects unmasked credential evidence (privacy canary)', () => {
    expect(IngestBatchSchema.safeParse(load('batch-invalid-raw-secret.json')).success).toBe(false);
  });

  it('enforces the on-device redaction bound (input ≤500)', () => {
    const batch = load('batch-valid-001.json') as {
      sessions: { actions: { input?: string }[] }[];
    };
    const action = batch.sessions[0]?.actions[1];
    if (!action) throw new Error('fixture shape changed');
    action.input = 'x'.repeat(501);
    expect(IngestBatchSchema.safeParse(batch).success).toBe(false);
  });
});
