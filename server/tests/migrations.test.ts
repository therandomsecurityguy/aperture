import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Append-only migration guard: every shipped migration number must be
 * listed in MANIFEST.txt, and every manifest entry must exist on disk.
 * A deleted migration takes no test with it — this one notices.
 */
const dir = join(import.meta.dirname, '../src/db/migrations');

describe('migrations are append-only', () => {
  const manifest = readFileSync(join(dir, 'MANIFEST.txt'), 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l !== '' && !l.startsWith('#'));
  const onDisk = readdirSync(dir)
    .filter((f) => /^\d{4}_.*\.sql$/.test(f))
    .map((f) => f.replace(/\.sql$/, ''))
    .sort();

  it('manifest matches the migration files exactly', () => {
    expect([...manifest].sort()).toEqual(onDisk);
  });

  it('numbering is contiguous from 0000', () => {
    onDisk.forEach((name, i) => {
      expect(name.slice(0, 4)).toBe(String(i).padStart(4, '0'));
    });
  });
});
