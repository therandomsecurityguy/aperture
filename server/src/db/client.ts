/**
 * DB client + append-only migration runner.
 *
 * APERTURE_DB_URL enables Postgres persistence; without it the server
 * runs in-memory (solo/dev mode). Migrations are applied on boot and are
 * append-only — a shipped migration is never edited (house rule).
 */
import { drizzle } from 'drizzle-orm/postgres-js';
import { migrate } from 'drizzle-orm/postgres-js/migrator';
import postgres from 'postgres';
import { join } from 'node:path';
import * as schema from './schema.js';
import * as schema2 from './schema2.js';
import * as schema3 from './schema3.js';
import * as schema4 from './schema4.js';
import * as schema5 from './schema5.js';
import * as schema6 from './schema6.js';

const allSchema = { ...schema, ...schema2, ...schema3, ...schema4, ...schema5, ...schema6 };

export type Db = ReturnType<typeof drizzle<typeof allSchema>>;

export async function openDb(url: string): Promise<{ db: Db; close: () => Promise<void> }> {
  const sql = postgres(url, { max: 5 });
  const db = drizzle(sql, { schema: allSchema });
  await migrate(db, { migrationsFolder: join(import.meta.dirname, 'migrations') });
  return { db, close: () => sql.end() };
}
