/** Explicit, transactional SQL migrations tracked in `schema_migrations`. */
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { getRow, type Db } from './connection.js';

export const MIGRATIONS_DIR = fileURLToPath(new URL('../../migrations/', import.meta.url));

export interface Migration {
  version: number;
  name: string;
  sql: string;
}

export function loadMigrations(dir = MIGRATIONS_DIR): Migration[] {
  return readdirSync(dir)
    .filter((f) => /^\d{3}_[a-z0-9_]+\.sql$/.test(f))
    .sort()
    .map((f) => ({ version: Number(f.slice(0, 3)), name: f, sql: readFileSync(`${dir}${f}`, 'utf8') }));
}

/** PRAGMAs are connection settings and cannot run inside the migration transaction. */
export function stripPragmas(sql: string): string {
  return sql
    .split('\n')
    .filter((l) => !/^\s*PRAGMA\s/i.test(l))
    .join('\n');
}

export function currentSchemaVersion(db: Db): number {
  const t = getRow<{ name: string }>(db, "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'");
  if (!t) return 0;
  const r = getRow<{ v: number | null }>(db, 'SELECT MAX(version) AS v FROM schema_migrations');
  return r?.v ?? 0;
}

export function migrate(db: Db, now = Date.now(), dir = MIGRATIONS_DIR): number[] {
  const applied: number[] = [];
  let current = currentSchemaVersion(db);
  for (const m of loadMigrations(dir)) {
    if (m.version <= current) continue;
    db.exec('BEGIN IMMEDIATE');
    try {
      db.exec(stripPragmas(m.sql));
      db.prepare('INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)').run(m.version, now);
      db.exec('COMMIT');
    } catch (e) {
      db.exec('ROLLBACK');
      throw new Error(`migration ${m.name} failed: ${(e as Error).message}`);
    }
    current = m.version;
    applied.push(m.version);
  }
  return applied;
}
