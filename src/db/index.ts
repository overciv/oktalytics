import { config } from '../config';
import { runMigrations } from './migrations';

export interface QueryResult<T = any> {
  rows: T[];
  rowCount: number;
}

export interface Db {
  query<T = any>(sql: string, params?: any[]): Promise<QueryResult<T>>;
  /** Run a script with several statements and no parameters (migrations). */
  exec(sql: string): Promise<void>;
  tx<T>(fn: (db: Db) => Promise<T>): Promise<T>;
  close(): Promise<void>;
  readonly driver: 'pg' | 'pglite';
  /** The underlying pg.Pool when driver === 'pg' (used for the session store). */
  readonly pool?: any;
}

function createPgDb(url: string): Db {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const pg = require('pg');
  // DATE -> 'YYYY-MM-DD' string, BIGINT/NUMERIC -> number (counts here never exceed 2^53)
  pg.types.setTypeParser(1082, (v: string) => v);
  pg.types.setTypeParser(20, (v: string) => parseInt(v, 10));
  pg.types.setTypeParser(1700, (v: string) => parseFloat(v));
  const pool = new pg.Pool({
    connectionString: url,
    ssl: config.pgSsl ? { rejectUnauthorized: false } : undefined,
    max: 10,
  });

  const wrap = (client: any): Db => ({
    driver: 'pg',
    pool,
    async query(sql, params) {
      const r = await client.query(sql, params);
      return { rows: r.rows, rowCount: r.rowCount ?? r.rows.length };
    },
    async exec(sql) {
      await client.query(sql);
    },
    async tx(fn) {
      // Already inside a transaction: run inline
      return fn(this);
    },
    async close() {},
  });

  const root: Db = {
    driver: 'pg',
    pool,
    async query(sql, params) {
      const r = await pool.query(sql, params);
      return { rows: r.rows, rowCount: r.rowCount ?? r.rows.length };
    },
    async exec(sql) {
      await pool.query(sql);
    },
    async tx(fn) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const res = await fn(wrap(client));
        await client.query('COMMIT');
        return res;
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {});
        throw e;
      } finally {
        client.release();
      }
    },
    async close() {
      await pool.end();
    },
  };
  return root;
}

async function createPgliteDb(dir: string): Promise<Db> {
  let PGlite: any;
  try {
    // PGlite is a devDependency: embedded Postgres for tests and zero-setup local runs.
    ({ PGlite } = require('@electric-sql/pglite'));
  } catch {
    throw new Error(
      'DATABASE_URL is not set to a postgres:// URL and @electric-sql/pglite is not installed. ' +
        'Set DATABASE_URL (e.g. postgres://user:pass@host:5432/db).'
    );
  }
  // Same type mapping as the pg driver: DATE -> 'YYYY-MM-DD', BIGINT/NUMERIC -> number
  const parsers = { 1082: (v: string) => v, 20: (v: string) => parseInt(v, 10), 1700: (v: string) => parseFloat(v) };
  const lite = dir ? new PGlite(dir, { parsers }) : new PGlite({ parsers });
  await lite.waitReady;

  const adapt = (c: any): Db => ({
    driver: 'pglite',
    async query(sql, params) {
      const r = await c.query(sql, params);
      return { rows: r.rows as any[], rowCount: r.affectedRows ?? r.rows.length };
    },
    async exec(sql) {
      await c.exec(sql);
    },
    async tx(fn) {
      if (c !== lite) return fn(this);
      return lite.transaction(async (t: any) => fn(adapt(t)));
    },
    async close() {
      if (c === lite) await lite.close();
    },
  });
  return adapt(lite);
}

export async function createDb(): Promise<Db> {
  const url = config.databaseUrl;
  const db = /^postgres(ql)?:\/\//.test(url) ? createPgDb(url) : await createPgliteDb(config.pgliteDir);
  await runMigrations(db);
  return db;
}
