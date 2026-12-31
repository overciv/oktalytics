import type { Db } from './index';

/**
 * Ordered, append-only migrations. Never edit an applied migration: add a new one.
 * Kept as TS strings (not .sql files) so they ship in the compiled bundle on any host (Docker, Vercel).
 */
export const MIGRATIONS: { id: number; name: string; sql: string }[] = [
  {
    id: 1,
    name: 'initial_schema',
    sql: `
CREATE TABLE daily_metrics (
  scope       TEXT NOT NULL,            -- 'all' or an Okta app id
  day         DATE NOT NULL,
  data        JSONB NOT NULL,           -- DayMetrics (see src/collectors/logs.ts)
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (scope, day)
);

CREATE TABLE event_counts (
  scope       TEXT NOT NULL,
  day         DATE NOT NULL,
  event_type  TEXT NOT NULL,
  outcome     TEXT NOT NULL,
  count       INTEGER NOT NULL,
  PRIMARY KEY (scope, day, event_type, outcome)
);
CREATE INDEX event_counts_type_idx ON event_counts (event_type);

-- Distinct-member sets per scope/day/kind (login, amau, fastpass_user, fastpass_device, biometric, mfa_abandon).
-- member is an HMAC of the Okta user/device id: enough for distinct counts across days (aMAU),
-- not reversible without HASH_SECRET. Days are replaced atomically on each (re)collection.
CREATE TABLE unique_members (
  scope       TEXT NOT NULL,
  day         DATE NOT NULL,
  kind        TEXT NOT NULL,
  member      TEXT NOT NULL,
  PRIMARY KEY (scope, kind, day, member)
);
CREATE INDEX unique_members_day_idx ON unique_members (scope, day, kind);

CREATE TABLE inventory_snapshots (
  day         DATE NOT NULL,
  key         TEXT NOT NULL,            -- e.g. users.active_license, apps.active
  value       DOUBLE PRECISION NOT NULL,
  PRIMARY KEY (day, key)
);

CREATE TABLE entitlements (
  id          SERIAL PRIMARY KEY,
  sku_id      TEXT NOT NULL,
  quantity    DOUBLE PRECISION NOT NULL,
  term_start  DATE,                      -- contract/order-form start; required for annual (aMAU/token) SKUs
  term_months INTEGER NOT NULL DEFAULT 12,
  label       TEXT,
  notes       TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Admin-entered usage for SKUs that cannot be measured from the API (e.g. read from an official report)
CREATE TABLE manual_usage (
  sku_id      TEXT NOT NULL,
  day         DATE NOT NULL,
  value       DOUBLE PRECISION NOT NULL,
  note        TEXT,
  PRIMARY KEY (sku_id, day)
);

CREATE TABLE collector_state (
  key         TEXT PRIMARY KEY,
  value       JSONB NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE collector_runs (
  id            SERIAL PRIMARY KEY,
  trigger       TEXT NOT NULL,           -- schedule | manual | cron-endpoint
  status        TEXT NOT NULL,           -- running | success | partial | error
  started_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at   TIMESTAMPTZ,
  logs_processed INTEGER NOT NULL DEFAULT 0,
  pages         INTEGER NOT NULL DEFAULT 0,
  error         TEXT,
  details       JSONB
);
`,
  },
  {
    id: 2,
    name: 'entitlement_app_limit_permanent_term',
    sql: `
ALTER TABLE entitlements ALTER COLUMN term_months DROP NOT NULL;
ALTER TABLE entitlements ALTER COLUMN term_months DROP DEFAULT;
ALTER TABLE entitlements ADD COLUMN app_limit INTEGER;          -- application limit (SSO 5/10, LCM 1 OIN app); NULL = unlimited
ALTER TABLE entitlements ADD COLUMN quantity2 DOUBLE PRECISION; -- second quantity of combined suites (Customer Identity aMAU)
`,
  },
  {
    id: 3,
    name: 'mfa enrollment cache',
    sql: `
-- Result of the last MFA factor check per user (hashed id), so that only new or changed users are asked again.
CREATE TABLE mfa_enrollment (
  member     TEXT PRIMARY KEY,
  enrolled   BOOLEAN NOT NULL,
  checked_at TIMESTAMPTZ NOT NULL
);
`,
  },
];

export async function runMigrations(db: Db): Promise<void> {
  await db.query(
    `CREATE TABLE IF NOT EXISTS schema_migrations (id INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`
  );
  const applied = new Set((await db.query<{ id: number }>('SELECT id FROM schema_migrations')).rows.map(r => Number(r.id)));
  for (const m of MIGRATIONS) {
    if (applied.has(m.id)) continue;
    await db.tx(async t => {
      await t.exec(m.sql);
      await t.query('INSERT INTO schema_migrations (id, name) VALUES ($1, $2)', [m.id, m.name]);
    });
    console.log(`Applied migration ${m.id} (${m.name})`);
  }
}
