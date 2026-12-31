import dotenv from 'dotenv';
dotenv.config();

const env = process.env;

function int(name: string, def: number): number {
  const v = parseInt(env[name] ?? '', 10);
  return Number.isFinite(v) ? v : def;
}
function bool(name: string, def: boolean): boolean {
  const v = env[name];
  if (v === undefined || v === '') return def;
  return ['1', 'true', 'yes', 'on'].includes(v.toLowerCase());
}
function list(name: string, def: string[]): string[] {
  const v = env[name];
  if (!v) return def;
  return v.split(',').map(s => s.trim()).filter(Boolean);
}

export interface OktaApp { name: string; id: string }

function parseApps(): OktaApp[] {
  if (!env.OKTA_APPS) return [];
  try {
    const parsed = JSON.parse(env.OKTA_APPS);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    console.warn('OKTA_APPS is not valid JSON; ignoring');
    return [];
  }
}

/** PEM can be provided inline (Vercel/Docker secrets) with \n escapes, or as a file path. */
export function inlineKey(name: string): string | undefined {
  const v = env[name];
  return v ? v.replace(/\\n/g, '\n') : undefined;
}

export const config = {
  port: int('PORT', 3000),
  nodeEnv: env.NODE_ENV || 'development',
  isProd: env.NODE_ENV === 'production',
  // Local testing only: skip the dashboard login. Honored only when APP_BASE_URL is localhost/127.0.0.1 (see localLoginBypass()).
  disableLoginLocalhost: /^(1|true|yes)$/i.test(env.DISABLE_LOGIN_LOCALHOST || ''),
  appBaseUrl: env.APP_BASE_URL || `http://localhost:${int('PORT', 3000)}`,

  // Database: postgres://... for Postgres. Anything else (or empty) uses an embedded PGlite (dev/test only).
  databaseUrl: env.DATABASE_URL || '',
  pgliteDir: env.PGLITE_DIR || '', // empty = in-memory
  pgSsl: bool('DATABASE_SSL', false),

  // Auth for the dashboard: 'oidc' (Okta SSO) or 'demo' (no login, for local/mock use only)
  authMode: (env.AUTH_MODE || 'oidc') as 'oidc' | 'demo',
  demoRole: env.DEMO_ROLE === 'viewer' ? 'viewer' : 'admin',
  sessionSecret: env.SESSION_SECRET || 'change-me-in-production',
  /** Okta group whose members are dashboard admins (checked with the service app; alternative to a `roles` claim). */
  adminGroup: env.OKTA_ADMIN_GROUP || '',

  okta: {
    orgUrl: (env.OKTA_ORG_URL || '').replace(/\/$/, ''),
    // Dashboard login app (OIDC, private_key_jwt)
    clientId: env.OKTA_CLIENT_ID || '',
    privateKeyPath: env.OKTA_PRIVATE_KEY_PATH || '',
    privateKeyInline: inlineKey('OKTA_PRIVATE_KEY'),
    privateKeyId: env.OKTA_PRIVATE_KEY_ID || '',
    redirectUri: env.REDIRECT_URI || `${env.APP_BASE_URL || `http://localhost:${int('PORT', 3000)}`}/authorization-code/callback`,
    postLogoutRedirectUri: env.POST_LOGOUT_REDIRECT_URI || env.APP_BASE_URL || `http://localhost:${int('PORT', 3000)}`,
  },

  // Service app used by the scheduler (no user session): OAuth client_credentials + private_key_jwt.
  // 'none' = send no auth header (mock server only).
  service: {
    mode: (env.OKTA_SERVICE_AUTH || (env.OKTA_SERVICE_CLIENT_ID ? 'private_key_jwt' : 'none')) as 'private_key_jwt' | 'none',
    clientId: env.OKTA_SERVICE_CLIENT_ID || '',
    privateKeyPath: env.OKTA_SERVICE_PRIVATE_KEY_PATH || '',
    privateKeyInline: inlineKey('OKTA_SERVICE_PRIVATE_KEY'),
    privateKeyId: env.OKTA_SERVICE_PRIVATE_KEY_ID || '',
    scopes: list('OKTA_SERVICE_SCOPES', ['okta.logs.read', 'okta.users.read', 'okta.apps.read', 'okta.authorizationServers.read', 'okta.factors.read', 'okta.policies.read', ...(env.OKTA_ADMIN_GROUP ? ['okta.groups.read'] : [])]),
  },

  apps: parseApps(),

  collector: {
    schedulerEnabled: bool('SCHEDULER_ENABLED', true),
    cron: env.COLLECT_CRON || '15 * * * *', // hourly at :15
    backfillDays: Math.min(int('BACKFILL_DAYS', 90), 90), // System Log retention is 90 days
    budgetMs: int('COLLECT_BUDGET_MS', 4 * 60 * 1000), // soft time budget per run (use ~45000 on serverless)
    inventoryEnabled: bool('INVENTORY_ENABLED', true),
    inventoryDeep: bool('INVENTORY_DEEP', false), // per-app user listing to estimate SSO-assigned users (slow on big orgs)
    inventoryMaxUsers: int('INVENTORY_MAX_USERS', 200000),
    // Regular expressions (case-insensitive) matched on the application name/label to find Okta Device Access and Access Gateway apps.
    odaAppPattern: env.INVENTORY_ODA_APP_PATTERN || '',
    oagAppPattern: env.INVENTORY_OAG_APP_PATTERN || 'access.?gateway|\\boag\\b',
    cronSecret: env.CRON_SECRET || '',
    requestDelayMs: int('REQUEST_DELAY_MS', 100),
    // MFA enrollment: only new or changed users are checked; everybody is checked again after this many days
    mfaFullRecheckDays: Math.max(1, int('MFA_FULL_RECHECK_DAYS', 30)),
    // Share of each Okta rate limit the collector may use before it waits for the next window (100 = no throttling)
    rateLimitPercent: Math.min(100, Math.max(10, int('OKTA_RATE_LIMIT_PERCENT', 50))),
  },

  // Secret used to HMAC user IDs before they are stored (aMAU needs distinct users, not identities)
  hashSecret: env.HASH_SECRET || env.SESSION_SECRET || 'change-me-in-production',

  // Optional local, git-ignored catalog extension (see docs/CONFIGURATION.md)
  catalogExtraPath: env.CATALOG_EXTRA_PATH || './config/local/catalog.extra.json',
  amauEventTypesOverride: list('AMAU_EVENT_TYPES', []),
  eventMapPath: env.EVENT_MAP_PATH || './config/local/event-map.json',
};

export type Config = typeof config;

/** Refuse to run in production with the built-in placeholder secrets. */
export function assertProductionConfig(): void {
  if (!config.isProd) return;
  const bad: string[] = [];
  if (!env.SESSION_SECRET || env.SESSION_SECRET === 'change-me-in-production') bad.push('SESSION_SECRET');
  if (!env.HASH_SECRET && !env.SESSION_SECRET) bad.push('HASH_SECRET');
  if (bad.length) throw new Error(`Refusing to start in production without ${bad.join(' and ')} (set strong random values; see docs/CONFIGURATION.md)`);
}

/** True when the login is skipped for local testing: opt-in flag AND a localhost base URL. Refuses anything else. */
export function localLoginBypass(): boolean {
  if (!config.disableLoginLocalhost) return false;
  let host = '';
  try { host = new URL(config.appBaseUrl).hostname; } catch { /* invalid */ }
  if (!['localhost', '127.0.0.1', '[::1]', '::1'].includes(host)) {
    throw new Error('DISABLE_LOGIN_LOCALHOST is only allowed when APP_BASE_URL is localhost/127.0.0.1');
  }
  return true;
}
