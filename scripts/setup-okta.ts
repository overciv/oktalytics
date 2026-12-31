/**
 * One-off Okta setup. Uses a temporary Okta API token (SSWS) to create everything Oktalytics needs,
 * then writes the resulting client IDs / key paths into .env. After this, only OIDC / OAuth is used at runtime,
 * so the API token can (and should) be revoked.
 *
 *   npm run setup:okta                    # create or update resources, update .env
 *   npm run setup:okta -- --dry-run       # print what would happen, change nothing
 *   npm run setup:okta -- --teardown      # delete what this script created
 *
 *   npm run setup:okta -- --keys-only     # no API token needed: generate the key pairs and print the public JWKs (manual setup)
 *
 * Options: --app-base-url <url>  --name <label>  --admin-group <name>  --viewer-group <name>
 *          --no-env  --keys-dir <dir>  --remove-api-key (blank OKTA_API_KEY in .env at the end)  --env <path>
 *
 * Secrets (API token, private keys) are never printed. Needs OKTA_ORG_URL and OKTA_API_KEY in .env or the environment.
 * The API token's user must be a Super Administrator (to create apps, groups and assign the Super Administrator role to the service app).
 * The service app gets Super Administrator (needed to see the Okta Device Access apps) with read-only OAuth scopes only.
 */
import fs from 'fs';
import path from 'path';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from 'crypto';
import dotenv from 'dotenv';

const argv = process.argv.slice(2);
const flag = (n: string) => argv.includes(`--${n}`);
const opt = (n: string): string | undefined => { const i = argv.indexOf(`--${n}`); return i >= 0 ? argv[i + 1] : undefined; };

const envFile = path.resolve(opt('env') || '.env');
dotenv.config({ path: envFile });

const DRY = flag('dry-run');
const KEYS_ONLY = flag('keys-only');
const TEARDOWN = flag('teardown');
const NAME = opt('name') || 'Oktalytics';
const ADMIN_GROUP = opt('admin-group') || 'oktalytics-admins';
const VIEWER_GROUP = opt('viewer-group') || 'oktalytics-viewers';
const APP_BASE_URL = (opt('app-base-url') || process.env.APP_BASE_URL || 'http://localhost:3000').replace(/\/$/, '');
const SERVICE_SCOPES = ['okta.logs.read', 'okta.users.read', 'okta.apps.read', 'okta.authorizationServers.read', 'okta.groups.read', 'okta.factors.read', 'okta.policies.read', 'okta.rateLimits.read', 'okta.idps.read', 'okta.riskProviders.read', 'okta.aiAgents.read', 'okta.authenticators.read', 'okta.botProtection.read', 'okta.capabilities.read'];
const KEYS_DIR = path.resolve(opt('keys-dir') || 'keys');

function die(msg: string): never { console.error(`\n✖ ${msg}`); process.exit(1); }
const log = (m: string) => console.log(m);
const step = (m: string) => console.log(`\n▸ ${m}`);

// ---------- Okta org URL ----------
const rawOrg = (process.env.OKTA_ORG_URL || '').trim().replace(/\/$/, '');
const apiKey = (process.env.OKTA_API_KEY || '').trim();
if (!KEYS_ONLY && !rawOrg) die('OKTA_ORG_URL is not set.');
if (!KEYS_ONLY && !apiKey) die('OKTA_API_KEY is not set (a temporary SSWS API token, used only by this script).');
let orgUrl: URL = new URL('https://example.invalid');
if (!KEYS_ONLY) { try { orgUrl = new URL(rawOrg); } catch { die('OKTA_ORG_URL is not a valid URL.'); } }
if (!KEYS_ONLY && orgUrl.protocol !== 'https:' && !['127.0.0.1', 'localhost'].includes(orgUrl.hostname)) die('OKTA_ORG_URL must be https (http is only allowed for a local mock).');
// The Admin Console domain (<org>-admin.okta.com) is not valid as an OAuth issuer: use the org domain.
const oauthHost = orgUrl.host.replace(/-admin(\.)/, '$1');
const ORG = `${orgUrl.protocol}//${oauthHost}`;
if (!KEYS_ONLY && oauthHost !== orgUrl.host) log(`Note: using ${ORG} (not the -admin domain) as the OAuth issuer / OKTA_ORG_URL.`);

// ---------- HTTP ----------
class OktaError extends Error { constructor(public status: number, msg: string) { super(msg); } }
async function api<T = any>(method: string, p: string, body?: unknown, okStatuses: number[] = []): Promise<T> {
  if (DRY && method !== 'GET') { log(`  [dry-run] ${method} ${p}`); return undefined as T; }
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(`${ORG}${p}`, {
      method,
      headers: { Authorization: `SSWS ${apiKey}`, Accept: 'application/json', 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (res.status === 429 && attempt < 5) {
      const reset = parseInt(res.headers.get('x-rate-limit-reset') || '', 10);
      await new Promise(r => setTimeout(r, Number.isFinite(reset) ? Math.max(1000, reset * 1000 - Date.now() + 500) : 3000));
      continue;
    }
    const text = await res.text();
    if (!res.ok && !okStatuses.includes(res.status)) {
      let detail = text.slice(0, 400);
      try { const j = JSON.parse(text); detail = [j.errorSummary, ...(j.errorCauses || []).map((c: any) => c.errorSummary)].filter(Boolean).join(' | '); } catch { /* keep raw */ }
      throw new OktaError(res.status, `${method} ${p} -> HTTP ${res.status}: ${detail}`);
    }
    return (text ? JSON.parse(text) : undefined) as T;
  }
}

// ---------- Keys ----------
interface KeyMaterial { file: string; kid: string; jwk: Record<string, any>; fresh: boolean }
function ensureKey(file: string): KeyMaterial {
  const full = path.join(KEYS_DIR, file);
  let fresh = false;
  if (!fs.existsSync(full)) {
    if (DRY) { log(`  [dry-run] would generate ${path.relative('.', full)}`); }
    else {
      fs.mkdirSync(KEYS_DIR, { recursive: true, mode: 0o700 });
      const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
      fs.writeFileSync(full, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
      fresh = true;
    }
  }
  if (DRY && !fs.existsSync(full)) return { file: `./keys/${file}`, kid: 'dry-run', jwk: {}, fresh: true };
  const pub: any = createPublicKey(createPrivateKey(fs.readFileSync(full, 'utf8'))).export({ format: 'jwk' });
  // RFC 7638 thumbprint as kid
  const kid = createHash('sha256').update(JSON.stringify({ e: pub.e, kty: pub.kty, n: pub.n })).digest('base64url');
  return { file: `./keys/${file}`, kid, jwk: { kty: pub.kty, e: pub.e, n: pub.n, kid, use: 'sig', alg: 'RS256' }, fresh };
}

// ---------- Resource helpers ----------
async function findGroup(name: string): Promise<any | undefined> {
  const list = await api<any[]>('GET', `/api/v1/groups?q=${encodeURIComponent(name)}&limit=50`);
  return list.find(g => g.profile?.name === name);
}
async function ensureGroup(name: string, description: string): Promise<any> {
  const g = await findGroup(name);
  if (g) { log(`  group "${name}" exists (${g.id})`); return g; }
  const created = await api('POST', '/api/v1/groups', { profile: { name, description } });
  log(`  group "${name}" created`);
  return created || { id: 'dry-run', profile: { name } };
}
async function findApp(label: string): Promise<any | undefined> {
  const list = await api<any[]>('GET', `/api/v1/apps?q=${encodeURIComponent(label)}&limit=100`);
  return list.find(a => a.label === label && a.status !== 'DELETED');
}

interface AppSpec { label: string; type: 'web' | 'service'; redirectUris?: string[]; postLogoutUris?: string[]; key: KeyMaterial }
async function ensureApp(spec: AppSpec): Promise<{ id: string; clientId: string }> {
  const oauthClient: any = {
    application_type: spec.type,
    grant_types: spec.type === 'web' ? ['authorization_code'] : ['client_credentials'],
    response_types: spec.type === 'web' ? ['code'] : ['token'],
    jwks: { keys: [spec.key.jwk] },
  };
  if (spec.type === 'web') { oauthClient.redirect_uris = spec.redirectUris; oauthClient.post_logout_redirect_uris = spec.postLogoutUris; }
  else oauthClient.dpop_bound_access_tokens = false;

  const existing = await findApp(spec.label);
  if (existing) {
    const full = await api<any>('GET', `/api/v1/apps/${existing.id}`);
    full.settings.oauthClient = { ...full.settings.oauthClient, ...oauthClient };
    full.credentials = { ...full.credentials, oauthClient: { ...full.credentials?.oauthClient, token_endpoint_auth_method: 'private_key_jwt' } };
    await api('PUT', `/api/v1/apps/${existing.id}`, full);
    log(`  app "${spec.label}" exists, updated (${full.credentials.oauthClient.client_id})`);
    if (full.status !== 'ACTIVE') await api('POST', `/api/v1/apps/${existing.id}/lifecycle/activate`);
    return { id: existing.id, clientId: full.credentials.oauthClient.client_id };
  }
  const created = await api<any>('POST', '/api/v1/apps?activate=true', {
    name: 'oidc_client', label: spec.label, signOnMode: 'OPENID_CONNECT',
    credentials: { oauthClient: { token_endpoint_auth_method: 'private_key_jwt' } },
    settings: { oauthClient },
  });
  if (!created) return { id: 'dry-run', clientId: 'dry-run' };
  log(`  app "${spec.label}" created (${created.credentials.oauthClient.client_id})`);
  return { id: created.id, clientId: created.credentials.oauthClient.client_id };
}

// ---------- .env ----------
function upsertEnv(file: string, values: Record<string, string>) {
  const lines = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\n') : [];
  const seen = new Set<string>();
  const out = lines.map(line => {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=/);
    if (m && m[1] in values) { seen.add(m[1]); return `${m[1]}=${quote(values[m[1]])}`; }
    return line;
  });
  while (out.length && out[out.length - 1] === '') out.pop();
  const added = Object.keys(values).filter(k => !seen.has(k));
  if (added.length) out.push('', '# Added by scripts/setup-okta.ts', ...added.map(k => `${k}=${quote(values[k])}`));
  fs.writeFileSync(file, out.join('\n') + '\n', { mode: 0o600 });
}
const quote = (v: string) => (/[\s#"'$]/.test(v) ? JSON.stringify(v) : v);
const envHas = (k: string) => !!(process.env[k] || '').trim();

// ---------- Main ----------
async function teardown() {
  step('Teardown');
  for (const label of [NAME, `${NAME} Service`]) {
    const a = await findApp(label);
    if (!a) { log(`  app "${label}" not found`); continue; }
    if (a.status === 'ACTIVE') await api('POST', `/api/v1/apps/${a.id}/lifecycle/deactivate`);
    await api('DELETE', `/api/v1/apps/${a.id}`);
    log(`  app "${label}" deleted`);
  }
  for (const g of [ADMIN_GROUP, VIEWER_GROUP]) {
    const grp = await findGroup(g);
    if (!grp) { log(`  group "${g}" not found`); continue; }
    await api('DELETE', `/api/v1/groups/${grp.id}`);
    log(`  group "${g}" deleted`);
  }
  log('\nLocal keys in ./keys and values in .env were NOT removed.');
}

function keysOnly() {
  step('Generating key pairs (no Okta API call)');
  const login = ensureKey('oktalytics-login.pem');
  const service = ensureKey('oktalytics-service.pem');
  for (const [label, k] of [['Dashboard login app', login], ['Collector service app', service]] as const) {
    log(`\n${label}: private key ${k.file}${k.fresh ? ' (generated)' : ' (reused)'}, kid=${k.kid}`);
    log('Public JWK to paste into the Okta app (General > Client Credentials > Add key):');
    log(JSON.stringify(k.jwk, null, 2));
  }
  log(`\nThen set in .env:
OKTA_PRIVATE_KEY_PATH=${login.file}
OKTA_PRIVATE_KEY_ID=${login.kid}
OKTA_SERVICE_PRIVATE_KEY_PATH=${service.file}
OKTA_SERVICE_PRIVATE_KEY_ID=${service.kid}
(use the kid shown in the Okta console if it differs)`);
}

async function main() {
  if (KEYS_ONLY) return keysOnly();
  step(`Checking the API token against ${ORG}`);
  let me: any;
  try { me = await api('GET', '/api/v1/users/me'); }
  catch (e: any) {
    if (e instanceof OktaError && (e.status === 401 || e.status === 403)) die('The API token was rejected (revoked, expired, or from another org). Create a new one under Security > API > Tokens.');
    throw e;
  }
  log(`  token owner: ${me.profile?.login || me.id}`);

  if (TEARDOWN) return teardown();

  step('Groups');
  const admins = await ensureGroup(ADMIN_GROUP, `${NAME} dashboard administrators`);
  const viewers = await ensureGroup(VIEWER_GROUP, `${NAME} dashboard viewers (read-only)`);
  if (admins.id !== 'dry-run') {
    await api('PUT', `/api/v1/groups/${admins.id}/users/${me.id}`);
    log('  token owner added to the admin group');
  }

  step('Keys');
  const loginKey = ensureKey('oktalytics-login.pem');
  const serviceKey = ensureKey('oktalytics-service.pem');
  log(`  ${loginKey.file}${loginKey.fresh ? ' (generated)' : ' (reused)'}, ${serviceKey.file}${serviceKey.fresh ? ' (generated)' : ' (reused)'}`);

  step('Dashboard login app (OIDC web, private_key_jwt)');
  const redirect = `${APP_BASE_URL}/authorization-code/callback`;
  const login = await ensureApp({ label: NAME, type: 'web', redirectUris: [redirect], postLogoutUris: [APP_BASE_URL], key: loginKey });
  if (login.id !== 'dry-run') {
    for (const g of [admins, viewers]) { await api('PUT', `/api/v1/apps/${login.id}/groups/${g.id}`, {}); }
    log('  assigned to the admin and viewer groups');
  }

  step('Collector service app (client_credentials, private_key_jwt)');
  const svc = await ensureApp({ label: `${NAME} Service`, type: 'service', key: serviceKey });
  if (svc.id !== 'dry-run') {
    const grants = await api<any[]>('GET', `/api/v1/apps/${svc.id}/grants`);
    const have = new Set(grants.map(g => g.scopeId));
    for (const scopeId of SERVICE_SCOPES) {
      if (have.has(scopeId)) continue;
      await api('POST', `/api/v1/apps/${svc.id}/grants`, { issuer: ORG, scopeId });
    }
    log(`  scopes granted: ${SERVICE_SCOPES.join(', ')}`);
    const roles = await api<any>('GET', `/oauth2/v1/clients/${svc.clientId}/roles`, undefined, [404]);
    const list: any[] = Array.isArray(roles) ? roles : roles?.value || roles?.roles || [];
    // Super Administrator is needed to see some apps (Okta Device Access). The granted scopes are all read-only.
    if (list.some(r => r.type === 'SUPER_ADMIN')) log('  role SUPER_ADMIN already assigned');
    else { await api('POST', `/oauth2/v1/clients/${svc.clientId}/roles`, { type: 'SUPER_ADMIN' }); log('  role SUPER_ADMIN assigned'); }
  }

  if (flag('no-env')) { log('\n--no-env: .env not modified.'); }
  else if (!DRY) {
    step(`Updating ${path.relative('.', envFile) || '.env'}`);
    const values: Record<string, string> = {
      OKTA_ORG_URL: ORG,
      AUTH_MODE: 'oidc',
      APP_BASE_URL,
      REDIRECT_URI: redirect,
      POST_LOGOUT_REDIRECT_URI: APP_BASE_URL,
      OKTA_CLIENT_ID: login.clientId,
      OKTA_PRIVATE_KEY_PATH: loginKey.file,
      OKTA_PRIVATE_KEY_ID: loginKey.kid,
      OKTA_SERVICE_CLIENT_ID: svc.clientId,
      OKTA_SERVICE_PRIVATE_KEY_PATH: serviceKey.file,
      OKTA_SERVICE_PRIVATE_KEY_ID: serviceKey.kid,
      OKTA_SERVICE_SCOPES: SERVICE_SCOPES.join(','),
      OKTA_ADMIN_GROUP: ADMIN_GROUP,
    };
    if (!envHas('SESSION_SECRET') || process.env.SESSION_SECRET === 'change-me-in-production') values.SESSION_SECRET = randomBytes(32).toString('hex');
    if (!envHas('HASH_SECRET') || process.env.HASH_SECRET === 'change-me-in-production') values.HASH_SECRET = randomBytes(32).toString('hex');
    if (flag('remove-api-key')) values.OKTA_API_KEY = '';
    upsertEnv(envFile, values);
    log(`  wrote: ${Object.keys(values).filter(k => k !== 'SESSION_SECRET' && k !== 'HASH_SECRET').join(', ')}${values.SESSION_SECRET ? ', SESSION_SECRET' : ''}${values.HASH_SECRET ? ', HASH_SECRET' : ''}`);
  }

  log(`
✔ Done${DRY ? ' (dry run, nothing changed)' : ''}.

Next steps
  1. Revoke the temporary API token (Security > API > Tokens) once you are happy${flag('remove-api-key') ? ' (OKTA_API_KEY was blanked in .env)' : ', and clear OKTA_API_KEY from .env'}.
  2. Add users to "${ADMIN_GROUP}" (admins) or "${VIEWER_GROUP}" (read-only). Only assigned users can sign in.
  3. Run it:  docker compose up --build   (or: npm run build && npm start)
  4. Open ${APP_BASE_URL}, sign in, then use "Refresh Data" to run the first collection.`);
}

main().catch(e => { console.error(`\n✖ ${e.message}`); process.exit(1); });
