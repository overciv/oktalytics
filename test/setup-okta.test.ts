import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';

let mock: import('http').Server;
let orgUrl = '';
let tmp = '';
const SECRET_TOKEN = 'super-secret-test-token-123';

before(async () => {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const { createMockServer } = require('../mock-okta/server.js');
  mock = createMockServer();
  await new Promise<void>(r => mock.listen(0, '127.0.0.1', () => r()));
  orgUrl = `http://127.0.0.1:${(mock.address() as AddressInfo).port}`;
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'setup-okta-'));
});
after(() => { mock?.close(); fs.rmSync(tmp, { recursive: true, force: true }); });

function run(...args: string[]): Promise<{ code: number | null; out: string }> {
  const envFile = path.join(tmp, '.env');
  return new Promise(resolve => {
    // async spawn: the mock Okta runs in this process, so the event loop must stay free
    const c = spawn(process.execPath, ['--import', 'tsx', 'scripts/setup-okta.ts', '--env', envFile, '--keys-dir', path.join(tmp, 'keys'), ...args], {
      cwd: path.resolve(__dirname, '..'),
      env: { PATH: process.env.PATH, OKTA_ORG_URL: orgUrl, OKTA_API_KEY: SECRET_TOKEN },
    });
    let out = '';
    c.stdout.on('data', d => { out += d; });
    c.stderr.on('data', d => { out += d; });
    const t = setTimeout(() => c.kill(), 60_000);
    c.on('close', code => { clearTimeout(t); resolve({ code, out }); });
  });
}
const mgmt = () => (mock as any).management;
const readEnv = () => Object.fromEntries(fs.readFileSync(path.join(tmp, '.env'), 'utf8').split('\n').filter(l => /^[A-Z_]+=/.test(l)).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));

test('dry run changes nothing', async () => {
  const r = await run('--dry-run');
  assert.equal(r.code, 0, r.out);
  assert.equal(mgmt().groups.size, 0);
  assert.equal(mgmt().apps.size, 0);
  assert.ok(!fs.existsSync(path.join(tmp, '.env')));
  assert.ok(!fs.existsSync(path.join(tmp, 'keys')));
});

test('setup creates groups, apps, grants, role, keys and writes .env without leaking the token', async () => {
  const r = await run();
  assert.equal(r.code, 0, r.out);
  assert.ok(!r.out.includes(SECRET_TOKEN), 'API token must never be printed');
  assert.equal(mgmt().groups.size, 2);
  assert.equal(mgmt().apps.size, 2);
  const env = readEnv();
  const login = mgmt().apps.get(env.OKTA_CLIENT_ID);
  const svc = mgmt().apps.get(env.OKTA_SERVICE_CLIENT_ID);
  assert.equal(login.settings.oauthClient.application_type, 'web');
  assert.deepEqual(login.settings.oauthClient.grant_types, ['authorization_code']);
  assert.equal(svc.settings.oauthClient.application_type, 'service');
  assert.deepEqual(svc.settings.oauthClient.grant_types, ['client_credentials']);
  assert.equal(login.settings.oauthClient.jwks.keys[0].kid, env.OKTA_PRIVATE_KEY_ID);
  assert.equal(svc.settings.oauthClient.jwks.keys[0].kid, env.OKTA_SERVICE_PRIVATE_KEY_ID);
  assert.ok(!('d' in login.settings.oauthClient.jwks.keys[0]), 'only the public key is sent');
  assert.equal(mgmt().grants.get(svc.id).length, 5);
  assert.equal(mgmt().roles.get(svc.id)[0].type, 'READ_ONLY_ADMIN');
  assert.equal(env.AUTH_MODE, 'oidc');
  assert.equal(env.OKTA_ADMIN_GROUP, 'oktalytics-admins');
  assert.match(env.SESSION_SECRET, /^[0-9a-f]{64}$/);
  assert.ok(!('OKTA_API_KEY' in env), 'the API token is not written to .env');
  for (const f of ['oktalytics-login.pem', 'oktalytics-service.pem']) {
    assert.equal(fs.statSync(path.join(tmp, 'keys', f)).mode & 0o777, 0o600);
  }
});

test('re-running is idempotent (no duplicates, same client IDs and keys)', async () => {
  const before = readEnv();
  const r = await run();
  assert.equal(r.code, 0, r.out);
  assert.equal(mgmt().groups.size, 2);
  assert.equal(mgmt().apps.size, 2);
  const after = readEnv();
  assert.equal(after.OKTA_CLIENT_ID, before.OKTA_CLIENT_ID);
  assert.equal(after.OKTA_SERVICE_PRIVATE_KEY_ID, before.OKTA_SERVICE_PRIVATE_KEY_ID);
  assert.equal(after.SESSION_SECRET, before.SESSION_SECRET);
  assert.equal(mgmt().grants.get(after.OKTA_SERVICE_CLIENT_ID).length, 5);
});

test('--remove-api-key blanks OKTA_API_KEY when present in .env', async () => {
  fs.appendFileSync(path.join(tmp, '.env'), `OKTA_API_KEY=${SECRET_TOKEN}\n`);
  const r = await run('--remove-api-key');
  assert.equal(r.code, 0, r.out);
  assert.equal(readEnv().OKTA_API_KEY, '');
});

test('teardown removes apps and groups', async () => {
  const r = await run('--teardown');
  assert.equal(r.code, 0, r.out);
  assert.equal(mgmt().groups.size, 0);
  assert.equal(mgmt().apps.size, 0);
});

test('--keys-only needs no token or org URL, writes only keys and prints public JWKs', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'keys-only-'));
  const out = await new Promise<{ code: number | null; out: string }>(resolve => {
    const c = spawn(process.execPath, ['--import', 'tsx', 'scripts/setup-okta.ts', '--keys-only', '--keys-dir', dir], { cwd: path.resolve(__dirname, '..'), env: { PATH: process.env.PATH } });
    let o = ''; c.stdout.on('data', d => { o += d; }); c.stderr.on('data', d => { o += d; });
    c.on('close', code => resolve({ code, out: o }));
  });
  assert.equal(out.code, 0, out.out);
  assert.equal(fs.readdirSync(dir).length, 2);
  assert.match(out.out, /"kty": "RSA"/);
  assert.ok(!/BEGIN (RSA )?PRIVATE KEY/.test(out.out), 'private keys are never printed');
  assert.ok(!/"d":/.test(out.out));
  fs.rmSync(dir, { recursive: true, force: true });
});
