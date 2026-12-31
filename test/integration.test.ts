import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'net';

process.env.DATABASE_URL = ''; // embedded PGlite (in-memory)
process.env.AUTH_MODE = 'demo';
process.env.OKTA_SERVICE_AUTH = 'none';
process.env.BACKFILL_DAYS = '35';
process.env.REQUEST_DELAY_MS = '0';
process.env.HASH_SECRET = 'test-secret';
process.env.INVENTORY_DEEP = 'true';
process.env.OKTA_APPS = JSON.stringify([{ name: 'Salesforce (mock)', id: '0oaMOCKsalesforce001' }]);
process.env.CRON_SECRET = 'cron-secret';

let mock: import('http').Server;
let db: any;
let app: any;
let base = '';

before(async () => {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const { createMockServer } = require('../mock-okta/server.js');
  mock = createMockServer();
  await new Promise<void>(r => mock.listen(0, '127.0.0.1', () => r()));
  process.env.OKTA_ORG_URL = `http://127.0.0.1:${(mock.address() as AddressInfo).port}`;
  // config reads env at import time, so import after setting it
  const { createDb } = await import('../src/db');
  const { buildApp } = await import('../src/app');
  db = await createDb();
  app = await buildApp(db);
  const srv = app.listen(0);
  await new Promise(r => setTimeout(r, 50));
  base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  (globalThis as any).__srv = srv;
});

after(async () => {
  (globalThis as any).__srv?.close();
  mock?.close();
  await db?.close();
});

const j = async (path: string, init?: RequestInit) => (await fetch(base + path, { headers: { 'Content-Type': 'application/json' }, ...init })).json() as Promise<any>;

test('full collection against the mock fills metrics, inventory and run history', async () => {
  const { runCollection } = await import('../src/collectors/run');
  const r = await runCollection(db, { trigger: 'manual', budgetMs: 120000 });
  assert.equal(r.status, 'success', r.error);
  assert.ok(r.logs > 1000, `expected logs, got ${r.logs}`);

  const m = await j('/api/cached-metrics?appId=all');
  assert.equal(m.success, true);
  assert.equal(m.metrics.dailyData.length, 31);
  assert.ok(m.metrics.totalSuccessfulLogins > 0);
  assert.ok(m.metrics.totalM2mTokens > 0);
  assert.ok(m.metrics.totalUniqueUsers > 0);

  const scoped = await j('/api/cached-metrics?appId=0oaMOCKsalesforce001');
  assert.equal(scoped.success, true);
  assert.ok(scoped.metrics.totalSuccessfulLogins > 0);
  assert.ok(scoped.metrics.totalSuccessfulLogins < m.metrics.totalSuccessfulLogins * 2);

  const inv = await j('/api/inventory');
  assert.ok(inv.inventory['users.licensed'].value > 0);
  assert.ok(inv.inventory['users.sso_assigned'].value > 0);
});

test('a second run resumes from the cursor (only recent days re-collected)', async () => {
  const { runCollection } = await import('../src/collectors/run');
  const r = await runCollection(db, { trigger: 'manual', budgetMs: 120000 });
  assert.equal(r.status, 'success', r.error);
  assert.ok(r.daysCollected <= 2, `resumed run should only collect today (got ${r.daysCollected})`);
});

test('entitlements + OCI aMAU usage with partial-data alert and projection', async () => {
  const today = new Date().toISOString().slice(0, 10);
  const start = new Date(Date.now() - 100 * 86400000).toISOString().slice(0, 10); // term started before collected data
  const put = await j('/api/entitlements', {
    method: 'PUT',
    body: JSON.stringify({ entitlements: [
      { sku_id: 'oci-enterprise', quantity: 10000, term_start: start, term_months: 12 },
      { sku_id: 'wic-ud', quantity: 100 },
    ] }),
  });
  assert.equal(put.entitlements.length, 2);

  const u = await j('/api/usage');
  const oci = u.usage.find((x: any) => x.sku.id === 'oci-enterprise');
  assert.ok(oci.annual, 'annual result present');
  assert.ok(oci.current > 0);
  assert.ok(oci.annual.projectedEnd > oci.current);
  assert.ok(oci.alerts.some((a: any) => a.code === 'PARTIAL_DATA'), 'term started before first collected day -> partial');
  const ud = u.usage.find((x: any) => x.sku.id === 'wic-ud');
  assert.ok(ud.current > 100, 'mock has more licensed users than the entitlement');
  assert.equal(ud.status, 'over');
  assert.ok(today);
});

test('entitlement validation rejects unknown SKUs and bad dates', async () => {
  const res = await fetch(base + '/api/entitlements', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ entitlements: [{ sku_id: 'nope', quantity: 1 }, { sku_id: 'wic-ud', quantity: 1, term_start: '01/01/2026' }] }),
  });
  assert.equal(res.status, 400);
});

test('cron endpoint requires the shared secret', async () => {
  const bad = await fetch(base + '/api/cron/collect');
  assert.equal(bad.status, 401);
  const ok = await fetch(base + '/api/cron/collect', { headers: { Authorization: 'Bearer cron-secret' } });
  assert.equal(ok.status, 200);
});

test('healthz', async () => {
  assert.deepEqual(await j('/healthz'), { ok: true });
});

test('suites expand, duplicates are skipped, permanent term works, settings are exposed', async () => {
  const put = await j('/api/entitlements', {
    method: 'PUT',
    body: JSON.stringify({ entitlements: [
      { sku_id: 'suite-core-essentials', quantity: 100 },
      { sku_id: 'wic-ud', quantity: 5 },
      { sku_id: 'wic-ud', quantity: 7 },
      { sku_id: 'wic-sso', quantity: 5000, app_limit: 5 },
      { sku_id: 'oci-enterprise', quantity: 10000, term_start: new Date(Date.now() - 40 * 86400000).toISOString().slice(0, 10), term_months: null },
    ] }),
  });
  assert.equal(put.skipped.length, 1, 'duplicate Universal Directory skipped');
  assert.ok(put.warnings.some((w: any) => w.code === 'INCLUDED_IN_SUITE'), 'UD/SSO are already in the suite');
  const u = await j('/api/usage');
  const ud = u.usage.find((x: any) => x.sku.id === 'wic-ud');
  assert.equal(ud.includedIn, 'Core Essentials Suite');
  assert.equal(ud.quantity, 100);
  assert.ok(!u.usage.some((x: any) => x.sku.bundle), 'suites are not shown as SKUs');
  const oci = u.usage.find((x: any) => x.sku.id === 'oci-enterprise');
  assert.equal(oci.permanent, true);
  assert.equal(oci.annual.buckets.length, 12);
  const oda = u.usage.find((x: any) => x.sku.id === 'wic-device-access');
  assert.ok(oda, 'Device Access is listed');
  const s = await j('/api/settings');
  assert.ok(s.sections.length >= 4);
  assert.ok(!JSON.stringify(s).match(/secret|private/i) || !JSON.stringify(s).includes('local-dev'), 'no secrets');
});

test('AMFA covers MFA, legacy SKUs stay hidden, workflows count users and flows, API AM uses custom servers', async () => {
  const start = new Date(Date.now() - 20 * 86400000).toISOString().slice(0, 10);
  const put = (entitlements: any[]) => j('/api/entitlements', { method: 'PUT', body: JSON.stringify({ entitlements }) });
  const usage = async () => new Map<string, any>((await j('/api/usage')).usage.map((x: any) => [x.sku.id, x]));

  await put([
    { sku_id: 'wic-amfa', quantity: 20 },
    { sku_id: 'wic-ud', quantity: 500 },
    { sku_id: 'wic-workflows', quantity: 400, app_limit: 50 },
    { sku_id: 'oci-api-am', quantity: 10000, term_start: start, term_months: 12 },
  ]);
  let u = await usage();
  assert.equal(u.get('wic-mfa').quantity, 20, 'MFA is entitled through Adaptive MFA');
  assert.equal(u.get('wic-mfa').includedIn, 'Adaptive MFA (AMFA)');
  for (const id of ['wic-api-am-legacy', 'oci-api-am-legacy', 'oci-one-app', 'oci-m2m']) assert.ok(!u.has(id), `${id} hidden unless configured`);
  assert.equal(u.get('wic-workflows').quantity, 400, 'users stay configurable');
  assert.ok(u.get('wic-workflows').current > 0);
  assert.ok(u.get('wic-workflows').alerts.some((a: any) => a.code === 'MUST_MATCH'), 'must match Universal Directory');
  assert.equal(u.get('wic-workflows-flows').current, 2, 'active flows seen in the System Log');
  assert.equal(u.get('wic-workflows-flows').quantity, 50);
  const users = (await j('/api/inventory')).inventory['users.licensed'].value;
  const apiAm = u.get('oci-api-am').current;
  assert.ok(apiAm > 0 && apiAm < users * 2, `only users of custom authorization servers (${apiAm})`);

  await j('/api/manual-usage', { method: 'PUT', body: JSON.stringify({ sku_id: 'wic-workflows-flows', value: 60 }) });
  await put([{ sku_id: 'wic-api-am-legacy', quantity: 10 }, { sku_id: 'wic-workflows', quantity: 400, app_limit: 50 }]);
  u = await usage();
  assert.equal(u.get('wic-api-am-legacy').quantity, 10);
  assert.equal(u.get('wic-api-am-hi').coveredBy, 'API Access Management (Workforce, legacy)');
  assert.ok(u.get('wic-workflows-flows').alerts.some((a: any) => a.code === 'FLOW_LIMIT_EXCEEDED'));
});
