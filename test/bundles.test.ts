import test from 'node:test';
import assert from 'node:assert/strict';
import { BUILTIN_SKUS } from '../src/catalog/catalog';
import { expandEntitlements, dedupeEntitlements, entitlementWarnings, EntLike } from '../src/usage/bundles';
import { rollingYearStart } from '../src/usage/service';

const ent = (sku_id: string, quantity: number, extra: Partial<EntLike> = {}): EntLike =>
  ({ id: 1, sku_id, quantity, term_start: null, term_months: null, app_limit: null, quantity2: null, label: null, notes: null, ...extra });

test('catalog: retired/legacy SKUs removed, API AM variants and NHI tokens present', () => {
  const ids = new Set(BUILTIN_SKUS.map(s => s.id));
  for (const gone of ['wic-asso', 'wic-sso-5', 'wic-sso-10', 'o4aa-connections', 'o4aa-advanced-connections', 'o4aa-authz-servers', 'platform-dynamicscale']) assert.ok(!ids.has(gone), gone);
  for (const here of ['wic-api-am-legacy', 'wic-api-am-hi', 'oci-api-am', 'plat-nhi-tokens', 'o4aa-users', 'wic-sso-apps', 'wic-lcm-apps']) assert.ok(ids.has(here), here);
  assert.equal(new Set(BUILTIN_SKUS.map(s => s.id)).size, BUILTIN_SKUS.length, 'unique ids');
});

test('Device Access and Access Gateway are measured from the inventory, not manual', () => {
  for (const id of ['wic-device-access', 'wic-access-gateway']) {
    const s = BUILTIN_SKUS.find(x => x.id === id)!;
    assert.equal(s.source.type, 'inventory');
  }
});

test('a suite expands into its components with the right quantities', () => {
  const eff = expandEntitlements([ent('suite-professional', 1000)], BUILTIN_SKUS);
  const get = (id: string) => eff.find(e => e.sku_id === id)!;
  assert.equal(get('wic-ud').quantity, 1000);
  assert.equal(get('wic-amfa').quantity, 1000);
  assert.equal(get('opa-resource-units').quantity, 500, 'half of the suite licenses');
  assert.equal(get('wic-ispm').quantity, 2);
  assert.equal(get('wic-workflows').quantity, 1000, 'workflow users follow the suite quantity');
  assert.equal(get('wic-workflows').app_limit, null, 'maximum (unlimited) flows');
  assert.ok(eff.every(e => e.includedIn === 'Professional Suite'));
  assert.ok(!eff.some(e => e.sku_id === 'suite-professional'), 'suite itself is not a SKU row');
  assert.equal(get('wic-sso').app_limit, null, 'unlimited apps');
});

test('Enterprise suite adds Human Identity API AM, Access Gateway and 100K tokens', () => {
  const eff = expandEntitlements([ent('suite-enterprise', 500)], BUILTIN_SKUS);
  assert.ok(eff.some(e => e.sku_id === 'wic-api-am-hi' && e.quantity === 500));
  assert.ok(eff.some(e => e.sku_id === 'wic-access-gateway'));
  assert.equal(eff.find(e => e.sku_id === 'oci-m2m')!.quantity, 100000);
  assert.equal(eff.find(e => e.sku_id === 'wic-ispm')!.quantity, 50);
});

test('legacy SKUs are flagged; Core Essentials limits workflows to 5 flows', () => {
  assert.deepEqual(BUILTIN_SKUS.filter(s => s.legacy).map(s => s.id).sort(), ['oci-api-am-legacy', 'oci-m2m', 'oci-one-app', 'wic-api-am-legacy']);
  const eff = expandEntitlements([ent('suite-core-essentials', 40)], BUILTIN_SKUS);
  assert.equal(eff.find(e => e.sku_id === 'wic-workflows')!.app_limit, 5);
});

test('duplicates are skipped and reported', () => {
  const r = dedupeEntitlements([{ sku_id: 'wic-ud' }, { sku_id: 'wic-sso' }, { sku_id: 'wic-ud' }]);
  assert.equal(r.kept.length, 2);
  assert.deepEqual(r.skipped.map(s => s.sku_id), ['wic-ud']);
});

test('warnings: several suites, MFA + Adaptive MFA, product already in a suite', () => {
  const w = entitlementWarnings([ent('suite-starter', 10), ent('suite-essentials', 10)], BUILTIN_SKUS);
  assert.ok(w.some(x => x.code === 'MULTIPLE_SUITES'));
  const w2 = entitlementWarnings([ent('wic-mfa', 5), ent('wic-amfa', 5)], BUILTIN_SKUS);
  assert.ok(w2.some(x => x.code === 'CO_SALE'));
  const w3 = entitlementWarnings([ent('suite-professional', 10), ent('wic-sso', 10)], BUILTIN_SKUS);
  assert.ok(w3.some(x => x.code === 'INCLUDED_IN_SUITE'));
  assert.equal(entitlementWarnings([ent('wic-ud', 10), ent('wic-sso', 10)], BUILTIN_SKUS).length, 0);
});

test('permanent annual subscriptions use rolling 12-month contract years', () => {
  assert.equal(rollingYearStart('2024-03-15', '2026-12-31'), '2026-03-15');
  assert.equal(rollingYearStart('2026-12-01', '2026-12-31'), '2026-12-01');
  assert.equal(rollingYearStart('2027-01-10', '2026-12-31'), '2027-01-10');
});

test('a combined suite (local catalog extension) maps the second quantity to Customer Identity aMAU', async () => {
  const { loadCatalog } = await import('../src/catalog/catalog');
  const cat = loadCatalog(true);
  const suite = cat.find(s => s.id === 'suite-pro-oci-b2b');
  if (!suite) return; // optional, local-only file
  const eff = expandEntitlements([ent('suite-pro-oci-b2b', 100, { quantity2: 20000, term_start: '2026-01-01' })], cat);
  assert.equal(eff.find(e => e.sku_id === 'wic-ud')!.quantity, 100);
  assert.equal(eff.find(e => e.sku_id === 'oci-enterprise')!.quantity, 20000);
  assert.equal(eff.find(e => e.sku_id === 'oci-enterprise')!.term_start, '2026-01-01');
});
