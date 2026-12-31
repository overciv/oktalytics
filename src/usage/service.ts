import type { Db } from '../db';
import { Sku, loadCatalog, getSku } from '../catalog/catalog';
import { computeAnnual, AnnualResult, Alert, addMonthsClamped } from './annual';
import { expandEntitlements, entitlementWarnings, EffectiveEnt, ConfigWarning } from './bundles';
import { getCollectedDays, distinctMembers, sumCounter } from '../store/metrics';
import { today as todayYmd } from '../util/dates';

export interface Entitlement {
  id: number;
  sku_id: string;
  quantity: number;
  term_start: string | null;
  /** null = permanent (no end date). Annual SKUs then use rolling 12-month contract years. */
  term_months: number | null;
  app_limit: number | null; // SSO 5/10, LCM 1 OIN app; null = unlimited
  quantity2: number | null; // second quantity of combined suites
  label: string | null;
  notes: string | null;
}

export async function listEntitlements(db: Db): Promise<Entitlement[]> {
  const r = await db.query<Entitlement>('SELECT id, sku_id, quantity, term_start, term_months, app_limit, quantity2, label, notes FROM entitlements ORDER BY sku_id, id');
  return r.rows.map(x => ({ ...x, term_start: x.term_start ? String(x.term_start).slice(0, 10) : null, quantity: Number(x.quantity), term_months: x.term_months === null ? null : Number(x.term_months), app_limit: x.app_limit === null ? null : Number(x.app_limit), quantity2: x.quantity2 === null ? null : Number(x.quantity2) }));
}

export async function latestInventory(db: Db): Promise<Record<string, { value: number; day: string }>> {
  const r = await db.query<{ key: string; value: number; day: string }>(
    `SELECT key, value, day FROM inventory_snapshots WHERE day = (SELECT MAX(day) FROM inventory_snapshots)`);
  const out: Record<string, { value: number; day: string }> = {};
  for (const row of r.rows) out[row.key] = { value: Number(row.value), day: String(row.day).slice(0, 10) };
  return out;
}

async function latestManual(db: Db, skuId: string): Promise<{ value: number; day: string } | null> {
  const r = await db.query<{ value: number; day: string }>('SELECT value, day FROM manual_usage WHERE sku_id = $1 ORDER BY day DESC LIMIT 1', [skuId]);
  return r.rows[0] ? { value: Number(r.rows[0].value), day: String(r.rows[0].day).slice(0, 10) } : null;
}

export interface SkuUsage {
  sku: Sku;
  entitlement: Entitlement | null;
  quantity: number | null; // summed across entitlements of this SKU
  current: number | null;
  pct: number | null;
  status: 'ok' | 'warning' | 'over' | 'unconfigured' | 'nodata' | 'info';
  asOf: string | null;
  basis: string; // human readable: where the number comes from
  annual?: AnnualResult;
  alerts: Alert[];
  /** Name of the suite that includes this SKU (its quantity comes from the suite) */
  includedIn?: string;
  /** Quantity is unlimited (suite component without a cap) */
  unlimited?: boolean;
  /** Application limit (SSO / LCM): number, or null = unlimited; undefined = not applicable */
  appLimit?: number | null;
  /** Number of users above the SSO app limit (needs INVENTORY_DEEP) */
  overLimitUsers?: number;
  /** Not configured, but the same usage is covered by this configured SKU */
  coveredBy?: string;
  /** Annual SKU with no end date: measured over rolling 12-month contract years */
  permanent?: boolean;
  /** Usage over time (point-in-time SKUs; annual SKUs expose annual.buckets) */
  history: { day: string; value: number }[];
}

/** Active (or next) entitlement for an annual SKU: the term containing today, else the most recent. */
function pickTerm<T extends Entitlement>(es: T[], today: string): T | null {
  const withStart = es.filter(e => e.term_start);
  if (!withStart.length) return es[0] || null;
  const sorted = withStart.sort((a, b) => String(b.term_start).localeCompare(String(a.term_start)));
  return sorted.find(e => String(e.term_start) <= today) || sorted[sorted.length - 1];
}

/** Start of the contract year containing `today` for a permanent (no end date) entitlement anchored on `termStart`. */
export function rollingYearStart(termStart: string, today: string): string {
  if (termStart > today) return termStart;
  let i = 0;
  while (addMonthsClamped(termStart, (i + 1) * 12) <= today) i++;
  return addMonthsClamped(termStart, i * 12);
}

async function inventoryHistory(db: Db, keys: string[], days = 120): Promise<Map<string, { day: string; value: number }[]>> {
  const out = new Map<string, { day: string; value: number }[]>();
  if (!keys.length) return out;
  const r = await db.query<{ key: string; day: string; value: number }>(
    `SELECT key, day, value FROM inventory_snapshots WHERE key = ANY($1) AND day >= (CURRENT_DATE - $2::int) ORDER BY day`, [keys, days]);
  for (const x of r.rows) (out.get(x.key) || out.set(x.key, []).get(x.key)!).push({ day: String(x.day).slice(0, 10), value: Number(x.value) });
  return out;
}

export interface UsageResult { usage: SkuUsage[]; warnings: ConfigWarning[] }

export async function computeUsage(db: Db, now: Date = new Date()): Promise<SkuUsage[]> {
  return (await computeUsageFull(db, now)).usage;
}

export async function computeUsageFull(db: Db, now: Date = new Date()): Promise<UsageResult> {
  const today = todayYmd(now);
  const catalog = loadCatalog();
  const stored = await listEntitlements(db);
  const warnings = entitlementWarnings(stored, catalog);
  const entitlements: EffectiveEnt[] = expandEntitlements(stored, catalog);
  const inv = await latestInventory(db);
  const collected = await getCollectedDays(db, 'all');
  const byId = new Map(catalog.map(s => [s.id, s]));
  const keys = new Set<string>();
  for (const s of catalog) if (s.source.type === 'inventory') { keys.add(s.source.key); if (s.source.fallbackKey) keys.add(s.source.fallbackKey); }
  const invHist = await inventoryHistory(db, [...keys]);
  const manualHist = await db.query<{ sku_id: string; day: string; value: number }>('SELECT sku_id, day, value FROM manual_usage ORDER BY day');
  const manualBy = new Map<string, { day: string; value: number }[]>();
  for (const x of manualHist.rows) (manualBy.get(x.sku_id) || manualBy.set(x.sku_id, []).get(x.sku_id)!).push({ day: String(x.day).slice(0, 10), value: Number(x.value) });
  const out: SkuUsage[] = [];
  const effQty = new Map<string, number>();

  /** Companion metric measured against the parent's limit: applications (SSO apps per user, LCM OIN apps) or active workflows. */
  async function addCompanion(parent: Sku, ent: EffectiveEnt | null, includedIn?: string): Promise<void> {
    const comp = catalog.find(c => c.companionOf === parent.id);
    if (!comp || !ent || comp.source.type !== 'inventory') return;
    const flows = comp.unit === 'flows';
    const limit = ent.app_limit; // null = unlimited
    const measured = inv[comp.source.key];
    const manual = comp.manualEntry ? await latestManual(db, comp.id) : null;
    const useManual = !!manual && (!measured || manual.day >= measured.day);
    const hit = useManual ? manual! : measured;
    const cu: SkuUsage = { sku: comp, entitlement: ent, quantity: limit, current: hit ? hit.value : null, pct: null, status: 'nodata', asOf: hit?.day || null,
      basis: useManual ? 'Manually entered value.'
        : hit ? (flows ? 'Lower bound: flows activated or run in the last 90 days of the System Log.' : `Inventory snapshot (${comp.source.key}).`)
        : flows ? 'No active workflow seen in the System Log: enter the number in Entitlements > Manual usage.'
        : 'No data yet: this metric needs INVENTORY_DEEP=true and a collection run.',
      alerts: [], includedIn, unlimited: limit === null || undefined, appLimit: limit,
      history: (useManual ? manualBy.get(comp.id) : invHist.get(comp.source.key)) || [] };
    if (hit) {
      if (limit === null) cu.status = 'info';
      else {
        cu.pct = (hit.value / limit) * 100;
        cu.status = hit.value > limit ? 'over' : cu.pct >= 90 ? 'warning' : 'ok';
        const overKey = comp.overLimitKeys?.[limit];
        const over = overKey ? inv[overKey]?.value : undefined;
        if (over !== undefined) cu.overLimitUsers = over;
        if (hit.value > limit) cu.alerts.push(flows
          ? { code: 'FLOW_LIMIT_EXCEEDED', level: 'critical', params: { limit, flows: Math.round(hit.value) }, message: `${Math.round(hit.value)} active workflows exceed the limit of ${limit}.` }
          : !comp.overLimitKeys // counts applications of the org (LCM OIN apps), not applications per user
          ? { code: 'APP_COUNT_EXCEEDED', level: 'critical', params: { limit, apps: Math.round(hit.value) }, message: `${Math.round(hit.value)} applications in use exceed the limit of ${limit}.` }
          : { code: 'APP_LIMIT_EXCEEDED', level: 'critical', params: { limit, users: over ?? null },
              message: `${over !== undefined ? `${Math.round(over).toLocaleString('en-US')} user(s) have` : 'Some users have'} more than ${limit} applications assigned (highest: ${Math.round(hit.value)}).` });
      }
    }
    out.push(cu);
  }

  for (const sku of catalog) {
    if (sku.bundle) continue; // suites are bundles: their components are measured instead
    const rowsOf = (id: string) => {
      const rows = entitlements.filter(e => e.sku_id === id);
      return rows.some(e => e.includedIn) ? rows.filter(e => e.includedIn) : rows; // the suite wins over a duplicate direct row
    };
    const total = (rows: EffectiveEnt[]) => rows.reduce((x, e) => x + (e.unlimited ? Infinity : e.quantity), 0);
    let es: EffectiveEnt[] = rowsOf(sku.id);
    // A SKU that includes this one (Adaptive MFA includes MFA) entitles at least the same quantity.
    for (const sup of catalog.filter(c => c.includes?.includes(sku.id))) {
      const rows = rowsOf(sup.id);
      if (rows.length && (!es.length || total(rows) > total(es))) es = rows.map(e => ({ ...e, id: -1, sku_id: sku.id, app_limit: null, includedIn: e.includedIn || sup.name }));
    }
    // A SKU that comes with another one (Universal Directory: 5 workflows) applies when it is not configured itself.
    if (!es.length) {
      for (const base of catalog) {
        const grant = base.grants?.find(g => g.sku === sku.id);
        const rows = grant ? rowsOf(base.id) : [];
        if (grant && rows.length) { es = rows.map(e => ({ ...e, id: -1, sku_id: sku.id, app_limit: grant.appLimit, includedIn: e.includedIn || base.name })); break; }
      }
    }
    const unlimited = es.length > 0 && es.every(e => e.unlimited);
    const quantity = es.length && !unlimited ? es.reduce((x, e) => x + e.quantity, 0) : null;
    if (quantity !== null) effQty.set(sku.id, quantity);
    const includedIn = es.find(e => e.includedIn)?.includedIn;
    const usage: SkuUsage = { sku, entitlement: null, quantity, current: null, pct: null, status: 'unconfigured', asOf: null, basis: '', alerts: [], history: [], includedIn, unlimited: unlimited || undefined };
    if (sku.companionOf) continue; // handled with its parent
    if (sku.legacy && !es.length) continue; // legacy SKUs are only shown when configured
    if (!es.length && sku.coveredBy && !(sku.coveredUnlessKey && (inv[sku.coveredUnlessKey]?.value || 0) > 0)) {
      const by = sku.coveredBy.find(id => entitlements.some(e => e.sku_id === id));
      if (by) usage.coveredBy = byId.get(by)?.name || by;
    }

    if (sku.period === 'annual' && sku.source.type !== 'manual') {
      const ent = pickTerm(es, today);
      usage.entitlement = ent;
      if (!ent || !ent.term_start) {
        usage.basis = ent ? 'Set the contract start date to measure this SKU.' : 'Not configured (add the SKU in Entitlements to track it).';
        usage.status = ent ? 'warning' : 'unconfigured';
        if (ent && !ent.term_start) usage.alerts.push({ code: 'NO_TERM_START', level: 'warning', message: 'This annual SKU needs a contract start date (Order Form start).' });
        out.push(usage);
        await addCompanion(sku, ent, includedIn);
        continue;
      }
      const permanent = ent.term_months === null;
      const termStart = permanent ? rollingYearStart(ent.term_start, today) : ent.term_start;
      const termMonths = permanent ? 12 : ent.term_months!;
      usage.permanent = permanent || undefined;
      const measureMonth = async (start: string, end: string) => {
        if (sku.source.type === 'm2m') return sumCounter(db, 'all', 'm2mTokens', start, end);
        return distinctMembers(db, 'all', sku.source.type === 'apiam' ? 'apiam' : 'amau', start, end);
      };
      const months = new Map<string, number>();
      for (let i = 0; i < termMonths; i++) {
        const st = addMonthsClamped(termStart, i);
        if (st > today) break;
        const e = addMonthsClamped(termStart, i + 1);
        const clipEnd = e <= today ? e : new Date(Date.parse(today + 'T00:00:00Z') + 86400000).toISOString().slice(0, 10);
        months.set(`${st}|${clipEnd}`, await measureMonth(st, clipEnd));
      }
      const q = quantity ?? 0;
      const annual = computeAnnual({
        termStart, termMonths, quantity: q, today,
        measure: (st, e) => months.get(`${st}|${e}`) ?? 0, collectedDays: collected,
        unit: sku.unit === 'tokens' ? 'tokens' : 'aMAU',
      });
      usage.annual = annual;
      usage.current = annual.consumed;
      usage.pct = q > 0 ? (annual.consumed / q) * 100 : null;
      usage.asOf = today;
      usage.alerts = [...annual.alerts];
      usage.basis = sku.source.type === 'm2m'
        ? 'Client-credentials access tokens in the contract year (System Log).'
        : sku.source.type === 'apiam'
        ? 'Distinct users with a token on a non-default custom authorization server, per contract month, summed over the contract year (System Log).'
        : 'Distinct active users per contract month summed over the contract year (System Log; approximates the official aMAU).';
      if (permanent) usage.basis += ' No end date configured: measured over rolling 12-month contract years from the start date.';
      if (unlimited || quantity === null) usage.status = 'info';
      else usage.status = annual.consumed > q ? 'over'
        : annual.projectedEnd !== null && annual.projectedEnd > q ? 'warning'
        : !annual.dataComplete ? 'warning' : 'ok';

      if (sku.addOnOfBase && q > 0) {
        const baseQty = entitlements.filter(e => byId.get(e.sku_id)?.isBase).reduce((x, e) => x + e.quantity, 0);
        if (baseQty > 0 && q > baseQty) {
          usage.alerts.push({ code: 'ADDON_EXCEEDS_BASE', level: 'warning', message: `Add-on quantity (${q.toLocaleString('en-US')}) exceeds the base SKU aMAU quantity (${baseQty.toLocaleString('en-US')}); the PSRG requires add-on aMAU not to exceed the base.` });
        }
      }
      out.push(usage);
      await addCompanion(sku, ent, includedIn);
      continue;
    }

    // Point-in-time SKUs (and annual SKUs that can only be entered manually)
    const ent = es[0] || null;
    usage.entitlement = ent;
    let value: number | null = null;
    let histKey: string | null = null;
    if (sku.source.type === 'inventory') {
      const primary = inv[sku.source.key];
      const fb = sku.source.fallbackKey ? inv[sku.source.fallbackKey] : undefined;
      const hit = primary || fb;
      histKey = primary ? sku.source.key : (sku.source.fallbackKey || sku.source.key);
      if (hit) {
        value = hit.value; usage.asOf = hit.day;
        usage.basis = primary ? `Inventory snapshot (${sku.source.key}).` : `Upper bound: no ${sku.source.key} data, using ${sku.source.fallbackKey}.`;
      } else {
        usage.basis = sku.deep ? 'No data yet: this metric needs INVENTORY_DEEP=true and a collection run.' : 'No inventory data collected yet.';
      }
    }
    if (sku.usersNeedFlows) {
      const m = await latestManual(db, 'wic-workflows-flows');
      if (m && m.value === 0) { value = 0; usage.basis = 'No active workflow (manual flow count is 0).'; }
      else if (!m && !inv['workflows.flows_seen_active'] && !es.length) { value = null; usage.basis = 'No active workflow seen in the System Log.'; }
    }
    const manual = await latestManual(db, sku.id);
    if (manual && (value === null || sku.source.type === 'manual' || (usage.asOf && manual.day >= usage.asOf))) {
      value = manual.value; usage.asOf = manual.day; usage.basis = 'Manually entered value.';
    } else if (sku.source.type === 'manual' && !manual) {
      usage.basis = 'Cannot be derived from the Okta API: enter the value manually (Entitlements > Manual usage).';
    }
    usage.current = value;
    usage.history = (sku.source.type === 'manual' ? manualBy.get(sku.id) : (histKey ? invHist.get(histKey) : undefined)) || [];
    if (sku.source.type === 'inventory' && manualBy.has(sku.id)) usage.history = manualBy.get(sku.id)!;
    if (unlimited) {
      usage.status = value === null ? 'nodata' : 'info';
    } else if (value !== null && quantity !== null && quantity > 0) {
      usage.pct = (value / quantity) * 100;
      usage.status = value > quantity ? 'over' : usage.pct >= 90 ? 'warning' : 'ok';
      if (value > quantity) usage.alerts.push({ code: 'OVER_ENTITLEMENT', level: 'critical', params: { consumed: Math.round(value), quantity, unit: sku.unit === 'amau' ? 'aMAU' : sku.unit }, message: `Usage ${Math.round(value).toLocaleString('en-US')} exceeds the entitlement of ${quantity.toLocaleString('en-US')}.` });
    } else if (value === null) {
      usage.status = quantity !== null ? 'nodata' : 'unconfigured';
    } else {
      usage.status = quantity === null ? 'unconfigured' : 'info';
    }
    if (sku.quality === 'proxy' && value !== null) usage.alerts.push({ code: 'PROXY', level: 'info', message: 'Approximation of the official measurement; confirm with Subscription/Compliance Manager before commercial decisions.' });
    if (sku.appLimitOptions) usage.appLimit = ent ? ent.app_limit : null;
    out.push(usage);
    await addCompanion(sku, ent, includedIn);
  }

  // Quantities that cannot exceed another SKU's quantity (LCM <= UD, API AM / Access Gateway <= SSO)
  for (const u of out) {
    const cap = u.sku.cappedBy;
    if (cap && u.quantity !== null && effQty.has(cap) && u.quantity > effQty.get(cap)!) {
      u.alerts.push({ code: 'CAPPED_BY', level: 'warning', params: { other: byId.get(cap)?.name || cap },
        message: `The quantity cannot exceed the ${byId.get(cap)?.name || cap} quantity (${effQty.get(cap)!.toLocaleString('en-US')}).` });
    }
    const match = u.sku.mustMatch;
    if (match && u.quantity !== null && effQty.has(match) && u.quantity !== effQty.get(match)) {
      u.alerts.push({ code: 'MUST_MATCH', level: 'warning', params: { other: byId.get(match)?.name || match },
        message: `The quantity must match the ${byId.get(match)?.name || match} quantity (${effQty.get(match)!.toLocaleString('en-US')}).` });
    }
  }
  return { usage: out, warnings };
}

export { getSku };
