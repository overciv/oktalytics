import type { Db } from '../db';
import { Sku, loadCatalog, getSku } from '../catalog/catalog';
import { computeAnnual, AnnualResult, Alert } from './annual';
import { getCollectedDays, distinctMembers, sumCounter } from '../store/metrics';
import { today as todayYmd } from '../util/dates';

export interface Entitlement {
  id: number;
  sku_id: string;
  quantity: number;
  term_start: string | null;
  term_months: number;
  label: string | null;
  notes: string | null;
}

export async function listEntitlements(db: Db): Promise<Entitlement[]> {
  const r = await db.query<Entitlement>('SELECT id, sku_id, quantity, term_start, term_months, label, notes FROM entitlements ORDER BY sku_id, id');
  return r.rows.map(x => ({ ...x, term_start: x.term_start ? String(x.term_start).slice(0, 10) : null, quantity: Number(x.quantity) }));
}

export async function latestInventory(db: Db): Promise<Record<string, { value: number; day: string }>> {
  const r = await db.query<{ key: string; value: number; day: string }>(
    `SELECT DISTINCT ON (key) key, value, day FROM inventory_snapshots ORDER BY key, day DESC`);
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
}

/** Active (or next) entitlement for an annual SKU: the term containing today, else the most recent. */
function pickTerm(es: Entitlement[], today: string): Entitlement | null {
  const withStart = es.filter(e => e.term_start);
  if (!withStart.length) return es[0] || null;
  const sorted = withStart.sort((a, b) => String(b.term_start).localeCompare(String(a.term_start)));
  return sorted.find(e => String(e.term_start) <= today) || sorted[sorted.length - 1];
}

export async function computeUsage(db: Db, now: Date = new Date()): Promise<SkuUsage[]> {
  const today = todayYmd(now);
  const catalog = loadCatalog();
  const entitlements = await listEntitlements(db);
  const inv = await latestInventory(db);
  const collected = await getCollectedDays(db, 'all');

  // OCI add-ons cannot exceed the base aMAU quantity
  const byId = new Map(catalog.map(s => [s.id, s]));
  const out: SkuUsage[] = [];

  for (const sku of catalog) {
    const es = entitlements.filter(e => e.sku_id === sku.id);
    const quantity = es.length ? es.reduce((s, e) => s + e.quantity, 0) : null;
    const usage: SkuUsage = { sku, entitlement: null, quantity, current: null, pct: null, status: 'unconfigured', asOf: null, basis: '', alerts: [] };

    if (sku.period === 'annual') {
      const ent = pickTerm(es, today);
      usage.entitlement = ent;
      if (!ent || !ent.term_start) {
        usage.basis = ent ? 'Set the contract start date to measure this SKU.' : 'Not configured (add the SKU in Entitlements to track it).';
        usage.status = ent ? 'warning' : 'unconfigured';
        if (ent && !ent.term_start) usage.alerts.push({ code: 'NO_TERM_START', level: 'warning', message: 'This annual SKU needs a contract start date (Order Form start).' });
        out.push(usage);
        continue;
      }
      const measureMonth = async (start: string, end: string) => {
        if (sku.source.type === 'm2m') return sumCounter(db, 'all', 'm2mTokens', start, end);
        return distinctMembers(db, 'all', 'amau', start, end);
      };
      // computeAnnual is synchronous: precompute each month's measure
      const months = new Map<string, number>();
      const { addMonthsClamped } = await import('./annual');
      for (let i = 0; i < ent.term_months; i++) {
        const s = addMonthsClamped(ent.term_start, i);
        if (s > today) break;
        const e = addMonthsClamped(ent.term_start, i + 1);
        const clipEnd = e <= today ? e : new Date(Date.parse(today + 'T00:00:00Z') + 86400000).toISOString().slice(0, 10);
        months.set(`${s}|${clipEnd}`, await measureMonth(s, clipEnd));
      }
      const annual = computeAnnual({
        termStart: ent.term_start, termMonths: ent.term_months, quantity: ent.quantity, today,
        measure: (s, e) => months.get(`${s}|${e}`) ?? 0, collectedDays: collected,
        unit: sku.unit === 'tokens' ? 'tokens' : 'aMAU',
      });
      usage.annual = annual;
      usage.current = annual.consumed;
      usage.quantity = ent.quantity;
      usage.pct = ent.quantity > 0 ? (annual.consumed / ent.quantity) * 100 : null;
      usage.asOf = today;
      usage.alerts = [...annual.alerts];
      usage.basis = sku.source.type === 'm2m'
        ? 'Client-credentials access tokens in the contract year (System Log).'
        : 'Distinct active users per contract month summed over the contract year (System Log; approximates the official aMAU).';
      usage.status = annual.consumed > ent.quantity ? 'over'
        : annual.projectedEnd !== null && annual.projectedEnd > ent.quantity ? 'warning'
        : !annual.dataComplete ? 'warning' : 'ok';

      // add-on cannot exceed base
      if (sku.addOnOfBase && ent.quantity > 0) {
        const baseQty = es.length && catalog.some(b => b.isBase)
          ? entitlements.filter(e => byId.get(e.sku_id)?.isBase).reduce((s, e) => s + e.quantity, 0)
          : 0;
        if (baseQty > 0 && ent.quantity > baseQty) {
          usage.alerts.push({ code: 'ADDON_EXCEEDS_BASE', level: 'warning', message: `Add-on quantity (${ent.quantity.toLocaleString('en-US')}) exceeds the base SKU aMAU quantity (${baseQty.toLocaleString('en-US')}); the PSRG requires add-on aMAU not to exceed the base.` });
        }
      }
      out.push(usage);
      continue;
    }

    // Point-in-time SKUs
    const ent = es[0] || null;
    usage.entitlement = ent;
    let value: number | null = null;
    if (sku.source.type === 'inventory') {
      const primary = inv[sku.source.key];
      const fb = sku.source.fallbackKey ? inv[sku.source.fallbackKey] : undefined;
      const hit = primary || fb;
      if (hit) {
        value = hit.value; usage.asOf = hit.day;
        usage.basis = primary ? `Inventory snapshot (${sku.source.key}).` : `Upper bound: no ${sku.source.key} data, using ${sku.source.fallbackKey}.`;
      } else {
        usage.basis = 'No inventory data collected yet.';
      }
    }
    // Manual values override the automatic ones when more recent or when there is no automatic source
    const manual = await latestManual(db, sku.id);
    if (manual && (value === null || sku.source.type === 'manual' || (usage.asOf && manual.day >= usage.asOf))) {
      value = manual.value; usage.asOf = manual.day; usage.basis = 'Manually entered value.';
    } else if (sku.source.type === 'manual' && !manual) {
      usage.basis = 'Not measurable from the Okta API: enter the value manually.';
    }
    usage.current = value;
    if (value !== null && quantity !== null && quantity > 0) {
      usage.pct = (value / quantity) * 100;
      usage.status = value > quantity ? 'over' : usage.pct >= 90 ? 'warning' : 'ok';
      if (value > quantity) usage.alerts.push({ code: 'OVER_ENTITLEMENT', level: 'critical', message: `Usage ${Math.round(value).toLocaleString('en-US')} exceeds the entitlement of ${quantity.toLocaleString('en-US')}.` });
    } else if (value === null) {
      usage.status = quantity !== null ? 'nodata' : 'unconfigured';
    } else {
      usage.status = quantity === null ? 'unconfigured' : 'info';
    }
    if (sku.quality === 'proxy' && value !== null) usage.alerts.push({ code: 'PROXY', level: 'info', message: 'Approximation of the official measurement; confirm with Subscription/Compliance Manager before commercial decisions.' });
    out.push(usage);
  }
  return out;
}

export { getSku };
