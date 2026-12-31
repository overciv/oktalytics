import type { Sku } from '../catalog/catalog';

/** Entitlement row as stored (see usage/service.ts). */
export interface EntLike {
  id: number;
  sku_id: string;
  quantity: number;
  term_start: string | null;
  /** null = permanent (no end date) */
  term_months: number | null;
  app_limit: number | null;
  quantity2: number | null;
  label: string | null;
  notes: string | null;
}

/** A row after suites are expanded into their components. */
export interface EffectiveEnt extends EntLike {
  /** Name of the suite that provides this component */
  includedIn?: string;
  /** Component without a known cap (included, quantity not limited by the suite) */
  unlimited?: boolean;
}

export interface ConfigWarning { code: string; message: string; skus: string[] }

/** Replace each suite row with one row per component (suites are bundles, not separate SKUs). */
export function expandEntitlements(entitlements: EntLike[], catalog: Sku[]): EffectiveEnt[] {
  const byId = new Map(catalog.map(s => [s.id, s]));
  const out: EffectiveEnt[] = [];
  for (const e of entitlements) {
    const sku = byId.get(e.sku_id);
    if (!sku) continue;
    if (!sku.bundle) {
      out.push({ ...e });
      continue;
    }
    for (const b of sku.bundle) {
      const c = byId.get(b.sku);
      if (!c) continue; // component not in this catalog
      let q = 0, unlimited = false;
      if (b.qty === 'unlimited') unlimited = true;
      else if (typeof b.qty === 'number') q = b.qty;
      else if (b.qty === 'half') q = e.quantity / 2;
      else if (b.qty === 'secondary') q = e.quantity2 ?? 0;
      else if (c.unit === 'users' || c.unit === 'amau') q = e.quantity;
      else unlimited = true; // flows / integrations / units without a stated cap
      out.push({ ...e, id: -1, sku_id: c.id, quantity: q, unlimited, app_limit: b.appLimit === undefined ? null : b.appLimit, quantity2: null, includedIn: sku.name });
    }
  }
  return out;
}

/** Keep the first row of each SKU; report the rest as skipped. */
export function dedupeEntitlements<T extends { sku_id: string }>(items: T[]): { kept: T[]; skipped: T[] } {
  const seen = new Set<string>();
  const kept: T[] = [], skipped: T[] = [];
  for (const i of items) (seen.has(i.sku_id) ? skipped : (seen.add(i.sku_id), kept)).push(i);
  return { kept, skipped };
}

/** Configuration warnings: co-sale restrictions, several suites, products already included in a suite. */
export function entitlementWarnings(entitlements: EntLike[], catalog: Sku[]): ConfigWarning[] {
  const byId = new Map(catalog.map(s => [s.id, s]));
  const name = (id: string) => byId.get(id)?.name || id;
  const warnings: ConfigWarning[] = [];
  const direct = entitlements.filter(e => byId.has(e.sku_id));
  const suites = direct.filter(e => byId.get(e.sku_id)!.bundle);
  if (suites.length > 1) {
    warnings.push({ code: 'MULTIPLE_SUITES', skus: suites.map(s => s.sku_id),
      message: `Different suites cannot be co-sold together: ${suites.map(s => name(s.sku_id)).join(', ')}.` });
  }
  const eff = expandEntitlements(entitlements, catalog);
  const groups = new Map<string, Set<string>>();
  for (const e of eff) {
    const g = byId.get(e.sku_id)?.group;
    if (!g || g === 'suite') continue;
    (groups.get(g) || groups.set(g, new Set()).get(g)!).add(e.sku_id);
  }
  for (const ids of groups.values()) {
    if (ids.size > 1) warnings.push({ code: 'CO_SALE', skus: [...ids], message: `${[...ids].map(name).join(' and ')} cannot be co-sold: keep only one.` });
  }
  for (const e of direct) {
    if (byId.get(e.sku_id)!.bundle) continue;
    const inc = eff.find(x => x.sku_id === e.sku_id && x.includedIn);
    if (inc) warnings.push({ code: 'INCLUDED_IN_SUITE', skus: [e.sku_id], message: `${name(e.sku_id)} is already included in ${inc.includedIn}; it cannot be bought alongside the suite (some exceptions apply, see the Product Subscription Reference Guide).` });
  }
  return warnings;
}
