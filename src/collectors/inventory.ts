import type { Db } from '../db';
import { config } from '../config';
import { OktaHttp } from '../okta/client';

/**
 * Inventory collector: point-in-time counts read from the Okta Management API (not the System Log).
 * Every probe is independent and best-effort: a missing scope or API error is recorded, never fatal.
 * NOTE: endpoint shapes follow the public Okta Management API docs but could not be verified against a live tenant yet
 * (see docs/TODO.md "Verify on first real tenant").
 */

const LICENSED = new Set(['ACTIVE', 'RECOVERY', 'LOCKED_OUT', 'PASSWORD_EXPIRED', 'SUSPENDED']);

export interface InventoryResult {
  values: Record<string, number>;
  notes: string[];
}

async function probe(name: string, notes: string[], fn: () => Promise<void>) {
  try {
    await fn();
  } catch (e: any) {
    const hint = e?.status === 403 || e?.status === 401 ? ' (missing scope or permission?)' : '';
    notes.push(`${name}: ${e?.message || e}${hint}`);
  }
}

export async function collectInventory(http: OktaHttp): Promise<InventoryResult> {
  const values: Record<string, number> = {};
  const notes: string[] = [];

  // Users by status. The list endpoint returns every user except DEPROVISIONED unless filtered.
  await probe('users', notes, async () => {
    const byStatus: Record<string, number> = {};
    let n = 0;
    outer: for await (const page of http.pages<{ status: string }>('/api/v1/users?limit=200')) {
      for (const u of page) {
        byStatus[u.status] = (byStatus[u.status] || 0) + 1;
        if (++n >= config.collector.inventoryMaxUsers) {
          notes.push(`users: stopped at INVENTORY_MAX_USERS=${config.collector.inventoryMaxUsers}; counts are a lower bound`);
          break outer;
        }
      }
    }
    let licensed = 0;
    for (const [s, c] of Object.entries(byStatus)) {
      values[`users.status.${s.toLowerCase()}`] = c;
      if (LICENSED.has(s)) licensed += c;
    }
    values['users.licensed'] = licensed;
    values['users.total'] = n;
  });

  // Applications
  let apps: any[] = [];
  await probe('apps', notes, async () => {
    for await (const page of http.pages<any>('/api/v1/apps?limit=200')) apps = apps.concat(page);
    const active = apps.filter(a => a.status === 'ACTIVE');
    values['apps.total'] = apps.length;
    values['apps.active'] = active.length;
    values['apps.provisioning_enabled'] = active.filter(a => Array.isArray(a.features) && a.features.length > 0).length;
    values['apps.oidc'] = active.filter(a => a.signOnMode === 'OPENID_CONNECT').length;
  });

  // Authorization servers
  await probe('authorizationServers', notes, async () => {
    let all: any[] = [];
    for await (const page of http.pages<any>('/api/v1/authorizationServers?limit=200')) all = all.concat(page);
    values['authservers.total'] = all.length;
    values['authservers.custom'] = all.filter(a => a.id !== 'default' && a.status !== 'INACTIVE').length;
  });

  // Deep: distinct users with at least one app assignment (SSO proxy) / provisioning-app assignment (LCM proxy)
  if (config.collector.inventoryDeep && apps.length > 0) {
    await probe('app assignments', notes, async () => {
      const sso = new Set<string>();
      const prov = new Set<string>();
      for (const app of apps.filter(a => a.status === 'ACTIVE')) {
        const isProvisioning = Array.isArray(app.features) && app.features.length > 0;
        const url = `/api/v1/apps/${encodeURIComponent(app.id)}/users?limit=500`;
        try {
          for await (const page of http.pages<{ id: string; scope?: string }>(url)) {
            for (const au of page) {
              if (au.scope === 'USER' && app.signOnMode === 'BOOKMARK') continue; // self-assigned personal apps do not count
              sso.add(au.id);
              if (isProvisioning) prov.add(au.id);
            }
          }
        } catch (e: any) {
          notes.push(`app ${app.id}: ${e?.message || e}`);
        }
      }
      values['users.sso_assigned'] = sso.size;
      values['users.provisioning_assigned'] = prov.size;
    });
  }
  return { values, notes };
}

export async function saveInventory(db: Db, day: string, values: Record<string, number>): Promise<void> {
  for (const [key, value] of Object.entries(values)) {
    await db.query(
      `INSERT INTO inventory_snapshots (day, key, value) VALUES ($1, $2, $3)
       ON CONFLICT (day, key) DO UPDATE SET value = EXCLUDED.value`,
      [day, key, value]
    );
  }
}
