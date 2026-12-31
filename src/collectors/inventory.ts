import type { Db } from '../db';
import { config } from '../config';
import { OktaHttp } from '../okta/client';

/**
 * Inventory collector: point-in-time counts read from the Okta Management API (not the System Log).
 * Every probe is independent and best-effort: a missing scope or API error is recorded, never fatal.
 * NOTE: endpoint shapes follow the public Okta Management API docs but could not be verified against a live tenant yet
 * (see docs/TODO.md "Verify on first real tenant").
 */

/** Okta first-party applications (End-User Dashboard, Browser Plugin, Admin Console, Workflows): not counted as SSO applications. */
const OKTA_FIRST_PARTY = new Set(['okta_enduser', 'okta_browser_plugin', 'saasure', 'okta_flow_sso']);
/** Provisioning integrations that are not OIN apps for the "LCM, 1 OIN app" limit (custom SCIM/templates, Org2Org, directories). */
const CUSTOM_PROVISIONING = /^(template_|okta_org2org|active_directory|ldap)/i;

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

  // OIDC clients covered by an active access policy of a custom authorization server (API Access Management, human flows)
  let apiAmAllClients = false;
  const apiAmClients = new Set<string>();
  if (config.collector.inventoryDeep) {
    await probe('API Access Management policies', notes, async () => {
      const servers: any[] = [];
      for await (const page of http.pages<any>('/api/v1/authorizationServers?limit=200')) servers.push(...page);
      let policyCount = 0;
      for (const as of servers.filter(x => x.status !== 'INACTIVE')) {
        for await (const page of http.pages<any>(`/api/v1/authorizationServers/${encodeURIComponent(as.id)}/policies?limit=200`)) {
          for (const pol of page) {
            if (pol.status === 'INACTIVE') continue;
            policyCount++;
            const inc: string[] = pol.conditions?.clients?.include || [];
            if (inc.includes('ALL_CLIENTS')) apiAmAllClients = true;
            inc.filter(c => c !== 'ALL_CLIENTS').forEach(c => apiAmClients.add(c));
          }
        }
      }
      values['authservers.active_policies'] = policyCount;
    });
  }

  // Deep: per-application user listing. Okta first-party apps and self-assigned personal apps do not count.
  if (config.collector.inventoryDeep && apps.length > 0) {
    const oda = new RegExp(config.collector.odaAppPattern, 'i');
    const oag = new RegExp(config.collector.oagAppPattern, 'i');
    await probe('app assignments', notes, async () => {
      const perUserApps = new Map<string, number>(); // SSO: number of apps per user
      const prov = new Set<string>(), odaUsers = new Set<string>(), oagUsers = new Set<string>(), apiAmUsers = new Set<string>();
      const lcmIntegrations = new Set<string>();
      for (const app of apps.filter(a => a.status === 'ACTIVE' && !OKTA_FIRST_PARTY.has(String(a.name)))) {
        const isProvisioning = Array.isArray(app.features) && app.features.length > 0;
        const text = `${app.name || ''} ${app.label || ''}`;
        const isOda = oda.test(text), isOag = oag.test(text);
        const clientId = app.credentials?.oauthClient?.client_id || app.id;
        const isApiAm = app.signOnMode === 'OPENID_CONNECT' && (apiAmAllClients || apiAmClients.has(clientId) || apiAmClients.has(app.id));
        const url = `/api/v1/apps/${encodeURIComponent(app.id)}/users?limit=500`;
        let assigned = 0;
        try {
          for await (const page of http.pages<{ id: string; scope?: string }>(url)) {
            for (const au of page) {
              if (au.scope === 'USER' && app.signOnMode === 'BOOKMARK') continue; // self-assigned personal apps do not count
              assigned++;
              if (!isOda && !isOag) perUserApps.set(au.id, (perUserApps.get(au.id) || 0) + 1);
              if (isProvisioning) prov.add(au.id);
              if (isOda) odaUsers.add(au.id);
              if (isOag) oagUsers.add(au.id);
              if (isApiAm) apiAmUsers.add(au.id);
            }
          }
        } catch (e: any) {
          notes.push(`app ${app.id}: ${e?.message || e}`);
        }
        // LCM OIN apps: distinct integrations (tenants of the same app count once); custom/directory integrations are excluded
        if (isProvisioning && assigned > 0 && !CUSTOM_PROVISIONING.test(String(app.name))) lcmIntegrations.add(String(app.name));
      }
      let max = 0, gt5 = 0, gt10 = 0;
      for (const n of perUserApps.values()) { if (n > max) max = n; if (n > 5) gt5++; if (n > 10) gt10++; }
      values['users.sso_assigned'] = perUserApps.size;
      values['users.sso_apps_max'] = max;
      values['users.sso_apps_gt5'] = gt5;
      values['users.sso_apps_gt10'] = gt10;
      values['users.provisioning_assigned'] = prov.size;
      values['users.oda_assigned'] = odaUsers.size;
      values['users.oag_assigned'] = oagUsers.size;
      values['users.api_am_assigned'] = apiAmUsers.size;
      values['apps.lcm_oin_in_use'] = lcmIntegrations.size;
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
