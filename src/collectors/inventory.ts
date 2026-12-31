import type { Db } from '../db';
import { config } from '../config';
import { OktaHttp } from '../okta/client';
import { getState, setState } from '../store/metrics';
import { hashId } from '../util/hash';

/**
 * Inventory collector: point-in-time counts read from the Okta Management API (not the System Log).
 * Every probe is independent and best-effort: a missing scope or API error is recorded, never fatal.
 * NOTE: endpoint shapes follow the public Okta Management API docs but could not be verified against a live tenant yet
 * (see docs/TODO.md "Verify on first real tenant").
 */

/** Okta first-party applications (dashboard, Admin Console, governance, Workflows...): not counted as customer applications. */
const OKTA_FIRST_PARTY = /^(okta_(?!org2org)|saasure$|flow$|ldap_interface$)/;
/** Generic integrations: every instance is a different application. Instances of any other app count once (PSRG). */
const GENERIC_APP = /^(bookmark|oidc_client|radius_generic_app|scim2|template_)/;
/** Provisioning integrations that are not OIN apps for the "LCM, 1 OIN app" limit (custom SCIM/templates, Org2Org, directories). */
const CUSTOM_PROVISIONING = /^(template_|okta_org2org|active_directory|ldap)/i;

/** Factors included in the MFA / Adaptive MFA SKUs (PSRG): Okta Verify Push, SMS, Voice, YubiKey, WebAuthn, U2F, Custom OTP, Smart Card. */
const MFA_FACTOR_TYPES = new Set(['push', 'sms', 'call', 'token:hardware', 'webauthn', 'u2f', 'token', 'x509', 'smartcard']);

/** OIN app keys (the `name` field of the app) of Okta Device Access: Desktop MFA (desktop_logon) and Platform SSO for macOS. */
const ODA_OIN_NAMES = new Set(['desktop_logon', 'macos_platform_sso']);

const LICENSED = new Set(['ACTIVE', 'RECOVERY', 'LOCKED_OUT', 'PASSWORD_EXPIRED', 'SUSPENDED']);

export interface InventoryResult {
  values: Record<string, number>;
  notes: string[];
  /** Users whose MFA factors were requested in this run */
  mfaChecked?: number;
}

async function probe(name: string, notes: string[], fn: () => Promise<void>) {
  try {
    await fn();
  } catch (e: any) {
    const hint = e?.status === 403 || e?.status === 401 ? ' (missing scope or permission?)' : '';
    notes.push(`${name}: ${e?.message || e}${hint}`);
  }
}

/** System Log events after which a user's enrolled factors may differ. */
const USER_FACTOR_CHANGE = /^user\.mfa\.factor\.(activate|deactivate|reset_all|update|suspend|unsuspend)$/;
/** A factor type removed for the whole org: everybody must be checked again. */
const ORG_FACTOR_REMOVAL = /^(system\.mfa\.factor\.deactivate|security\.authenticator\.lifecycle\.deactivate)$/;
const FACTOR_EVENTS_FILTER = 'eventType sw "user.mfa.factor." or eventType sw "system.mfa.factor." or eventType eq "security.authenticator.lifecycle.deactivate"';

/**
 * Users enrolled in an included factor. There is no bulk API, so the result per user is cached (hashed id) and only
 * new users and users with a factor event in the System Log are asked again. A full check starts the first time,
 * every MFA_FULL_RECHECK_DAYS, after an org-wide factor removal, or when the log no longer covers the gap.
 * Each answer is saved at once, so an interrupted full check resumes where it stopped.
 */
async function countMfaEnrolled(http: OktaHttp, db: Db, userIds: Set<string>, allUsers: boolean): Promise<{ enrolled: number; checked: number }> {
  const now = new Date();
  const state = await getState<{ fullSince: string; eventsFrom: string }>(db, 'mfa_check');
  const daysSince = (iso: string) => (now.getTime() - Date.parse(iso)) / 86400000;
  let full = !state || daysSince(state.fullSince) > config.collector.mfaFullRecheckDays || daysSince(state.eventsFrom) > 89;
  const changed = new Set<string>();

  if (!full) {
    const since = new Date(Date.parse(state!.eventsFrom) - 3600000).toISOString(); // overlap: events can arrive late
    const url = `/api/v1/logs?since=${since}&until=${now.toISOString()}&limit=1000&sortOrder=ASCENDING&filter=${encodeURIComponent(FACTOR_EVENTS_FILTER)}`;
    for await (const page of http.pages<any>(url)) {
      if (!page.length) break;
      for (const e of page) {
        if (USER_FACTOR_CHANGE.test(e.eventType)) {
          const id = (e.target || []).find((t: any) => t.type === 'User')?.id || (e.actor?.type === 'User' ? e.actor.id : undefined);
          if (id) changed.add(hashId(id));
        } else if (ORG_FACTOR_REMOVAL.test(e.eventType) && e.published > state!.fullSince) full = true;
      }
    }
  }
  const fullSince = full ? now.toISOString() : state!.fullSince;
  if (full) await setState(db, 'mfa_check', { fullSince, eventsFrom: fullSince });

  const known = new Map((await db.query<{ member: string; checked_at: string }>('SELECT member, checked_at FROM mfa_enrollment')).rows
    .map(r => [r.member, new Date(r.checked_at).getTime()]));
  const members = new Map([...userIds].map(id => [hashId(id), id]));
  let checked = 0;
  for (const [member, id] of members) {
    const at = known.get(member);
    if (at !== undefined && at >= Date.parse(fullSince) && !changed.has(member)) continue;
    let factors: any[];
    try {
      factors = (await http.get<any[]>(`/api/v1/users/${encodeURIComponent(id)}/factors`)).data || [];
    } catch (e: any) {
      if (e?.status === 404) continue; // user removed meanwhile
      throw e;
    }
    checked++;
    const enrolled = factors.some(f => f.status === 'ACTIVE' && MFA_FACTOR_TYPES.has(String(f.factorType)));
    await db.query(
      `INSERT INTO mfa_enrollment (member, enrolled, checked_at) VALUES ($1, $2, $3)
       ON CONFLICT (member) DO UPDATE SET enrolled = EXCLUDED.enrolled, checked_at = EXCLUDED.checked_at`,
      [member, enrolled, new Date().toISOString()]);
  }
  await setState(db, 'mfa_check', { fullSince, eventsFrom: now.toISOString() });
  if (allUsers) await db.query('DELETE FROM mfa_enrollment WHERE NOT (member = ANY($1::text[]))', [[...members.keys()]]);
  const enrolled = (await db.query<{ member: string }>('SELECT member FROM mfa_enrollment WHERE enrolled')).rows.filter(r => members.has(r.member)).length;
  return { enrolled, checked };
}

export async function collectInventory(http: OktaHttp, db: Db): Promise<InventoryResult> {
  const values: Record<string, number> = {};
  const notes: string[] = [];
  let mfaChecked: number | undefined;

  // Ids of users in an Active status (memory only, never stored): app assignments of other users do not count.
  const activeIds = new Set<string>();
  let allUsersListed = false;

  // Users by status. The list endpoint returns every user except DEPROVISIONED unless filtered.
  await probe('users', notes, async () => {
    const byStatus: Record<string, number> = {};
    let n = 0;
    let truncated = false;
    outer: for await (const page of http.pages<{ id: string; status: string }>('/api/v1/users?limit=200')) {
      for (const u of page) {
        if (LICENSED.has(u.status)) activeIds.add(u.id);
        byStatus[u.status] = (byStatus[u.status] || 0) + 1;
        if (++n >= config.collector.inventoryMaxUsers) {
          notes.push(`users: stopped at INVENTORY_MAX_USERS=${config.collector.inventoryMaxUsers}; counts are a lower bound`);
          truncated = true;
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
    allUsersListed = !truncated;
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

  // Workflows: active flows seen in the System Log (lower bound; there is no Management API to list flows).
  await probe('workflows', notes, async () => {
    const until = new Date(), since = new Date(until.getTime() - 89 * 86400000);
    const filter = encodeURIComponent('eventType sw "workflows.user."');
    const active = new Map<string, boolean>();
    const url = `/api/v1/logs?since=${since.toISOString()}&until=${until.toISOString()}&limit=1000&sortOrder=ASCENDING&filter=${filter}`;
    for await (const page of http.pages<any>(url)) {
      if (!page.length) break;
      for (const e of page) {
        const flow = (e.target || []).find((t: any) => t.type === 'Flow')?.id;
        if (!flow) continue;
        if (e.eventType === 'workflows.user.flow.activate' || e.eventType === 'workflows.user.delegatedflow.run') active.set(flow, true);
        else if (e.eventType === 'workflows.user.flow.deactivate' || e.eventType === 'workflows.user.flow.delete') active.set(flow, false);
      }
    }
    const count = [...active.values()].filter(Boolean).length;
    if (count) values['workflows.flows_seen_active'] = count;
  });

  // Okta for AI Agents (PSRG): active users assigned to the sign-on application of an active AI agent.
  await probe('AI agents (needs okta.aiAgents.read)', notes, async () => {
    const agents: any[] = [];
    let url: string | null = '/workload-principals/api/v2/ai-agents?limit=50';
    while (url) {
      const { data }: { data: any } = await http.get<any>(url);
      agents.push(...(data.data || []));
      url = data._links?.next?.href || data._links?.next || null;
    }
    const active = agents.filter(a => String(a.status).toUpperCase() === 'ACTIVE');
    const users = new Set<string>();
    for (const appId of new Set<string>(active.map(a => a.signOnProvider?.appInstanceId).filter(Boolean))) {
      for await (const page of http.pages<{ id: string }>(`/api/v1/apps/${encodeURIComponent(appId)}/users?limit=500`)) {
        for (const au of page) if (!allUsersListed || activeIds.has(au.id)) users.add(au.id);
      }
    }
    values['agents.active'] = active.length;
    values['users.ai_agent_assigned'] = users.size;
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

  // MFA / Adaptive MFA: users in an Active status enrolled in an included factor, and contextual access policy rules (the Adaptive part).
  if (config.collector.inventoryDeep) {
    await probe('MFA enrollment', notes, async () => {
      if (!activeIds.size) return; // the user list failed
      const r = await countMfaEnrolled(http, db, activeIds, allUsersListed);
      values['users.mfa_enrolled'] = r.enrolled;
      mfaChecked = r.checked;
    });
    await probe('contextual access policies (needs okta.policies.read)', notes, async () => {
      let contextual = 0, rules = 0;
      for await (const pols of http.pages<any>('/api/v1/policies?type=ACCESS_POLICY&limit=200')) {
        for (const pol of pols) {
          if (pol.status === 'INACTIVE') continue;
          for await (const rs of http.pages<any>(`/api/v1/policies/${encodeURIComponent(pol.id)}/rules?limit=200`)) {
            for (const r of rs) {
              if (r.status === 'INACTIVE') continue;
              rules++;
              const c = r.conditions || {};
              // contextual signals: network zone, device (assurance / managed / registered), risk, behavior
              if ((c.network?.connection && c.network.connection !== 'ANYWHERE') || c.device || (c.riskScore?.level && c.riskScore.level !== 'ANY') || c.risk || c.behaviors) contextual++;
            }
          }
        }
      }
      values['policies.rules_active'] = rules;
      values['policies.contextual_rules'] = contextual;
    });
  }

  // Deep: per-application user listing. Okta first-party apps and self-assigned personal apps do not count.
  if (config.collector.inventoryDeep && apps.length > 0) {
    const oda = config.collector.odaAppPattern ? new RegExp(config.collector.odaAppPattern, 'i') : null;
    const oag = new RegExp(config.collector.oagAppPattern, 'i');
    await probe('app assignments', notes, async () => {
      const perUserApps = new Map<string, Set<string>>(); // SSO: distinct applications per user
      const prov = new Set<string>(), odaUsers = new Set<string>(), oagUsers = new Set<string>(), apiAmUsers = new Set<string>();
      const lcmIntegrations = new Set<string>();
      for (const app of apps.filter(a => a.status === 'ACTIVE' && !OKTA_FIRST_PARTY.test(String(a.name)))) {
        const isProvisioning = Array.isArray(app.features) && app.features.length > 0;
        const text = `${app.name || ''} ${app.label || ''}`;
        // PSRG: SWA, SAML, WS-Fed, RADIUS, bookmark and OIDC apps count; directories and identity sources (no sign-on mode) do not
        const isSsoApp = !!app.signOnMode;
        const realSignOn = isSsoApp && app.signOnMode !== 'BOOKMARK';
        const appKey = GENERIC_APP.test(String(app.name)) ? app.id : String(app.name);
        const isOda = ODA_OIN_NAMES.has(String(app.name)) || (realSignOn && !!oda && oda.test(text)), isOag = realSignOn && oag.test(text);
        const clientId = app.credentials?.oauthClient?.client_id || app.id;
        const isApiAm = app.signOnMode === 'OPENID_CONNECT' && (apiAmAllClients || apiAmClients.has(clientId) || apiAmClients.has(app.id));
        const url = `/api/v1/apps/${encodeURIComponent(app.id)}/users?limit=500`;
        let assigned = 0;
        try {
          for await (const page of http.pages<{ id: string; scope?: string }>(url)) {
            for (const au of page) {
              if (allUsersListed && !activeIds.has(au.id)) continue; // not in an Active status
              assigned++;
              if (isSsoApp && !isOda && !isOag) (perUserApps.get(au.id) || perUserApps.set(au.id, new Set()).get(au.id)!).add(appKey);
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
      for (const { size: n } of perUserApps.values()) { if (n > max) max = n; if (n > 5) gt5++; if (n > 10) gt10++; }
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
  return { values, notes, mfaChecked };
}

export async function saveInventory(db: Db, day: string, values: Record<string, number>): Promise<void> {
  // A snapshot replaces the whole day: keys not measured this time (e.g. deep probes switched off) must not survive from an earlier run.
  await db.query('DELETE FROM inventory_snapshots WHERE day = $1', [day]);
  for (const [key, value] of Object.entries(values)) {
    await db.query(
      `INSERT INTO inventory_snapshots (day, key, value) VALUES ($1, $2, $3)
       ON CONFLICT (day, key) DO UPDATE SET value = EXCLUDED.value`,
      [day, key, value]
    );
  }
}
