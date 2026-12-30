import fs from 'fs';
import { config } from '../config';

/**
 * PUBLIC SKU catalog.
 *
 * Only SKU names, units and measurement rules taken from public documentation (the public Product
 * Subscription Reference Guide and docs.okta.com) belong here. NO pricing, NO internal notes.
 * Internal or customer-specific additions go in the git-ignored file `config/local/catalog.extra.json`
 * (same shape as `Sku`, merged by id). See docs/CONFIGURATION.md.
 */

export type Family = 'wic' | 'oci' | 'oig' | 'o4aa' | 'opa' | 'platform' | 'suite';
export type Unit = 'users' | 'amau' | 'tokens' | 'connections' | 'resource_units' | 'integrations' | 'flows' | 'servers';

export type Source =
  | { type: 'inventory'; key: string; fallbackKey?: string } // latest daily snapshot of an inventory value
  | { type: 'amau' } // distinct users per contract month, summed over the contract year
  | { type: 'm2m' } // client-credentials access tokens per contract year
  | { type: 'manual' }; // entered by an admin (or filled by a configured probe)

export interface Sku {
  id: string;
  name: string;
  family: Family;
  unit: Unit;
  period: 'point' | 'annual';
  source: Source;
  /** direct = computed as the public definition says; proxy = approximation; manual = admin-entered */
  quality: 'direct' | 'proxy' | 'manual';
  /** Short public description of how activation is measured */
  measurement: string;
  /** OCI add-ons cannot exceed the aMAU quantity of their base SKU */
  addOnOfBase?: boolean;
  isBase?: boolean;
  notes?: string;
}

const UD_STATES = 'Active, Recovery, Locked Out, Password Expired or Suspended';

export const BUILTIN_SKUS: Sku[] = [
  // ---------------- Workforce Identity (WIC) ----------------
  { id: 'wic-ud', name: 'Universal Directory', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.licensed' }, quality: 'direct',
    measurement: `Users in ${UD_STATES} status. Staged, Provisioned and Deprovisioned do not count.` },
  { id: 'wic-sso', name: 'Single Sign-On', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.sso_assigned', fallbackKey: 'users.licensed' }, quality: 'proxy',
    measurement: 'Active users with at least one application assigned (personal apps excluded). Without INVENTORY_DEEP the value falls back to all licensed users (upper bound).' },
  { id: 'wic-asso', name: 'Adaptive Single Sign-On', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.sso_assigned', fallbackKey: 'users.licensed' }, quality: 'proxy',
    measurement: 'Same activation as Single Sign-On, plus contextual access policies. SSO and Adaptive SSO cannot be co-sold.' },
  { id: 'wic-sso-5', name: 'Single Sign-On (5 app limit)', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.sso_assigned', fallbackKey: 'users.licensed' }, quality: 'proxy',
    measurement: 'SSO activation for users limited to 5 applications.' },
  { id: 'wic-sso-10', name: 'Single Sign-On (10 app limit)', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.sso_assigned', fallbackKey: 'users.licensed' }, quality: 'proxy',
    measurement: 'SSO activation for users limited to 10 applications.' },
  { id: 'wic-mfa', name: 'Multi-Factor Authentication', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'manual' }, quality: 'manual',
    measurement: 'Users enrolled in at least one paid authenticator. Not derivable from the System Log; enter manually or configure an inventory probe.' },
  { id: 'wic-amfa', name: 'Adaptive MFA', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'manual' }, quality: 'manual',
    measurement: 'MFA activation plus adaptive policies. MFA and Adaptive MFA cannot be co-sold.' },
  { id: 'wic-lcm', name: 'Lifecycle Management', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.provisioning_assigned', fallbackKey: 'users.licensed' }, quality: 'proxy',
    measurement: 'Unique users across apps configured for provisioning (SCIM/OPP/on-prem). Falls back to licensed users (upper bound) without INVENTORY_DEEP.' },
  { id: 'wic-alcm', name: 'Advanced Lifecycle Management', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.provisioning_assigned', fallbackKey: 'users.licensed' }, quality: 'proxy',
    measurement: 'Lifecycle Management plus any configured LCM feature (SCIM App Wizard, access request workflows, self-service registration, Org2Org).' },
  { id: 'wic-lcm-sourcing', name: 'Lifecycle Management, Advanced Sourcing', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'manual' }, quality: 'manual',
    measurement: 'Registered users assigned to an OIN app with profile mastering configured (1 OIN app included).' },
  { id: 'wic-api-am', name: 'API Access Management', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'manual' }, quality: 'manual',
    measurement: 'Users assigned to OIDC apps covered by a custom authorization server access policy.' },
  { id: 'wic-device-access', name: 'Okta Device Access', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'manual' }, quality: 'manual', measurement: 'See the public Product Subscription Reference Guide.' },
  { id: 'wic-itp', name: 'Identity Threat Protection', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'manual' }, quality: 'manual', measurement: 'See the public Product Subscription Reference Guide.' },
  { id: 'wic-ispm', name: 'Identity Security Posture Management', family: 'wic', unit: 'integrations', period: 'point',
    source: { type: 'manual' }, quality: 'manual', measurement: 'Number of ISPM integrations (limits depend on the Order Form).' },
  { id: 'wic-access-gateway', name: 'Access Gateway', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'manual' }, quality: 'manual', measurement: 'See the public Product Subscription Reference Guide.' },
  { id: 'wic-workflows', name: 'Workflows (Workforce)', family: 'wic', unit: 'flows', period: 'point',
    source: { type: 'manual' }, quality: 'manual',
    measurement: 'Starter 5 / Light 50 / Medium 150 / Maximum flows. Activation is measured in users; adoption in active flows.' },

  // ---------------- Okta Identity Governance (OIG) ----------------
  { id: 'oig-access-governance', name: 'OIG - Access Governance', family: 'oig', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.licensed' }, quality: 'proxy',
    measurement: `Users in ${UD_STATES} status in an org where Access Governance (Access Requests, Access Certifications, Reporting) is enabled. Measured here as licensed users (upper bound).` },
  { id: 'oig-lifecycle', name: 'OIG - Lifecycle Management', family: 'oig', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.provisioning_assigned', fallbackKey: 'users.licensed' }, quality: 'proxy',
    measurement: 'Lifecycle Management activation, sold as part of OIG.' },
  { id: 'oig-workflows', name: 'OIG - Workflows', family: 'oig', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.licensed' }, quality: 'proxy',
    measurement: 'Users in an active status in an org with at least one active workflow. Flow limits: Light 50 / Medium 150 / Maximum.' },

  // ---------------- Okta Privileged Access (OPA) ----------------
  { id: 'opa-resource-units', name: 'Okta Privileged Access (Resource Units)', family: 'opa', unit: 'resource_units', period: 'point',
    source: { type: 'manual' }, quality: 'manual',
    measurement: 'Active resources enrolled in an OPA team multiplied by their Resource Unit conversion factor. Enter usage manually until an OPA inventory probe is configured (see docs/METRICS.md).' },

  // ---------------- Okta for AI Agents (O4AA) ----------------
  { id: 'o4aa-users', name: 'Okta for AI Agents (per user)', family: 'o4aa', unit: 'users', period: 'point',
    source: { type: 'manual' }, quality: 'manual',
    measurement: 'A user activates a license once assigned to a registered AI agent in Okta. Discovery of shadow AI does not activate a license. Not derivable from the System Log; enter manually or configure a probe.' },
  { id: 'o4aa-connections', name: 'Okta for AI Agents (per connection, legacy)', family: 'o4aa', unit: 'connections', period: 'point',
    source: { type: 'manual' }, quality: 'manual',
    measurement: 'Legacy SKU. Agent-to-Identity Connections: unique association between an active AI agent and an active user (a user tied to two agents counts 2). Limits: 1 custom authorization server, 2 ID-JAG tokens/sec per agent.' },
  { id: 'o4aa-advanced-connections', name: 'Okta for AI Agents - Advanced (per connection, legacy)', family: 'o4aa', unit: 'connections', period: 'point',
    source: { type: 'manual' }, quality: 'manual',
    measurement: 'Legacy SKU, same measurement as the base per-connection SKU. Limits: up to 25 custom authorization servers, 7 ID-JAG tokens/sec per agent.' },
  { id: 'o4aa-authz-servers', name: 'Custom authorization servers (legacy O4AA limit check)', family: 'o4aa', unit: 'servers', period: 'point',
    source: { type: 'inventory', key: 'authservers.custom' }, quality: 'direct',
    measurement: 'Custom authorization servers in the org. Legacy per-connection SKUs allow 1 (base) or 25 (Advanced).' },

  // ---------------- Customer Identity (OCI) ----------------
  { id: 'oci-enterprise', name: 'Customer Identity - Enterprise (base)', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'direct', isBase: true,
    measurement: 'Monthly Active Users (any of the 13 authentication/token events), summed over the contract year starting on the Order Form start date.' },
  { id: 'oci-one-app', name: 'Customer Identity - One App (base, retired)', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'direct', isBase: true,
    measurement: 'Same aMAU measurement as Enterprise; one production app with up to 5 OIDC clients.' },
  { id: 'oci-mfa', name: 'Customer Identity - MFA', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true,
    measurement: 'aMAU add-on. Measured here with the base aMAU (no per-factor filter); MFA/Adaptive MFA overlap is not modelled.' },
  { id: 'oci-amfa', name: 'Customer Identity - Adaptive MFA', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on (see MFA).' },
  { id: 'oci-sso', name: 'Customer Identity - Single Sign-On', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on.' },
  { id: 'oci-lcm', name: 'Customer Identity - Lifecycle Management', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on.' },
  { id: 'oci-api-am', name: 'Customer Identity - API Access Management', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true,
    measurement: 'aMAU add-on; the first default custom authorization server is included in the base SKU.' },
  { id: 'oci-inbound-federation', name: 'Customer Identity - Inbound Federation', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on for sign-ins through an external identity provider.' },
  { id: 'oci-directory-integration', name: 'Customer Identity - Directory Integration', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on for users with an AD/LDAP assignment.' },
  { id: 'oci-workflows', name: 'Customer Identity - Workflows', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on (Light 50 / Medium 150 / Maximum flows).' },
  { id: 'oci-oig', name: 'Customer Identity - Okta Identity Governance', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on extending OIG to external users.' },
  { id: 'oci-m2m', name: 'Platform - Machine to Machine Tokens', family: 'oci', unit: 'tokens', period: 'annual',
    source: { type: 'm2m' }, quality: 'direct',
    measurement: 'Client-credentials access tokens minted per contract year (event app.oauth2.token.grant.access_token / app.oauth2.as.token.grant.access_token with grant type client_credentials).' },
  { id: 'platform-dynamicscale', name: 'DynamicScale', family: 'platform', unit: 'users', period: 'point',
    source: { type: 'manual' }, quality: 'manual', measurement: 'Rate-limit capacity add-on; not part of activation measurement.' },

  // ---------------- Workforce Identity Suites (legacy) ----------------
  { id: 'suite-professional-o4aa', name: 'Professional Suite with Okta for AI Agents', family: 'suite', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.licensed' }, quality: 'direct',
    measurement: 'User IDs in an Active status. Includes 0.5 OPA Resource Unit and up to 1 Agent-to-Identity Connection per user per month.' },
  { id: 'suite-enterprise-o4aa', name: 'Enterprise Suite with Okta for AI Agents', family: 'suite', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.licensed' }, quality: 'direct',
    measurement: 'User IDs in an Active status. Includes 0.5 OPA Resource Unit per user, up to 1 Agent-to-Identity Connection per user, 100,000 M2M tokens per year.' },
];

let cached: Sku[] | null = null;

export function loadCatalog(force = false): Sku[] {
  if (cached && !force) return cached;
  const byId = new Map(BUILTIN_SKUS.map(s => [s.id, s]));
  try {
    if (fs.existsSync(config.catalogExtraPath)) {
      const extra = JSON.parse(fs.readFileSync(config.catalogExtraPath, 'utf8'));
      if (Array.isArray(extra)) {
        for (const s of extra) {
          if (s && typeof s.id === 'string' && typeof s.name === 'string') byId.set(s.id, { ...byId.get(s.id), ...s } as Sku);
        }
      }
    }
  } catch (e) {
    console.warn(`Could not load ${config.catalogExtraPath}:`, (e as Error).message);
  }
  cached = [...byId.values()];
  return cached;
}

export function getSku(id: string): Sku | undefined {
  return loadCatalog().find(s => s.id === id);
}

/** The 13 authentication events that make a user "active" for aMAU (public PSRG definition). */
export const AMAU_EVENT_TYPES: string[] = [
  'user.authentication.sso',
  'app.oauth2.authorize.implicit.access_token',
  'user.session.start',
  'app.oauth2.token.grant.access_token',
  'user.authentication.auth_via_mfa',
  'app.oauth2.token.grant.id_token',
  'app.oauth2.as.authorize.implicit.id_token',
  'app.oauth2.token.grant.refresh_token',
  'app.oauth2.as.token.grant.id_token',
  'app.oauth2.as.authorize.implicit.access_token',
  'app.oauth2.as.token.grant.refresh_token',
  'app.oauth2.as.token.grant.access_token',
];
