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
export type Unit = 'users' | 'amau' | 'tokens' | 'resource_units' | 'integrations' | 'flows' | 'apps';

export type Source =
  | { type: 'inventory'; key: string; fallbackKey?: string } // latest daily snapshot of an inventory value
  | { type: 'amau' } // distinct users per contract month, summed over the contract year
  | { type: 'm2m' }
  | { type: 'apiam' } // client-credentials access tokens per contract year
  | { type: 'manual' }; // entered by an admin (or filled by a configured probe)

/** What a suite includes. qty: undefined = the suite quantity, 'half' = half of it, 'secondary' = the suite's second quantity
 *  (the Customer Identity aMAU of a combined suite), a number = a fixed amount, 'unlimited' = no cap. */
export interface BundleItem {
  sku: string;
  qty?: number | 'half' | 'secondary' | 'unlimited';
  /** for Single Sign-On / Lifecycle Management: apps limit included (null = unlimited) */
  appLimit?: number | null;
}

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
  /** Not selectable in Entitlements. */
  hidden?: boolean;
  /** Derived metric of another SKU: its limit comes from that SKU's application limit (SSO apps per user, LCM OIN apps). */
  companionOf?: string;
  /** Companion whose value can also be entered in Entitlements > Manual usage. */
  manualEntry?: boolean;
  /** Legacy SKU: listed last in Entitlements and shown in SKU Usage only when configured. */
  legacy?: boolean;
  /** SKUs contained in this one: their entitlement is at least this SKU's quantity (Adaptive MFA includes MFA). */
  includes?: string[];
  /** SKUs that come with this one, up to a limit, unless they are configured on their own (UD comes with 5 workflows). */
  grants?: { sku: string; appLimit: number }[];
  /** Another SKU measuring the same usage: when it is configured, this one is not reported as "not entitled". */
  coveredBy?: string[];
  /** coveredBy does not apply when this inventory key is above zero (e.g. contextual policies in use without Adaptive MFA). */
  coveredUnlessKey?: string;
  /** The quantity must equal the quantity of this other SKU. */
  mustMatch?: string;
  /** Users count only when at least one workflow is active (flow count of the Workflows companion). */
  usersNeedFlows?: boolean;
  /** Application limits offered for this SKU in Entitlements (null = unlimited). */
  appLimitOptions?: (number | null)[];
  /** What the limit counts: 'apps' (default) or 'flows' (Workflows: the limit is the flow quantity, null = unlimited). */
  limitUnit?: 'apps' | 'flows';
  /** SKUs of the same group cannot be co-sold (a warning is shown when two are configured). */
  group?: string;
  /** Quantity cannot exceed the quantity of this other SKU (e.g. LCM <= Universal Directory). */
  cappedBy?: string;
  /** Inventory keys holding the number of users above an app limit: { limit: key } */
  overLimitKeys?: Record<number, string>;
  /** Measured only when INVENTORY_DEEP=true */
  deep?: boolean;
  /** Suites: components included. A suite is not shown as a separate SKU; its components are. */
  bundle?: BundleItem[];
  /** Suites with a second quantity (label of the field, unit of the secondary components) */
  secondary?: { label: string; unit: Unit };
}

const UD_STATES = 'Active, Recovery, Locked Out, Password Expired or Suspended';
const DEEP = ' Needs INVENTORY_DEEP=true (per-application user listing).';

export const BUILTIN_SKUS: Sku[] = [
  // ---------------- Workforce Identity (WIC) ----------------
  { id: 'wic-ud', name: 'Universal Directory', family: 'wic', unit: 'users', period: 'point', grants: [{ sku: 'wic-workflows', appLimit: 5 }],
    source: { type: 'inventory', key: 'users.licensed' }, quality: 'direct',
    measurement: `Users in ${UD_STATES} status. Staged, Provisioned and Deprovisioned do not count. Comes with 5 workflows for the same users.` },
  { id: 'wic-sso', name: 'Single Sign-On', family: 'wic', unit: 'users', period: 'point', appLimitOptions: [null, 5, 10],
    source: { type: 'inventory', key: 'users.sso_assigned', fallbackKey: 'users.licensed' }, quality: 'proxy',
    measurement: 'Registered users with at least one application assigned (personal apps and Okta first-party apps excluded). Without INVENTORY_DEEP the value falls back to all licensed users (upper bound). Set the application limit (unlimited, 5 or 10) in Entitlements: the 5 and 10 app variants differ only in the number of apps each user may have.' },
  { id: 'wic-sso-apps', name: 'Single Sign-On - applications per user', family: 'wic', unit: 'apps', period: 'point', hidden: true, companionOf: 'wic-sso', deep: true,
    overLimitKeys: { 5: 'users.sso_apps_gt5', 10: 'users.sso_apps_gt10' },
    source: { type: 'inventory', key: 'users.sso_apps_max' }, quality: 'proxy',
    measurement: 'Highest number of applications assigned to a single user (bookmarks included; several instances of the same app count once; Okta first-party apps excluded). The 5 / 10 app limit of the Single Sign-On SKU applies per user (not to the organization total); the number of users above the limit is reported when there is one.' + DEEP },
  { id: 'wic-mfa', name: 'Multi-Factor Authentication (MFA)', family: 'wic', unit: 'users', period: 'point', group: 'wic-mfa', deep: true,
    source: { type: 'inventory', key: 'users.mfa_enrolled' }, quality: 'proxy',
    measurement: 'Per the Product Subscription Reference Guide: users in an Active status enrolled in an included factor (Okta Verify Push, SMS, Voice, YubiKey, WebAuthn, U2F, Custom OTP, Smart Card). Counted from each licensed user\'s enrolled factors (needs the okta.factors.read scope and INVENTORY_DEEP=true; one API call per user).' + DEEP },
  { id: 'wic-amfa', name: 'Adaptive MFA (AMFA)', family: 'wic', unit: 'users', period: 'point', group: 'wic-mfa',
    includes: ['wic-mfa'], coveredBy: ['wic-mfa'], coveredUnlessKey: 'policies.contextual_rules',
    deep: true, source: { type: 'inventory', key: 'users.mfa_enrolled' }, quality: 'proxy',
    measurement: 'Same enrollment count as MFA (users in an Active status enrolled in an included factor); the difference between MFA and Adaptive MFA is the use of contextual access policies. Active access policy rules with network zone, device, risk or behavior conditions are reported as policies.contextual_rules (needs okta.policies.read). MFA and Adaptive MFA cannot be co-sold, so configure only the one you own.' + DEEP },
  { id: 'wic-lcm', name: 'Lifecycle Management', family: 'wic', unit: 'users', period: 'point', group: 'wic-lcm', coveredBy: ['oig-lifecycle'], appLimitOptions: [null, 1], cappedBy: 'wic-ud',
    source: { type: 'inventory', key: 'users.provisioning_assigned', fallbackKey: 'users.licensed' }, quality: 'proxy',
    measurement: 'Unique users across apps configured for provisioning. Set the application limit (unlimited or 1 OIN app) in Entitlements. Falls back to licensed users (upper bound) without INVENTORY_DEEP.' },
  { id: 'wic-lcm-apps', name: 'Lifecycle Management - OIN applications', family: 'wic', unit: 'apps', period: 'point', hidden: true, companionOf: 'wic-lcm', deep: true,
    source: { type: 'inventory', key: 'apps.lcm_oin_in_use' }, quality: 'proxy',
    measurement: 'Distinct integrations (several tenants of the same app count as one) with provisioning features and at least one assigned user. Custom integrations (SCIM, on-prem, Org2Org) are not OIN apps but cannot be told apart here.' + DEEP },
  { id: 'wic-api-am-hi', name: 'Human Identity API Access Management', family: 'wic', unit: 'users', period: 'point', cappedBy: 'wic-sso', deep: true, coveredBy: ['wic-api-am-legacy'],
    source: { type: 'inventory', key: 'users.api_am_assigned' }, quality: 'proxy',
    measurement: 'Users assigned to OIDC apps covered by an active access policy of a custom authorization server (human flows). Requires Single Sign-On: the quantity cannot exceed the SSO quantity. Client credentials and on-behalf-of flows are NHI Authentication Tokens.' + DEEP },
  { id: 'wic-api-am-legacy', name: 'API Access Management (Workforce, legacy)', family: 'wic', unit: 'users', period: 'point', cappedBy: 'wic-sso', deep: true, legacy: true,
    source: { type: 'inventory', key: 'users.api_am_assigned' }, quality: 'proxy',
    measurement: 'Legacy SKU for existing customers: same measurement as Human Identity API Access Management.' + DEEP },
  { id: 'wic-device-access', name: 'Okta Device Access', family: 'wic', unit: 'users', period: 'point', deep: true,
    source: { type: 'inventory', key: 'users.oda_assigned' }, quality: 'proxy',
    measurement: 'Per the Product Subscription Reference Guide: users in an Active status assigned to the Desktop MFA app, the Platform Single Sign-On for macOS app, or any app whose sign-on policy has an Advanced Posture Check. Counted here: users assigned to the OIN apps `desktop_logon` (Desktop MFA) and `macos_platform_sso` (Platform SSO for macOS), identified by the app\'s OIN name (INVENTORY_ODA_APP_PATTERN can add extra apps by label). The Advanced Posture Check policy case is not detected. Requires Single Sign-On or MFA.' + DEEP },
  { id: 'wic-itp', name: 'Identity Threat Protection', family: 'wic', unit: 'users', period: 'point',
    source: { type: 'manual' }, quality: 'manual', measurement: 'Not derivable from the Okta API; enter the value manually.' },
  { id: 'wic-ispm', name: 'Identity Security Posture Management', family: 'wic', unit: 'integrations', period: 'point',
    source: { type: 'manual' }, quality: 'manual', measurement: 'Number of ISPM integrations (limits depend on the Order Form).' },
  { id: 'wic-access-gateway', name: 'Access Gateway', family: 'wic', unit: 'users', period: 'point', cappedBy: 'wic-sso', deep: true,
    source: { type: 'inventory', key: 'users.oag_assigned' }, quality: 'proxy',
    measurement: 'Users assigned to applications published through Access Gateway (applications whose name or label matches INVENTORY_OAG_APP_PATTERN). Requires Single Sign-On: the quantity cannot exceed the SSO quantity.' + DEEP },
  { id: 'wic-workflows', name: 'Workflows (Workforce)', family: 'wic', unit: 'users', period: 'point', group: 'wic-workflows', appLimitOptions: [50, 150, null], limitUnit: 'flows',
    coveredBy: ['oig-workflows'], mustMatch: 'wic-ud', usersNeedFlows: true,
    source: { type: 'inventory', key: 'users.licensed' }, quality: 'proxy',
    measurement: 'Per the Product Subscription Reference Guide: users in an Active status in an org with at least one active workflow (the quantity must match Universal Directory). The number of active workflows is limited separately: Light 50 / Medium 150 / Maximum (unlimited), chosen with the Limit column in Entitlements (Starter 5 flows only comes with the Starter and Core Essentials suites).' },
  { id: 'wic-workflows-flows', name: 'Workflows (Workforce) - active flows', family: 'wic', unit: 'flows', period: 'point', hidden: true, companionOf: 'wic-workflows', manualEntry: true,
    source: { type: 'inventory', key: 'workflows.flows_seen_active' }, quality: 'proxy',
    measurement: 'Active workflows in the org. Counted from the System Log (flows activated or run in the last 90 days), so it is a lower bound; enter the real number in Entitlements > Manual usage to override it.' },

  // ---------------- Okta Identity Governance (OIG) ----------------
  { id: 'oig-access-governance', name: 'OIG - Access Governance', family: 'oig', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.licensed' }, quality: 'proxy',
    measurement: `Users in ${UD_STATES} status in an org where Access Governance (Access Requests, Access Certifications, Reporting) is enabled. Measured here as licensed users (upper bound).` },
  { id: 'oig-lifecycle', name: 'OIG - Lifecycle Management', family: 'oig', unit: 'users', period: 'point', group: 'wic-lcm', coveredBy: ['wic-lcm'],
    source: { type: 'inventory', key: 'users.provisioning_assigned', fallbackKey: 'users.licensed' }, quality: 'proxy',
    measurement: 'Lifecycle Management activation, sold as part of OIG.' },
  { id: 'oig-workflows', name: 'OIG - Workflows', family: 'oig', unit: 'users', period: 'point', group: 'wic-workflows', coveredBy: ['wic-workflows', 'wic-ud'], usersNeedFlows: true,
    source: { type: 'inventory', key: 'users.licensed' }, quality: 'proxy',
    measurement: 'Users in an active status in an org with at least one active workflow. Flow limits: Light 50 / Medium 150 / Maximum.' },

  // ---------------- Okta Privileged Access (OPA) ----------------
  { id: 'opa-resource-units', name: 'Okta Privileged Access (Resource Units)', family: 'opa', unit: 'resource_units', period: 'point',
    source: { type: 'manual' }, quality: 'manual',
    measurement: 'Active resources enrolled in an OPA team multiplied by their Resource Unit conversion factor. Enter usage manually until an OPA inventory probe is configured (see docs/METRICS.md).' },

  // ---------------- Okta for AI Agents (O4AA) ----------------
  { id: 'o4aa-users', name: 'Okta for AI Agents (per user)', family: 'o4aa', unit: 'users', period: 'point',
    source: { type: 'inventory', key: 'users.ai_agent_assigned' }, quality: 'proxy',
    measurement: 'Per the Product Subscription Reference Guide: users in an Active status assigned to the sign-on application of an AI agent in Active status. Counted from the agents\' sign-on app assignments (needs the okta.aiAgents.read scope); applications associated only through other agent authentication features are not included.' },

  // ---------------- Customer Identity (OCI) ----------------
  { id: 'oci-enterprise', name: 'Customer Identity - Enterprise (base)', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'direct', isBase: true,
    measurement: 'Monthly Active Users (any of the 13 authentication/token events), summed over the contract year starting on the Order Form start date.' },
  { id: 'oci-core-enterprise', name: 'Customer Identity - Core Enterprise Platform (base)', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'direct', isBase: true,
    measurement: 'Same aMAU measurement as Enterprise. Includes one default custom authorization server limited to 100,000 NHI Authentication Tokens per subscription year.' },
  { id: 'oci-one-app', name: 'Customer Identity - One App (base, retired)', family: 'oci', unit: 'amau', period: 'annual', legacy: true,
    source: { type: 'amau' }, quality: 'direct', isBase: true,
    measurement: 'Same aMAU measurement as Enterprise; one production app with up to 5 OIDC clients.' },
  { id: 'oci-mfa', name: 'Customer Identity - MFA', family: 'oci', unit: 'amau', period: 'annual', group: 'oci-mfa',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true,
    measurement: 'aMAU add-on. Measured here with the base aMAU (no per-factor filter). MFA and Adaptive MFA cannot be co-sold.' },
  { id: 'oci-amfa', name: 'Customer Identity - Adaptive MFA', family: 'oci', unit: 'amau', period: 'annual', group: 'oci-mfa', includes: ['oci-mfa'],
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on: MFA plus contextual policies (see MFA).' },
  { id: 'oci-sso', name: 'Customer Identity - Single Sign-On', family: 'oci', unit: 'amau', period: 'annual', appLimitOptions: [null, 5, 10],
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on. OIN app limit (unlimited, 5 or 10) is informational.' },
  { id: 'oci-lcm', name: 'Customer Identity - Lifecycle Management', family: 'oci', unit: 'amau', period: 'annual', appLimitOptions: [null, 1, 2, 5, 10],
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on.' },
  { id: 'oci-api-am', name: 'Customer Identity - API Access Management', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'apiam' }, quality: 'proxy', addOnOfBase: true,
    measurement: 'Per the Product Subscription Reference Guide: monthly active users per year that triggered an OAuth flow on a custom authorization server resulting in an access or refresh token (users of the default custom authorization server only are not counted). Counted from System Log token events; days collected before this measurement existed have no data (Settings > Reset & Re-collect).' },
  { id: 'oci-api-am-legacy', name: 'API Access Management (Customer Identity, legacy)', family: 'oci', unit: 'amau', period: 'annual', legacy: true,
    source: { type: 'apiam' }, quality: 'proxy', addOnOfBase: true,
    measurement: 'Per the Product Subscription Reference Guide: monthly active users per year that triggered an OAuth flow on a custom authorization server resulting in an access or refresh token (users of the default custom authorization server only are not counted). Counted from System Log token events; days collected before this measurement existed have no data (Settings > Reset & Re-collect).' },
  { id: 'oci-access-gateway', name: 'Customer Identity - Access Gateway', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'manual' }, quality: 'manual', addOnOfBase: true,
    measurement: 'Monthly active users per year assigned to active Access Gateway applications. Not measured: enter the value manually.' },
  { id: 'oci-inbound-federation', name: 'Customer Identity - Inbound Federation', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on for sign-ins through an external identity provider.' },
  { id: 'oci-directory-integration', name: 'Customer Identity - Directory Integration', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on for users with an AD/LDAP assignment.' },
  { id: 'oci-workflows', name: 'Customer Identity - Workflows', family: 'oci', unit: 'amau', period: 'annual', appLimitOptions: [50, 150, null], limitUnit: 'flows', mustMatch: 'oci-enterprise',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on; the quantity must match Enterprise. The number of active workflows is limited separately (Light 50 / Medium 150 / Maximum), chosen with the Limit column in Entitlements.' },
  { id: 'oci-workflows-flows', name: 'Customer Identity - Workflows: active flows', family: 'oci', unit: 'flows', period: 'point', hidden: true, companionOf: 'oci-workflows', manualEntry: true,
    source: { type: 'inventory', key: 'workflows.flows_seen_active' }, quality: 'proxy',
    measurement: 'Active workflows in the org, counted from the System Log (lower bound); override it in Entitlements > Manual usage.' },
  { id: 'oci-oig', name: 'Customer Identity - Okta Identity Governance', family: 'oci', unit: 'amau', period: 'annual',
    source: { type: 'amau' }, quality: 'proxy', addOnOfBase: true, measurement: 'aMAU add-on extending OIG to external users.' },

  // ---------------- Platform (tokens) ----------------
  { id: 'plat-nhi-tokens', name: 'Platform - NHI Authentication Tokens', family: 'platform', unit: 'tokens', period: 'annual',
    source: { type: 'm2m' }, quality: 'proxy',
    measurement: 'Tokens for non-human flows, per contract year. Counted here: client-credentials access tokens (System Log). On-behalf-of token exchange is not counted separately, so the value is a lower bound when that flow is used. Same SKU for Workforce and Customer Identity.' },
  { id: 'oci-m2m', name: 'Platform - Machine to Machine Tokens (legacy)', family: 'platform', unit: 'tokens', period: 'annual', legacy: true,
    source: { type: 'm2m' }, quality: 'direct',
    measurement: 'Legacy SKU. Client-credentials access tokens minted per contract year (event app.oauth2.token.grant.access_token / app.oauth2.as.token.grant.access_token with grant type client_credentials).' },

  // ---------------- Suites (bundles: components are added automatically, see Entitlements) ----------------
  ...suites(),
];

/**
 * Suites as described in the public Product Subscription Reference Guide (no prices). Extra or customer-specific
 * suites can still be added in the git-ignored config/local/catalog.extra.json.
 */
function suites(): Sku[] {
  const wf = (id: string, name: string, bundle: BundleItem[]): Sku => ({
    id, name, family: 'suite', unit: 'users', period: 'point', group: 'suite', source: { type: 'manual' }, quality: 'direct', bundle,
    measurement: 'User IDs in an Active status; every user of the org activates the suite. Suites cannot be co-sold with each other, and products already included cannot be bought alongside.',
  });
  const base = (flows: number | null): BundleItem[] => [
    { sku: 'wic-ud' }, { sku: 'wic-sso', appLimit: null }, { sku: 'wic-workflows', appLimit: flows },
  ];
  const core: BundleItem[] = [...base(5), { sku: 'wic-amfa' }, { sku: 'wic-lcm', appLimit: null }];
  const essentials: BundleItem[] = [...core.filter(b => b.sku !== 'wic-workflows'), { sku: 'wic-workflows', appLimit: 50 }, { sku: 'oig-access-governance' }, { sku: 'opa-resource-units', qty: 1 }];
  const professional: BundleItem[] = [...core.filter(b => b.sku !== 'wic-workflows'), { sku: 'wic-workflows', appLimit: null }, { sku: 'oig-access-governance' },
    { sku: 'opa-resource-units', qty: 'half' }, { sku: 'wic-device-access' }, { sku: 'wic-itp' }, { sku: 'wic-ispm', qty: 2 }];
  const enterprise: BundleItem[] = [...professional.filter(b => b.sku !== 'wic-ispm'), { sku: 'wic-ispm', qty: 50 },
    { sku: 'wic-api-am-hi' }, { sku: 'wic-access-gateway' }, { sku: 'oci-m2m', qty: 100000 }];
  const ci = (id: string, name: string, extra: BundleItem[]): Sku => ({
    id, name, family: 'suite', unit: 'amau', period: 'annual', group: 'suite', source: { type: 'manual' }, quality: 'direct',
    bundle: [{ sku: 'oci-enterprise' }, { sku: 'oci-mfa' }, { sku: 'oci-sso', appLimit: null }, ...extra],
    measurement: 'Annual monthly active users; every aMAU of the org activates the suite.',
  });
  // Workforce suites combined with Customer Identity: the suite quantity is the number of workforce users,
  // the second quantity is the Customer Identity aMAU (the 'secondary' bundle items).
  const sec = (sku: string, extra: Partial<BundleItem> = {}): BundleItem => ({ sku, qty: 'secondary', ...extra });
  const ciB2c: BundleItem[] = [sec('oci-enterprise'), sec('oci-inbound-federation'), sec('oci-sso', { appLimit: null }), sec('oci-workflows'), sec('oci-mfa')];
  const ciB2b: BundleItem[] = [sec('oci-enterprise'), sec('oci-inbound-federation'), sec('oci-sso', { appLimit: null }), sec('oci-oig'), sec('oci-lcm', { appLimit: null }),
    sec('oci-workflows'), sec('oci-directory-integration'), sec('oci-amfa')];
  const combo = (id: string, name: string, wfItems: BundleItem[], ciItems: BundleItem[]): Sku => ({
    ...wf(id, name, [...wfItems, ...ciItems]), secondary: { label: 'Customer Identity aMAU', unit: 'amau' },
    measurement: 'Workforce part: User IDs in an Active status. Customer Identity part: annual monthly active users, entered as the second quantity.',
  });
  const entB2bExtra: BundleItem[] = [sec('oci-api-am')];
  return [
    wf('suite-starter-amfa', 'Starter with Adaptive MFA Suite', [...base(5), { sku: 'wic-amfa' }]),
    combo('suite-pro-oci-b2c', 'Professional Suite with Customer Identity B2C', professional, ciB2c),
    combo('suite-pro-oci-b2b', 'Professional Suite with Customer Identity B2B', professional, ciB2b),
    combo('suite-ent-oci-b2c', 'Enterprise Suite with Customer Identity B2C', enterprise, ciB2c),
    combo('suite-ent-oci-b2b', 'Enterprise Suite with Customer Identity B2B', enterprise, [...ciB2b, ...entB2bExtra]),
    wf('suite-starter', 'Starter Suite', [...base(5), { sku: 'wic-mfa' }]),
    wf('suite-core-essentials', 'Core Essentials Suite', core),
    wf('suite-essentials', 'Essentials Suite', essentials),
    wf('suite-professional', 'Professional Suite', professional),
    wf('suite-enterprise', 'Enterprise Suite', enterprise),
    ci('suite-ci-b2c', 'Customer Identity B2C Suite', [{ sku: 'oci-workflows' }]),
    ci('suite-ci-b2b', 'Customer Identity B2B Suite', [{ sku: 'oci-inbound-federation' }, { sku: 'oci-oig' }, { sku: 'oci-lcm', appLimit: 5 }, { sku: 'oci-workflows' }]),
  ];
}

let cached: Sku[] | null = null;
let extraCount = 0;

/** Catalog sources (for the read-only Settings page). */
export function catalogInfo() {
  loadCatalog();
  return { builtin: BUILTIN_SKUS.length, extra: extraCount, extraPath: config.catalogExtraPath };
}

export function loadCatalog(force = false): Sku[] {
  if (cached && !force) return cached;
  extraCount = 0;
  const byId = new Map(BUILTIN_SKUS.map(s => [s.id, s]));
  try {
    if (fs.existsSync(config.catalogExtraPath)) {
      const extra = JSON.parse(fs.readFileSync(config.catalogExtraPath, 'utf8'));
      if (Array.isArray(extra)) {
        for (const s of extra) {
          if (s && typeof s.id === 'string' && typeof s.name === 'string') { byId.set(s.id, { ...byId.get(s.id), ...s } as Sku); extraCount++; }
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
