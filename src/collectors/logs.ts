import { AMAU_EVENT_TYPES } from '../catalog/catalog';
import { config } from '../config';
import { hashId } from '../util/hash';

/**
 * Pure System Log aggregation (no I/O). One DayAgg per (scope, day).
 * Event classification is ported from the original single-file app; aMAU and M2M were added.
 */

export const MEMBER_KINDS = ['login', 'amau', 'fastpass_user', 'fastpass_device', 'biometric', 'mfa_abandon', 'apiam'] as const;
export type MemberKind = (typeof MEMBER_KINDS)[number];

export interface DayCounters {
  failedPasswords: number;
  failedMFA: number;
  successfulLogins: number;
  fastPassEnrollments: number;
  fastPassAuths: number;
  mfaAbandonments: number;
  loginAbandonments: number;
  authTimeSum: number; // seconds
  authTimeCount: number;
  emailDeliverySuccess: number;
  emailDeliveryFailure: number;
  emailDropped: number;
  emailBounced: number;
  emailSpam: number;
  emailUnsubscribed: number;
  m2mTokens: number;
}

export function emptyCounters(): DayCounters {
  return {
    failedPasswords: 0, failedMFA: 0, successfulLogins: 0, fastPassEnrollments: 0, fastPassAuths: 0,
    mfaAbandonments: 0, loginAbandonments: 0, authTimeSum: 0, authTimeCount: 0,
    emailDeliverySuccess: 0, emailDeliveryFailure: 0, emailDropped: 0, emailBounced: 0, emailSpam: 0,
    emailUnsubscribed: 0, m2mTokens: 0,
  };
}

export class DayAgg {
  counters = emptyCounters();
  members: Record<MemberKind, Set<string>> = {
    login: new Set(), amau: new Set(), fastpass_user: new Set(), fastpass_device: new Set(),
    biometric: new Set(), mfa_abandon: new Set(), apiam: new Set(),
  };
  events = new Map<string, number>(); // `${eventType}\u0000${outcome}` -> count
  // authnRequestId -> flow state (reset per DayAgg)
  txTimes = new Map<string, { min: number; max: number }>();
  pendingLogins = new Set<string>();
}

export class ScopeAgg {
  days = new Map<string, DayAgg>();
  constructor(public scope: string) {}
  day(key: string): DayAgg {
    let d = this.days.get(key);
    if (!d) { d = new DayAgg(); this.days.set(key, d); }
    return d;
  }
}

const AMAU_EVENTS = new Set(config.amauEventTypesOverride.length ? config.amauEventTypesOverride : AMAU_EVENT_TYPES);
const M2M_EVENTS = new Set(['app.oauth2.token.grant.access_token', 'app.oauth2.as.token.grant.access_token']);

/** Token events of custom authorization servers (API Access Management). */
const API_AM_EVENTS = new Set(['app.oauth2.as.token.grant.access_token', 'app.oauth2.as.token.grant.refresh_token', 'app.oauth2.as.authorize.implicit.access_token']);

function isFastPass(behaviors: any): boolean {
  if (!behaviors) return false;
  const s = typeof behaviors === 'string' ? behaviors : JSON.stringify(behaviors);
  return s.includes('New Device=NEGATIVE') || s.includes('SIGNED_NONCE');
}

function grantType(log: any): string | undefined {
  const d = log.debugContext?.debugData;
  return d?.grantType ?? d?.grant_type;
}

export function processLogs(logs: any[], agg: ScopeAgg): void {
  const scoped = agg.scope !== 'all';
  for (const log of logs) {
    const eventType: string = log.eventType || '';
    const targets: any[] = log.target || [];
    const isM2m = M2M_EVENTS.has(eventType) && grantType(log) === 'client_credentials';

    if (scoped) {
      // M2M grants list the requesting app as the actor rather than a target.
      if (!targets.some(t => t.id === agg.scope) && !(isM2m && log.actor?.id === agg.scope)) continue;
    }

    const dateKey: string = String(log.published || '').slice(0, 10);
    if (dateKey.length !== 10) continue;
    const d = agg.day(dateKey);
    const c = d.counters;
    const userId: string | undefined = log.actor?.id;
    const actorIsUser = log.actor?.type === 'User';
    const outcome: string | undefined = log.outcome?.result;
    const reason: string | undefined = log.outcome?.reason;
    const debug = log.debugContext?.debugData || {};
    const ts = Date.parse(log.published);

    // Raw per-event counters (for generic metrics and future SKU probes)
    const ek = `${eventType}\u0000${outcome ?? ''}`;
    d.events.set(ek, (d.events.get(ek) || 0) + 1);

    const uh = userId ? hashId(userId) : null;

    // Unique users / successful logins.
    // All Apps: user.session.start. App-scoped: user.authentication.sso (fires for SP and IdP-initiated flows).
    if (scoped) {
      if (eventType === 'user.authentication.sso' && outcome === 'SUCCESS' && uh) {
        d.members.login.add(uh);
        c.successfulLogins++;
      }
    } else if (eventType === 'user.session.start' && uh) {
      d.members.login.add(uh);
      if (outcome === 'SUCCESS') c.successfulLogins++;
    }

    // aMAU (OCI): distinct users with any of the qualifying authentication events (success only)
    if (!scoped && AMAU_EVENTS.has(eventType) && outcome === 'SUCCESS' && uh && actorIsUser && !isM2m) {
      d.members.amau.add(uh);
    }

    // API Access Management (Customer Identity): users behind tokens of custom authorization servers; the default one is not counted
    if (!scoped && API_AM_EVENTS.has(eventType) && outcome === 'SUCCESS' && !isM2m) {
      const server = /\/oauth2\/([^/?]+)\/v1\//.exec(String(debug.requestUri || ''))?.[1];
      const user = actorIsUser ? userId : targets.find(t => t.type === 'User')?.id;
      if (server && server !== 'default' && user) d.members.apiam.add(hashId(user));
    }

    // M2M tokens (client credentials)
    if (!scoped || M2M_EVENTS.has(eventType)) {
      if (isM2m && outcome === 'SUCCESS') c.m2mTokens++;
    }

    // Failed passwords
    if ((eventType === 'user.authentication.authenticate' || eventType === 'user.session.start') && outcome === 'FAILURE') {
      if (reason === 'INVALID_CREDENTIALS' || reason === 'VERIFICATION_ERROR') c.failedPasswords++;
    }

    // Failed MFA
    if ((eventType === 'user.authentication.auth_via_mfa' || eventType === 'user.mfa.factor.verify' ||
         eventType === 'user.mfa.okta_verify.deny_push') && outcome === 'FAILURE') {
      c.failedMFA++;
    }

    // FastPass enrollments
    if (eventType === 'user.mfa.factor.activate' && outcome === 'SUCCESS' && reason === 'User set up SIGNED_NONCE factor') {
      c.fastPassEnrollments++;
    }

    // FastPass auths + biometrics
    if (((eventType === 'user.authentication.authenticate' || eventType === 'policy.evaluate_sign_on' ||
          eventType === 'user.authentication.auth_via_mfa') && outcome === 'SUCCESS')) {
      if (isFastPass(debug.behaviors)) {
        if (uh) d.members.fastpass_user.add(uh);
        const dev = log.client?.device;
        if (dev) d.members.fastpass_device.add(hashId(String(dev) + (userId || '')));
        c.fastPassAuths++;
      }
      if (debug.keyTypeUsedForAuthentication === 'USER_VERIFYING_BIO_OR_PIN' && uh) d.members.biometric.add(uh);
    }

    // Authentication transaction duration
    const txId: string | undefined = debug.authnRequestId;
    if (txId && (eventType === 'user.session.start' || eventType.includes('mfa'))) {
      const t = d.txTimes.get(txId);
      if (!t) d.txTimes.set(txId, { min: ts, max: ts });
      else { t.min = Math.min(t.min, ts); t.max = Math.max(t.max, ts); }
    }

    // MFA abandonment
    if (eventType === 'user.mfa.factor.suspend' || (eventType === 'user.authentication.auth_via_mfa' && outcome === 'FAILURE')) {
      if (uh) d.members.mfa_abandon.add(uh);
      c.mfaAbandonments++;
    }

    // Login-step abandonment: pending after policy.evaluate_sign_on ALLOW/CHALLENGE until MFA challenge or session start
    if (txId) {
      if (eventType === 'policy.evaluate_sign_on' && (outcome === 'ALLOW' || outcome === 'CHALLENGE') && userId) d.pendingLogins.add(txId);
      if (eventType === 'user.mfa.factor.challenge' || (eventType === 'user.session.start' && outcome === 'SUCCESS')) d.pendingLogins.delete(txId);
    }

    // Email delivery
    if (eventType === 'system.email.delivery') {
      const provider = debug.providerMessage;
      if (outcome === 'SUCCESS') c.emailDeliverySuccess++;
      else if (outcome === 'FAILURE') {
        c.emailDeliveryFailure++;
        if (reason === 'dropped') {
          c.emailDropped++;
          if (provider === 'Spam Reporting Address') c.emailSpam++;
          else if (provider === 'Bounced Address') c.emailBounced++;
          else if (provider === 'Unsubscribed Address') c.emailUnsubscribed++;
        } else if (reason === 'bounce') c.emailBounced++;
      }
    }
  }
}

/** Finalise derived per-day values (auth time, login abandonments). Idempotent. */
export function finalizeDay(d: DayAgg): void {
  let sum = 0, n = 0;
  for (const t of d.txTimes.values()) {
    if (t.max > t.min) { sum += (t.max - t.min) / 1000; n++; }
  }
  d.counters.authTimeSum = sum;
  d.counters.authTimeCount = n;
  d.counters.loginAbandonments = d.pendingLogins.size;
}
