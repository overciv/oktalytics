import type { Db } from '../db';
import { DayAgg, MEMBER_KINDS, finalizeDay } from '../collectors/logs';
import { addDays } from '../util/dates';

export interface DayMetrics {
  counters: DayAgg['counters'];
  uniqueUsers: number;
  fastPassAuthUsers: number;
  fastPassDevices: number;
  biometricUsers: number;
  mfaAbandonUsers: number;
  amauUsers: number;
  /** the whole UTC day was requested from the System Log (false = before log retention, not recoverable) */
  complete: boolean;
}

export async function saveDay(db: Db, scope: string, day: string, agg: DayAgg, complete: boolean): Promise<void> {
  finalizeDay(agg);
  const data: DayMetrics = {
    counters: agg.counters,
    uniqueUsers: agg.members.login.size,
    fastPassAuthUsers: agg.members.fastpass_user.size,
    fastPassDevices: agg.members.fastpass_device.size,
    biometricUsers: agg.members.biometric.size,
    mfaAbandonUsers: agg.members.mfa_abandon.size,
    amauUsers: agg.members.amau.size,
    complete,
  };
  await db.tx(async t => {
    await t.query(
      `INSERT INTO daily_metrics (scope, day, data, updated_at) VALUES ($1, $2, $3::jsonb, now())
       ON CONFLICT (scope, day) DO UPDATE SET data = EXCLUDED.data, updated_at = now()`,
      [scope, day, JSON.stringify(data)]
    );
    await t.query('DELETE FROM unique_members WHERE scope = $1 AND day = $2', [scope, day]);
    for (const kind of MEMBER_KINDS) {
      const members = [...agg.members[kind]];
      for (let i = 0; i < members.length; i += 5000) {
        await t.query(
          `INSERT INTO unique_members (scope, day, kind, member)
           SELECT $1, $2::date, $3, m FROM unnest($4::text[]) AS m ON CONFLICT DO NOTHING`,
          [scope, day, kind, members.slice(i, i + 5000)]
        );
      }
    }
    await t.query('DELETE FROM event_counts WHERE scope = $1 AND day = $2', [scope, day]);
    for (const [k, count] of agg.events) {
      const [eventType, outcome] = k.split('\u0000');
      await t.query(
        'INSERT INTO event_counts (scope, day, event_type, outcome, count) VALUES ($1, $2, $3, $4, $5)',
        [scope, day, eventType, outcome, count]
      );
    }
  });
}

export async function getDayMetrics(db: Db, scope: string, from: string, toInclusive: string): Promise<Map<string, DayMetrics>> {
  const r = await db.query<{ day: string; data: DayMetrics }>(
    'SELECT day, data FROM daily_metrics WHERE scope = $1 AND day >= $2 AND day <= $3 ORDER BY day',
    [scope, from, toInclusive]
  );
  const m = new Map<string, DayMetrics>();
  for (const row of r.rows) m.set(String(row.day).slice(0, 10), typeof row.data === 'string' ? JSON.parse(row.data as any) : row.data);
  return m;
}

/** Days with a complete collection for a scope (used for aMAU coverage / partial-data alerts). */
export async function getCollectedDays(db: Db, scope = 'all'): Promise<Set<string>> {
  const r = await db.query<{ day: string }>(
    `SELECT day FROM daily_metrics WHERE scope = $1 AND (data->>'complete')::boolean = true`,
    [scope]
  );
  return new Set(r.rows.map(x => String(x.day).slice(0, 10)));
}

export async function distinctMembers(db: Db, scope: string, kind: string, from: string, toExclusive: string): Promise<number> {
  const r = await db.query<{ n: number }>(
    'SELECT count(DISTINCT member) AS n FROM unique_members WHERE scope = $1 AND kind = $2 AND day >= $3 AND day < $4',
    [scope, kind, from, toExclusive]
  );
  return Number(r.rows[0]?.n || 0);
}

export async function sumCounter(db: Db, scope: string, field: string, from: string, toExclusive: string): Promise<number> {
  if (!/^[a-zA-Z0-9]+$/.test(field)) throw new Error('bad field');
  const r = await db.query<{ n: number }>(
    `SELECT COALESCE(SUM((data->'counters'->>'${field}')::numeric), 0) AS n FROM daily_metrics WHERE scope = $1 AND day >= $2 AND day < $3`,
    [scope, from, toExclusive]
  );
  return Number(r.rows[0]?.n || 0);
}

/** Shape expected by the original dashboard (public API contract kept stable). */
export async function legacyMetrics(db: Db, scope: string, today: string, days = 31) {
  const from = addDays(today, -(days - 1));
  const perDay = await getDayMetrics(db, scope, from, today);
  const dailyData: any[] = [];
  for (let i = 0; i < days; i++) {
    const date = addDays(from, i);
    const m = perDay.get(date);
    const c = m?.counters;
    dailyData.push({
      date,
      uniqueUsers: m?.uniqueUsers || 0,
      loginAbandonments: c?.loginAbandonments || 0,
      mfaAbandonments: c?.mfaAbandonments || 0,
      avgAuthTime: c && c.authTimeCount > 0 ? c.authTimeSum / c.authTimeCount : 0,
      failedPasswords: c?.failedPasswords || 0,
      failedMFA: c?.failedMFA || 0,
      successfulLogins: c?.successfulLogins || 0,
      fastPassEnrollments: c?.fastPassEnrollments || 0,
      fastPassAuthUsers: m?.fastPassAuthUsers || 0,
      fastPassDevices: m?.fastPassDevices || 0,
      fastPassAuths: c?.fastPassAuths || 0,
      biometricUsers: m?.biometricUsers || 0,
      emailDeliverySuccess: c?.emailDeliverySuccess || 0,
      emailDeliveryFailure: c?.emailDeliveryFailure || 0,
      emailDropped: c?.emailDropped || 0,
      emailBounced: c?.emailBounced || 0,
      emailSpam: c?.emailSpam || 0,
      emailUnsubscribed: c?.emailUnsubscribed || 0,
      m2mTokens: c?.m2mTokens || 0,
    });
  }
  const end = addDays(today, 1);
  const distinct = async (kind: string) => distinctMembers(db, scope, kind, from, end);
  const sum = (f: keyof (typeof dailyData)[number]) => dailyData.reduce((s, d) => s + (d[f] || 0), 0);
  const withAuth = dailyData.filter(d => d.avgAuthTime > 0);
  return {
    totalUniqueUsers: await distinct('login'),
    totalLoginAbandonments: sum('loginAbandonments'),
    totalMfaAbandonments: await distinct('mfa_abandon'),
    overallAvgAuthTime: withAuth.length ? withAuth.reduce((s, d) => s + d.avgAuthTime, 0) / withAuth.length : 0,
    totalFailedPasswords: sum('failedPasswords'),
    totalFailedMFA: sum('failedMFA'),
    totalSuccessfulLogins: sum('successfulLogins'),
    totalFastPassEnrollments: sum('fastPassEnrollments'),
    totalFastPassAuthUsers: await distinct('fastpass_user'),
    totalFastPassDevices: await distinct('fastpass_device'),
    totalFastPassAuths: sum('fastPassAuths'),
    totalBiometricUsers: await distinct('biometric'),
    totalEmailSuccess: sum('emailDeliverySuccess'),
    totalEmailFailure: sum('emailDeliveryFailure'),
    totalEmailDropped: sum('emailDropped'),
    totalEmailBounced: sum('emailBounced'),
    totalEmailSpam: sum('emailSpam'),
    totalEmailUnsubscribed: sum('emailUnsubscribed'),
    totalM2mTokens: sum('m2mTokens'),
    // Removed: the original "inactive users" tile was always ~0 (it only looked at users seen in the last 31 days).
    inactiveUsers: 0,
    dailyData,
  };
}

export async function getState<T = any>(db: Db, key: string): Promise<T | null> {
  const r = await db.query<{ value: T }>('SELECT value FROM collector_state WHERE key = $1', [key]);
  if (!r.rows[0]) return null;
  const v: any = r.rows[0].value;
  return typeof v === 'string' ? JSON.parse(v) : v;
}

export async function setState(db: Db, key: string, value: unknown): Promise<void> {
  await db.query(
    `INSERT INTO collector_state (key, value, updated_at) VALUES ($1, $2::jsonb, now())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
    [key, JSON.stringify(value)]
  );
}
