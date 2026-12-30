import { addDays, daysBetween, parseYmd, ymd } from '../util/dates';

/**
 * Annual measurement engine (OCI aMAU, M2M tokens).
 *
 * A contract term has `termMonths` contract months; month i covers [termStart + i months, termStart + (i+1) months).
 * Consumption = sum of per-month values (distinct active users for aMAU, token grants for M2M).
 * Pure functions only: the DB layer supplies the per-month measure and the set of days with collected data.
 */

export function addMonthsClamped(anchor: string, n: number): string {
  const a = parseYmd(anchor);
  const day = a.getUTCDate();
  const target = new Date(Date.UTC(a.getUTCFullYear(), a.getUTCMonth() + n, 1));
  const dim = new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth() + 1, 0)).getUTCDate();
  target.setUTCDate(Math.min(day, dim));
  return ymd(target);
}

export interface Bucket {
  index: number;
  start: string;
  end: string; // exclusive
  state: 'closed' | 'current' | 'future';
  /** measured value so far (null for future buckets) */
  value: number | null;
  /** value used in the projection (== value for closed buckets) */
  projected: number | null;
  totalDays: number;
  elapsedDays: number;
  coveredDays: number;
  /** every elapsed day of this bucket has collected data */
  complete: boolean;
}

export type AlertLevel = 'info' | 'warning' | 'critical';
/** `message` is the English text; `params` lets clients render a localized message by `code`. */
export interface Alert { code: string; level: AlertLevel; message: string; params?: Record<string, string | number | boolean | null> }

export interface AnnualResult {
  termStart: string;
  termEnd: string; // exclusive
  quantity: number;
  today: string;
  buckets: Bucket[];
  consumed: number; // measured so far (lower bound if data is partial)
  avgMonthly: number | null;
  projectedEnd: number | null;
  projectedPct: number | null;
  consumedPct: number;
  /** all elapsed days since the term start have collected data */
  dataComplete: boolean;
  firstCollectedDay: string | null;
  missingDays: number;
  /** first bucket where cumulative projected usage exceeds the quantity */
  crossesInBucket: number | null;
  termProgressPct: number;
  alerts: Alert[];
}

export interface AnnualInput {
  termStart: string;
  termMonths: number;
  quantity: number;
  today: string;
  /** measure(start, endExclusive) -> value for that contract month (end already clipped to today+1) */
  measure: (start: string, endExclusive: string) => number;
  /** days (YYYY-MM-DD) with collected data */
  collectedDays: Set<string>;
  /** unit label for messages */
  unit?: string;
}

const MIN_DAYS_FOR_PRORATA = 7;

export function computeAnnual(inp: AnnualInput): AnnualResult {
  const { termStart, termMonths, quantity, today, collectedDays } = inp;
  const termEnd = addMonthsClamped(termStart, termMonths);
  const buckets: Bucket[] = [];
  const alerts: Alert[] = [];
  const unit = inp.unit || 'units';

  let missingDays = 0;
  let firstCollected: string | null = null;
  for (const d of collectedDays) {
    if (d >= termStart && d < termEnd && (firstCollected === null || d < firstCollected)) firstCollected = d;
  }

  for (let i = 0; i < termMonths; i++) {
    const start = addMonthsClamped(termStart, i);
    const end = addMonthsClamped(termStart, i + 1);
    const totalDays = daysBetween(start, end);
    let state: Bucket['state'] = 'future';
    if (today >= end) state = 'closed';
    else if (today >= start) state = 'current';

    let value: number | null = null;
    let elapsedDays = 0;
    let coveredDays = 0;
    if (state !== 'future') {
      const clipEnd = state === 'closed' ? end : addDays(today, 1);
      elapsedDays = daysBetween(start, clipEnd);
      for (let k = 0; k < elapsedDays; k++) if (collectedDays.has(addDays(start, k))) coveredDays++;
      missingDays += elapsedDays - coveredDays;
      value = coveredDays > 0 ? inp.measure(start, clipEnd) : 0;
    }
    buckets.push({
      index: i, start, end, state, value, projected: null, totalDays, elapsedDays, coveredDays,
      complete: state === 'future' ? false : coveredDays === elapsedDays,
    });
  }

  const started = today >= termStart;
  const measured = buckets.filter(b => b.state !== 'future');
  const consumed = measured.reduce((s, b) => s + (b.value || 0), 0);

  // Average monthly rate from closed buckets that have full data coverage
  const usableClosed = buckets.filter(b => b.state === 'closed' && b.complete);
  const current = buckets.find(b => b.state === 'current');
  let avgMonthly: number | null = null;
  let lowConfidence = false;
  if (usableClosed.length > 0) {
    avgMonthly = usableClosed.reduce((s, b) => s + (b.value || 0), 0) / usableClosed.length;
  } else if (current && current.coveredDays >= MIN_DAYS_FOR_PRORATA && current.complete) {
    avgMonthly = ((current.value || 0) / current.elapsedDays) * current.totalDays;
    lowConfidence = true;
  } else if (current && current.coveredDays > 0) {
    avgMonthly = ((current.value || 0) / Math.max(1, current.coveredDays)) * current.totalDays;
    lowConfidence = true;
  }

  // Projection per bucket
  let projectedEnd: number | null = null;
  if (started && avgMonthly !== null) {
    let total = 0;
    for (const b of buckets) {
      if (b.state === 'closed') {
        // Closed with missing data is a lower bound: use the larger of measured and the average
        b.projected = b.complete ? b.value : Math.max(b.value || 0, avgMonthly);
      } else if (b.state === 'current') {
        const prorata = b.elapsedDays >= MIN_DAYS_FOR_PRORATA && b.complete
          ? ((b.value || 0) / b.elapsedDays) * b.totalDays
          : avgMonthly;
        b.projected = Math.max(b.value || 0, usableClosed.length > 0 ? Math.max(prorata, 0) : prorata);
      } else {
        b.projected = avgMonthly;
      }
      total += b.projected || 0;
    }
    projectedEnd = total;
  }

  // Month where cumulative projected usage crosses the quantity
  let crossesInBucket: number | null = null;
  if (projectedEnd !== null && quantity > 0) {
    let cum = 0;
    for (const b of buckets) {
      cum += b.projected || 0;
      if (cum > quantity) { crossesInBucket = b.index; break; }
    }
  }

  const dataComplete = started && missingDays === 0 && firstCollected !== null && firstCollected <= termStart;
  const termDays = daysBetween(termStart, termEnd);
  const termProgressPct = started ? Math.min(100, (daysBetween(termStart, addDays(today, 1)) / termDays) * 100) : 0;

  // ---- Alerts ----
  if (!started) {
    alerts.push({ code: 'TERM_NOT_STARTED', level: 'info', message: `The contract term starts on ${termStart}. No data is counted before that date.`, params: { termStart } });
  } else if (collectedDays.size === 0 || firstCollected === null) {
    alerts.push({ code: 'NO_DATA', level: 'warning', message: 'No data has been collected for this contract term yet. Run a collection or wait for the scheduler.' });
  } else if (!dataComplete) {
    const parts: string[] = [];
    const lateStart = firstCollected > termStart;
    const lateGap = lateStart ? daysBetween(termStart, firstCollected) : 0;
    const reportMissing = missingDays > 0 && !(lateStart && missingDays === lateGap);
    if (firstCollected > termStart) parts.push(`data collection starts on ${firstCollected}, ${daysBetween(termStart, firstCollected)} day(s) after the term start (${termStart})`);
    if (missingDays > 0 && !(firstCollected > termStart && missingDays === daysBetween(termStart, firstCollected))) {
      parts.push(`${missingDays} elapsed day(s) have no collected data`);
    }
    alerts.push({
      code: 'PARTIAL_DATA', level: 'warning',
      params: { unit, termStart, firstCollected: lateStart ? firstCollected : null, lateGap, missingDays: reportMissing ? missingDays : 0 },
      message: `Partial data: ${parts.join('; ')}. The ${unit} consumed so far is a lower bound and is NOT suitable as a precise measurement. Okta System Logs are only retained for 90 days, so earlier months cannot be recovered; use the official Okta usage reports for the exact figure.`,
    });
  }
  if (started && today < termEnd && avgMonthly !== null) {
    alerts.push({
      code: 'PROJECTION', level: 'info',
      params: { closedMonths: usableClosed.length, hasMissing: missingDays > 0 },
      message: `Projection assumes the average of ${usableClosed.length > 0 ? `${usableClosed.length} complete closed month(s)` : 'the current month so far (prorated)'} for the remaining months${missingDays > 0 ? ' and for elapsed months that have no collected data (so the projected line starts above the measured one)' : ''}.`,
    });
  }
  if (lowConfidence) {
    alerts.push({ code: 'LOW_CONFIDENCE', level: 'info', message: 'Low-confidence projection: no complete closed contract month is available yet.' });
  }
  if (started && quantity > 0) {
    if (consumed > quantity) {
      alerts.push({ code: 'OVER_ENTITLEMENT', level: 'critical', message: `Consumed ${Math.round(consumed).toLocaleString('en-US')} ${unit} exceeds the entitlement of ${quantity.toLocaleString('en-US')}.`, params: { consumed: Math.round(consumed), quantity, unit } });
    } else if (projectedEnd !== null && projectedEnd > quantity) {
      alerts.push({ code: 'PROJECTED_OVER', level: 'warning', message: `Projected end-of-term consumption (${Math.round(projectedEnd).toLocaleString('en-US')} ${unit}) exceeds the entitlement of ${quantity.toLocaleString('en-US')}${crossesInBucket !== null ? `; crossing expected in contract month ${crossesInBucket + 1}` : ''}.`, params: { projectedEnd: Math.round(projectedEnd), quantity, unit, crossMonth: crossesInBucket !== null ? crossesInBucket + 1 : null } });
    }
  }

  return {
    termStart, termEnd, quantity, today, buckets, consumed, avgMonthly,
    projectedEnd, projectedPct: projectedEnd !== null && quantity > 0 ? (projectedEnd / quantity) * 100 : null,
    consumedPct: quantity > 0 ? (consumed / quantity) * 100 : 0,
    dataComplete, firstCollectedDay: firstCollected, missingDays, crossesInBucket, termProgressPct, alerts,
  };
}
