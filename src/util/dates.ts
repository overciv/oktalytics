// All dates are handled as UTC 'YYYY-MM-DD' strings to avoid timezone drift.

export function ymd(d: Date): string {
  return d.toISOString().slice(0, 10);
}

export function parseYmd(s: string): Date {
  const [y, m, d] = s.slice(0, 10).split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, d));
}

export function today(now: Date = new Date()): string {
  return ymd(now);
}

export function addDays(s: string, n: number): string {
  const d = parseYmd(s);
  d.setUTCDate(d.getUTCDate() + n);
  return ymd(d);
}

/** First day of the month containing `s`. */
export function monthStart(s: string): string {
  return s.slice(0, 7) + '-01';
}

/** `s` must be a first-of-month date. */
export function addMonths(s: string, n: number): string {
  const d = parseYmd(monthStart(s));
  d.setUTCMonth(d.getUTCMonth() + n);
  return ymd(d);
}

export function monthsBetween(fromMonth: string, toMonth: string): number {
  const a = parseYmd(monthStart(fromMonth));
  const b = parseYmd(monthStart(toMonth));
  return (b.getUTCFullYear() - a.getUTCFullYear()) * 12 + (b.getUTCMonth() - a.getUTCMonth());
}

export function daysInMonth(monthFirstDay: string): number {
  const d = parseYmd(monthFirstDay);
  return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate();
}

export function daysBetween(from: string, to: string): number {
  return Math.round((parseYmd(to).getTime() - parseYmd(from).getTime()) / 86400000);
}

export function startOfDayIso(s: string): string {
  return `${s}T00:00:00.000Z`;
}
