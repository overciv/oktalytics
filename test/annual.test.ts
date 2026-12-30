import { test } from 'node:test';
import assert from 'node:assert/strict';
import { computeAnnual, addMonthsClamped } from '../src/usage/annual';
import { addDays } from '../src/util/dates';

function daysSet(from: string, toInclusive: string): Set<string> {
  const s = new Set<string>();
  for (let d = from; d <= toInclusive; d = addDays(d, 1)) s.add(d);
  return s;
}

test('addMonthsClamped clamps to the end of shorter months', () => {
  assert.equal(addMonthsClamped('2026-01-31', 1), '2026-02-28');
  assert.equal(addMonthsClamped('2026-01-15', 12), '2027-01-15');
});

test('projection: 1000 MAU/month average projects to 12000 at end of year, full coverage, no partial alert', () => {
  const termStart = '2026-01-01';
  const today = '2026-06-30';
  const r = computeAnnual({
    termStart, termMonths: 12, quantity: 10000, today,
    measure: () => 1000,
    collectedDays: daysSet(termStart, today),
  });
  assert.equal(r.consumed, 6000);
  assert.equal(r.avgMonthly, 1000);
  assert.equal(r.projectedEnd, 12000);
  assert.equal(r.dataComplete, true);
  assert.ok(!r.alerts.some(a => a.code === 'PARTIAL_DATA'));
  assert.ok(r.alerts.some(a => a.code === 'PROJECTED_OVER'));
  assert.equal(r.crossesInBucket, 10); // 11th contract month pushes cumulative above 10k
});

test('partial data: collection started after the term start raises PARTIAL_DATA', () => {
  const termStart = '2026-01-01';
  const today = '2026-04-10';
  const r = computeAnnual({
    termStart, termMonths: 12, quantity: 50000, today,
    measure: () => 1000,
    collectedDays: daysSet('2026-03-01', today),
  });
  assert.equal(r.dataComplete, false);
  assert.equal(r.firstCollectedDay, '2026-03-01');
  const a = r.alerts.find(x => x.code === 'PARTIAL_DATA');
  assert.ok(a);
  assert.match(a!.message, /NOT suitable as a precise measurement/);
});

test('a gap inside the term is partial data too', () => {
  const termStart = '2026-01-01';
  const today = '2026-03-31';
  const days = daysSet(termStart, today);
  days.delete('2026-02-10');
  const r = computeAnnual({ termStart, termMonths: 12, quantity: 50000, today, measure: () => 500, collectedDays: days });
  assert.equal(r.missingDays, 1);
  assert.ok(r.alerts.some(a => a.code === 'PARTIAL_DATA'));
});

test('term not started yet', () => {
  const r = computeAnnual({
    termStart: '2027-01-01', termMonths: 12, quantity: 1000, today: '2026-12-30',
    measure: () => 0, collectedDays: new Set(),
  });
  assert.equal(r.consumed, 0);
  assert.equal(r.projectedEnd, null);
  assert.ok(r.alerts.some(a => a.code === 'TERM_NOT_STARTED'));
});

test('over entitlement is critical', () => {
  const r = computeAnnual({
    termStart: '2026-01-01', termMonths: 12, quantity: 1500, today: '2026-02-28',
    measure: () => 1000, collectedDays: daysSet('2026-01-01', '2026-02-28'),
  });
  assert.equal(r.consumed, 2000);
  assert.ok(r.alerts.some(a => a.code === 'OVER_ENTITLEMENT' && a.level === 'critical'));
});

test('alerts carry machine-readable params for client-side localization', () => {
  const r = computeAnnual({
    termStart: '2026-01-01', termMonths: 12, quantity: 5000, today: '2026-04-10',
    measure: () => 3000,
    collectedDays: daysSet('2026-03-01', '2026-04-10'),
  });
  const partial = r.alerts.find(x => x.code === 'PARTIAL_DATA')!;
  assert.equal(partial.params?.firstCollected, '2026-03-01');
  assert.equal(partial.params?.termStart, '2026-01-01');
  assert.equal(typeof partial.params?.lateGap, 'number');
  const proj = r.alerts.find(x => x.code === 'PROJECTION')!;
  assert.equal(typeof proj.params?.closedMonths, 'number');
  assert.equal(proj.params?.hasMissing, true);
  const over = r.alerts.find(x => x.code === 'OVER_ENTITLEMENT' || x.code === 'PROJECTED_OVER')!;
  assert.equal(over.params?.quantity, 5000);
});
