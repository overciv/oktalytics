import type { Db } from '../db';
import { config } from '../config';
import { OktaHttp, TokenProvider, ServiceTokenProvider } from '../okta/client';
import { ScopeAgg, processLogs } from './logs';
import { collectInventory, saveInventory } from './inventory';
import { saveDay, setState, getState } from '../store/metrics';
import { addDays, today as todayYmd, startOfDayIso } from '../util/dates';

export interface RunOptions {
  trigger: 'schedule' | 'manual' | 'cron-endpoint' | 'startup';
  tokens?: TokenProvider; // defaults to the service app
  budgetMs?: number;
  now?: Date;
  /** force re-collection of the whole backfill window */
  full?: boolean;
}

export interface Progress {
  isProcessing: boolean;
  runId?: number;
  trigger?: string;
  currentDay?: string;
  daysDone: number;
  daysTotal: number;
  processedLogs: number;
  currentPage: number;
  startTime: number | null;
  error?: string;
  lastResult?: string;
}

export const progress: Progress = { isProcessing: false, daysDone: 0, daysTotal: 0, processedLogs: 0, currentPage: 0, startTime: null };

const LOCK_KEY = 'collector_lock';
const LOCK_TTL_MS = 15 * 60 * 1000;

async function acquireLock(db: Db): Promise<boolean> {
  const stamp = { at: Date.now() };
  const r = await db.query(
    `INSERT INTO collector_state (key, value, updated_at) VALUES ($1, $2::jsonb, now())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()
     WHERE (collector_state.value->>'at')::bigint < $3 OR collector_state.value->>'at' IS NULL
     RETURNING key`,
    [LOCK_KEY, JSON.stringify(stamp), Date.now() - LOCK_TTL_MS]
  );
  return r.rows.length > 0;
}

async function releaseLock(db: Db) {
  await db.query(`UPDATE collector_state SET value = '{"at":0}'::jsonb WHERE key = $1`, [LOCK_KEY]);
}

function scopesFor(): ScopeAgg[] {
  return [new ScopeAgg('all'), ...config.apps.map(a => new ScopeAgg(a.id))];
}

/** Fetch one UTC day of System Log events, streaming each page through the aggregators. */
async function collectDay(http: OktaHttp, day: string, scopes: ScopeAgg[], deadline: number): Promise<{ logs: number; pages: number; done: boolean }> {
  const since = startOfDayIso(day);
  const until = startOfDayIso(addDays(day, 1));
  let url: string | null = `/api/v1/logs?since=${encodeURIComponent(since)}&until=${encodeURIComponent(until)}&limit=1000&sortOrder=ASCENDING`;
  let logs = 0, pages = 0;
  while (url) {
    const { data, link } = await http.get<any[]>(url);
    pages++;
    progress.currentPage++;
    for (const s of scopes) processLogs(data, s);
    logs += data.length;
    progress.processedLogs += data.length;
    url = OktaHttp.nextLink(link);
    if (url) {
      if (Date.now() > deadline) return { logs, pages, done: false };
      await new Promise(r => setTimeout(r, config.collector.requestDelayMs));
    }
  }
  return { logs, pages, done: true };
}

/**
 * One collection pass: resumes from the last fully collected day, re-collects today, then (optionally) the inventory.
 * Safe to call repeatedly (scheduler tick, Vercel Cron, manual refresh). Returns without throwing on API errors:
 * the run is recorded as 'error' / 'partial' and the next run resumes.
 */
export async function runCollection(db: Db, opts: RunOptions): Promise<{ status: string; logs: number; daysCollected: number; error?: string }> {
  if (progress.isProcessing) return { status: 'busy', logs: 0, daysCollected: 0 };
  if (!(await acquireLock(db))) return { status: 'busy', logs: 0, daysCollected: 0 };

  const now = opts.now || new Date();
  const today = todayYmd(now);
  const budgetMs = opts.budgetMs ?? config.collector.budgetMs;
  const deadline = Date.now() + budgetMs;
  const http = new OktaHttp(opts.tokens || new ServiceTokenProvider());

  const run = await db.query<{ id: number }>(
    `INSERT INTO collector_runs (trigger, status) VALUES ($1, 'running') RETURNING id`, [opts.trigger]);
  const runId = run.rows[0].id;

  const backfillStart = addDays(today, -(config.collector.backfillDays - 1));
  const state = await getState<{ lastCompleteDay?: string }>(db, 'logs_cursor');
  let startDay = backfillStart;
  if (!opts.full && state?.lastCompleteDay && state.lastCompleteDay >= backfillStart) {
    // lastCompleteDay is the last *past* day fully collected; today is always re-collected
    startDay = addDays(state.lastCompleteDay, 1);
  }
  const days: string[] = [];
  for (let d = startDay; d <= today; d = addDays(d, 1)) days.push(d);

  Object.assign(progress, {
    isProcessing: true, runId, trigger: opts.trigger, currentDay: undefined, daysDone: 0, daysTotal: days.length,
    processedLogs: 0, currentPage: 0, startTime: Date.now(), error: undefined, lastResult: undefined,
  });

  let status = 'success';
  let error: string | undefined;
  let logsTotal = 0, pagesTotal = 0, daysCollected = 0;
  const details: any = { startDay, today, inventoryNotes: [] as string[] };

  try {
    for (const day of days) {
      if (Date.now() > deadline) { status = 'partial'; details.stoppedBefore = day; break; }
      progress.currentDay = day;
      const scopes = scopesFor();
      const r = await collectDay(http, day, scopes, deadline);
      logsTotal += r.logs; pagesTotal += r.pages;
      if (!r.done) { status = 'partial'; details.stoppedMidDay = day; break; }
      for (const s of scopes) await saveDay(db, s.scope, day, s.day(day), true);
      if (day < today) await setState(db, 'logs_cursor', { lastCompleteDay: day });
      daysCollected++;
      progress.daysDone++;
    }

    if (config.collector.inventoryEnabled && Date.now() < deadline + 30_000) {
      try {
        const inv = await collectInventory(http);
        await saveInventory(db, today, inv.values);
        details.inventoryNotes = inv.notes;
        details.inventoryKeys = Object.keys(inv.values).length;
      } catch (e: any) {
        details.inventoryNotes.push(`inventory failed: ${e?.message || e}`);
      }
    }
  } catch (e: any) {
    status = 'error';
    error = e?.message || String(e);
    console.error('Collection error:', e);
  }

  await db.query(
    `UPDATE collector_runs SET status = $2, finished_at = now(), logs_processed = $3, pages = $4, error = $5, details = $6::jsonb WHERE id = $1`,
    [runId, status, logsTotal, pagesTotal, error || null, JSON.stringify(details)]
  );
  await releaseLock(db);
  progress.isProcessing = false;
  progress.error = error;
  progress.lastResult = status;
  return { status, logs: logsTotal, daysCollected, error };
}
