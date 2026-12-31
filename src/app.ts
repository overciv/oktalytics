import path from 'path';
import express, { Express } from 'express';
import { timingSafeEqual } from 'crypto';
import { config, assertProductionConfig } from './config';
import type { Db } from './db';
import { setupAuth, requireAuth, requireAdmin } from './auth';
import { loadCatalog, catalogInfo } from './catalog/catalog';
import { computeUsageFull, listEntitlements, latestInventory } from './usage/service';
import { dedupeEntitlements, entitlementWarnings } from './usage/bundles';
import { legacyMetrics, getState } from './store/metrics';
import { runCollection, progress, isCollectionLocked } from './collectors/run';
import { StaticTokenProvider } from './okta/client';
import { today as todayYmd } from './util/dates';

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

export async function buildApp(db: Db): Promise<Express> {
  assertProductionConfig();
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  // Health + cron endpoint do not use the session (cron uses a shared secret)
  app.get('/healthz', async (_req, res) => {
    try { await db.query('SELECT 1'); res.json({ ok: true }); } catch (e: any) { console.error('healthz db check failed:', e.message); res.status(503).json({ ok: false }); }
  });

  // Vercel Cron / external scheduler: GET or POST with `Authorization: Bearer $CRON_SECRET`
  const cronHandler: express.RequestHandler = async (req, res) => {
    const secret = config.collector.cronSecret;
    if (!secret) return res.status(503).json({ error: 'CRON_SECRET is not configured' });
    if (!safeEqual(String(req.headers.authorization || ''), `Bearer ${secret}`)) return res.status(401).json({ error: 'Unauthorized' });
    // Serverless platforms cap request duration: honour a smaller budget when asked
    const budget = Math.min(parseInt(String(req.query.budgetMs || '')) || config.collector.budgetMs, config.collector.budgetMs);
    try {
      const r = await runCollection(db, { trigger: 'cron-endpoint', budgetMs: budget });
      res.json(r);
    } catch (e: any) {
      res.status(500).json({ error: e.message });
    }
  };
  app.get('/api/cron/collect', cronHandler);
  app.post('/api/cron/collect', cronHandler);

  await setupAuth(app, db);

  // Everything below requires a logged-in user
  app.use((req, res, next) => {
    if (req.path === '/login' || req.path.startsWith('/authorization-code/callback') || req.path === '/logout') return next();
    return requireAuth(req, res, next);
  });

  app.use(express.static(PUBLIC_DIR, { index: false }));
  app.get('/', (_req, res) => res.redirect('/dashboard'));
  app.get('/dashboard', (_req, res) => res.sendFile(path.join(PUBLIC_DIR, 'dashboard.html')));
  app.get('/skus', (_req, res) => res.sendFile(path.join(PUBLIC_DIR, 'skus.html')));
  app.get('/entitlements', (_req, res) => res.sendFile(path.join(PUBLIC_DIR, 'entitlements.html')));
  app.get('/settings', (_req, res) => res.sendFile(path.join(PUBLIC_DIR, 'settings.html')));

  app.get('/api/userinfo', (req, res) => {
    const u = req.authUser!;
    res.json({ name: u.name, email: u.email, sub: u.sub, isAdmin: u.isAdmin, authMode: config.authMode });
  });
  app.get('/api/apps', (_req, res) => res.json({ apps: config.apps }));
  app.get('/api/progress', (_req, res) => res.json({
    ...progress,
    // Original dashboard contract: elapsed milliseconds
    estimatedTime: progress.startTime ? Date.now() - progress.startTime : 0,
  }));
  app.get('/api/catalog', (_req, res) => res.json({ skus: loadCatalog() }));

  // ----- Authentication metrics (original dashboard contract) -----
  app.get('/api/cached-metrics', async (req, res) => {
    const scope = String(req.query.appId || 'all');
    if (scope !== 'all' && !config.apps.some(a => a.id === scope)) return res.status(400).json({ success: false, error: 'Unknown appId' });
    try {
      const today = todayYmd();
      const last = await db.query<{ day: string; updated_at: string }>(
        'SELECT day, updated_at FROM daily_metrics WHERE scope = $1 ORDER BY updated_at DESC LIMIT 1', [scope]);
      if (!last.rows[0]) return res.json({ success: false, cached: false, message: 'No data collected yet' });
      const metrics = await legacyMetrics(db, scope, today);
      const ts = new Date(last.rows[0].updated_at);
      const cnt = await db.query<{ n: number }>(`SELECT COALESCE(SUM(logs_processed),0) AS n FROM collector_runs WHERE status IN ('success','partial')`);
      res.json({
        success: true, cached: true, metrics, logsProcessed: Number(cnt.rows[0]?.n || 0),
        timestamp: ts.toISOString(), cacheAge: Math.floor((Date.now() - ts.getTime()) / 60000),
      });
    } catch (e: any) { res.status(500).json({ success: false, error: e.message }); }
  });

  // Manual refresh uses the service app when configured, otherwise the logged-in admin's token
  app.post('/api/fetch-metrics', requireAdmin, async (req, res) => {
    if (progress.isProcessing || await isCollectionLocked(db)) return res.status(429).json({ success: false, error: 'Processing already in progress' });
    const tokens = config.service.mode === 'none' && req.authUser?.accessToken ? new StaticTokenProvider(req.authUser.accessToken) : undefined;
    res.json({ success: true, message: 'Collection started. Use /api/progress to track it.', processing: true });
    runCollection(db, { trigger: 'manual', tokens, full: !!req.body?.full })
      .catch(e => console.error('Manual collection failed:', e));
  });

  app.post('/api/clear-cache', requireAdmin, async (_req, res) => {
    // Kept for API compatibility: re-collect from scratch instead of deleting stored history.
    await db.query(`DELETE FROM collector_state WHERE key IN ('logs_cursor', 'mfa_check')`);
    res.json({ success: true, message: 'Collection cursor reset: the next run re-collects the whole backfill window. Stored history is kept.' });
  });

  // ----- SKU usage / entitlements -----
  app.get('/api/usage', async (_req, res) => {
    try {
      const { usage, warnings } = await computeUsageFull(db);
      const last = await db.query(`SELECT trigger, status, started_at, finished_at, error FROM collector_runs ORDER BY id DESC LIMIT 1`);
      res.json({ usage, warnings, lastRun: last.rows[0] || null, generatedAt: new Date().toISOString() });
    } catch (e: any) { console.error(e); res.status(500).json({ error: e.message }); }
  });

  app.get('/api/entitlements', async (_req, res) => {
    const entitlements = await listEntitlements(db);
    res.json({ entitlements, warnings: entitlementWarnings(entitlements, loadCatalog()) });
  });

  app.put('/api/entitlements', requireAdmin, async (req, res) => {
    const b = req.body || {};
    const catalog = loadCatalog();
    const bySku = new Map(catalog.map(s => [s.id, s]));
    const input: any[] = Array.isArray(b.entitlements) ? b.entitlements : [];
    const errors: string[] = [];
    input.forEach((e, i) => {
      const sku = bySku.get(e.sku_id);
      if (!sku) { errors.push(`#${i + 1}: unknown sku_id "${e.sku_id}"`); return; }
      if (!(Number(e.quantity) >= 0)) errors.push(`#${i + 1}: quantity must be a number >= 0`);
      if (e.term_start && !/^\d{4}-\d{2}-\d{2}$/.test(e.term_start)) errors.push(`#${i + 1}: term_start must be YYYY-MM-DD`);
      if (e.term_months !== null && e.term_months !== undefined && e.term_months !== '' && !(Number(e.term_months) >= 1)) errors.push(`#${i + 1}: term_months must be a number >= 1 (leave empty for no end date)`);
      if (e.app_limit !== null && e.app_limit !== undefined && e.app_limit !== '' && !(sku.appLimitOptions || []).includes(Number(e.app_limit))) errors.push(`#${i + 1}: app_limit ${e.app_limit} is not valid for ${sku.name}`);
    });
    if (errors.length) return res.status(400).json({ error: errors.join('; ') });
    // One row per SKU: duplicates are skipped (the first one wins) and reported back
    const { kept, skipped } = dedupeEntitlements(input);
    await db.tx(async t => {
      await t.query('DELETE FROM entitlements');
      for (const e of kept) {
        const tm = e.term_months === null || e.term_months === undefined || e.term_months === '' ? null : Number(e.term_months);
        const al = e.app_limit === null || e.app_limit === undefined || e.app_limit === '' ? null : Number(e.app_limit);
        const q2 = e.quantity2 === null || e.quantity2 === undefined || e.quantity2 === '' ? null : Number(e.quantity2);
        await t.query(
          'INSERT INTO entitlements (sku_id, quantity, term_start, term_months, app_limit, quantity2, label, notes) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
          [e.sku_id, Number(e.quantity), e.term_start || null, tm, al, q2, e.label || null, e.notes || null]
        );
      }
    });
    const entitlements = await listEntitlements(db);
    res.json({ entitlements, warnings: entitlementWarnings(entitlements, catalog),
      skipped: skipped.map(s => ({ sku_id: s.sku_id, name: bySku.get(s.sku_id)?.name || s.sku_id })) });
  });

  // Read-only view of the effective settings (no secrets). Settings live in the environment for now.
  app.get('/api/settings', (_req, res) => {
    const c = config;
    const cat = catalogInfo();
    res.json({
      sections: [
        { title: 'Application', items: [['Base URL', c.appBaseUrl], ['Environment', c.nodeEnv], ['Authentication mode', c.authMode], ['Login bypass (localhost testing)', c.disableLoginLocalhost ? 'enabled' : 'off'], ['Admin group', c.adminGroup || '(none: admin_access role claim)']] },
        { title: 'Okta', items: [['Org URL', c.okta.orgUrl || '(not set)'], ['Dashboard login client', c.okta.clientId ? 'configured' : 'not set'], ['Service app (collector)', c.service.mode === 'none' ? 'none' : (c.service.clientId ? 'configured' : 'not set')], ['Service scopes', c.service.scopes.join(', ')], ['Monitored apps', String(c.apps.length)]] },
        { title: 'Collection', items: [['Scheduler', c.collector.schedulerEnabled ? 'enabled' : 'disabled'], ['Schedule (cron)', c.collector.cron], ['Rate limit share (%)', String(c.collector.rateLimitPercent)], ['Backfill window (days)', String(c.collector.backfillDays)], ['Time budget per run (ms)', String(c.collector.budgetMs)], ['Inventory', c.collector.inventoryEnabled ? 'enabled' : 'disabled'], ['Deep inventory (per-app users)', c.collector.inventoryDeep ? 'enabled' : 'off'], ['Max users listed', String(c.collector.inventoryMaxUsers)], ['Device Access app pattern', c.collector.odaAppPattern], ['Access Gateway app pattern', c.collector.oagAppPattern]] },
        { title: 'Storage', items: [['Database', c.databaseUrl.startsWith('postgres') ? 'PostgreSQL' : 'embedded (PGlite, dev only)'], ['Secrets (session, hash, cron)', 'set via environment, never shown']] },
        { title: 'SKU catalog', items: [['Built-in SKUs', String(cat.builtin)], ['Local additions', String(cat.extra)]] },
      ],
      note: 'Read-only. Change these values in the environment (.env) and restart.',
    });
  });

  app.get('/api/manual-usage', async (_req, res) => {
    const r = await db.query('SELECT sku_id, day, value, note FROM manual_usage ORDER BY day DESC, sku_id LIMIT 500');
    res.json({ items: r.rows });
  });

  app.put('/api/manual-usage', requireAdmin, async (req, res) => {
    const { sku_id, value, day, note } = req.body || {};
    if (!loadCatalog().some(s => s.id === sku_id)) return res.status(400).json({ error: 'Unknown sku_id' });
    if (!(Number(value) >= 0)) return res.status(400).json({ error: 'value must be a number >= 0' });
    const d = day && /^\d{4}-\d{2}-\d{2}$/.test(day) ? day : todayYmd();
    await db.query(
      `INSERT INTO manual_usage (sku_id, day, value, note) VALUES ($1,$2,$3,$4)
       ON CONFLICT (sku_id, day) DO UPDATE SET value = EXCLUDED.value, note = EXCLUDED.note`,
      [sku_id, d, Number(value), note || null]);
    res.json({ ok: true });
  });

  app.get('/api/inventory', async (_req, res) => res.json({ inventory: await latestInventory(db) }));

  app.get('/api/collector', async (_req, res) => {
    const runs = await db.query('SELECT id, trigger, status, started_at, finished_at, logs_processed, pages, error, details FROM collector_runs ORDER BY id DESC LIMIT 20');
    res.json({
      progress, runs: runs.rows, cursor: await getState(db, 'logs_cursor'),
      schedule: { enabled: config.collector.schedulerEnabled, cron: config.collector.cron },
    });
  });

  // Dev-only diagnostic: lists app instances seen in recent logs (to fill OKTA_APPS)
  app.get('/api/debug/app-targets', requireAdmin, async (_req, res) => {
    const r = await db.query(`SELECT DISTINCT event_type FROM event_counts LIMIT 0`);
    res.json({ note: 'App targets are discovered from the inventory (apps list). See /api/inventory.', rows: r.rows });
  });

  app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error('Unhandled error:', err);
    res.status(500).json({ error: 'Internal server error' });
  });
  return app;
}
