import path from 'path';
import express, { Express } from 'express';
import { timingSafeEqual } from 'crypto';
import { config, assertProductionConfig } from './config';
import type { Db } from './db';
import { setupAuth, requireAuth, requireAdmin } from './auth';
import { loadCatalog } from './catalog/catalog';
import { computeUsage, listEntitlements, latestInventory } from './usage/service';
import { legacyMetrics, getState } from './store/metrics';
import { runCollection, progress } from './collectors/run';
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
    if (progress.isProcessing) return res.status(429).json({ success: false, error: 'Processing already in progress' });
    const tokens = config.service.mode === 'none' && req.authUser?.accessToken ? new StaticTokenProvider(req.authUser.accessToken) : undefined;
    res.json({ success: true, message: 'Collection started. Use /api/progress to track it.', processing: true });
    runCollection(db, { trigger: 'manual', tokens, full: !!req.body?.full })
      .catch(e => console.error('Manual collection failed:', e));
  });

  app.post('/api/clear-cache', requireAdmin, async (_req, res) => {
    // Kept for API compatibility: re-collect from scratch instead of deleting stored history.
    await db.query(`DELETE FROM collector_state WHERE key = 'logs_cursor'`);
    res.json({ success: true, message: 'Collection cursor reset: the next run re-collects the whole backfill window. Stored history is kept.' });
  });

  // ----- SKU usage / entitlements -----
  app.get('/api/usage', async (_req, res) => {
    try {
      const usage = await computeUsage(db);
      const last = await db.query(`SELECT trigger, status, started_at, finished_at, error FROM collector_runs ORDER BY id DESC LIMIT 1`);
      res.json({ usage, lastRun: last.rows[0] || null, generatedAt: new Date().toISOString() });
    } catch (e: any) { console.error(e); res.status(500).json({ error: e.message }); }
  });

  app.get('/api/entitlements', async (_req, res) => {
    res.json({ entitlements: await listEntitlements(db) });
  });

  app.put('/api/entitlements', requireAdmin, async (req, res) => {
    const b = req.body || {};
    const skuIds = new Set(loadCatalog().map(s => s.id));
    const items: any[] = Array.isArray(b.entitlements) ? b.entitlements : [];
    const errors: string[] = [];
    items.forEach((e, i) => {
      if (!skuIds.has(e.sku_id)) errors.push(`#${i + 1}: unknown sku_id "${e.sku_id}"`);
      if (!(Number(e.quantity) >= 0)) errors.push(`#${i + 1}: quantity must be a number >= 0`);
      if (e.term_start && !/^\d{4}-\d{2}-\d{2}$/.test(e.term_start)) errors.push(`#${i + 1}: term_start must be YYYY-MM-DD`);
      const tm = Number(e.term_months ?? 12);
      if (!(tm >= 1 && tm <= 60)) errors.push(`#${i + 1}: term_months must be 1-60`);
    });
    if (errors.length) return res.status(400).json({ error: errors.join('; ') });
    await db.tx(async t => {
      await t.query('DELETE FROM entitlements');
      for (const e of items) {
        await t.query(
          'INSERT INTO entitlements (sku_id, quantity, term_start, term_months, label, notes) VALUES ($1,$2,$3,$4,$5,$6)',
          [e.sku_id, Number(e.quantity), e.term_start || null, Number(e.term_months ?? 12), e.label || null, e.notes || null]
        );
      }
    });
    res.json({ entitlements: await listEntitlements(db) });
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
