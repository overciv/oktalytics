import { config } from './config';
import { createDb } from './db';
import { buildApp } from './app';
import { startScheduler, handleShutdown } from './scheduler';

async function main() {
  const db = await createDb();
  const app = await buildApp(db);
  app.listen(config.port, () => {
    console.log(`Oktalytics listening on ${config.appBaseUrl} (auth: ${config.authMode}, db: ${db.driver})`);
    // Single-container deployments run the scheduler in-process. Set SCHEDULER_ENABLED=false when using the `worker` service.
    startScheduler(db);
    handleShutdown(db);
  });
}

main().catch(e => {
  console.error('Fatal startup error:', e);
  process.exit(1);
});
