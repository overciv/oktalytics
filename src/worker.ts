import { createDb } from './db';
import { startScheduler, handleShutdown } from './scheduler';
import { runCollection } from './collectors/run';
import { config } from './config';

/** Stand-alone scheduler process (docker compose `worker` service). Runs one collection at start, then follows COLLECT_CRON. */
async function main() {
  const db = await createDb();
  console.log('Worker started');
  runCollection(db, { trigger: 'startup' })
    .then(r => console.log(`Startup collection: ${r.status}, ${r.logs} logs${r.error ? `, error: ${r.error}` : ''}`))
    .catch(e => console.error('Startup collection crashed:', e));
  config.collector.schedulerEnabled = true;
  startScheduler(db);
  handleShutdown(db);
}

main().catch(e => { console.error(e); process.exit(1); });
