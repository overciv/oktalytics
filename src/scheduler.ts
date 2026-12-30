import cron from 'node-cron';
import type { Db } from './db';
import { config } from './config';
import { runCollection } from './collectors/run';

/** In-process scheduler (Docker / long-running host). On Vercel use the cron endpoint instead (see vercel.json). */
export function startScheduler(db: Db): void {
  if (!config.collector.schedulerEnabled) {
    console.log('Scheduler disabled (SCHEDULER_ENABLED=false)');
    return;
  }
  if (!cron.validate(config.collector.cron)) {
    console.error(`Invalid COLLECT_CRON "${config.collector.cron}"; scheduler not started`);
    return;
  }
  console.log(`Scheduler enabled: "${config.collector.cron}"`);
  cron.schedule(config.collector.cron, () => {
    runCollection(db, { trigger: 'schedule' })
      .then(r => console.log(`Scheduled collection: ${r.status}, ${r.logs} logs, ${r.daysCollected} day(s)${r.error ? `, error: ${r.error}` : ''}`))
      .catch(e => console.error('Scheduled collection crashed:', e));
  });
}
