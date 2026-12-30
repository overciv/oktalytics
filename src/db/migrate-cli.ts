import { createDb } from './index';

createDb()
  .then(async db => {
    console.log('Database is up to date.');
    await db.close();
  })
  .catch(e => {
    console.error(e);
    process.exit(1);
  });
