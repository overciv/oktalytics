// Vercel entrypoint: wraps the Express app as a serverless function.
// Requires DATABASE_URL (Postgres: Neon/Supabase/Vercel Postgres), CRON_SECRET and the Okta variables (see docs/DEPLOYMENT.md).
let appPromise;
module.exports = async (req, res) => {
  if (!appPromise) {
    appPromise = (async () => {
      const { createDb } = require('../dist/db');
      const { buildApp } = require('../dist/app');
      return buildApp(await createDb());
    })();
  }
  const app = await appPromise;
  return app(req, res);
};
