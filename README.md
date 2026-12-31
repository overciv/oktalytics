# Oktalytics

Authentication analytics and SKU-usage tracking for an Okta org. Reads Okta System Logs and the Management API, stores aggregated metrics in Postgres, and shows dashboards for authentication metrics, SKU consumption (WIC, OCI, OIG, O4AA, OPA) and OCI annual MAU (aMAU) with end-of-contract projections.

## Features

- Authentication dashboard (logins, failures, MFA, FastPass, biometrics, email delivery, M2M token grants), optionally per application.
- Postgres storage (embedded PGlite when no `DATABASE_URL` is set). Distinct users are stored as HMAC hashes only.
- SKU catalog and **entitlement configurator**: declare purchased SKUs, quantity, contract start and term.
- **Suites as bundles** (Starter ... Enterprise, with Customer Identity B2C/B2B): adding a suite adds its components; duplicates are skipped with a warning.
- **Settings** page (gear icon): read-only configuration and maintenance actions.
- **SKU usage** page with caps, consumption, alerts and proxies where Okta exposes no direct measure.
- **OCI aMAU**: contract-year monthly buckets, projection to term end, and a prominent alert when collected data does not cover the full contract year.
- Optional scheduler (in-process cron, separate worker, or Vercel Cron).
- Docker Compose with a mock Okta so it runs without a tenant.

## Screenshots

> 📷 **Screenshot placeholder** `docs/images/dashboard-overview.png`: authentication dashboard, light theme.
> 📷 **Screenshot placeholder** `docs/images/skus-oci-projection.png`: OCI aMAU with partial-data alert and projection.
> 📷 **Screenshot placeholder** `docs/images/entitlements.png`: entitlement configurator.
> 📷 **Screenshot placeholder** `docs/images/i18n-theme-selector.png`: language and theme controls.

(Capture list and tips: [docs/images/README.md](docs/images/README.md).)

## Quick start (no Okta tenant needed)

```bash
docker compose -f docker-compose.yml -f docker-compose.mock.yml up --build   # http://localhost:3000 (demo auth, mock Okta)
```

Without Docker:

```bash
npm install
npm run mock-okta &         # fake Okta on :4010
cp .env.sample .env         # set AUTH_MODE=demo, OKTA_ORG_URL=http://localhost:4010
npm run dev
```

Then open `/dashboard` and click Refresh, or `/entitlements` to declare SKUs.

## Real tenant

Two options, same result (details in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#okta-setup)):

- **Automated:** put `OKTA_ORG_URL` and a temporary `OKTA_API_KEY` in `.env` and run `npm run setup:okta`. It creates the login app, the collector service app, groups and keys, and fills `.env`. Revoke the API token afterwards.
- **Manual (no API token):** `npm run setup:okta -- --keys-only` generates the keys; then follow the step-by-step Admin Console guide. `OKTA_API_KEY` is optional and only used by the script.
- **Admin role:** the collector service app needs **Super Administrator**, otherwise the Okta Device Access apps are invisible to it. It only holds read scopes ([details](docs/DEPLOYMENT.md)).

## Docs

[Architecture](docs/ARCHITECTURE.md) · [Configuration](docs/CONFIGURATION.md) · [Deployment](docs/DEPLOYMENT.md) · [Metrics](docs/METRICS.md) · [TODO / review items](docs/TODO.md) · [Changelog](CHANGELOG.md)

## Tests

`npm test` (no external services; uses PGlite and the mock Okta).
