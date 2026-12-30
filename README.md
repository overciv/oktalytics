# Oktalytics

Authentication analytics and SKU-usage tracking for an Okta org. Reads Okta System Logs and the Management API, stores aggregated metrics in Postgres, and shows dashboards for authentication metrics, SKU consumption (WIC, OCI, OIG, O4AA, OPA) and OCI annual MAU (aMAU) with end-of-contract projections.

## Features

- Authentication dashboard (logins, failures, MFA, FastPass, biometrics, email delivery, M2M token grants), optionally per application.
- Postgres storage (embedded PGlite when no `DATABASE_URL` is set). Distinct users are stored as HMAC hashes only.
- SKU catalog and **entitlement configurator**: declare purchased SKUs, quantity, contract start and term.
- **SKU usage** page with caps, consumption, alerts and proxies where Okta exposes no direct measure.
- **OCI aMAU**: contract-year monthly buckets, projection to term end, and a prominent alert when collected data does not cover the full contract year.
- Optional scheduler (in-process cron, separate worker, or Vercel Cron).
- Docker Compose with a mock Okta so it runs without a tenant.

## Quick start (no Okta tenant needed)

```bash
docker compose up --build   # http://localhost:3000 (demo auth, mock Okta)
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

Put `OKTA_ORG_URL` and a temporary `OKTA_API_KEY` in `.env` and run `npm run setup:okta`: it creates the login app, the collector service app, groups and keys, and fills `.env` (see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#okta-setup) and [docs/CONFIGURATION.md](docs/CONFIGURATION.md)). Revoke the API token afterwards.

## Docs

[Architecture](docs/ARCHITECTURE.md) · [Configuration](docs/CONFIGURATION.md) · [Deployment](docs/DEPLOYMENT.md) · [Metrics](docs/METRICS.md) · [TODO / review items](docs/TODO.md) · [Changelog](CHANGELOG.md)

## Tests

`npm test` (no external services; uses PGlite and the mock Okta).
