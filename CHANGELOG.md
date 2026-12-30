# Changelog

## 3.0.0 (feat/platform-v2)

- `npm run setup:okta`: automated Okta setup (apps, groups, scopes, role, keys) that updates `.env`; admin role via `OKTA_ADMIN_GROUP`.
- Dashboard alerts are localized (alerts carry `code` + `params`).
- Migrated the single-file `server.js` to a modular TypeScript app.
- Added Postgres persistence (PGlite fallback) with append-only migrations.
- Resumable per-day log collection, inventory collector, optional scheduler (cron / worker / Vercel Cron).
- Service app auth (client_credentials + private_key_jwt) for unattended collection.
- SKU catalog, entitlement configurator, SKU usage page.
- OCI aMAU engine with partial-data alerts and end-of-term projection.
- Additional WIC/OCI metrics and proxies for OIG, O4AA, OPA (manual entry where no API signal exists).
- Frontend: light/dark/auto theme, 5 languages (en/it/es/fr/de), tabs on every page, theme-aware charts, CSV export, accessible navigation.
- Docker, Docker Compose, mock Okta API, Vercel entrypoint, integration tests.
- "Clear Cache" is now "Reset & Re-collect" and keeps history.

## Earlier

- M2M token grants metric; OAuth private_key_jwt auth; configurable cache TTL and admin role gate.
