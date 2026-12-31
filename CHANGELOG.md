# Changelog

## 3.0.0 (feat/platform-v2)

- SSO application count follows the public definition: bookmarks included, instances of the same app counted once, Okta first-party apps excluded.
- MFA enrollment is checked incrementally (System Log factor events). Okta for AI Agents users are measured from the AI Agents API.
- Universal Directory entitles 5 workflows when no Workflows SKU is configured.
- Collector: backfill defaults to 90 days; it uses at most `OKTA_RATE_LIMIT_PERCENT` (50) of each rate limit, retries network errors, keeps its lock alive while running (freed on shutdown, expires after 2 minutes) and always completes the first day of a run.
- The service app now needs the **Super Administrator** role (Device Access apps are hidden from Read-only Administrator); its scopes stay read-only, and the setup script requests seven more for future metrics.
- Adaptive MFA entitles MFA for the same quantity. Legacy SKUs have their own section in Entitlements and show in SKU usage only when configured.
- Workflows track users and active flows separately. Customer Identity API Access Management is measured on non-default custom authorization servers; added its legacy-named SKU, Customer Identity Access Gateway and Core Enterprise Platform.
- MFA enrollment and Device Access are measured from the API; only users in an Active status are counted in app assignments.
- SKU catalog rework: removed Adaptive SSO, SSO 5/10 app variants, DynamicScale and the legacy O4AA per-connection SKUs; added Human Identity API AM, legacy API AM, NHI Authentication Tokens; Device Access and Access Gateway are now measured from the inventory.
- Single Sign-On and Lifecycle Management carry an application limit (SSO unlimited/5/10, LCM unlimited/1 OIN app); a companion "applications" metric is tracked next to the user count.
- Suites are bundles: choosing a suite adds all its components automatically (quantities, half OPA units, flows, app limits). All suites of the Product Subscription Reference Guide are built in (Starter, Starter with Adaptive MFA, Core Essentials, Essentials, Professional, Enterprise, Professional/Enterprise with Customer Identity B2C/B2B, Customer Identity B2C/B2B); the combined ones take a second quantity (Customer Identity aMAU). No prices anywhere.
- Entitlements: duplicates are skipped with a warning, co-sale warnings (MFA vs Adaptive MFA, several suites, products already in a suite), empty Months means permanent (rolling 12-month years), the 60-month cap is gone.
- SKU usage: over-entitlement shows the real overage instead of a capped ring, a hidden-by-default "Usage over time" chart per SKU, active product tabs first and inactive ones greyed.
- New Settings page (gear icon) with a read-only view of the configuration and the Reset & Re-collect action; flag-based language picker.

- Compose: `docker-compose.yml` is now the real-tenant default; `docker-compose.mock.yml` is the mock overlay. New `DISABLE_LOGIN_LOCALHOST` for local tests. Session cookie is `secure` only when `APP_BASE_URL` is https.
- Visual polish (`public/fx.js`): animated KPI counters, sparklines in KPI cards, ring gauges on SKU usage, calendar heatmap with summary stats, animated charts, staggered reveal. All respects `prefers-reduced-motion`.
- `npm run setup:okta`: automated Okta setup (apps, groups, scopes, role, keys) that updates `.env`; admin role via `OKTA_ADMIN_GROUP`.
- Hardening: production start is refused with placeholder `SESSION_SECRET`/`HASH_SECRET`, constant-time cron secret comparison, generic `/healthz` errors, URL-encoded `id_token_hint`.
- Tests: mock Okta Management API (`mock-okta/management.js`), setup script tests (idempotency, dry run, teardown, token never printed), admin-group tests (22 tests total).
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
