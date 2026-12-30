# Architecture

## Overview

```
Okta System Log / Management API
        │  (service app token, or static token for mock)
        ▼
collectors/run.ts ── logs.ts (pure aggregation) ──► store/metrics.ts ──► Postgres
        │              inventory.ts ───────────────► inventory_snapshots
        ▼
usage/service.ts + usage/annual.ts + catalog/catalog.ts ──► /api/usage ──► public/*.html
```

## Collection

- Per UTC day, resumable. Cursor `logs_cursor.lastCompleteDay` in `collector_state`; today is always re-collected.
- Each day is saved atomically for scope `all` and each app in `OKTA_APPS`.
- A DB lock (`collector_lock`, 15 min TTL) prevents concurrent runs (scheduler, cron endpoint, manual refresh).
- A soft time budget (`COLLECT_BUDGET_MS`) lets serverless runs stop cleanly and resume on the next invocation.
- After logs, the inventory collector snapshots users by status, apps, authorization servers (and optionally per-app assignments).

## Storage (migration 1)

`daily_metrics`, `event_counts`, `unique_members` (HMAC-hashed distinct users per scope/day/kind), `inventory_snapshots`, `entitlements`, `manual_usage`, `collector_state`, `collector_runs`, `schema_migrations`. Migrations are append-only strings in `src/db/migrations.ts`.

## Usage engine

- `catalog.ts`: SKU definitions (family, unit, source type: inventory / amau / m2m / manual).
- `annual.ts`: pure `computeAnnual` for contract-year buckets, average, projection, alerts (`PARTIAL_DATA`, `PROJECTION`, `LOW_CONFIDENCE`, `NO_DATA`, `TERM_NOT_STARTED`, `OVER_ENTITLEMENT`, `PROJECTED_OVER`).
- `service.ts`: resolves each entitlement to a measurement, applies manual overrides, checks add-on vs base caps, emits `PROXY` alerts when the number is an approximation.

## Auth

- Dashboard users: Okta OIDC with private_key_jwt. Admin actions require `admin_access` in the `roles` claim.
- Collector: separate service app (client_credentials + private_key_jwt). Cron endpoint requires `Authorization: Bearer $CRON_SECRET`.
- `AUTH_MODE=demo` disables login for local/mock use and is refused when `NODE_ENV=production`.

## Hosting targets

Docker (app + Postgres + mock), Vercel (`api/index.js` + `vercel.json` cron), any Node host (`npm start`, optional `npm run worker`).

## Frontend

Plain HTML/JS, no build step. Shared files in `public/`:

- `theme.css` design tokens (light/dark); `theme.js` theme mode (auto/light/dark, persisted in `localStorage`, `?theme=` override); `app.css` components.
- `i18n.js` translation layer (en, it, es, fr, de). The English UI text is the key; a MutationObserver translates static and dynamic text. Add strings to the `D` dictionary (or a regex to `P`). `?lang=` override. Server alert messages are not translated.
- `common.js` header, theme/language controls, tabs (`initTabs`, state in the URL hash), API helper, chart theme.
- Pages: `dashboard.html` (tabs per metric group, CSV export), `skus.html` (tabs per product family), `entitlements.html` (tabs: entitlements, manual usage). Charts re-render on theme/language change.
