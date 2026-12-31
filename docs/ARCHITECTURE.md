# Architecture

## Overview

```mermaid
flowchart LR
  subgraph Okta
    SL[System Log API]
    MA[Management API]
    OIDC[OIDC / OAuth]
  end
  subgraph App["Oktalytics (Node / Express)"]
    SCH[scheduler / cron endpoint / manual refresh]
    RUN[collectors/run.ts]
    LOGS[logs.ts<br/>pure aggregation]
    INV[inventory.ts]
    ST[store/metrics.ts]
    USE[usage/service.ts<br/>usage/annual.ts<br/>catalog.ts]
    API[REST API]
    UI[public/*.html]
  end
  DB[(Postgres / PGlite)]
  SCH --> RUN
  RUN -- service app token --> SL
  RUN --> LOGS --> ST --> DB
  RUN --> INV
  INV --> MA
  INV --> DB
  DB --> USE --> API --> UI
  UI -- sign-in --> OIDC
```

## Collection

```mermaid
flowchart TD
  T[trigger: cron, endpoint or manual] --> L{DB lock free?}
  L -- no --> X[status busy]
  L -- yes --> C[read cursor lastCompleteDay]
  C --> D[for each missing UTC day plus today]
  D --> Q[fetch System Log for the day, paginate, retry 429/5xx]
  Q --> H[aggregate, HMAC distinct users]
  H --> S[save day atomically: scope all and each app]
  S --> B{time budget left?}
  B -- yes --> D
  B -- no --> P[stop, resume next run]
  S --> I[inventory snapshot]
  I --> R[record run, release lock]
```

- Per UTC day, resumable. Cursor `logs_cursor.lastCompleteDay` in `collector_state`; today is always re-collected.
- Each day is saved atomically for scope `all` and each app in `OKTA_APPS`.
- A DB lock (`collector_lock`, 15 min TTL) prevents concurrent runs (scheduler, cron endpoint, manual refresh).
- A soft time budget (`COLLECT_BUDGET_MS`) lets serverless runs stop cleanly and resume on the next invocation.
- After logs, the inventory collector snapshots users by status, apps, authorization servers (and optionally per-app assignments).

## Storage (migration 1)

`daily_metrics`, `event_counts`, `unique_members` (HMAC-hashed distinct users per scope/day/kind), `inventory_snapshots`, `mfa_enrollment` (hashed user id and enrolled yes/no), `entitlements`, `manual_usage`, `collector_state`, `collector_runs`, `schema_migrations`. Migrations are append-only strings in `src/db/migrations.ts`.

## Usage engine

- `catalog.ts`: SKU definitions (family, unit, source type: inventory / amau / m2m / manual).
- `annual.ts`: pure `computeAnnual` for contract-year buckets, average, projection, alerts (`PARTIAL_DATA`, `PROJECTION`, `LOW_CONFIDENCE`, `NO_DATA`, `TERM_NOT_STARTED`, `OVER_ENTITLEMENT`, `PROJECTED_OVER`).
- `service.ts`: resolves each entitlement to a measurement, applies manual overrides, checks add-on vs base caps, emits `PROXY` alerts when the number is an approximation.

## Auth

```mermaid
sequenceDiagram
  actor U as User
  participant B as Browser
  participant A as Oktalytics
  participant O as Okta
  U->>B: open dashboard
  B->>A: GET /dashboard (no session)
  A-->>B: redirect to /login, then Okta authorize
  B->>O: sign in (and MFA)
  O-->>B: redirect with code
  B->>A: /authorization-code/callback
  A->>O: token request (private_key_jwt)
  O-->>A: ID token and tokens
  A->>O: userinfo
  A->>O: groups of user (service app token, cached 5 min)
  A-->>B: session cookie; admin if in OKTA_ADMIN_GROUP
```

- Dashboard users: Okta OIDC with private_key_jwt. Admin actions require membership of `OKTA_ADMIN_GROUP` (looked up with the service app, cached 5 min) or `admin_access` in a `roles` claim.
- Collector: separate service app (client_credentials + private_key_jwt). Cron endpoint requires `Authorization: Bearer $CRON_SECRET`.
- `AUTH_MODE=demo` disables login for local/mock use and is refused when `NODE_ENV=production`.

## Hosting targets

Docker (app + Postgres + mock), Vercel (`api/index.js` + `vercel.json` cron), any Node host (`npm start`, optional `npm run worker`).

## Frontend

Plain HTML/JS, no build step. Shared files in `public/`:

- `settings.html` read-only effective configuration (`GET /api/settings`) and maintenance (Reset & Re-collect), opened from the gear icon.
- `theme.css` design tokens (light/dark); `theme.js` theme mode (auto/light/dark, persisted in `localStorage`, `?theme=` override); `app.css` components.
- `i18n.js` translation layer (en, it, es, fr, de). The English UI text is the key; a MutationObserver translates static and dynamic text. Add strings to the `D` dictionary (or a regex to `P`). `?lang=` override. Server alert messages are not translated.
- `fx.js` visual effects (`FX.num`, `FX.spark`, `FX.ring`, `FX.heatmap`, `FX.chartAnimation`), no dependencies.
- `common.js` header, theme/language controls, tabs (`initTabs`, state in the URL hash), API helper, chart theme.
- Pages: `dashboard.html` (tabs per metric group, CSV export), `skus.html` (tabs per product family), `entitlements.html` (tabs: entitlements, manual usage). Charts re-render on theme/language change.
