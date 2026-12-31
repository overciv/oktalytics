# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Confidentiality rule (read first)

This repository is public-facing. **Never put Okta-internal information in tracked files**: no prices, no content from Slack/Confluence/Drive/RFPIO, no internal assistant answers, no non-public packaging details. Internal notes live in `docs/internal/` and `config/local/` (both git-ignored). Only public sources (the public Product Subscription Reference Guide, public docs) may inform the tracked SKU catalog. Run `git status` and `git check-ignore docs/internal config/local dist` before any commit.

## Commands

```bash
make help        # all common commands (Makefile wraps the ones below and Docker)
npm run dev        # tsx watch src/server.ts
npm run build      # tsc -> dist/
npm start          # node dist/server.js
npm run worker     # collector scheduler only (no web server)
npm run migrate    # apply DB migrations
npm run setup:okta # create Okta apps/groups/keys from a temporary API token, update .env (--dry-run, --teardown, --keys-only)
npm run mock-okta  # synthetic Okta API on :4010
npm run typecheck
npm test           # node:test + PGlite, no external services needed
docker compose -f docker-compose.yml -f docker-compose.mock.yml up  # mock Okta + demo auth; plain `docker compose up` = real tenant (.env + ./keys)
```

## Architecture (summary, details in docs/ARCHITECTURE.md)

TypeScript (CommonJS) Express app under `src/`:

- `config.ts` env parsing. `server.ts` / `worker.ts` / `scheduler.ts` entry points. `app.ts` routes.
- `auth.ts` Okta OIDC (private_key_jwt) for dashboard users; `AUTH_MODE=demo` for local only (refused in production). Admin = member of `OKTA_ADMIN_GROUP` (looked up with the service app, cached 5 min in the session) or `admin_access` in a `roles` claim.
- `db/` Postgres via `pg` when `DATABASE_URL=postgres://...`, else embedded PGlite. Append-only migrations in `db/migrations.ts`.
- `okta/client.ts` HTTP client (429/5xx retry, pagination) and service-app token provider (client_credentials + private_key_jwt).
- `collectors/` `logs.ts` pure aggregation, `inventory.ts` users/apps/auth servers, `run.ts` resumable per-UTC-day collection with a time budget and DB lock.
- `store/metrics.ts` persistence and the legacy dashboard JSON contract.
- `catalog/catalog.ts` SKU catalog incl. suites as bundles (Starter ... Enterprise, with Customer Identity B2C/B2B, Customer Identity suites; no prices). Optional git-ignored `config/local/catalog.extra.json` for customer-specific additions.
- `usage/bundles.ts` suite expansion (components added automatically, `secondary` quantity = Customer Identity aMAU), dedupe and co-sale warnings. Suites are never measured themselves, only their components. SKU relations are catalog fields (`includes`, `coveredBy`, `legacy`, `mustMatch`, `companionOf`).
- `usage/annual.ts` pure aMAU / projection engine; `usage/service.ts` per-SKU usage computation.
- `public/` Settings page (`settings.html`, gear icon: read-only config + Reset & Re-collect), dashboard (`dashboard.html`), SKU usage (`skus.html`), configurator (`entitlements.html`). Shared: `theme.css` (design tokens, light/dark), `app.css` (components), `common.js` (header, tabs, formatting, `chartTheme()`), `fx.js` (count-up, sparklines, rings, heatmap; honors reduced motion), `theme.js` (auto/light/dark, `?theme=`), `i18n.js` (en/it/es/fr/de, `?lang=`).
- `scripts/setup-okta.ts` one-off Okta provisioning (uses a temporary SSWS token; never print secrets).
- `mock-okta/server.js` deterministic fake Okta for tests and demos; `mock-okta/management.js` in-memory Management API subset (apps, groups, grants, client roles) used by the setup script tests.

Key invariants:
- The Okta service app has the Super Administrator role (needed to see Device Access apps) with `*.read` scopes only; never add a manage scope.
- Unique users are stored only as HMAC hashes (`HASH_SECRET`); never store Okta user IDs. Changing `HASH_SECRET` breaks historical distinct counts.
- Collection is per UTC day and saved atomically; today is always re-collected.
- Migrations are append-only. PGlite needs `db.exec()` for multi-statement scripts.
- No test tenant is required: everything must work against the mock. (A developer org was used once to validate the real flows; see docs/TODO.md.)
- Production start is refused without a real `SESSION_SECRET`. Never print or log secrets (API token, private keys) in scripts.
- Alerts from `usage/annual.ts` carry `code` + `params`; the English `message` stays for API clients and `i18n.js` renders localized text from the code.

## Frontend conventions

- Plain HTML/JS, no build step. English text is the i18n dictionary key; add new strings to `public/i18n.js` (arrays are `[it, es, fr, de]`, regex patterns for text with numbers). Server-built text inside `data-no-i18n`.
- Colors come from `theme.css` variables; charts read them via `chartTheme()` and re-render on `themechange`/`langchange`. Format numbers/dates with the locale helpers in `common.js`, never hard-coded.
- Use `esc()` for any server or user data placed in `innerHTML`.
- Screenshots in docs are placeholders: see `docs/images/README.md`. Never put real tenant data in screenshots.

## Testing notes

- `npm test` runs `test/**/*.test.ts` (node:test, PGlite, mock Okta). Tests that spawn a child process while the mock runs in the same process must use async `spawn` (`spawnSync` blocks the mock and deadlocks).
- Real-tenant checks (service token, collection, browser sign-in) were done with throwaway scripts and test users that were deleted afterwards; do not commit them or any tenant identifiers.
- Some files (`.env`, `.env.sample`) are protected by permission rules: ask the user before editing them.

## Docs map

README.md, CHANGELOG.md, docs/images/README.md (screenshot placeholders), docs/ARCHITECTURE.md (Mermaid diagrams), docs/ARCHITECTURE.md, docs/CONFIGURATION.md, docs/DEPLOYMENT.md, docs/METRICS.md, docs/TODO.md (open items and "verify on first real tenant" checklist).

## Conventions

- Documentation in English. Keep responses concise. Do not commit unless asked.
- Commit trailer: `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
