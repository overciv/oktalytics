# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Confidentiality rule (read first)

This repository is public-facing. **Never put Okta-internal information in tracked files**: no prices, no content from Slack/Confluence/Drive/RFPIO, no internal assistant answers, no non-public packaging details. Internal notes live in `docs/internal/` and `config/local/` (both git-ignored). Only public sources (the public Product Subscription Reference Guide, public docs) may inform the tracked SKU catalog. Run `git status` and `git check-ignore docs/internal config/local dist` before any commit.

## Commands

```bash
npm run dev        # tsx watch src/server.ts
npm run build      # tsc -> dist/
npm start          # node dist/server.js
npm run worker     # collector scheduler only (no web server)
npm run migrate    # apply DB migrations
npm run setup:okta # create Okta apps/groups/keys from a temporary API token, update .env
npm run mock-okta  # synthetic Okta API on :4010
npm run typecheck
npm test           # node:test + PGlite, no external services needed
docker compose up  # Postgres + mock Okta + app in demo mode (see docs/DEPLOYMENT.md)
```

## Architecture (summary, details in docs/ARCHITECTURE.md)

TypeScript (CommonJS) Express app under `src/`:

- `config.ts` env parsing. `server.ts` / `worker.ts` / `scheduler.ts` entry points. `app.ts` routes.
- `auth.ts` Okta OIDC (private_key_jwt) for dashboard users; `AUTH_MODE=demo` for local only (refused in production). Admin = `admin_access` in the `roles` claim.
- `db/` Postgres via `pg` when `DATABASE_URL=postgres://...`, else embedded PGlite. Append-only migrations in `db/migrations.ts`.
- `okta/client.ts` HTTP client (429/5xx retry, pagination) and service-app token provider (client_credentials + private_key_jwt).
- `collectors/` `logs.ts` pure aggregation, `inventory.ts` users/apps/auth servers, `run.ts` resumable per-UTC-day collection with a time budget and DB lock.
- `store/metrics.ts` persistence and the legacy dashboard JSON contract.
- `catalog/catalog.ts` public SKU catalog (merged with git-ignored `config/local/catalog.extra.json`).
- `usage/annual.ts` pure aMAU / projection engine; `usage/service.ts` per-SKU usage computation.
- `public/` dashboard (`dashboard.html`), SKU usage (`skus.html`), configurator (`entitlements.html`), shared `app.css`/`common.js`.
- `scripts/setup-okta.ts` one-off Okta provisioning (uses a temporary SSWS token; never print secrets).
- `mock-okta/server.js` deterministic fake Okta for tests and demos.

Key invariants:
- Unique users are stored only as HMAC hashes (`HASH_SECRET`); never store Okta user IDs. Changing `HASH_SECRET` breaks historical distinct counts.
- Collection is per UTC day and saved atomically; today is always re-collected.
- Migrations are append-only. PGlite needs `db.exec()` for multi-statement scripts.
- No test tenant exists; everything must work against the mock.

## Docs map

README.md, CHANGELOG.md, docs/ARCHITECTURE.md, docs/CONFIGURATION.md, docs/DEPLOYMENT.md, docs/METRICS.md, docs/TODO.md (open items and "verify on first real tenant" checklist).

## Conventions

- Documentation in English. Keep responses concise. Do not commit unless asked.
- Commit trailer: `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
