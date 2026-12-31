# Configuration

All settings are environment variables (see `.env.sample`).

| Variable | Default | Purpose |
|---|---|---|
| `PORT`, `NODE_ENV`, `APP_BASE_URL` | 3000, development | Server basics |
| `DATABASE_URL` | empty | `postgres://...` for Postgres; empty uses embedded PGlite (dev/test) |
| `DATABASE_SSL` | false | Enable SSL for Postgres |
| `PGLITE_DIR` | empty | Persist PGlite to a directory (empty = in-memory) |
| `AUTH_MODE` | oidc | `oidc` or `demo` (local only) |
| `INVENTORY_ODA_APP_PATTERN` | empty | Optional extra regex on the app name/label for Device Access apps (needs `INVENTORY_DEEP`). Device Access is detected by default from the OIN app names `desktop_logon` and `macos_platform_sso`. |
| `INVENTORY_OAG_APP_PATTERN` | `access.?gateway\|\boag\b` | Same for Access Gateway apps. |
| `DISABLE_LOGIN_LOCALHOST` | false | Skip dashboard login for local testing against a real tenant. Only honored when `APP_BASE_URL` is localhost/127.0.0.1, otherwise startup fails. Everyone who can reach the port sees the data. |
| `DEMO_ROLE` | admin | `admin` or `viewer` in demo mode |
| `SESSION_SECRET` | | Session signing secret |
| `OKTA_ADMIN_GROUP` | | Okta group whose members are dashboard admins (looked up with the service app; adds the `okta.groups.read` scope). Alternative to a `roles` claim. |
| `OKTA_API_KEY` | | **Optional.** Temporary API token used only by `npm run setup:okta`; the app never reads it. Not needed for the manual setup (see [DEPLOYMENT.md](DEPLOYMENT.md#okta-setup)). Revoke it after use. |
| `NODE_ENV=production` | | The app refuses to start without a real `SESSION_SECRET` (set one; `HASH_SECRET` falls back to it). |
| `HASH_SECRET` | SESSION_SECRET | HMAC key for hashed user IDs. **Do not change after data is collected.** |
| `OKTA_ORG_URL` | | e.g. `https://your-org.okta.com` |
| `OKTA_CLIENT_ID`, `OKTA_PRIVATE_KEY(_PATH)`, `OKTA_PRIVATE_KEY_ID` | | Login OIDC app (private_key_jwt) |
| `REDIRECT_URI`, `POST_LOGOUT_REDIRECT_URI` | derived | OIDC redirects |
| `OKTA_SERVICE_CLIENT_ID`, `OKTA_SERVICE_PRIVATE_KEY(_PATH)`, `OKTA_SERVICE_PRIVATE_KEY_ID` | | Service app for the collector |
| `OKTA_SERVICE_SCOPES` | logs, users, apps, authorizationServers, factors, policies read (+ groups with `OKTA_ADMIN_GROUP`) | Scopes requested. When set it replaces the defaults: list every granted scope you need |
| `OKTA_SERVICE_AUTH` | auto | `private_key_jwt` or `none` (mock only) |
| `OKTA_APPS` | empty | JSON `[{"name","id"}]` for per-app scopes |
| `SCHEDULER_ENABLED` | true | In-process cron |
| `COLLECT_CRON` | `15 * * * *` | Schedule |
| `BACKFILL_DAYS` | 90 | Max 90 (System Log retention) |
| `MFA_FULL_RECHECK_DAYS` | 30 | MFA enrollment: between full checks only new users and users with factor events are asked again |
| `OKTA_RATE_LIMIT_PERCENT` | 50 | Share of each Okta rate limit the collector may use; past it, it waits for the next window (100 = only react to 429) |
| `COLLECT_BUDGET_MS` | 240000 | Soft time budget per run (~45000 on serverless) |
| `INVENTORY_ENABLED`, `INVENTORY_DEEP`, `INVENTORY_MAX_USERS` | true, false, 200000 | Inventory collection |
| `CRON_SECRET` | | Bearer secret for `/api/cron/collect` |
| `REQUEST_DELAY_MS` | 100 | Delay between paged Okta calls |
| `CATALOG_EXTRA_PATH` | `./config/local/catalog.extra.json` | Local catalog extension |
| `AMAU_EVENT_TYPES` | built-in list | Override aMAU event types (comma separated) |
| `EVENT_MAP_PATH` | `./config/local/event-map.json` | Local event-type mapping override |

## Local, git-ignored files

`config/local/` is git-ignored. Use it for anything not suitable for a public repo, such as additional SKU definitions (`catalog.extra.json`) or event mappings. `docs/internal/` is likewise ignored.

## Entitlements

Declare purchased SKUs on `/entitlements` (admin): quantity, contract start date and term in months. For OCI, the contract start anchors the aMAU contract-year buckets. SKUs with no API signal accept manual usage values on the same page.
