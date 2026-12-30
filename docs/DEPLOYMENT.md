# Deployment

## Okta setup

### Automated (recommended)

`scripts/setup-okta.ts` creates everything below in your Okta org and writes the results into `.env`. It needs a **temporary** API token created by a Super Administrator (Security > API > Tokens). Put `OKTA_ORG_URL` and `OKTA_API_KEY` in `.env`, then:

```bash
npm run setup:okta -- --dry-run     # read-only preview
npm run setup:okta                  # create/update resources, update .env
npm run setup:okta -- --remove-api-key   # same, and blank OKTA_API_KEY afterwards
npm run setup:okta -- --teardown    # delete what the script created
```

What it creates (idempotent: re-running updates instead of duplicating):

- Groups `oktalytics-admins` (dashboard admins) and `oktalytics-viewers`; the token owner is added to the admin group.
- OIDC web app `Oktalytics` (private_key_jwt, authorization code) assigned to both groups.
- API Services app `Oktalytics Service` (client_credentials, private_key_jwt, DPoP off) with scopes `okta.logs.read`, `okta.users.read`, `okta.apps.read`, `okta.authorizationServers.read`, `okta.groups.read`, plus the Read-only Administrator role.
- Two RSA key pairs in `./keys/` (git-ignored, mode 600); only public keys are sent to Okta.
- `.env`: client IDs, key paths/kids, redirect URIs, `OKTA_ADMIN_GROUP`, `AUTH_MODE=oidc`, and random `SESSION_SECRET`/`HASH_SECRET` if unset.

Options: `--app-base-url`, `--name`, `--admin-group`, `--viewer-group`, `--env <file>`, `--no-env`. If `OKTA_ORG_URL` uses the `-admin` domain it is replaced by the org domain (the admin domain cannot be an OAuth issuer). **Revoke the API token afterwards**: runtime uses only OIDC/OAuth. Only users assigned to the groups can sign in; admins are members of `OKTA_ADMIN_GROUP` (checked with the service app and cached for 5 minutes).

### Manual

1. **Login app** (OIDC web app, private_key_jwt): redirect `${APP_BASE_URL}/authorization-code/callback`. Add a `roles` claim to the ID token/userinfo; users with `admin_access` can refresh, reset and edit entitlements.
2. **Service app** (API Services, client_credentials, private_key_jwt, DPoP off): grant `okta.logs.read`, `okta.users.read`, `okta.apps.read`, `okta.authorizationServers.read`, and assign a role allowing read access (for example Read-only Administrator).

## Docker

```bash
docker compose up --build            # demo auth + mock Okta + Postgres
docker compose -f docker-compose.yml -f docker-compose.real.yml up --build   # real tenant, fill .env first
```

> `docker compose up --build` is validated with the mock Okta.

## Vercel

- `api/index.js` wraps the Express app; `vercel.json` schedules a cron calling `/api/cron/collect?budgetMs=45000`.
- Set `DATABASE_URL` (managed Postgres: Neon, Supabase, Vercel Postgres), `CRON_SECRET`, `SESSION_SECRET`, `HASH_SECRET`, Okta variables, `SCHEDULER_ENABLED=false`.
- Keys inline via `OKTA_PRIVATE_KEY` / `OKTA_SERVICE_PRIVATE_KEY` with `\n` escapes.

## Other hosts

`npm run build && npm start`. Optionally run `npm run worker` as a second process for scheduling, or call `/api/cron/collect` from any external scheduler with `Authorization: Bearer $CRON_SECRET`.
