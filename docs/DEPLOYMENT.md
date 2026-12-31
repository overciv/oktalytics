# Deployment

## Okta setup

Two ways to create the Okta resources. **Both give the same result; the API token is optional.**

| | Automated | Manual |
|---|---|---|
| Needs `OKTA_API_KEY` | yes (temporary, revoke afterwards) | **no** |
| Effort | one command | about 15 minutes in the Admin Console |

### What gets created

```mermaid
flowchart LR
  S[setup-okta script<br/>or manual steps] --> G[Groups: admins, viewers]
  S --> L[Login app<br/>OIDC web, private_key_jwt]
  S --> V[Service app<br/>client_credentials, private_key_jwt]
  V --> SC[read-only scopes]
  V --> RO[Super Administrator role]
  S --> K[RSA keys in ./keys]
  S --> E[.env]
  G --> L
```

- Groups `oktalytics-admins` (dashboard admins) and `oktalytics-viewers` (read-only).
- **Login app**: OIDC web app, authorization code, `private_key_jwt`, assigned to both groups.
- **Service app**: API Services app, `client_credentials`, `private_key_jwt`, DPoP off, scopes `okta.logs.read`, `okta.users.read`, `okta.apps.read`, `okta.authorizationServers.read`, `okta.groups.read`, `okta.factors.read`, `okta.policies.read`, `okta.rateLimits.read`, `okta.idps.read`, `okta.riskProviders.read`, `okta.aiAgents.read`, `okta.authenticators.read`, `okta.botProtection.read`, `okta.capabilities.read` (the last seven are for future metrics: rate limits, inbound federation, ITP, O4AA), role **Super Administrator**. Used by the collector and the scheduler.

> **Why Super Administrator.** With the Read-only Administrator role the Management API does not return some applications, in particular the Okta Device Access apps (`desktop_logon`, `macos_platform_sso`): they are missing from the app list and a direct read answers `403`, so Device Access is counted as 0. The service app only holds `*.read` scopes, and an Okta service app can do no more than its granted scopes allow, so it cannot change the org. Still, protect its private key accordingly (it can read everything those scopes cover). Assigning the role requires a Super Administrator.
>
> **Existing installations:** add the role and grant the new scopes, then update `OKTA_SERVICE_SCOPES` in `.env` if it is set: it overrides the defaults, and scopes granted in Okta but not listed there are never requested.

- Two RSA key pairs in `./keys/` (git-ignored). Only the public keys go to Okta.

### Option A: automated (needs a temporary API token)

A Super Administrator creates a token under Security > API > Tokens. Put `OKTA_ORG_URL` and `OKTA_API_KEY` in `.env`, then:

```bash
npm run setup:okta -- --dry-run          # read-only preview
npm run setup:okta                       # create or update resources, update .env
npm run setup:okta -- --remove-api-key   # same, and blank OKTA_API_KEY afterwards
npm run setup:okta -- --teardown         # delete what the script created
```

> 📷 **Screenshot placeholder** `docs/images/setup-script-output.png`: terminal output of a successful run (redact client IDs).

The script is idempotent (re-running updates instead of duplicating) and never prints secrets. It writes client IDs, key paths and key IDs, redirect URIs, `OKTA_ADMIN_GROUP`, `AUTH_MODE=oidc` and random `SESSION_SECRET`/`HASH_SECRET` (if unset) into `.env`. Options: `--app-base-url`, `--name`, `--admin-group`, `--viewer-group`, `--env <file>`, `--keys-dir <dir>`, `--no-env`. If `OKTA_ORG_URL` uses the `-admin` domain it is replaced by the org domain (the admin domain cannot be an OAuth issuer).

**Revoke the API token afterwards.** At runtime the app only uses OIDC/OAuth, never the token.

### Option B: manual (no API token)

1. **Generate the keys** (no Okta access needed). This creates `./keys/oktalytics-login.pem` and `./keys/oktalytics-service.pem` and prints the public JWK and key ID (kid) of each:

   ```bash
   npm run setup:okta -- --keys-only
   ```

2. **Groups.** Admin Console > Directory > Groups > Add group: `oktalytics-admins` and `oktalytics-viewers`. Add yourself to the admin group.

   > 📷 **Screenshot placeholder** `docs/images/okta-groups.png`: the two groups.

3. **Login app.** Applications > Create App Integration > OIDC - OpenID Connect > Web Application.
   - Grant type: Authorization Code only.
   - Sign-in redirect URI: `${APP_BASE_URL}/authorization-code/callback`. Sign-out redirect URI: `${APP_BASE_URL}`.
   - Client authentication: Public key / Private key. Add key: paste the login public JWK from step 1 (use "Save keys in Okta").
   - Assignments: assign both groups.
   - Copy the Client ID to `OKTA_CLIENT_ID`. Set `OKTA_PRIVATE_KEY_PATH`, `OKTA_PRIVATE_KEY_ID` (the kid from step 1).

   > 📷 **Screenshot placeholder** `docs/images/okta-login-app.png`: client authentication and redirect URIs.

4. **Service app.** Applications > Create App Integration > API Services.
   - Client authentication: Public key / Private key; paste the service public JWK from step 1. Under General Settings, leave "Require Demonstrating Proof of Possession (DPoP) header" **off**.
   - Okta API Scopes tab: Grant `okta.logs.read`, `okta.users.read`, `okta.apps.read`, `okta.authorizationServers.read`, `okta.groups.read`, `okta.factors.read`, `okta.policies.read`, `okta.rateLimits.read`, `okta.idps.read`, `okta.riskProviders.read`, `okta.aiAgents.read`, `okta.authenticators.read`, `okta.botProtection.read`, `okta.capabilities.read` (the last seven are for future metrics: rate limits, inbound federation, ITP, O4AA).
   - Admin roles tab: Edit assignments > add **Super Administrator** (see "Why Super Administrator" above).
   - Copy the Client ID to `OKTA_SERVICE_CLIENT_ID`. Set `OKTA_SERVICE_PRIVATE_KEY_PATH` and `OKTA_SERVICE_PRIVATE_KEY_ID`.

   > 📷 **Screenshot placeholder** `docs/images/okta-service-app.png`: client credentials, public key and DPoP off.
   > 📷 **Screenshot placeholder** `docs/images/okta-service-scopes.png`: Okta API Scopes tab.
   > 📷 **Screenshot placeholder** `docs/images/okta-service-role.png`: Admin roles tab.

5. **`.env`.** Set `OKTA_ORG_URL` (the org domain, for example `https://example.okta.com`, not the `-admin` domain), `AUTH_MODE=oidc`, `APP_BASE_URL`, `REDIRECT_URI` (optional, defaults to `${APP_BASE_URL}/authorization-code/callback`), `OKTA_ADMIN_GROUP=oktalytics-admins`, and strong random `SESSION_SECRET` and `HASH_SECRET` (for example `openssl rand -hex 32`). See [CONFIGURATION.md](CONFIGURATION.md).

**Admin without the group lookup.** Instead of `OKTA_ADMIN_GROUP` you can add a `roles` claim to the ID token/userinfo containing `admin_access` for admins (for example with a custom authorization server and the claim as an expression). The group lookup is simpler because it works with the org authorization server.

Only users assigned to the login app (through the groups) can sign in.

## Docker

```bash
docker compose up --build            # real tenant (default): needs .env and ./keys
docker compose -f docker-compose.yml -f docker-compose.mock.yml up --build   # demo auth + mock Okta + Postgres, no tenant needed
```

> The mock overlay is the validated path in CI-less testing. For a quick localhost test against the real tenant without signing in, set `DISABLE_LOGIN_LOCALHOST=true` in `.env` (only honored when `APP_BASE_URL` is `localhost`/`127.0.0.1`; the app refuses to start otherwise). Never use it on a shared host.

## Vercel

- `api/index.js` wraps the Express app; `vercel.json` schedules a cron calling `/api/cron/collect?budgetMs=45000`.
- Set `DATABASE_URL` (managed Postgres: Neon, Supabase, Vercel Postgres), `CRON_SECRET`, `SESSION_SECRET`, `HASH_SECRET`, Okta variables, `SCHEDULER_ENABLED=false`.
- Keys inline via `OKTA_PRIVATE_KEY` / `OKTA_SERVICE_PRIVATE_KEY` with `\n` escapes.

## Other hosts

`npm run build && npm start`. Optionally run `npm run worker` as a second process for scheduling, or call `/api/cron/collect` from any external scheduler with `Authorization: Bearer $CRON_SECRET`.
