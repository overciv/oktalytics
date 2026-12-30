# TODO and review items

## Verify on the first real tenant

- Verified on a developer org with `setup:okta`: service token, System Log, users, apps, authorization servers and groups reads work; a 7-day collection and the inventory ran. Still to check: paging on large orgs, per-app user listing (`INVENTORY_DEEP`), app users.
- Interactive OIDC login (browser) and the admin-group lookup after login: discovery and the authorize redirect were verified, the full sign-in was not.
- `System Log` event type names used for aMAU and M2M against real data.
- aMAU approximates the official figure; compare with the official usage reports.
- Session store behaviour on Vercel (serverless cold starts).

## Validated locally

- `docker compose up --build` with the mock Okta works (Postgres, collection, dashboards). The real-tenant overlay (`docker-compose.real.yml`) config parses but was not run against a tenant.

## Frontend follow-ups

- Translations other than English were machine-drafted and should be reviewed by native speakers.
- Server-generated alert messages and SKU catalog names/descriptions are English only.

## Not implemented

- Probes for OPA, O4AA, OIG and MFA usage (manual entry only).
- `/api/debug/app-targets` is a stub.
- Per-SKU overlap/waterfall modelling.
- "Inactive users" tile from the original app always returned ≈0; it now returns 0.

## Caveats

- Licensing models change; re-check the public reference guide for O4AA and others.
- The vendor's subscription tooling may differ from public measurement rules.
- Do not change `HASH_SECRET` after collection starts.
- Keep tracked docs free of internal data (see CLAUDE.md).
- Unit tests for catalog loading and log classification could be added.
