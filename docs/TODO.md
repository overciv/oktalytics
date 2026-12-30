# TODO and review items

## Verify on the first real tenant

- Verified on a developer org (`setup:okta`, then a headless-browser sign-in with an admin and a viewer test user, since deleted): service token, System Log, users, apps, authorization servers, groups reads; a full 31-day collection with `INVENTORY_DEEP=true` (about 35k log events, 2 minutes); sign-in with admin (`isAdmin: true`, admin endpoints 200) and viewer (`isAdmin: false`, admin endpoints 403) via the group lookup.
- Still to check on a large org: paging and rate limits at scale, run time of `INVENTORY_DEEP`, and that `users.sso_assigned` is meaningful (it equalled the total user count on the dev org).
- If your org enforces MFA enrollment, test users need an authenticator (a TOTP factor can be enrolled through the Factors API for automated tests).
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
