# TODO and review items

## Verify on the first real tenant

- Verified on a developer org (`setup:okta`, then a headless-browser sign-in with an admin and a viewer test user, since deleted): service token, System Log, users, apps, authorization servers, groups reads; a full 31-day collection with `INVENTORY_DEEP=true` (about 35k log events, 2 minutes); sign-in with admin (`isAdmin: true`, admin endpoints 200) and viewer (`isAdmin: false`, admin endpoints 403) via the group lookup.
- Still to check on a large org: paging and rate limits at scale, run time of `INVENTORY_DEEP`, and that `users.sso_assigned` is meaningful (it equalled the total user count on the dev org).
- If your org enforces MFA enrollment, test users need an authenticator (a TOTP factor can be enrolled through the Factors API for automated tests).
- `System Log` event type names used for aMAU and M2M against real data.
- aMAU approximates the official figure; compare with the official usage reports.
- Session store behaviour on Vercel (serverless cold starts).

## Validated locally

- `docker compose -f docker-compose.yml -f docker-compose.mock.yml up --build` (mock Okta) works. The default `docker-compose.yml` (real tenant) config parses but is awaiting the first run by the user.

## Documentation to finish

- Capture the screenshots listed in `docs/images/README.md` (demo data only) and replace the placeholders.
- Mermaid diagrams in `docs/*.md` were written by hand and not rendered locally; check them on GitHub.
- `.env.sample` documents the new variables but was edited with special permission; keep it in sync with `docs/CONFIGURATION.md`.

## Open decisions and next steps

- Revoke the temporary Okta API token used for setup (and clear `OKTA_API_KEY` in `.env`).
- Open the pull request to `main` once manual testing is done (nothing pushed yet).
- `GET /logout` is a plain link (logout CSRF is low impact); making it POST-only needs a UI change.
- ~~Optional frontend polish~~ done (`public/fx.js`).

## Frontend follow-ups

- Translations other than English were machine-drafted and should be reviewed by native speakers.
- Server-generated alert messages and SKU catalog names/descriptions are English only.

## SKUs that are not (fully) measurable from the Okta API

Entered manually (Entitlements > Manual usage): Identity Threat Protection, ISPM integrations, Workflows (flow counts need the Workflows API), Okta Privileged Access resource units, OIG Access Governance (proxied with licensed users).

Measured with caveats (marked "estimate"):
- Single Sign-On, Lifecycle Management: per-application user listing (`INVENTORY_DEEP=true`); LCM "OIN apps" cannot tell OIN apps from custom SCIM integrations (name heuristic).
- Okta Device Access: users assigned to the OIN apps `desktop_logon` / `macos_platform_sso`. Access Gateway: derived from users assigned to apps matching `INVENTORY_OAG_APP_PATTERN` (name heuristic, see the follow-up list below).
- API Access Management: users assigned to OIDC apps covered by an active custom authorization server policy; policies that use other client conditions are not modelled.
- Customer Identity add-ons (MFA, SSO, LCM...) reuse the base aMAU (no per-product filter). NHI tokens count client-credentials only (on-behalf-of exchange is not separated in the System Log mapping).

## Follow-up: find a way to count the SKUs we do not count yet

Check whether the Okta APIs or System Log allow measuring each of these (re-check on every Product Subscription Reference Guide update):
- [x] Device Access: detected by OIN app name (`desktop_logon`, `macos_platform_sso`). Still open: apps whose sign-on policy has an Advanced Posture Check (policy rules API per app).
- [ ] Access Gateway: find a reliable identifier (the OIN `name` of the protected apps is tenant-specific, e.g. `<org>_oag...`); today a name/label regex (`INVENTORY_OAG_APP_PATTERN`). Check the Access Gateway admin docs/API for a marker.
- [x] MFA / Adaptive MFA: measured as Active users enrolled in an included factor (PSRG definition) via `GET /api/v1/users/{id}/factors` (one call per user, needs `okta.factors.read` and `INVENTORY_DEEP`; verify on a real tenant and on big orgs). The contextual-policy count (`policies.contextual_rules`, `okta.policies.read`) only decides whether Adaptive MFA is flagged when MFA alone is configured; per-user policy coverage and ThreatInsight are open.
- [ ] Identity Threat Protection: users covered by an ITP policy / entity risk events.
- [ ] ISPM: number of connected integrations (no public endpoint known).
- [x] Workflows: users and active flows; flows are read from System Log `workflows.user.*` events (lower bound: activated or run in the last 90 days). Still open: an exact flow inventory.
- [ ] Lifecycle Management: the public definition also counts every Active user when self-service registration, access request workflows or Org2Org are used; today only users of provisioning apps are counted.
- [ ] SSO: decide whether Access Gateway apps count towards the app limit (excluded today); self-assigned personal apps cannot be told apart.
- [ ] Shared SKUs: handle better the products sold for both Workforce and Customer Identity (MFA, Adaptive MFA, SSO, LCM, API Access Management, Workflows): one place to configure and compare them, and no usage counted twice.
- [ ] Mixed orgs: decide how to handle an org serving both workforce and customer users (how to tell the two populations apart, for example by user type, group or app, and apply each SKU only to its own population).
- [ ] "Not entitled" proxies: OIG Access Governance counts every licensed user even when OIG is not used; require evidence of use before flagging it.
- [ ] Large tenants, logs: today is re-read from the start at every run, and an interrupted day restarts from zero; save the position inside the day and merge. On Vercel a day longer than the function time limit still cannot complete.
- [ ] Large tenants, inventory: per-app user listings still run at every collection; consider running them once a day. MFA enrollment is incremental (verify the factor events on tenants with admin resets).
- [ ] Okta for AI Agents: include applications associated with an agent through other authentication features (delegation links); verify the agent API shape on a tenant with registered agents (the test tenant has none).
- [ ] Least privilege: find a custom admin role that can see the Device Access apps, instead of Super Administrator.
- [ ] Customer Identity API AM: verify the custom authorization server attribution (`requestUri`) on a tenant with such traffic; the test tenant had none.
- [ ] Customer Identity Access Gateway: derive from app assignments (manual today).
- [ ] Privileged Access: resource units from the OPA/ASA API. No public endpoint for consumed Resource Units confirmed yet: check the Okta Privileged Access developer docs (resource and server inventory endpoints, scopes, service-app support) and ask the product team.
- [ ] OIG Access Governance: users covered by access requests or certification campaigns (Governance API).
- [ ] NHI tokens: add on-behalf-of token exchanges (RFC 8693) to the client-credentials count.
- [ ] Customer Identity add-ons: per-product aMAU filters instead of the shared base aMAU.

## Verify on a real tenant (new probes, validated only on the mock)

SSO app counts, LCM OIN heuristic, Device Access / Access Gateway patterns, API AM policy inference.

## Not implemented

- Probes for OPA, O4AA, OIG, MFA, ITP and ISPM usage (manual entry only; see the section above).
- Settings are read-only and come from the environment; storing them in the database (multi-tenant) is a future option.
- `/api/debug/app-targets` is a stub.
- Per-SKU overlap/waterfall modelling.
- "Inactive users" tile from the original app always returned ≈0; it now returns 0.

## Caveats

- Licensing models change; re-check the public reference guide for O4AA and others.
- The vendor's subscription tooling may differ from public measurement rules.
- Do not change `HASH_SECRET` after collection starts.
- Keep tracked docs free of internal data (see CLAUDE.md).
- Unit tests for catalog loading and log classification could be added.
