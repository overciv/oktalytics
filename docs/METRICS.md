# Metrics

Based on public Okta documentation only.

## Authentication metrics

Logins (`user.session.start` for All Apps, `user.authentication.sso` for app scopes), failed passwords, failed MFA, FastPass and biometric usage, email delivery outcomes, unique users/devices, M2M token grants (`app.oauth2.token.grant.access_token`, `app.oauth2.as.token.grant.access_token`).

## OCI annual MAU (aMAU)

- A user counts when they generate any qualifying authentication event in a subscription month (event list: `AMAU_EVENT_TYPES` in `src/catalog/catalog.ts`).
- Annual aMAU = sum of monthly distinct users across the contract year starting at the contract start date.
- Add-on aMAU must not exceed the base SKU aMAU (checked and alerted).
- Distinct users are HMAC-hashed before storage.

### Partial data and projection

- If collection started after the contract start (or has gaps), a `PARTIAL_DATA` alert states that consumption is a lower bound and not suitable as a precise measurement. System Logs are retained 90 days, so earlier months cannot be recovered.
- Projection = consumed + average monthly × remaining months. The average uses complete closed months, otherwise the prorated current month. Months without data are drawn as gaps, not zero.
- Alerts: `PROJECTION`, `LOW_CONFIDENCE`, `NO_DATA`, `TERM_NOT_STARTED`, `OVER_ENTITLEMENT`, `PROJECTED_OVER`.

## Workforce (WIC) proxies

- WIC users: Active, Recovery, Locked Out, Password Expired, Suspended (Staged, Provisioned, Deprovisioned excluded).
- SSO: active users with at least one app assigned (needs `INVENTORY_DEEP`).
- MFA: users enrolled in paid factors (proxy).
- Overlaps between SKUs (double counting, waterfalling) are not modelled.

## OIG, O4AA, OPA

Where no reliable API signal exists, usage is entered manually on `/entitlements` and flagged as such. See docs/TODO.md.
