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

```mermaid
flowchart TD
  A[contract start, term in months, quantity] --> B[monthly buckets from start]
  B --> C[measured distinct users per month from collected days]
  C --> D{all days covered since start?}
  D -- no --> E[PARTIAL_DATA alert: lower bound]
  D -- yes --> F[data complete]
  C --> G[average of complete closed months, else prorated current month]
  G --> H[projected end of term = consumed + average x remaining months]
  H --> I{projection above quantity?}
  I -- yes --> J[PROJECTED_OVER alert and month of crossing]
  I -- no --> K[within entitlement]
```

Example: 10,000 aMAU entitlement, about 1,000 MAU per month on average, projects to about 12,000 at the end of the year.

> 📷 **Screenshot placeholder** `docs/images/skus-oci-projection.png`: OCI chart with measured and projected series.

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

## SKU model (v3)

- **Suites are bundles**: a suite is not measured; its components are. Entitlements expands it with the quantities of the Product Subscription Reference Guide (e.g. Professional: Privileged Access = half of the suite users, Workflows unlimited). Combined Workforce + Customer Identity suites take a second quantity (Customer Identity aMAU).
- **SSO / LCM app limits**: two measures per SKU, users and applications (SSO unlimited/5/10 apps per user; LCM unlimited or 1 OIN app). Over the limit the card shows the real overage.
- **Device Access**: users assigned to the OIN apps `desktop_logon` (Desktop MFA) and `macos_platform_sso` (Platform SSO for macOS); the service app needs the Super Administrator role to see them. **Access Gateway**: users assigned to Access Gateway apps (`INVENTORY_OAG_APP_PATTERN`).
- **Active users only**: app assignments of users who are not in an Active status (staged, provisioned, deprovisioned) are not counted.
- **API Access Management**: two different measures. Workforce (Human Identity, and the legacy-named SKU): users assigned to OIDC apps covered by an active custom authorization server policy. Customer Identity (current and legacy-named): monthly active users per contract year with a token from a **non-default** custom authorization server (`app.oauth2.as.*` events, server id taken from the request URI). Days collected before this measure existed have no data: use Reset & Re-collect.
- **Workflows**: two measures. Users (the SKU quantity, which must match Universal Directory, or Enterprise for Customer Identity) and active flows against the Limit (50 / 150 / unlimited). Flows are counted from the System Log (activated or run in the last 90 days, a lower bound) and can be overridden in Manual usage.
- **Permanent subscriptions**: no months configured means no end date; annual SKUs use rolling 12-month contract years from the start date.
- **MFA enrollment** has no bulk API (one call per user). The answer per user is cached as a hashed id and yes/no; later runs ask only new users and users with factor events in the System Log, and check everybody again every `MFA_FULL_RECHECK_DAYS`.
- **Okta for AI Agents**: active users assigned to the sign-on application (`signOnProvider.appInstanceId`) of an active agent.
- **Universal Directory comes with 5 workflows**: without a Workflows SKU, UD entitles the same users and a limit of 5 active flows.
- **Adaptive MFA includes MFA**: configuring Adaptive MFA with N users also entitles N MFA users, so MFA shows no overage. Configuring only MFA does not flag Adaptive MFA unless contextual access policies are in use.
- **Legacy SKUs** (legacy-named API AM, Machine to Machine Tokens, One App) are listed last in Entitlements and appear in SKU Usage only when configured (directly or through a suite).
- A SKU that measures the same usage as a configured one is shown as "Covered by ...", not as "Not entitled".
