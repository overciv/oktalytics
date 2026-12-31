# Screenshots

The docs reference screenshots by file name; the placeholders look like:

> 📷 **Screenshot placeholder** `docs/images/<name>.png`: what it should show

Replace each placeholder with `![alt text](images/<name>.png)` (path relative to the doc) once the file exists.
**Never include real tenant names, client IDs, user names or internal Okta data** in screenshots: capture the mock/demo data (`docker compose up --build`) or blur/redact.

## Wanted screenshots

| File | Used in | Content |
|---|---|---|
| `dashboard-overview.png` | README | Authentication dashboard, "All" tab, light theme |
| `dashboard-dark-fastpass.png` | README | FastPass tab in dark theme |
| `skus-oci-projection.png` | README, METRICS | `/skus` OCI tab: partial-data alert, projection chart, monthly table |
| `entitlements.png` | README, DEPLOYMENT | `/entitlements`: configurator with an OCI entitlement |
| `i18n-theme-selector.png` | README | Header with the language and theme controls |
| `okta-groups.png` | DEPLOYMENT | Admin Console: Directory > Groups with the two groups |
| `okta-login-app.png` | DEPLOYMENT | Login app: public key / private key client authentication, redirect URIs |
| `okta-service-app.png` | DEPLOYMENT | Service app: client credentials, public key, DPoP off |
| `okta-service-scopes.png` | DEPLOYMENT | Service app: Okta API Scopes tab with the granted scopes |
| `okta-service-role.png` | DEPLOYMENT | Service app: Admin roles tab with Read-only Administrator |
| `setup-script-output.png` | DEPLOYMENT | Terminal output of `npm run setup:okta` |

Capture tip (demo data, headless Chrome; `?lang=` and `?theme=` override the UI language and theme):

```bash
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new --hide-scrollbars \
  --window-size=1300,1100 --virtual-time-budget=8000 --screenshot=docs/images/skus-oci-projection.png \
  "http://localhost:3000/skus?theme=light#oci"
```
