# Style Finder

Staff scan an invoice, the app reads the Style Code, and finds the matching product image in Google Drive.

## Access control (employee sign-in + admin)

- Employees sign in at `/` with a username + password created by the admin.
- Admin console is at `/admin.html` and is protected by a separate password.
- Every sign-in, scan, search, sheet upload/open/delete and fulfilled-tick is logged with the employee name, time and IP.
- Disabling or deleting an employee signs them out immediately.

### Required Vercel environment variable (new)

| Name | Value |
|---|---|
| `ADMIN_PASSWORD` | A long password only the admin knows |

Existing variables (`GEMINI_API_KEY`, `GOOGLE_SERVICE_ACCOUNT_JSON`, and the KV variables) stay as they are.
After adding `ADMIN_PASSWORD`, redeploy.

All auth data is stored under new `auth:*` keys in the same Vercel KV store. Existing `sheet:*` and `sheets:index` data is not modified.
