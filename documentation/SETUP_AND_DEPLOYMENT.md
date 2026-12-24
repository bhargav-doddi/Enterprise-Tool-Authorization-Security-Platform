# Setup and Deployment Handover

This runbook is for the company team that will deploy the frontend to Vercel and backend to Railway. No deployment has been performed. Do not put credentials, tokens, or secret values in this or any other documentation.

## Environments

Local development/testing uses `.env.example` as a template, SQLite by default, memory email and rate limiting by default, and non-production automatic local schema creation. Production uses managed PostgreSQL, shared Redis, corporate SMTP, HTTPS, secure cookies and explicit CORS origins. Production schema changes are applied by Alembic, not startup. Never use demo accounts: authentication is real-user-only; seeded roles/permissions are configuration only.

## Configuration

Set values in the hosting platform’s secret/environment configuration. Keep `.env` local and untracked. Required production settings:

| Setting | Production handover value |
|---|---|
| `APP_ENV`, `DEBUG` | `production`, `false` |
| `SECRET_KEY` | Unique high-entropy value (at least 32 characters), shared across backend workers, stored as a Railway secret. |
| `DATABASE_URL` | Managed PostgreSQL URI with provider-required TLS/SSL options. |
| `REDIS_URL`, `RATE_LIMIT_BACKEND`, `RATE_LIMIT_FAIL_CLOSED` | Managed Redis URL (TLS if supported), `redis`, `true`. |
| `CORS_ORIGINS` | Exact Vercel HTTPS origin(s), comma separated; no wildcard with credentials. |
| `FRONTEND_BASE_URL` | Canonical Vercel HTTPS origin used for email links and CSRF origin validation. |
| `REFRESH_COOKIE_SECURE`, `REFRESH_COOKIE_SAMESITE` | `true`, `none` for cross-origin frontend/backend cookies; verify with browser. |
| `ALLOWED_EMAIL_DOMAINS` | Approved corporate email domain(s). |
| `EMAIL_BACKEND` and `SMTP_*` | `smtp`, provider host/port/account/from-address and TLS settings; credentials only in platform secrets. |
| `SEED_DEMO_USERS` | `false` (no demo-user feature is supported). |
| `TRUST_PROXY_HEADERS`, `TRUSTED_PROXY_IPS` | Enable only after verifying Railway proxy behavior and trusted ranges. |
| `VITE_API_BASE_URL` | Build-time Vercel value: `https://<backend-host>/api/v1`. |

See `.env.example` and `backend/app/core/config.py` for complete names and development defaults. Never paste real secret values into docs, source control, tickets, build logs, or screenshots.

## Local development and checks

Example Windows PowerShell setup for a disposable local development database (do not point this at a protected or production database):

```powershell
Copy-Item .env.example .env
# Set a local-only SECRET_KEY and DATABASE_URL in your private .env.
python -m venv .venv --system-site-packages
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
Push-Location backend
..\.venv\Scripts\alembic.exe upgrade head
..\.venv\Scripts\python.exe seed.py
..\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
Pop-Location
npm.cmd --prefix frontend install
npm.cmd --prefix frontend run dev
```

Local non-production app startup can create tables automatically and seed reference catalog data; `seed.py` creates zero login users. For the configured standalone SQLite development DB, Alembic remains the documented schema workflow. Do not run local startup, seed, or migrations against an existing protected DB.

## Production migration and startup order

1. Company operator provisions managed PostgreSQL, Redis and SMTP; creates a backup/snapshot and verifies a recovery path.
2. Set Railway production environment/secrets and Vercel build variable. Confirm all origins are exact HTTPS origins and provider proxy settings are correct.
3. From the backend working directory with production environment configured and the intended target URI selected, run the verified migration command:

   ```sh
   alembic upgrade head
   ```

   Current migration head is discoverable from `backend/alembic/versions/` (currently `3fd28e17b657`). Confirm the migration exit status and revision before starting application workers. Do not run migrations from application startup.
4. Provision reference configuration using `python seed.py` only after confirming target database and approved change window. This adds/updates configuration and does not create demo login users. The Dockerfile currently chains Alembic, seed, then Uvicorn; the company team should use the explicit migration/seed run stage and verify target database before launching the service.
5. If there is no Admin, run the invitation-only `python bootstrap_admin.py --username ... --email ... --full-name ...` once, from `backend/`, after migration/seed with `APP_ENV=production` and SMTP enabled. The invitee accepts and sets their own password.
6. Start the backend application workers. In production startup it validates security configuration and performs read-only schema inspection (Alembic revision and required tables). It does not call `Base.metadata.create_all`; schema mismatch prevents startup.
7. Deploy the frontend from `frontend/` to Vercel with `VITE_API_BASE_URL`; confirm SPA rewrites and HTTPS response headers in `frontend/vercel.json`.

The production application disables `/docs`, `/redoc`, and `/openapi.json`. Alembic is authoritative. Never run a migration against an existing database as part of this documentation task.

## Health and operational validation

- Request `GET https://<backend-host>/health`. Expect `status: healthy`, Redis rate limiter backend, `status: ok` and `fail_closed: true`.
- Check Vercel direct navigation and refresh for `/login`, `/register`, `/verify-email`, `/accept-invite`, `/forgot-password`, and `/reset-password`.
- With a newly invited real employee/Admin account, verify email delivery and acceptance, user-chosen password, login, refresh rotation, CSRF, individual session revocation and logout-all.
- Verify CORS preflight and actual credentialed requests from the exact Vercel origin. Confirm cookies are `Secure`, refresh cookie is `HttpOnly`, CSRF header is present, and access tokens are not persisted to Web Storage.
- Validate role/permission and resource-scope allow/deny cases; settings write needs Admin and `policies:manage`; verify approvals remain non-executing by default and simulator results are labelled as simulated.
- Test CSV export with formula-leading untrusted text in a non-production fixture; verify PDF remains unchanged.
- Confirm audit redaction, alerting/log access, Redis outage fail-closed behavior, database backups, restore procedure, and rollback owner before go-live.

## Fresh verification status (14 December 2026)

- Backend: `122 passed`, zero reported warnings (`pytest test_cases -q -p no:cacheprovider --basetemp=docsync_pytest_tmp`). First attempt using default OS temp/cache had 9 setup errors due denied access to the existing pytest temp/cache directories; the isolated rerun passed all cases.
- Frontend unit suite: `7 passed`.
- Frontend production build: succeeded, 2,090 modules; largest JS chunk charts vendor 423.70 kB (114.30 kB gzip), React vendor 183.49 kB, main entry 22.31 kB; no Vite chunk advisory.
- npm audit: frontend 0 vulnerabilities across 244 dependencies; E2E 0 vulnerabilities across 3 audited dependency entries.
- Playwright not run: current harness unlinks/recreates `e2e/.tmp/etasp_e2e.db` and `outbox.jsonl`, which are protected existing state. Route coverage, screenshot production and browser errors were not freshly reverified.
- Automated checks are not live integration tests. No production deploy, live managed services validation, or live SMTP verification was performed. Shared Python environment is known to have two unrelated `pip check` conflicts.

## Rollback and preservation

Take provider-native PostgreSQL snapshots before changes and rehearse restore to a separate recovery database. Roll back the app deployment independently where possible. Do not destroy Docker volumes or overwrite existing local database files. Keep database backup, migration revision, release identifier and operator record together in the company’s approved secure system, never in public docs.
