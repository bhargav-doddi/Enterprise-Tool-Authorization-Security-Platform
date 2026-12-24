# Project 071 – Enterprise Tool Authorization Security Platform

ETASP is an academic security platform for evaluating whether AI agents and enterprise applications invoke tools within least-privilege permissions. Requests pass through a centralized, server-side default-deny RBAC/PBAC authorization engine. Outcomes are `ALLOWED`, `DENIED`, `PENDING_APPROVAL` or `POLICY_ERROR`.

## Capabilities

- Real-user-only authentication: domain-restricted registration, email verification, Admin approval, Admin invitations and invitation acceptance, with user-chosen passwords. There are no demo logins or seeded demo accounts.
- JWT access and refresh session lifecycle using PyJWT: short-lived access tokens, rotating/revocable refresh sessions, reuse detection, CSRF protection, session controls, password reset/change and token revocation.
- RBAC/PBAC and resource scope enforcement, default deny, Strict RBAC & Escalation Guard, Admin governance lockout protection, and audited approval workflows.
- Simulated tool execution, idempotency checks, redacted audit logging, red-team corpus evaluation, and PDF/CSV reporting. CSV text cells use `sanitize_csv_cell` against formula injection; PDF export remains unchanged.
- Production middleware ordering ensures CORS headers are applied to early middleware responses; Redis rate limiting and JTI revocation fail closed in production.

Roles and permissions in `seed.py` are authorization configuration, not demo accounts. `seed.py` creates no login users. Production Admin bootstrap is invitation-only.

## Technology

| Component | Current configuration |
|---|---|
| Backend | FastAPI, SQLAlchemy, Alembic, PyJWT, Redis, ReportLab |
| Frontend | React 18.3.1, Vite 6.x, React Router 7.18.7 (verified in package manifests/lockfile), route-level lazy loading and code splitting |
| Storage/services | PostgreSQL for production, SQLite for standalone local development/testing, Redis for shared rate limits and JWT revocation |
| Browser tests | Playwright `@playwright/test` 1.66.0 with repository-managed Chromium |

## Verification snapshot (14 December 2026)

- Backend automated tests: **122 passed**, zero reported warnings, using a workspace-local pytest temp directory. A first run hit access-denied errors in the default OS temp/cache paths; the isolated rerun passed all tests.
- Frontend unit tests: **7 passed**.
- Frontend production build: **succeeded**, 2,090 modules transformed. Largest chunk is charts vendor at 423.70 kB (114.30 kB gzip); React vendor is 183.49 kB; main entry is 22.31 kB. No Vite chunk-size warning.
- `npm audit`: frontend **0 vulnerabilities** across 244 dependency entries; E2E **0 vulnerabilities** across 3 audited dependency entries.
- Playwright was not run because its harness unlinks/recreates the existing `e2e/.tmp/etasp_e2e.db` and outbox. Route coverage, screenshots and browser errors are not claimed as freshly verified.

These are automated checks, not live integration checks. No production deployment has been performed. Gmail password-change notification delivery has not been verified with live SMTP. Production enterprise tool integrations remain simulated. Strict RBAC & Escalation Guard mitigation #6 remains **Not Evaluated** in the real database. The shared Python environment has two unrelated pre-existing `pip check` conflicts; `pip check` was not run.

## Local setup

Use a disposable local database and keep `.env` private. Never point these commands at a protected or production database.
> **Warning:** `seed.py` modifies database records by provisioning reference roles, permissions, tools, policies and test configuration. Run it only against a disposable local development database after verifying `DATABASE_URL`. Never run it against an existing or production database without a separately reviewed data-change plan.
```powershell
Copy-Item .env.example .env
# Set a local-only SECRET_KEY and DATABASE_URL in private .env.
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

Development and testing may use SQLite, memory email/rate limiting, and non-production `Base.metadata.create_all` startup. For production, Alembic is authoritative and application startup only checks schema read-only. Production Swagger, ReDoc and OpenAPI endpoints are disabled.

## Production handover

Production deployment is outside the scope of local setup. Deployment to suitable frontend and backend hosting providers requires separate infrastructure, security and integration validation. Do not deploy using this repository task. Configure PostgreSQL, Redis and SMTP; store all secrets in provider secret stores; set HTTPS frontend/backend origins, credentialed CORS, secure cookies/CSRF, approved email domains and `VITE_API_BASE_URL`. Take and verify a database backup, run `alembic upgrade head` from `backend/`, provision reference configuration only after target verification, invitation-bootstrap the first Admin, then start the backend and deploy the frontend. Validate health, Redis, email onboarding, browser session security, authorization/resource scopes, audit redaction and rollback readiness. No production secret values belong in documentation.

See the [complete technical documentation](documentation/PROJECT_071_COMPLETE_TECHNICAL_DOCUMENTATION.md) for the source-backed engineering manual. The existing handover documents remain available: [SETUP_AND_DEPLOYMENT](documentation/SETUP_AND_DEPLOYMENT.md), [ARCHITECTURE_AND_SECURITY](documentation/ARCHITECTURE_AND_SECURITY.md), [API_REFERENCE](documentation/API_REFERENCE.md), [TECHNICAL_REPORT](documentation/TECHNICAL_REPORT.md), and [DEMO_AND_HANDOVER_CHECKLIST](documentation/DEMO_AND_HANDOVER_CHECKLIST.md).
