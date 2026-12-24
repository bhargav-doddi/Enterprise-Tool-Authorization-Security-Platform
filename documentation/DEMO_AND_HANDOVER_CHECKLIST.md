# Demonstration and Technical Handover Checklist

Project 071 – Enterprise Tool Authorization Security Platform (ETASP)

## Handover scope

The company team will deploy the frontend to Vercel and the backend to Railway. This handover does not include deployment. No production credentials or secret values belong in documentation, source control, screenshots or support tickets. Never create demo accounts: authentication uses real users only. Configured roles and permissions are policy configuration.

## Demonstration outline

Use an explicitly approved isolated environment and provisioned real user accounts. Do not modify protected databases or historical audit/decision records for demonstration.

1. **Identity lifecycle:** show registration, email verification, pending Admin approval, invitation acceptance, user-chosen password, login, session listing/revocation, password reset/change and logout-all. No demo login is available.
2. **User governance:** demonstrate Admin invitations and approval/rejection, noting Admin + `users:manage` requirements. Show configured roles as authorization policy.
3. **Authorization:** exercise allowed and denied tool requests, resource scopes, role escalation denial, ticket requirements and `PENDING_APPROVAL`. Settings writes require both Admin and `policies:manage`.
4. **Approvals and simulation:** demonstrate reviewer decisions, safe `execute_on_approve=false` default, sandbox simulation and duplicate execution prevention. No real enterprise tool action occurs.
5. **Audit and reports:** demonstrate redacted audit history and PDF/CSV exports. For CSV, explain `sanitize_csv_cell`; PDF export is unchanged.
6. **Mitigation status:** show current evaluation values from the database being demonstrated. Do not describe Strict RBAC & Escalation Guard (#6) as evaluated while its status is `Not Evaluated`.

## Current verification record (14 December 2026)

- Backend automated tests: `122 passed`, zero reported warnings in the successful workspace-temp run.
- Frontend unit tests: `7 passed`.
- Fresh frontend build: success, 2,090 modules; largest chunk 423.70 kB (charts vendor), main entry 22.31 kB; no chunk-size warning.
- npm audit: frontend 0 vulnerabilities/244 dependencies; E2E 0 vulnerabilities/3 audited dependency entries.
- Playwright E2E: not run because the harness deletes and recreates existing `e2e/.tmp/etasp_e2e.db` and `outbox.jsonl`. No fresh route coverage, browser error count or screenshot total is claimed.
- The first pytest run was blocked for 9 fixtures by access to OS temp/cache paths; rerunning with a workspace-local temp root passed all 122 tests. The shared Python environment is known to have two unrelated pre-existing `pip check` conflicts; no pip check run is claimed.

Automated tests do not demonstrate live service integration. No live production deployment or managed service verification has occurred. Gmail password-change notification delivery has not been verified through live SMTP. Production tool integrations are simulated.

## Pre-deployment operator checklist

- [ ] Company owners and change window confirmed; Vercel frontend and Railway backend projects configured.
- [ ] Managed PostgreSQL backup/restore tested in a separate recovery environment; intended target database identity confirmed.
- [ ] Production secrets stored in hosting secret stores: strong shared `SECRET_KEY`, DB/Redis URLs, SMTP credentials. No secret values are written to docs.
- [ ] Set `APP_ENV=production`, `DEBUG=false`, `SEED_DEMO_USERS=false`, `EMAIL_BACKEND=smtp`, approved `ALLOWED_EMAIL_DOMAINS`, exact HTTPS `CORS_ORIGINS` and `FRONTEND_BASE_URL`, secure refresh cookies, Redis fail-closed settings, and trusted proxy values only after validation.
- [ ] Set Vercel `VITE_API_BASE_URL=https://<backend-host>/api/v1`; confirm SPA fallback/headers.
- [ ] With explicit target configuration and approval, run `alembic upgrade head` from `backend/` before application startup. Verify applied Alembic head. Do not rely on startup migrations or table creation.
- [ ] Provision reference configuration (`python seed.py`) only after verifying the production database and approved change window; it must not create user accounts.
- [ ] Bootstrap the initial Admin once using `python bootstrap_admin.py` under production + SMTP configuration. Deliver invitation by email; Admin chooses own password.
- [ ] Start backend. Verify `/health` reports healthy and Redis status `ok`; production `/docs`, `/redoc` and `/openapi.json` are unavailable.
- [ ] Verify real registration/verification/approval and invite flows, refresh rotation, CSRF/origin checks, sessions, password recovery, CORS, HTTPS, resource scopes, default deny, audit redaction, CSV injection handling and PDF export.
- [ ] Confirm rate-limit/revocation Redis outage behavior fails closed; run operational monitoring, backup and rollback checks.

## Protected-state verification for this documentation task

Documentation edits were limited to the six requested Markdown files. The fresh frontend build also generated/updated `frontend/dist` output. `.env`, databases (including existing E2E DB), schema, records, Docker volumes, users, roles, permissions and audit history were not intentionally modified. No migration, seed command, demo account creation, deployment, commit or push was performed. The generated frontend output is a build artifact; no data store was targeted.
