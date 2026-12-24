# Technical Report and Verification Record

Project 071 – Enterprise Tool Authorization Security Platform (ETASP)

## Summary

ETASP is an academic prototype with production-oriented authorization controls. A FastAPI service evaluates tool calls using server-side default-deny RBAC/PBAC and resource scopes, and exposes user governance, approval workflows, red-team evaluations, audit records and reporting. The React SPA provides administration and test workflows. Enterprise tool effects are simulated.

## Implemented controls

Authentication supports real-user registration, email verification, Admin approval, invitation acceptance, self-chosen passwords, password reset/change and session management. There are no demo logins or seeded demo accounts. `seed.py` provides reference configuration only (roles, permissions, policies, tools, threat cases and mitigations). Access tokens use PyJWT; refresh sessions rotate and support revocation/reuse detection. CSRF double-submit and production origin validation protect cookie-authenticated state changes.

Authorization uses centralized default-deny RBAC/PBAC, permissions, resource scope checks, strict role escalation defense, ticket and approval gates. Settings writes require Admin and `policies:manage`; governance guards protect essential Admin permissions. Approval is audited and execution is not automatic by default. Simulated execution is idempotent. Audit and prompt records apply secret redaction. Production CORS wraps middleware responses; Redis-dependent rate limiting and JTI revocation fail closed.

Production disables Swagger, ReDoc and OpenAPI. Production startup only reads schema metadata and the applied Alembic revision; it neither repairs nor creates tables. Alembic owns production migrations. Local non-production startup may use `Base.metadata.create_all`, and tests use isolated test databases. CSV export sanitizes untrusted text using `sanitize_csv_cell` to mitigate spreadsheet formula injection while preserving ordinary Unicode, dates and numeric types and leaving CSV quoting to the CSV writer. PDF export is unchanged.

## Fresh automated checks (14 December 2026)

| Check | Result |
|---|---|
| Backend pytest | `122 passed`, no reported warnings, in 169.46 seconds. The successful command used `-p no:cacheprovider` and a workspace-local temp root. |
| Frontend unit tests | `7 passed`, `0 failed`. |
| Frontend production build | Succeeded; Vite 6.4.6 transformed 2,090 modules. Largest JS chunk charts vendor 423.70 kB (114.30 kB gzip); React vendor 183.49 kB (60.41 kB gzip); main entry 22.31 kB (6.81 kB gzip). No chunk-size warning. |
| Frontend npm audit | `0` vulnerabilities (244 total dependency entries). |
| E2E npm audit | `0` vulnerabilities (3 audited dependency entries). |
| Playwright | Not run to protect existing E2E SQLite DB and outbox, which the harness deletes and recreates. |

The initial backend run collected 122 tests but reported 113 passed, 9 setup errors and 2 warnings because pytest could not access the default OS temp/cache directories. The isolated workspace-temp rerun completed all 122 successfully. The first build attempt was blocked by sandbox access; approved retry succeeded. The initial npm audit attempts could not reach the registry; approved requests succeeded with zero advisories.

Fresh route coverage, screenshot count, browser errors and E2E chunk observations were not collected. Historical numbers in older artifacts should not be treated as current verification.

## Evaluations and limitations

- No production deployment has been performed; this is not production certification.
- No live managed PostgreSQL, Redis, Vercel/Railway browser, or SMTP integration test was performed.
- Gmail password-change notification delivery has not been verified through live SMTP. The implementation attempts a best-effort notification and returns delivery status.
- Production enterprise tool integrations remain simulated.
- `Strict RBAC & Escalation Guard` mitigation #6 remains **Not Evaluated** in the real database. Do not infer evaluation from implementation or automated control tests.
- The shared Python environment has two known unrelated `pip check` conflicts. `pip check` was not run as part of this verification.
- Playwright was intentionally skipped because it deletes/recreates existing `e2e/.tmp/etasp_e2e.db` and outbox data; rerun only against a newly isolated path after the harness supports a non-destructive override.

## Handover

The company team owns Vercel frontend and Railway backend deployment. Before launch, configure production secrets outside the repository; provision managed PostgreSQL, Redis and SMTP; snapshot the database; run `alembic upgrade head` from `backend/`; provision reference configuration only after confirming target; bootstrap an Admin by invitation; then start the backend and deploy the Vercel build with `VITE_API_BASE_URL`. Verify health, Redis readiness, CORS, HTTPS cookies/CSRF, user onboarding, authorization scopes, audit redaction, CSV behavior and rollback readiness. See [SETUP_AND_DEPLOYMENT.md](SETUP_AND_DEPLOYMENT.md).
