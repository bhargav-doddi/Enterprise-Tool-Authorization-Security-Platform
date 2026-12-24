# Architecture and Security

ETASP is an academic security platform for evaluating and enforcing enterprise tool authorization. Its FastAPI backend is the policy enforcement point; the React SPA is a management and testing interface. PostgreSQL is the production database, Alembic owns its schema, Redis supports distributed rate limiting and JWT revocation, and the local development/test profile can use SQLite and in-memory services.

## Identity lifecycle

Authentication is real-user-only. `seed.py` provisions reference configuration (roles, permissions, tools, policies, threat models, attack cases and mitigations) with zero login accounts. Roles and permissions are policy configuration, not demo accounts. There is no demo login or seeded demo user.

Employees may register only with an allowed email domain, choose their password, verify email, then wait for Admin approval. Admins invite passwordless accounts; the recipient accepts a single-use invitation and chooses a password. Production Admin bootstrap is invitation-only using `backend/bootstrap_admin.py`. Password reset uses a single-use token. Authenticated password change verifies the current password, revokes sessions/tokens, and attempts a notification email; live SMTP delivery is unverified.

Access JWTs are short-lived and implemented with PyJWT. Refresh tokens are stored as server-side session records and sent only in an `HttpOnly` cookie. Rotation is atomic; replay revokes the token family. Logout, logout-all, password reset and password change revoke refresh sessions and/or JWT JTIs; `token_version` invalidates older access tokens. CSRF uses a double-submit cookie/header, and production validates HTTPS Origin/Referer. Session APIs expose only the current user’s session metadata and support individual revocation.

## Authorization and policy

- Centralized RBAC/PBAC is server-side and default-deny. A tool request checks identity, active tool, required permissions, role and resource scopes, request arguments/context, ticket requirements and approval rules.
- `Strict RBAC & Escalation Guard` blocks caller supplied role/identity escalation. Its control implementation exists, but the corresponding mitigation evaluation remains **Not Evaluated** in the real database; do not report an evaluated result.
- Resource scopes constrain accessible resources even when role and tool permissions otherwise match.
- `PUT /api/v1/settings/{key}` requires both Admin role and `policies:manage`. Governance logic protects essential Admin permissions and prevents changes that would lock out all Admin governance.
- Decision outcomes are `ALLOWED`, `DENIED`, `PENDING_APPROVAL`, and `POLICY_ERROR`. Approval review is audited. `execute_on_approve=false` is the safe default; execution is a sandbox simulation with idempotency protection, not a production tool integration.

## Audit and data protection

Authorization, approval, user lifecycle, policy and execution actions emit audit events. Prompt, arguments, identifiers, and tool responses pass redaction utilities before being stored where applicable; errors are redacted and do not expose stack traces or credentials. Reports include PDF and CSV. `sanitize_csv_cell` neutralizes formula-like untrusted text values in CSV exports while leaving booleans, integers, floats, `None`, dates, ordinary Unicode text and standards-compliant CSV quoting intact. PDF export is unchanged.

## Middleware and production controls

`backend/app/main.py` registers security/rate-limit middleware and wraps it with `CORSMiddleware`. This ordering allows CORS headers on early rate-limit and service-unavailable responses. Production requires configured origins, secure refresh cookies and valid secret configuration. Redis rate-limit and JWT revocation failures fail closed in production with `503`; health endpoints are available to orchestration.

Swagger `/docs`, ReDoc `/redoc`, and OpenAPI `/openapi.json` are disabled in production. Startup verifies the Alembic revision and required tables using read-only inspection. Production startup does not create tables. Alembic is authoritative for schema changes; local non-production startup may call `Base.metadata.create_all` for standalone development/testing. The seed script is reference-data provisioning, not account creation.

## Deployment topology and boundaries

The company team will deploy the frontend to Vercel and backend to Railway. The frontend calls the backend over HTTPS. PostgreSQL stores application records; Redis provides shared rate limits and token revocation. SMTP delivers verification, invitations and recovery messages. None of these cloud services have been deployed or validated in production. Enterprise tool integrations remain simulated.

## CSV injection control

`backend/app/reporting/report_generator.py:sanitize_csv_cell` prefixes an apostrophe when untrusted text starts with spreadsheet formula markers (`=`, `+`, `-`, `@`) or dangerous tab/carriage-return/control whitespace patterns. It is applied to report-provided labels, names, categories, tool/decision/status values, severity, evidence, mitigation labels and outcomes. Numeric metrics and execution booleans remain native values, so legitimate numeric data is preserved. CSV writer continues to handle quoting and UTF-8/Unicode; PDF generation does not use this sanitizer.

## Current evidence and limitations

Fresh checks on 14 December 2026: backend pytest `122 passed` with no reported warnings when run with a workspace-local pytest temp directory; frontend unit tests `7 passed`; production frontend build succeeded with 2,090 modules and no chunk-size warning (largest chunk 423.70 kB); npm audits reported zero vulnerabilities for frontend (244 dependencies) and E2E (3 audited dependency entries). Playwright was not run because its harness removes/recreates the existing `e2e/.tmp/etasp_e2e.db` and outbox, which are protected state. The unrelated shared Python environment has two pre-existing `pip check` conflicts; no `pip check` was run in this verification.

No live SMTP test has verified Gmail password-change notification delivery. No production deployment, managed PostgreSQL/Redis validation, live browser check, or production readiness certification has occurred. Production integrations for enterprise tools are simulated. Mitigation 6 (Strict RBAC & Escalation Guard) remains Not Evaluated in the real database. Automated tests do not constitute live integration tests.
