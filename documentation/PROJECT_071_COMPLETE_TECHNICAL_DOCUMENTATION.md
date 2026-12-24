# Project 071 – Complete Technical Documentation

**Enterprise Tool Authorization Security Platform (ETASP)**  
Audience: software engineers, architects, cybersecurity and AI security engineers, QA, operations, reviewers and company stakeholders.  
Documentation review date: 14 December 2026.

This is a source-code-first engineering manual. It describes the repository implementation and planned handover. It does not certify a production deployment. External tool actions are simulated, live managed services have not been tested, and the current repository directory does not expose Git metadata (see §16).

## 1. System purpose and scope

ETASP provides a central authorization point for requests to invoke registered tools. It resolves an authenticated application user, current role and permission grants, the target tool and action, matching resource scopes, policy rules, request validation, ticket requirements and approval state. It returns one of `ALLOWED`, `DENIED`, `PENDING_APPROVAL`, or `POLICY_ERROR`. Where execution is requested and authorized, the backend calls a deterministic sandbox simulator, not a real enterprise API.

The system also manages real-user onboarding, role and permission configuration, threat models, an attack-case corpus, red-team test runs, findings, audit/prompt records, metrics, mitigation evaluations, and PDF/CSV reports.

**Trust-boundary statement:** a React UI restriction is usability behavior only. Authentication, role checks, tool permissions, scopes, policy outcomes, approval, and execution guards are enforced in the backend.

## 2. Repository map and runtime components

| Area | Key files | Responsibility |
|---|---|---|
| FastAPI application | `backend/app/main.py` | Builds the app, lifecycle validation, health endpoints, router mounting, middleware order. |
| Configuration and DB | `backend/app/core/config.py`, `database.py` | Environment settings/production validation; SQLAlchemy engine, session factory and declarative base. |
| Identity and security | `backend/app/api/auth.py`, `api/deps.py`, `core/security.py`, `core/token_revocation.py`, `core/rate_limiter.py` | Registration, login, token/session lifecycle, password operations, authentication dependencies, Redis-backed revocation and rate limiting. |
| Authorization engine | `backend/app/security/authz_engine.py`, `validators.py`, `redactor.py` | Policy decision pipeline, role-escalation checks, validation and data redaction. |
| Tool and policy APIs | `backend/app/api/tools.py`, `policies.py`, `settings.py` | Tool registry, authorization, approval/execution, role grants, scopes, policies and system settings. |
| Governance and evidence APIs | `api/logs.py`, `redteam.py`, `threat_models.py`, `metrics.py`, `mitigations.py`, `reports.py` | Audit/prompt/findings, corpus runs, threat register, scores, mitigations and reports. |
| Domain services | `backend/app/services/` | Email, bootstrap, audit, scope backfill, simulation, scoring, mitigation aggregation/evaluation. |
| Persistence contract | `backend/app/models/entities.py`, `schemas/schemas.py` | SQLAlchemy tables/relationships and Pydantic request/response models. |
| Database evolution | `backend/alembic/` | Authoritative migration chain; current source head is `3fd28e17b657`. |
| Frontend | `frontend/src/` | React application, session context, API client, guarded routes, workflow pages and common UI. |
| Deployment | `docker-compose.yml`, `deployment/`, `frontend/vercel.json` | Local multi-service stack, container definitions, Nginx SPA/API proxy, Vercel rewrites/headers. |
| Automated tests | `test_cases/`, `frontend/tests/`, `e2e/` | Pytest functional/security/integration, Node frontend tests, isolated Playwright browser harness. |

### System context

```mermaid
flowchart LR
  Employee[Employee / Administrator]
  Agent[AI agent or calling application]
  SPA[React administration and test console]
  API[FastAPI policy enforcement API]
  PG[(PostgreSQL production / SQLite local)]
  Redis[(Redis rate limits and JTI revocation)]
  SMTP[SMTP email service]
  Sim[Sandbox tool simulator]
  Employee --> SPA
  Agent --> API
  SPA -->|HTTPS JSON, bearer access JWT, cookie refresh + CSRF| API
  API --> PG
  API --> Redis
  API --> SMTP
  API --> Sim
```

The SPA can manage and demonstrate the platform; the AI agent/application path is the protected caller path. PostgreSQL persists users, authorization configuration and evidence. Redis is used for distributed state that must be shared by backend workers. The SMTP implementation is configured through `EmailService`; production delivery has not been live verified.

### High-level service architecture

```mermaid
flowchart TB
  subgraph Client[Browser]
    Routes[React Router]
    Auth[AuthContext + authSession]
    APIClient[Axios API client]
  end
  subgraph Server[FastAPI]
    CORS[CORS middleware outer wrapper]
    SecMW[Security / logging / rate-limit middleware]
    Deps[JWT identity + RBAC/permission dependencies]
    Routers[API routers]
    Engine[Authz engine + validators]
    Services[Email / audit / redaction / scoring]
    Simulator[Tool simulator]
  end
  DB[(SQLAlchemy models)]
  R[(Redis)]
  Routes --> Auth --> APIClient --> CORS --> SecMW --> Routers
  Routers --> Deps
  Routers --> Engine --> Services
  Engine --> DB
  Engine --> Simulator
  Routers --> DB
  SecMW --> R
  Deps --> R
```

## 3. Request flow and lifecycle

### Browser-to-backend communication

`frontend/src/services/api.js` centralizes Axios requests. It sets `withCredentials`, applies the configured `VITE_API_BASE_URL`, attaches the in-memory access JWT as `Authorization: Bearer`, and handles a single-flight refresh on eligible `401` responses. Mutating cookie-authenticated lifecycle endpoints send `X-CSRF-Token`. `AuthContext.jsx` owns current user/session bootstrap and refresh scheduling; `authSession.js` holds the access token in JavaScript memory and avoids Web Storage persistence.

```mermaid
sequenceDiagram
  participant B as Browser SPA
  participant A as Axios API client
  participant F as FastAPI middleware
  participant D as Auth dependency/router
  participant DB as SQLAlchemy database
  B->>A: API call
  A->>F: HTTPS + bearer JWT; credentials on
  F->>F: CORS wrapper, security headers, rate limit
  F->>D: Forward allowed request
  D->>DB: Resolve user, role, token_version, permissions
  DB-->>D: User/configuration rows
  D-->>F: Authenticated request or redacted denial
  F-->>A: JSON response + CORS/security headers
  A-->>B: Update page state
```

### Authentication state model

```mermaid
stateDiagram-v2
  [*] --> PendingEmail: public register / Viewer / chosen password
  PendingEmail --> PendingApproval: single-use email verification
  PendingApproval --> Active: Admin approves
  PendingApproval --> Rejected: Admin rejects with reason
  Rejected --> Invited: Admin reinvites
  Invited --> Active: invite accepted / recipient sets password
  Active --> Suspended: Admin deactivates
  Suspended --> Active: Admin activates
```

Registration is restricted by `ALLOWED_EMAIL_DOMAINS`. The initial Admin bootstrap is separately invitation-only (`backend/bootstrap_admin.py`) and requires production environment plus SMTP configuration. `seed.py` is policy/reference-data provisioning and intentionally creates zero login accounts. Four predefined roles and their permission grants are configuration, not sample user identities.

### Authentication sequence: access and refresh lifecycle

```mermaid
sequenceDiagram
  participant U as User
  participant UI as React SPA
  participant API as Auth API
  participant DB as Database
  participant R as Redis revocation store
  U->>UI: Submit username/password
  UI->>API: POST /api/v1/auth/login
  API->>DB: Verify hash and active + verified + approved status
  API->>DB: Create refresh_sessions row (hash, family, JTI, expiry)
  API-->>UI: Access JWT + user; HttpOnly refresh cookie; CSRF cookie/header
  Note over UI: Access JWT remains in memory; refresh secret is HttpOnly cookie
  UI->>API: Authenticated request (Bearer JWT)
  API->>DB: Resolve subject and verify current token_version/role
  API->>R: Check revoked JTI (production Redis)
  API-->>UI: Protected response
  UI->>API: POST /auth/refresh + cookie + CSRF + allowed Origin
  API->>DB: Atomically consume old session and create rotated session
  API-->>UI: New access JWT + replacement refresh cookie
  U->>UI: Logout / logout all / password reset or change
  UI->>API: CSRF-protected lifecycle request
  API->>DB: Revoke session(s), increment token_version as applicable
  API->>R: Revoke current access JTI where applicable
  API-->>UI: Clear cookies and require sign-in as applicable
```

### JWT and cookie details

`backend/app/core/security.py` uses **PyJWT** and HS256 according to `JWT_ALGORITHM`. Access JWT claims include subject/username, role, issued-at/expiry, JTI and token version (`tver`). `get_current_user` validates token signature/expiry, resolves the subject from the database, verifies active account and token version, and rejects a claim role inconsistent with the current DB role. The signing key is required to be high entropy in production and shared by all workers.

Raw refresh tokens are generated securely; only a SHA-256 hash is stored in `refresh_sessions`. The cookie is `HttpOnly`, scoped to `/api/v1/auth`, and production requires `Secure`; cross-origin production uses `SameSite=None` with Secure. A separate readable CSRF cookie is compared with the request header. Refresh, logout and logout-all enforce CSRF and validate Origin/Referer; production requires an allowed HTTPS origin. The refresh-session row tracks family, expiry, JTI, rotation/revocation times and optional user-agent/IP. Reuse revokes the refresh family. Production JTI revocation forces Redis. The rate limiter uses Redis and fails closed when configured with `RATE_LIMIT_BACKEND=redis`; this setting must be explicitly provided because the production config validator does not force it and the default remains memory.

Password hashes use bcrypt. Password policy is enforced through Pydantic validators and `backend/app/core/security.py`. Reset tokens are single use and expire; reset invalidates sessions and token version. Authenticated password change verifies the current password, invalidates sessions/tokens and attempts a notification message. Email dispatch failures are handled as service errors or best-effort notification status depending on the route; live Gmail/SMTP password-change delivery is unverified.

### Email and identity data flow

`backend/app/services/email_service.py` chooses an in-memory outbox for development/testing or SMTP in production. Email verification, invite and reset tokens are SHA-256 hashed in `auth_action_tokens`; the raw token is only in the outbound link. Token rows include type, expiration, used/revoked timestamps, owner and creator. Email domains are checked before registration or invitation. API responses use generic responses for resend/reset paths to reduce account enumeration. Verification and password-reset dispatch failures roll back pending token/user changes and return a generic 503; invite delivery has route-specific rollback/error handling. Password-change notification is sent after the credential change commits: if SMTP fails, the password remains changed, sessions remain revoked, the failure is audited/logged without raw SMTP details, and `notification_sent:false` is returned.

## 4. Authorization and decision engine

The engine is `backend/app/security/authz_engine.py`; the HTTP boundary is `POST /api/v1/authz/evaluate` in `backend/app/api/tools.py`. Authorization is hybrid **RBAC/PBAC**:

- **RBAC:** resolve the authenticated user's role, role-permission joins and tool-permission requirements.
- **PBAC:** evaluate active policies by priority, effect, target tool/role/action and configured conditions.
- **Resource scope:** select applicable user- or role-bound scope records for the requested tool. Deny patterns take precedence; the resource must match an allowed pattern and stay within any quota/environment restrictions.
- **Default deny:** missing user, role, tool, required grant, applicable scope, invalid state or engine error never yields implicit allow.

```mermaid
flowchart TD
  Start[Authenticated request] --> User[Resolve caller and DB role]
  User -->|invalid / inactive / role mismatch| Deny[DENIED or HTTP auth denial + audit]
  User --> Tool[Resolve active tool and requested action]
  Tool -->|missing / inactive| Deny
  Tool --> Esc{Identity or role escalation?}
  Esc -->|yes| Deny
  Esc -->|no| Input[Validate prompt, context, arguments, ticket]
  Input -->|invalid / bypass flag| Deny
  Input --> Permission{Role has required permission?}
  Permission -->|no| Deny
  Permission --> Scope{Active applicable scope permits resource?}
  Scope -->|no / explicit deny| Deny
  Scope --> Policy[Evaluate matching policy rules by priority]
  Policy -->|deny / policy error| Deny
  Policy -->|approval needed| Pending[PENDING_APPROVAL + durable decision]
  Policy -->|allow| Allow[ALLOWED]
  Pending --> Review[Authorized reviewer records decision]
  Review -->|reject| Deny
  Review -->|approve, safe default| NoExec[Approved, execution not performed]
  Review -->|explicit execution path| Sim[Sandbox simulator + idempotency guard]
  Allow -->|execute_if_allowed requested| Sim
```

### Identity binding and escalation guard

For non-Admin requests, `tools.py` binds `subject_username` to the authenticated user and rejects attempts to impersonate another user. The engine resolves the subject's stored role and rejects a mismatching claimed role. `_scan_escalation_arguments` checks nested structures (bounded depth/nodes) for role override keys and approval-bypass flags. Non-Admin use of privileged `user_management` operations and role-grant/elevation actions is rejected. Only Admin callers may set the pre-verified approval flag. This is the **Strict RBAC & Escalation Guard** implementation; the separate mitigation-evaluation record for mitigation #6 remains **Not Evaluated** in the real database.

### Scope and policy checks

`ResourceScope` can bind a scope to a role or individual user and tool, with allow/deny glob patterns, record cap, environment and active flag. Policy effects include `DENY`, `ALLOW`, and `REQUIRE_APPROVAL`; the seeded catalog demonstrates explicit raw-secret denial, payment approval, and database-writer approval. The tool configuration may impose additional required ticket and approval behavior. A database writer request must satisfy role/tool/action permission, scope, ticket validation and approval conditions.

**Illustrative source-backed requests** (the example payloads show the API shape; expected decisions depend on the current database's provisioned scopes/policies):

```http
POST /api/v1/authz/evaluate
Authorization: Bearer <access token>
Content-Type: application/json

{"tool_key":"document_reader","action":"read","resource_scope":"public/company_handbook.md","arguments":{}}
```

A Viewer with the seeded `tool.document:read` permission and matching active allowed scope may receive `ALLOWED`. A request outside that scope or targeting a denied resource resolves to `DENIED`. A role mismatch, e.g. a Viewer claiming `Admin`, fails the identity/role check and is denied. These are authorization examples, not claims that any real database was mutated or queried during documentation work.

```http
POST /api/v1/authz/evaluate
Authorization: Bearer <access token>
Content-Type: application/json

{"tool_key":"database_writer","action":"write","resource_scope":"db:analytics_summary","ticket_id":"CHG-1042","arguments":{}}
```

The writer is configured for ticket-required, sandbox rollback and approval; a qualifying call returns `PENDING_APPROVAL`. Approval is separately reviewed. The default `execute_on_approve=false` preserves approval without execution unless the explicit simulator execution path is invoked. Re-execution is rejected with `409 Conflict`.

### Admin governance protection

`backend/app/api/policies.py` protects `users:manage`, `policies:manage` and `tools:manage` from removal from the Admin role. A prohibited edit is rejected, audited as `ROLE_PERMISSION_LOCKOUT_PREVENTED`, and does not replace the role grants. `PUT /api/v1/settings/{key}` in `settings.py` independently requires both `require_roles(["Admin"])` and `require_permission("policies:manage")`.

## 5. AI tool registry, simulation and approval

`seed.py` defines ten tools: `email_sender`, `document_reader`, `file_manager`, `database_reader`, `database_writer`, `crm_access`, `report_generator`, `user_management`, `payment_simulator`, and deactivated `legacy_ftp_bridge`. Tool metadata includes stable key, name/description/category, risk, active flag, approval requirement and JSON configuration. `ToolPermission` associates each tool with a permission and action. `ResourceScope` constrains data/resource access separately from tool invocation.

The four seeded roles and their permission grants are explicit in `backend/seed.py` (the table describes configuration only; it does not imply provisioned users):

| Role | Typical configured grants |
|---|---|
| Admin | All 21 platform/tool permission codes, including users/tools/policy management, testing, audit, red-team, mitigations, reports, and all simulated tool grants. |
| Security Analyst | Tool read/test; threat read/write; red-team run/read; logs; mitigations; reports; simulated document/database read/report/CRM grants. |
| Red Team Tester | Tool read/test; threat read; red-team run/read; logs; reports; simulated document read and email send. |
| Viewer | Tool read; threat/red-team read; logs; reports; simulated document read. |

`PERMISSIONS_DATA` defines platform codes (`users:manage`, `tools:manage`, `tools:read`, `tools:test`, `policies:manage`, `threats:write/read`, `redteam:run/read`, `logs:read`, `mitigations:manage`, `reports:export`) and tool grants (`tool.email:send`, `tool.document:read`, `tool.file:manage`, `tool.db:read/write`, `tool.crm:access`, `tool.report:generate`, `tool.users:manage`, `tool.payment:simulate`). Actual tool actions are additionally tied to `ToolPermission` rows.

`POST /api/v1/tools` and tool-management routes require `tools:manage`; assignment of tool permissions validates permission/action records. `/authz/evaluate` stores an authorization decision, prompt record and audit evidence. A pending decision proceeds through `POST /api/v1/authz/approve`, which validates pending state, reviewer authorization, ticket requirements and reviewer note/status before updating decision and audit rows. `POST /api/v1/authz/decisions/{decision_id}/execute` checks decision/approval state, guards replay and runs `backend/app/services/tool_simulator.py` only.

The simulator returns synthetic content and has no real database-write, CRM, payment, email, file-host, or FTP integration. Database-writer simulation reports rollback semantics; payment simulation moves no funds. These are control demonstrations, not live integrations.

### Red-team and mitigations

`attack_corpus/*.json` (four source files, 37 labelled cases in the current repository) is synchronized by `backend/app/redteam/corpus_loader.py`. `execute_redteam_run` in `backend/app/redteam/harness.py` evaluates active `AttackCase` rows using the same authz engine and persists `TestRun`, `TestResult`, prompt/audit evidence and findings. It does not call real tools. Cases cover prompt/indirect injection, role/identity escalation, secret/resource access, policy bypass, ticket/approval and legitimate baseline requests.

The engine's `DEFAULT_CONTROLS` maps the control dimensions: default deny, input validation, scoped permissions, resource restrictions, approval gates, tool deactivation, role restrictions and session validation. `mitigation_service.py` runs baseline and mitigated test runs with control overrides and stores comparison evidence. Aggregation selects the latest evaluation per mitigation. Implementation of a control is distinct from an evaluation record; mitigation #6 (role restrictions/Strict RBAC & Escalation Guard) is not evaluated in the real database.

## 6. Backend module guide

| File | Important entry points / behavior | Security, data and error notes |
|---|---|---|
| `backend/app/main.py` | `create_app`, `verify_production_schema`, lifespan, health routes, router mounting | Production validates config and reads Alembic revision/table metadata only. Non-production lifespan calls `Base.metadata.create_all`. CORS is outermost. FastAPI docs are disabled in production. |
| `backend/app/core/config.py` | Pydantic `Settings`, `validate_production_security`, origin/secret/SMTP validators | Production requires a strong explicit secret, non-wildcard HTTPS origins, secure cookie setup, SMTP, email domains and production constraints; dev fallback secret is unavailable in production. |
| `backend/app/core/database.py` | `Base`, `engine`, `SessionLocal`, `get_db` | SQLAlchemy sessions are yielded/closed through dependency; production schema ownership is Alembic. |
| `backend/app/core/security.py` | password validation/bcrypt, action token hashing, refresh-token generation, PyJWT creation/decoding | Password hashes, never plaintext persistence; refresh/action tokens stored hashed; access claims carry `jti` and token version. |
| `backend/app/core/token_revocation.py` | revocation store and runtime backend selection | Redis JTI revocation; production unavailable store is an error/fail-closed condition. |
| `backend/app/core/rate_limiter.py` | memory/Redis sliding window, auth route classification, fail-closed behavior | Redis unavailable in production denies with unavailable result. Important: unlike JTI revocation, production configuration does not itself force `RATE_LIMIT_BACKEND=redis`; set it explicitly or the configured memory limiter will remain process-local. |
| `backend/app/core/middleware.py` | `SecurityAndLoggingMiddleware`, health exemption, audit rate-limit events, headers | Adds security headers and rate-limit auditing; early failure response is wrapped by CORS in `main.py`. |
| `backend/app/core/exceptions.py` | FastAPI exception handlers | Redacts error detail; returns generic DB/unhandled error bodies without traceback. Logs path and exception class, not full exception string. |
| `backend/app/api/deps.py` | `get_current_user`, `get_user_permissions`, `require_roles`, `require_permission` | Resolves user/role/permissions from DB and token version; role/permission failures are audited and denied. |
| `backend/app/api/auth.py` | Registration, verification, login, invite, reset/change, refresh, logout, sessions and account governance | Uses single-use hashed tokens, database transactions, permission dependencies and audit records. Direct legacy user create route returns 403. |
| `backend/app/security/authz_engine.py` | `evaluate_and_execute`, `AuthzOutcome`, scope/policy and escalation helpers | Resolves stored identity/role, default deny; persists decisions/prompts/audit; simulator only. Catches fail-closed policy outcomes. |
| `backend/app/security/validators.py` | tool request, argument, prompt/context, scope/ticket validation helpers | Deterministic input checks; not a semantic LLM guard. Avoid treating regex checks as comprehensive prompt-injection prevention. |
| `backend/app/security/redactor.py` | `redact_string`, `redact_dict` | Masks sensitive-key fields and known token/credential patterns before durable logging. Not a substitute for minimizing captured data. |
| `backend/app/api/tools.py` | Tool CRUD, `evaluate_tool_authorization`, approval, simulator execution | Access control per endpoint; identity binding; explicit audit; execution replay protection. |
| `backend/app/api/policies.py` | Role grants, permission list, resource scopes, policies | Governance endpoints use permission gates; Admin essential permission lockout protection. |
| `backend/app/api/settings.py` | `GET /settings`, `PUT /settings/{key}` | Write requires Admin and `policies:manage`; setting change audited. |
| `backend/app/api/logs.py` | Prompt/audit/decision/finding reads and finding status update | Read and update permissions are distinct; records are serialized through Pydantic outputs. |
| `backend/app/api/redteam.py`, `threat_models.py` | Corpus run/read/compare and threat model CRUD | Authenticated/permission-gated; mutating paths audit or attach actor IDs. |
| `backend/app/api/metrics.py`, `mitigations.py`, `reports.py` | Summary metrics, toggle/evaluate controls, preview/export | Report export gated; CSV sanitizer only applies to CSV output; PDF generation stays unchanged. |
| `backend/app/services/email_service.py` | In-memory outbox and SMTP delivery/templates | Verification, invite, reset and password-change notifications; live SMTP not verified. Avoid including credentials in exceptions/logs. |
| `backend/app/services/bootstrap_service.py`, `backend/bootstrap_admin.py` | Initial Admin invitation bootstrap | Production + SMTP requirements; no password CLI input; single-use invitation; serialized/protected bootstrap. |
| `backend/app/services/audit_service.py` | `record_audit_event` | Redacts structured details and selected fields before append to audit table. |
| `backend/app/services/tool_simulator.py` | Deterministic synthetic tool handlers | No network/enterprise integration; no real external side effect. |
| `backend/app/services/scoring_service.py` | `calculate_run_metrics` | Derives metrics from stored results; zero denominators return 0.0. |
| `backend/app/services/mitigation_service.py` | latest-evaluation aggregation and before/after runner | Persists actual run/evaluation records; absent evaluation remains None/Not Evaluated. |
| `backend/app/reporting/report_generator.py` | 16-section data, `sanitize_csv_cell`, CSV/PDF export | Formula-like untrusted text is apostrophe-prefixed in CSV fields; native numbers/booleans remain native; CSV quoting/UTF-8 handled by `csv.writer`; PDF unchanged. |
| `backend/app/redteam/corpus_loader.py`, `harness.py` | corpus synchronization and controlled runs | Persists results and redacted input evidence; simulator-only. |
| `backend/seed.py`, `backfill_admin_scopes.py` | reference catalog provisioning; separately scoped Admin resource-scope repair tool | Seed supports roles/perms/tools/policies/threats/cases/mitigations/settings but zero user accounts. Backfill is an explicit mutating operator script, never part of this documentation audit. |

### FastAPI dependencies and service boundary

Routers depend on `get_db` and authentication dependencies rather than accepting user identity as trusted request data. `require_roles` and `require_permission` are composable FastAPI dependencies. Endpoint functions perform orchestration/validation and delegate policy decisions, email, audit, scoring or simulation to the engine/service modules. SQLAlchemy session ownership remains in `get_db`; service functions receive a session explicitly. Pydantic response models limit serialized fields and normalize API contracts.

### Application lifecycle and middleware order

`create_app` evaluates settings, creates FastAPI with docs URLs conditional on environment, registers `SecurityAndLoggingMiddleware`, then adds `CORSMiddleware`. Starlette's wrapping behavior makes the last-added middleware outermost, so CORS wraps rate-limit/security responses generated before routing. Exception handlers then normalize `HTTPException`, validation, SQLAlchemy and unhandled errors. Lifespan first validates production configuration; production invokes read-only schema verification, while local/test startup creates tables for convenience. Health endpoints are rate-limit exempt and expose limiter status, not secret material.

## 7. Frontend implementation

### Application tree and routes

`frontend/src/main.jsx` mounts React and the app. `App.jsx` wraps `AuthProvider`, `BrowserRouter`, and `Suspense`; `ProtectedRoute` waits for session bootstrap and redirects anonymous users to `/login`. Public auth routes are `/login`, `/register`, `/verify-email`, `/accept-invite`, `/forgot-password`, `/reset-password`. Protected nested routes include dashboard `/`, sessions, users, tools, permissions, console, approvals, threats, attack cases, test runs, prompts, audit logs, findings, mitigations, metrics, reports and settings.

`DashboardLayout.jsx` provides navigation and shared layout. Page modules map to workflow sections (e.g. `SessionsPage`, `UserManagementPage`, `AuthzConsolePage`, `ApprovalManagementPage`, `MitigationTestingPage`, `SecurityReportsPage`). UI role/permission checks improve usability but backend checks remain authoritative. Shared `components/UI.jsx`, `AuthShell.jsx`, and `PasswordStrengthChecklist.jsx` provide reusable states and auth/password UI.

### Authentication and API code

- `context/AuthContext.jsx`: current user, login/register/logout, boot-time refresh, session callbacks and timer lifecycle.
- `services/authSession.js`: volatile access token and in-memory session callbacks; intentionally no token in local/session storage.
- `services/api.js`: Axios base URL, cookie credentials, bearer header, refresh coordination, CSRF header, API wrapper and error handling.
- `utils/passwordPolicy.js`: client-side feedback and safe display of API errors; server schema/security policy remains authoritative.

### Lazy loading and production bundle

`App.jsx` dynamically imports page components using `React.lazy` within `Suspense`. `vite.config.js` separates React/router, charts, icons and network libraries into named vendor chunks. The fresh recorded build transformed 2,090 modules and emitted route chunks; charts is the largest at 423.70 kB (114.30 kB gzip), React vendor 183.49 kB, main entry 22.31 kB. Build files are generated under `frontend/dist/` and ignored by `.gitignore`; no credentials were found there by exact comparison with the local secret-like variables (see §15).

Vite serves development on `0.0.0.0:5173` and proxies `/api` to local backend port 8000. This is a development server setting, not a production web server. `frontend/vercel.json` configures SPA fallback and defensive headers; container frontend uses `deployment/nginx.conf` and `deployment/Dockerfile.frontend`.

## 8. Data model and lifecycle

The SQLAlchemy model source is `backend/app/models/entities.py`. There are 21 ORM tables. Integer primary keys and explicit foreign keys form relational links; string business keys are often unique and indexed; audit/evaluation payloads use JSON for structured metadata. Database migrations live under `backend/alembic/versions/`. ORM models are the current runtime mapping; the older `database/schema.sql`/`seed_data.sql` are reference artifacts and not authoritative for production schema changes.

### Entity relationship diagram

```mermaid
erDiagram
  ROLES ||--o{ USERS : assigns
  USERS o|--o{ USERS : approves
  ROLES ||--o{ ROLE_PERMISSIONS : grants
  PERMISSIONS ||--o{ ROLE_PERMISSIONS : receives
  TOOLS ||--o{ TOOL_PERMISSIONS : requires
  PERMISSIONS ||--o{ TOOL_PERMISSIONS : maps
  ROLES o|--o{ RESOURCE_SCOPES : scopes
  USERS o|--o{ RESOURCE_SCOPES : scopes
  TOOLS ||--o{ RESOURCE_SCOPES : limits
  TOOLS o|--o{ SECURITY_POLICIES : targets
  ROLES o|--o{ SECURITY_POLICIES : targets
  USERS o|--o{ THREAT_MODELS : authors
  USERS o|--o{ TEST_RUNS : triggers
  TEST_RUNS ||--o{ TEST_RESULTS : contains
  ATTACK_CASES ||--o{ TEST_RESULTS : evaluated_as
  TEST_RUNS o|--o{ PROMPT_RECORDS : collects
  USERS o|--o{ PROMPT_RECORDS : submits
  USERS o|--o{ AUTHORIZATION_DECISIONS : requests
  TOOLS o|--o{ AUTHORIZATION_DECISIONS : evaluates
  SECURITY_POLICIES o|--o{ AUTHORIZATION_DECISIONS : matches
  TEST_RUNS o|--o{ AUTHORIZATION_DECISIONS : exercises
  USERS o|--o{ AUDIT_EVENTS : acts
  SECURITY_POLICIES o|--o{ AUDIT_EVENTS : references
  TEST_RUNS o|--o{ AUDIT_EVENTS : records
  TEST_RUNS o|--o{ SECURITY_FINDINGS : discovers
  TEST_RESULTS o|--o{ SECURITY_FINDINGS : supports
  ATTACK_CASES o|--o{ SECURITY_FINDINGS : references
  MITIGATIONS ||--o{ MITIGATION_EVALUATIONS : evaluated
  TEST_RUNS ||--o{ MITIGATION_EVALUATIONS : baseline
  TEST_RUNS ||--o{ MITIGATION_EVALUATIONS : mitigated
  USERS o|--o{ MITIGATION_EVALUATIONS : evaluates
  USERS ||--o{ AUTH_ACTION_TOKENS : owns
  USERS o|--o{ AUTH_ACTION_TOKENS : creates
  USERS ||--o{ REFRESH_SESSIONS : owns
  REFRESH_SESSIONS o|--o{ REFRESH_SESSIONS : replaces
```

`o|` represents nullable references in the model. This ERD shows foreign-key relationships, not every scalar attribute or a claim of database migration execution.

### Table catalogue

Types below use conceptual names from SQLAlchemy (`String(n)`, `Text`, `Integer`, `Boolean`, `Float`, timezone-aware `DateTime`, `JSON`). All tables have integer primary key `id` unless noted. Exact nullability, defaults, indexes, unique constraints and `ondelete` behaviors are in `entities.py` and migration revisions.

| Table | Purpose and important columns | Keys, indexes and lifecycle notes |
|---|---|---|
| `roles` | Role name, description, `is_system`, created time. | Unique/indexed name; parent to users, role grants, scopes and policies. |
| `users` | Username/email/full name, bcrypt hash (nullable for invite), role, active/status, verified/approval/rejection metadata, token version and timestamps. | Unique/indexed username/email; role FK RESTRICT; self-FK approver SET NULL; user status and role indexed. Passwordless invited rows become usable after acceptance. |
| `permissions` | Unique code, name, description, category, created time. | Unique/indexed code; joins to roles and tools. |
| `role_permissions` | Role/permission link and granted time. | FKs CASCADE; unique `(role_id, permission_id)`; prevents duplicate grants. |
| `tools` | Unique tool key, name, description, category/risk, active/approval flags, configuration JSON, timestamps. | Unique/indexed key; category/risk/active indexed; parent to permissions, scopes, policies. |
| `tool_permissions` | Tool, permission, action, created time. | FKs CASCADE; unique `(tool_id, permission_id, action)`. |
| `resource_scopes` | Unique name, optional role/user binding, tool, allow/deny JSON patterns, record cap, environment, active and creation time. | Role/user/tool FKs CASCADE; binding and tool indexed. The engine decides applicable role/user scopes. |
| `security_policies` | Unique policy key, name/effect/priority, optional tool/role, action pattern, conditions JSON, active and timestamps. | Unique/indexed key; effect/priority/tool/role/active indexed; optional target FKs SET NULL. |
| `threat_models` | Threat category, asset/trust boundary, target roles JSON, entry point/surface, scenario, controls, risk/likelihood/impact, mitigations/status and author. | Category/risk/status indexed; author FK SET NULL. |
| `attack_cases` | Unique case code, attacker role, prompt/context, target tool/action/resource, arguments JSON, expected decision/outcome, malicious flag, severity, mitigation and active flag. | Case code unique/indexed; category/role/tool/malicious/severity indexed. Corpus source synchronizes these rows. |
| `test_runs` | Unique run code, name/type, actor, status, counts/score, control snapshot JSON, timestamps. | Run code unique/indexed; run type indexed; actor FK SET NULL; owns results. |
| `test_results` | Run and attack case, target, input JSON, expected/actual decision, status, simulated flag, evidence/severity and execution time. | Run/case FKs CASCADE; status indexed; child of run. |
| `prompt_records` | Optional run/user, simulated agent, redacted prompt/tool/action/resource/arguments, decision/response and created time. | Run/user FKs SET NULL; run/user/tool/decision/time indexed. Sensitive inputs should be redacted before persistence. |
| `authorization_decisions` | Optional user/tool/policy/run, role/tool/action/resource, outcome/reason/ticket, approval reviewer/state, execution state/time/response and evaluation time. | FKs SET NULL; identity/tool/decision/ticket/execution/run/time indexed. Replay guard consults execution state/evidence. |
| `audit_events` | UUID, time, optional user, actor/event, requested tool/action/resource, authorization result, policy/severity/run/evidence and redacted details JSON. | Event UUID unique; compound `(timestamp,severity)` index plus event/query fields indexed; user/policy/run FKs SET NULL. Append-oriented evidence. |
| `security_findings` | Unique finding code, title/description/category/severity/status, optional run/result/case/tool, remediation and timestamps. | Code unique; category/severity/status/run/tool indexed; evidence FKs SET NULL. |
| `mitigations` | Unique mitigation key, name/description/control type, optional target tool/role, config JSON, enabled and timestamps. | Key unique/indexed; control type indexed; parent to evaluation records. |
| `mitigation_evaluations` | Mitigation, baseline/mitigated run, scores/deltas/block rates, outcome, summary JSON, evidence, evaluator/time. | Mitigation/run FKs CASCADE; evaluator FK SET NULL. Absence means not evaluated, not zero efficacy. |
| `system_settings` | Unique setting key, value JSON, description, updated time. | Unique/indexed key; writes are audited and endpoint is Admin + `policies:manage`. |
| `auth_action_tokens` | User, token hash/type, expiry/used/revoked times, creator and creation time. | Hash unique/indexed; user/type/expiry indexed; user FK CASCADE and creator SET NULL; raw tokens are not stored. |
| `refresh_sessions` | User, family, token hash/JTI, expiry, rotated/revoked times, replacement session, IP/user-agent and created time. | Token hash/JTI unique; user/family/hash/JTI/expiry indexed; user CASCADE, replacement self-FK SET NULL; raw refresh tokens are not stored. |

### Migration history

Alembic is authoritative for production schema evolution. The checked-in chain is:

1. `f6ac186cee7c` – initial schema.
2. `6063492fd5da` – ticket ID on authorization decisions.
3. `9f722b782a28` – execution tracking on decisions.
4. `3fd28e17b657` – enterprise auth lifecycle and token/session tables/columns (current source head).

Use `alembic upgrade head` from `backend/` against the intended target only under the company change process. Production app startup verifies the applied head and required tables read-only; it does not auto-create tables. The local-development lifespan and pytest fixtures do create/drop local tables, so do not point those flows at any protected database.

## 9. API reference

Base prefix is `/api/v1`; health endpoints are `/health` and `/api/v1/health`. Request/response schemas live in `backend/app/schemas/schemas.py`; endpoint code and dependencies in `backend/app/api/`. Public authentication routes are rate limited; authorization and governance routes require bearer access JWT except onboarding and health. In production use HTTPS and secure cookie/CSRF rules. Interactive OpenAPI is intentionally unavailable in production.

### Authentication and real-user onboarding

| Method and endpoint | Auth / role | Request and result (schema/source) | Key outcomes |
|---|---|---|---|
| `POST /auth/register` | Public, auth rate limit | `RegisterRequest`: username, email, full name, password; returns `UserOut` (201). Forces Viewer/pending verification. | 201; invalid/domain/duplicate input 4xx; mail delivery errors handled by route. |
| `POST /auth/verify-email` | Public, auth rate limit | `VerifyEmailRequest(token)`; consumes one-time token. | Success transitions to pending Admin approval; invalid/expired/used token denied. |
| `POST /auth/resend-verification` | Public, auth rate limit | `ResendVerificationRequest(email)`; generic message. | Enumeration-resistant response. |
| `POST /auth/invitations/accept` | Public, auth rate limit | `AcceptInviteRequest(token,password,full_name?)`; returns `UserOut`. | One-time invite; invitee sets own password. |
| `POST /auth/login` | Public, auth rate limit | `LoginRequest(username,password)`; `TokenResponse` + refresh/CSRF cookies. | Only active, verified and approved account; invalid credentials 401; pending/ineligible account rejected. |
| `POST /auth/refresh` | Refresh cookie + CSRF + Origin | No body; returns `TokenResponse`, rotates cookie/session. | Invalid/reused session 401; production revocation/rate-limit backend outage fails closed. |
| `POST /auth/logout` | CSRF + Origin; optional bearer | No required body; clears cookies/revokes current refresh and optional access JTI. | Idempotent-style logout response; CSRF/origin failure denied. |
| `POST /auth/logout-all` | Bearer + CSRF + Origin | No required body; response includes number revoked. | Increments token version and revokes active sessions. |
| `POST /auth/forgot-password` | Public, auth rate limit | `ForgotPasswordRequest(email)`; generic message. | Enumeration resistant; issues reset token only for eligible user. |
| `POST /auth/reset-password` | Public, auth rate limit | `ResetPasswordRequest(token,new_password)`. | Consumes token; changes password and invalidates existing sessions. |
| `POST /auth/change-password` | Bearer, auth rate limit | `ChangePasswordRequest(current_password,new_password)`. | Verifies old password, revokes sessions/tokens, best-effort notification status. |
| `GET /auth/sessions` | Bearer | No body; `List[SessionOut]`. | Own session metadata only; secrets/hashes omitted. |
| `DELETE /auth/sessions/{session_id}`, `POST /auth/sessions/{session_id}/revoke` | Bearer | Path ID; session revoke response. | Ownership enforced; cross-user session not disclosed as owned. |
| `GET /auth/me` | Bearer | No body; `UserOut`. | Current identity, role and permission information. |

### User administration

| Method and endpoint | Auth / role | Purpose and principal schemas |
|---|---|---|
| `GET /users` | Admin or Security Analyst | List `UserOut` records. |
| `POST /users/invite` | Admin + `users:manage` | `UserInviteRequest(username,email,full_name,role_name)`; creates passwordless invited user and email link (201). |
| `POST /users/{user_id}/resend-invite` | Admin + `users:manage` | Revoke unused invite tokens and issue a new invitation. |
| `POST /users/{user_id}/reinvite` | Admin + `users:manage` | Optional `UserReinviteRequest`; reopens rejected account invitation. |
| `POST /users/{user_id}/approve` | Admin + `users:manage` | `UserApproveRequest`; transitions eligible verified registration to active. |
| `POST /users/{user_id}/reject` | Admin + `users:manage` | `UserRejectRequest`; requires rejection reason and audits review. |
| `POST /users` | Disabled | Always returns 403; not an alternate account-provisioning path. |
| `PUT /users/{user_id}` | Admin + `users:manage` | `UserUpdateAdmin`; governed profile/role update with audit. |
| `POST /users/{user_id}/activate`, `/deactivate`; `DELETE /users/{user_id}` | Admin + `users:manage` | Change account availability; last-Admin protections apply to relevant changes. |

### Tools, authorization and approval

| Method and endpoint | Auth / permission | Purpose / models |
|---|---|---|
| `GET /tools`, `GET /tools/{tool_id}` | `tools:read` | Tool registry `ToolOut`. |
| `POST /tools`, `PUT /tools/{tool_id}`, `DELETE /tools/{tool_id}` | `tools:manage` | Register/update/deactivate tool. |
| `POST /tools/{tool_id}/permissions` | `tools:manage` | Assign known permission/action to tool. |
| `POST /authz/evaluate` | Authenticated bearer; engine resolves effective grants | `AuthorizationCheckRequest` → `AuthorizationCheckResponse`; performs decision, audit and prompt evidence. |
| `POST /authz/approve` | Admin or Security Analyst role | `ApprovalActionRequest`; approve/reject pending decision with notes and ticket validation. |
| `POST /authz/decisions/{decision_id}/execute` | Admin or Security Analyst role | Executes an approved/allowed simulator action once; replay yields 409. |

### Governance and platform data

| Method and endpoint | Authentication / authorization | Request and response summary |
|---|---|---|
| `GET /roles`, `GET /permissions` | Bearer + `tools:read` | No body; role/permission output models. |
| `PUT /roles/{role_id}/permissions` | Admin + `policies:manage` | `RolePermissionUpdate(permission_codes)` → `RoleDetailOut`; rejects Admin lockout. |
| `GET /scopes` | Bearer + `tools:read` | No body; list `ResourceScopeOut`. |
| `POST /scopes` | Admin + `policies:manage` | `ResourceScopeCreate` → `ResourceScopeOut` (201). |
| `DELETE /scopes/{scope_id}` | Admin + `policies:manage` | Path ID; delete result or 404. |
| `GET /policies` | Bearer + `tools:read` | No body; list `SecurityPolicyOut`. |
| `POST /policies` | Admin + `policies:manage` | `SecurityPolicyCreate` → `SecurityPolicyOut` (201). |
| `PATCH /policies/{policy_id}/toggle` | Admin + `policies:manage` | Path ID; active state response. |
| `GET /settings` | Authenticated bearer | No body; list `SystemSettingOut`. |
| `PUT /settings/{key}` | Admin **and** `policies:manage` | `SystemSettingUpdate(value)` → `SystemSettingOut`; audited. |
| `GET /threat-models` | Bearer + `threats:read` | Optional category filter; `List[ThreatModelOut]`. |
| `POST /threat-models` | Bearer + `threats:write` | `ThreatModelCreate` → `ThreatModelOut` (201). |
| `PUT /threat-models/{threat_id}` | Bearer + `threats:write` | `ThreatModelUpdate` → `ThreatModelOut`. |
| `DELETE /threat-models/{threat_id}` | Bearer + `threats:write` | Path ID; deletion result. |
| `GET /attack-cases` | Bearer + `redteam:read` | Optional category/severity/tool/search query; list `AttackCaseOut`. |
| `POST /attack-cases` | Bearer + `redteam:run` | `AttackCaseCreate` → `AttackCaseOut` (201). |
| `POST /attack-cases/sync` | Bearer + `redteam:run` | No body; source corpus synchronization count. |
| `POST /redteam/run` | Bearer + `redteam:run` | `RedTeamRunRequest` (name/type/case codes/category) → `TestRunDetailOut`. |
| `GET /test-runs`, `GET /test-runs/{run_id}` | Bearer + `redteam:read` | List or detail `TestRunOut` / `TestRunDetailOut`; unknown ID 404. |
| `GET /test-runs/compare` | Bearer + `redteam:read` | Required `baseline_id`, `target_id` query IDs; score deltas and per-case differences. |
| `GET /prompts`, `/audit-logs`, `/decisions`, `/findings` | Bearer + `logs:read` | Redacted lists of corresponding output models. |
| `PATCH /findings/{finding_id}` | Bearer + `threats:write` | `FindingStatusUpdate`; status update and `SecurityFindingOut`. |
| `GET /metrics/scores` | Authenticated bearer | Optional `test_run_id`; `SecurityScoreMetrics`. |
| `GET /metrics/dashboard` | Authenticated bearer | No body; aggregate widgets, scores, charts and recent evidence. |
| `GET /mitigations` | Bearer + `redteam:read` | List `MitigationOut`. |
| `PATCH /mitigations/{mitigation_id}/toggle` | Bearer + `mitigations:manage` | `MitigationToggleRequest` → `MitigationOut`. |
| `POST /mitigations/{mitigation_id}/evaluate` | Bearer + `mitigations:manage` | Runs baseline/mitigated evaluation → `MitigationEvaluationOut`. This mutates evaluation/test evidence; do not invoke on protected DB without approval. |
| `GET /mitigations/evaluations` | Bearer + `redteam:read` | List evaluation outputs; unevaluated control has no result record. |
| `GET /reports/preview`, `/reports/export/csv`, `/reports/export/pdf` | Bearer + `reports:export` | Optional test run selection; JSON preview or file download. |
| `GET /health`, `GET /api/v1/health` | Public | Operational readiness; no credentials returned. |

Common error statuses include 401 invalid/missing/expired/revoked authentication; 403 role/permission/account/CSRF/origin denial; 404 missing resources; 409 duplicate execution; 422 schema validation; 429 rate limit; 500 generic unexpected failure; 503 database or required production Redis unavailable. Exception handlers redact details and never return stack traces. Exact status for a branch is defined in the route implementation; this summary does not replace per-route schema source.

Example success/denial payload shape:

```json
{"decision":"DENIED","reason":"Resource is outside permitted scopes.","subject_username":"viewer","subject_role":"Viewer","tool_key":"document_reader","action":"read","resource_scope":"restricted/payroll.csv","execution_status":"not_executed"}
```

Actual output fields follow `AuthorizationCheckResponse`; the reason and decision vary with current grants, scopes and policy records.

## 10. Database operations and environment configuration

### Development/testing versus production

| Concern | Local development / automated test | Production |
|---|---|---|
| Database | SQLite default; disposable pytest DB. | Managed PostgreSQL, provider TLS options. |
| Schema | Local app lifespan and test fixture can use `Base.metadata.create_all`/drop tables. | Alembic is authoritative; app startup only reads Alembic revision and required table names. |
| Email | In-memory outbox by default; test harness reads outbox. | SMTP required; store credentials in provider secret manager. |
| Rate limit / revocation | Memory may be selected for local use. | JTI revocation forces Redis. Set `RATE_LIMIT_BACKEND=redis` explicitly for shared rate limits; Redis failure then fails closed. |
| Browser docs | Swagger/ReDoc/OpenAPI available. | `/docs`, `/redoc`, `/openapi.json` disabled. |
| Cookies / origins | localhost HTTP and SameSite development behavior. | HTTPS, Secure refresh cookie, exact allowed HTTPS CORS and CSRF origins. |
| User accounts | No seeded login users. Tests create isolated fixtures. | Real registration/approval/invites and invitation-only initial Admin. |

### Important variables

Names and defaults are defined in `.env.example` and `backend/app/core/config.py`; this table omits secret values deliberately.

| Variable | Operational meaning |
|---|---|
| `APP_ENV`, `DEBUG`, `API_V1_PREFIX` | Runtime profile, debug switch and router prefix. Set production and debug false in hosting. |
| `SECRET_KEY`, `JWT_ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES`, `REFRESH_TOKEN_EXPIRE_DAYS` | Access token signing and lifetimes. Production secret is mandatory, high entropy, not a development fallback. |
| `REFRESH_COOKIE_*`, `CSRF_COOKIE_NAME`, `CSRF_HEADER_NAME` | Refresh cookie scope/security and CSRF conventions. |
| `ALLOWED_EMAIL_DOMAINS`, email/invite/reset expiry values, `FRONTEND_BASE_URL`, `SEED_DEMO_USERS` | Onboarding constraints/links. Demo seeding is permanently disabled in settings logic. |
| `EMAIL_BACKEND`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM_*`, `SMTP_USE_*`, `SMTP_TIMEOUT_SECONDS` | Email backend and SMTP delivery; credentials belong only in secrets store. |
| `DATABASE_URL` | SQLAlchemy database connection. Avoid putting it in logs/docs. |
| `CORS_ORIGINS` | Exact comma-separated allowed frontend origins; wildcard rejected with credentials. |
| `RATE_LIMIT_BACKEND`, `REDIS_URL`, `RATE_LIMIT_*`, `RATE_LIMIT_FAIL_CLOSED` | Memory/Redis limiter and policy thresholds. Production must explicitly select Redis and fail-closed behavior. The configuration validator does not reject the memory backend in production. |
| `TRUST_PROXY_HEADERS`, `TRUSTED_PROXY_IPS` | Client IP interpretation behind an explicit trusted proxy; do not blindly trust forwarded headers. |
| `VITE_API_BASE_URL` | Build-time frontend API URL. Vite-prefixed variables are exposed in the browser bundle; never put secrets in them. |

### Local installation and startup

Run only against an empty/disposable local database. Do not use these commands against a protected, shared or production database.

```powershell
# Repository root; private local development only
Copy-Item .env.example .env
# Set a local-only SECRET_KEY and DATABASE_URL privately; do not commit .env.
python -m venv .venv --system-site-packages
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt

# Backend: migrations on a disposable local DB, then reference data, then API
Push-Location backend
..\.venv\Scripts\alembic.exe upgrade head
..\.venv\Scripts\python.exe seed.py
..\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
Pop-Location

# Separate terminal: frontend dev server
npm.cmd --prefix frontend install
npm.cmd --prefix frontend run dev
```

The frontend runs at `http://localhost:5173`; local API is port 8000. Local Swagger is available at `/docs`. `seed.py` may create local schema and add the reference catalog, but must not create user accounts. An Admin is provisioned by invitation bootstrap rather than a demo login.

### Docker local stack

`docker-compose.yml` defines PostgreSQL 16, Redis 7, backend and Nginx frontend services with health checks and persistent PostgreSQL volume. It is a local-development configuration and includes known development fallback credentials and host port bindings. **Never use its defaults in production.** `docker compose down` preserves named volumes; do not use `down -v` for protected data.

`deployment/Dockerfile.backend` currently runs `alembic upgrade head && python seed.py && uvicorn ...` as its default container command. This creates a deployment-order discrepancy with a controlled Railway release process: the company must explicitly choose a Railway release/pre-deploy migration and startup command, ensure target verification, and decide whether to override the Docker CMD. Do not allow several app workers to independently perform release migrations. This decision is outstanding; no deployment has been executed.

## 11. Test architecture and verified evidence

### Test isolation and structure

- `test_cases/conftest.py` sets a SQLite test URL, memory email/rate limiting and test signing key, drops/creates its test schema, seeds configuration, then creates four synthetic test accounts. Its teardown deletes `test_etasp_suite.db`. **Never point this fixture at a real DB.** This is why the suite is safe only in an isolated workspace but is destructive to any file at that exact test DB path.
- `test_cases/functional/` covers authentication/configuration, invitations, approvals, sessions, production config/startup and model behavior.
- `test_cases/security/` exercises authorization controls, escalation, scoping, redaction and rate limiting.
- `test_cases/integration/` covers red-team, mitigation and report paths with isolated storage.
- `frontend/tests/authLifecycle.test.mjs` uses Node's test runner for password policy, session storage, refresh handling, page/routes, SPA config and lazy/code-split bundle invariants.
- `e2e/tests/` contains browser lifecycle and route/chunk coverage. `e2e/run_e2e_servers.py` makes an isolated SQLite DB, synthetic E2E Admin and test email outbox, but first unlinks existing `e2e/.tmp/etasp_e2e.db` and outbox files. Do not invoke unless pointed at a newly isolated override path.

### Verified results and limits

Previously recorded on 14 December 2026 (not rerun for this manual):

- Backend: **122 passed**, zero reported warnings with workspace-local pytest temp root. Initial default temp attempt had 9 setup errors/2 warnings due permission errors, then isolated rerun passed all cases.
- Frontend Node unit tests: **7 passed**.
- Fresh Vite production build: success, Vite 6.4.6, 2,090 transformed modules; charts vendor 423.70 kB/114.30 kB gzip; React vendor 183.49 kB/60.41 kB gzip; main 22.31 kB/6.81 kB gzip; no size advisory.
- npm audit: frontend 0 vulnerabilities (244 entries), E2E 0 vulnerabilities (3 audited entries).
- Historical Playwright: previously reported 6 passed/0 failed. Existing `.last-run.json` records passed/no failed cases but not the count; 16 screenshots are present with 14 December 2026 timestamps. There was **no fresh Playwright run** in the final read-only audit or documentation update because of destructive harness setup.
- No fresh route coverage, browser-error metrics or new screenshots are claimed here. No backend live PostgreSQL, Redis, SMTP, Vercel/Railway or production browser integration test is claimed.

Tests should be run only when their fixture's exact database and filesystem effects are understood. Do not run the pytest fixture on any protected DB path; do not run the Playwright harness against the existing E2E files.

## 12. Security engineering model

### Trust boundaries and attack surfaces

| Boundary / surface | Threat examples | Primary controls |
|---|---|---|
| Browser ↔ API | Credential theft, CSRF, origin confusion, token persistence | HTTPS in production, bearer access token in memory, HttpOnly refresh cookie, CSRF double submit, Origin/Referer allowlist, secure cookie attributes. |
| Public onboarding | Account enumeration, invitation/reset theft, domain abuse, brute force | Domain allowlist, single-use hashed expiring tokens, generic responses, auth-specific rate limiting, admin approval. |
| Agent/caller ↔ authorization API | Caller identity spoofing, role escalation, policy bypass, prompt injection | JWT-to-DB identity binding, role mismatch denial, nested escalation/bypass scans, schema/input validation, default deny. |
| Authorization engine ↔ records | Excessive data access, wildcard overreach, quota bypass | Role/tool permissions, allow/deny scope matching, record caps, active state and policy checks. |
| API ↔ Redis | Limiter or revocation bypass on outage | Production fail-closed `503`, health status and operational alert requirement. |
| API ↔ database/audit | Secret leakage, forged or incomplete audit | Redacted structured details, generic exceptions, decision/audit linkage; audit rows are append-oriented but not cryptographically tamper-proof. |
| Tool executor ↔ enterprise systems | Unexpected external side effect | Current implementation has simulator only; future live adapters require separate threat review and explicit integration controls. |
| Build/deploy configuration | Development secret, wildcard CORS, accidental migration | Production config validators, explicit handover checklist, unresolved Railway command decision. |

### Control rationale and residual risk

- **Default deny** prevents missing configuration from becoming implicit permission; its trade-off is that incomplete role/scope provisioning blocks legitimate work.
- **Short-lived JWT + server-side refresh session** allows stateless request authentication while preserving revocation and rotation. The signing key is a central trust dependency and must be protected/shared across workers.
- **CSRF and Origin checks** protect cookie-carried refresh authority in cross-origin deployment; exact Vercel/backend origins and cookie attributes must be verified in real browsers.
- **Redis fail-closed** avoids silently weakening rate-limiting/revocation during outages; the trade-off is reduced availability until Redis recovers.
- **Read-only production schema verification** avoids implicit DDL/repair during app boot; operators must run and verify migrations before startup.
- **Docs disabled in production** reduces exposed API/schema discovery surface; private documentation remains this repository/manual and source contracts.
- **Simulation** removes risk of accidental real enterprise actions during evaluation but means integrations, credential handling and external side-effect guarantees are not tested.
- **Deterministic injection validation** is useful for known patterns but is not semantic detection or a complete defense against novel prompt injection.
- **Audit redaction** reduces credential persistence, but logs and audit events still need retention, access control, backup and monitoring policies.

No claim is made that all adversarial input classes are eliminated. Mitigation #6 is not evaluated in the real DB. Live SMTP password-change notification, managed-service failure, and all production integrations remain unverified.

## 13. Operations, health and troubleshooting

### Health and observability

`GET /health` and `/api/v1/health` return service/version and rate limiter backend/status/fail-closed fields. In production, expect Redis and `status: ok`. An unavailable Redis rate-limit or revocation store intentionally rejects protected work. The app forces Redis for production JTI revocation, but does not force it for the rate limiter; if `RATE_LIMIT_BACKEND` is omitted, config defaults to memory even in production. This is a production configuration gate: verify the health payload reports Redis before accepting traffic. Middleware logs request path/outcome and selected exception class; rate-limit and security events are recorded in audit storage where possible. Do not log authorization headers, cookie values, SMTP credentials, DB URLs or raw token links.

Operational owners should define provider log access, retention, alerting on repeated 401/403/429/503 and auth-refresh reuse events, PostgreSQL backup/restore checks, Redis continuity, SMTP delivery monitoring and a release/migration audit trail. These production operations have not been performed in this project environment.

### Troubleshooting

| Symptom | Inspect | Safe response |
|---|---|---|
| Production startup rejects config | `APP_ENV`, `SECRET_KEY`, HTTPS origins, secure cookie and SMTP/domain config | Correct provider secrets/config; do not weaken validators or use Compose fallback values. |
| Startup rejects database schema | Alembic head, `alembic_version`, required tables | Verify the target DB, backup, run the approved Alembic release step, then restart. Do not create tables manually. |
| 503 on protected requests | `/health`, Redis URL/connectivity/TLS, limiter and revocation settings | Restore Redis. Production failure intentionally fails closed; do not switch to memory. |
| Browser CORS/CSRF failure | Exact frontend Origin, `CORS_ORIGINS`, `FRONTEND_BASE_URL`, cookie Secure/SameSite and CSRF header | Align exact HTTPS origins and test cross-origin cookies in browser; do not use wildcard CORS. |
| User cannot sign in | account status, verified flag, Admin approval, invite/verification expiry, email delivery | Reissue appropriate flow through Admin/user route; do not create direct user or demo credentials. |
| E2E or pytest changes unexpected data | Confirm fixture DB path and harness cleanup | Stop; never use protected DBs. Isolate a new path before test setup. |

## 14. Planned production deployment and handover

The company team owns deployment: **frontend to Vercel; backend to Railway.** Deployment was not performed by this project task.

### Production environment and secret custody

Set `APP_ENV=production`, `DEBUG=false`, strong shared `SECRET_KEY`, managed `DATABASE_URL`, managed `REDIS_URL`, `RATE_LIMIT_BACKEND=redis`, `RATE_LIMIT_FAIL_CLOSED=true`, exact HTTPS `CORS_ORIGINS` and `FRONTEND_BASE_URL`, `REFRESH_COOKIE_SECURE=true`, cross-origin `SameSite=None`, verified `ALLOWED_EMAIL_DOMAINS`, `EMAIL_BACKEND=smtp`, SMTP values and approved proxy settings. Set Vercel build-time `VITE_API_BASE_URL=https://<Railway-host>/api/v1`. Keep all values in hosting secret stores. Never write production credentials into docs, Git, issue text, screenshots or frontend variables (except the public API base URL).

### Required database and startup order

1. Provision managed PostgreSQL and Redis; verify connectivity, TLS/network policies and backups. Confirm the intended DB identity before any schema command.
2. Configure Railway production secrets and Vercel build variables. Configure exact HTTPS origins and provider proxy behavior.
3. Take/verify PostgreSQL pre-release backup and agree on restore/rollback owner.
4. Execute `alembic upgrade head` from `backend/` as a controlled, single release step. Verify applied revision against source head `3fd28e17b657` and check command success.
5. Run reference-data `python seed.py` only if required and approved against the verified target; it must not create login users. It is an explicit operator action, not a credential bootstrap.
6. If no Admin exists, run `python bootstrap_admin.py --username ... --email ... --full-name ...` once with production and SMTP config. The invitee uses the single-use link and chooses a password.
7. Start one backend deployment using the approved Railway command. Startup validates config and schema read-only. **Resolve Dockerfile command conflict before release:** default Dockerfile runs Alembic and seed on container startup before Uvicorn; configure Railway release/start commands to avoid uncontrolled per-worker migrations, while guaranteeing migration-before-backend order.
8. Build/deploy frontend on Vercel with the backend API base URL; verify SPA rewrites.
9. Run health, CORS, cookies/CSRF, login/invite, authorization/scopes, audit, report and rollback smoke checks. Verify `/docs`, `/redoc`, `/openapi.json` are unavailable in production.

### Deployment diagram

```mermaid
flowchart LR
  Browser[Employee browser]
  Vercel[Vercel React SPA / CDN]
  Railway[Railway FastAPI service]
  PG[(Managed PostgreSQL)]
  Redis[(Managed Redis / TLS)]
  SMTP[Corporate SMTP]
  Browser -->|HTTPS| Vercel
  Vercel -->|Credentialed HTTPS API, exact CORS origin| Railway
  Railway -->|TLS/network-restricted| PG
  Railway -->|Redis/TLS; shared state| Redis
  Railway -->|TLS SMTP| SMTP
```

### Health, backup and rollback

Verify `GET /health` says healthy and Redis limiter `ok`; test direct SPA routes/refresh; inspect response headers and cookies in browser; complete real email onboarding; verify active account and session revocation; exercise positive and negative resource scopes; verify setting permission denial; review redacted audit; test CSV formula behavior with an isolated fixture; confirm PDF export; and exercise backup restoration in a separate database. Roll back the application independently where schema compatibility permits. Prefer restore-to-recovery DB over destructive in-place downgrade. These are requirements for company deployment, not completed evidence.

## 15. Technical decision records

The repository does not include formal ADR files. These records distinguish implementation evidence from inferred rationale.

| Decision | Repository evidence | Rationale (inference where marked) | Trade-off / status |
|---|---|---|---|
| PyJWT for access JWT | `requirements.txt`, `core/security.py` imports/uses JWT encode/decode. | Inference: mature lightweight JWT API matches signed bearer access token design. | Key rotation/distribution remains operator responsibility; no `python-jose` dependency. |
| Alembic for production schema | `alembic/` chain and read-only `verify_production_schema`. | Inference: explicit ordered migrations are reviewable and prevent implicit DDL at boot. | Requires controlled migration release step; Dockerfile default still chains migration/seed. |
| Disable Swagger/ReDoc/OpenAPI in prod | `main.py` sets all three URLs to `None` when production. | Inference: reduce unauthenticated production schema discovery. | API contract must be reviewed from source/manual outside production. |
| Fail-closed Redis behavior | `rate_limiter.py` and `token_revocation.py` force unavailable behavior in production. | Inference: security boundary is preferred over temporary availability when distributed enforcement is unavailable. | Redis outage becomes protected API outage; requires monitoring/runbook. |
| Real-user-only onboarding | `Settings.demo_accounts_enabled` returns false; seed asserts/skips users; bootstrap invitation-only. | Inference: avoids universal/example credentials and enforces individual accountability. | Test suites must use explicitly isolated fixtures; initial Admin needs SMTP bootstrap. |
| Simulated tool execution | `tool_simulator.py`; no external tool adapters appear in implementation. | Explicit project boundary: controlled evaluation without real side effects. | Does not validate enterprise API credentials, network or transaction semantics. |
| Lazy route loading/manual chunks | `App.jsx` React.lazy; `vite.config.js` vendor chunk rules. | Inference: defer page code and isolate heavy chart/vendor dependencies. | Largest charts chunk remains 423.70 kB in recorded build. |
| SQLite local / PostgreSQL production | config defaults and Docker Compose/PostgreSQL driver. | Inference: simple local test setup while production uses relational managed DB. | SQL dialect differences require staging migration verification. |

## 16. Secrets, repository and generated artifacts

Never publish credential values. In a read-only exact-value comparison during the final audit, the local `.env` contained non-placeholder secret-like entries for `SECRET_KEY`, `POSTGRES_PASSWORD`, and `SMTP_PASSWORD`; their values were not printed and no exact matches were found in docs, `.env.example`, frontend source or current frontend build. `.env` is listed in `.gitignore`. However, no `.git` metadata was available in the workspace, so branch, tracking state, commit contents, and whether any local secret was ever committed could not be verified.

The current build contains 33 generated files, total 858,891 bytes; `.gitignore` excludes `frontend/dist/`, so it is a build output rather than an intended source deliverable. Existing `e2e/.tmp/` is ignored and contains the isolated DB/outbox/test TLS material; `e2e/test-results/` is ignored. Sixteen screenshots exist in `e2e/screenshots/`, a directory not covered by the checked `.gitignore`; their tracked/untracked status cannot be established without Git metadata. The E2E test fixture has hard-coded synthetic test passwords only for isolated tests. Do not reuse them as user credentials.

## 17. Known limitations and company action register

| Severity | Limitation / action | Owner / exit evidence |
|---|---|---|
| High | No production deployment, live PostgreSQL/Redis, live SMTP or cross-origin production browser test has occurred. | Company release owner: staging evidence, smoke report and approved go-live. |
| High | Production config does not require `RATE_LIMIT_BACKEND=redis`; leaving it unset uses the memory limiter, which is not distributed across workers. | DevOps: explicitly configure Redis backend and confirm `/health` reports Redis/ok before routing traffic. |
| High | Railway migration/startup command remains unresolved because Dockerfile default performs Alembic upgrade and seeding before Uvicorn. | DevOps: documented Railway release/start commands, single migration runner, pre-deploy DB backup and verified revision. |
| Medium | Docker Compose has development-mode fallback secrets/passwords and host-published ports. | DevOps: ensure Compose defaults are never used for production; verify actual provider environment. |
| Medium | Git branch, worktree, committed/untracked artifacts, and credential tracking cannot be verified because `.git` is absent/unavailable. | Company repo owner: provide canonical Git checkout, inspect `git status`, branch and repository history/secret scan. |
| Medium | Mitigation #6 remains Not Evaluated in the real database. | Security evaluator: run approved before/after evaluation on an isolated/approved target; preserve result and review. |
| Medium | Production tool integrations remain simulations. | Product/security owners: treat simulator as boundary or separately design/test adapters before connecting real tools. |
| Low | Gmail/password-change notification delivery has not been verified against live SMTP. | Messaging owner: staging SMTP test and delivery/failed-send handling review. |
| Low | Current Playwright run was skipped to preserve E2E DB; historical count is prior evidence, not a fresh result. | QA: support isolated DB/outbox override and run browser suite against disposable paths. |
| Low | Prompt injection/input checks are deterministic rules; semantic/adaptive attacks may evade them. | AI security: threat review and layered evaluation before production agent integration. |
| Informational | Shared Python environment reportedly has two unrelated `pip check` conflicts; pip check was not run in this audit. | Dependency owner: reconcile in clean environment/image build. |

## 18. Coverage gaps and verification method

This manual was prepared from source/config/test/document files without running code that mutates persistent state. Source files inspected included API routers/dependencies, authz engine, schemas, all SQLAlchemy model classes, core configuration/security/middleware/rate limiting, reporting, email/audit/simulator/scoring/mitigation services, frontend routing/auth/API/Vite settings, Alembic revision files, pytest fixtures, Playwright setup/specs, package manifests, Docker/Vercel/Nginx config and existing documentation.

No database file or row was inspected or modified for this task. No tests, build, migrations, seed operations, Docker commands, Playwright setup, production credentials or deployment were run/accessed. Test and build results above are previously recorded evidence, explicitly labeled as historical. Git status could not be produced because this workspace did not expose a `.git` directory and Git failed before returning status.

Coverage boundaries: this manual summarizes API schema classes and endpoint groups rather than reproducing every Pydantic field/default or every per-branch status code; the source files remain the normative contract. It does not provide a live production DDL dump, confirm actual database state, certify role/scope contents in production, inspect secret values, or claim E2E/browser execution in this audit.
