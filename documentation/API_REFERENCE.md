# API Reference

Project 071 – Enterprise Tool Authorization Security Platform (ETASP)

All application routes are mounted under `/api/v1`, except `/health` and `/api/v1/health`. Interactive Swagger, ReDoc and OpenAPI are enabled only outside production (`/docs`, `/redoc`, `/openapi.json`). The API uses PyJWT signed access tokens; there is no demo login or seeded demo account.

## Authentication and cookies

- Send access tokens as `Authorization: Bearer <access_token>`. Access JWTs are short lived; refresh tokens are stored in server tracked sessions and delivered in the `HttpOnly` `etasp_refresh_token` cookie. Access tokens remain in browser memory.
- Login and refresh issue a readable double submit CSRF cookie and `X-CSRF-Token` header. Refresh, logout and logout all require the CSRF token; production also requires an allowed HTTPS `Origin` or `Referer`.
- Refresh atomically rotates the session token. Reuse revokes the token family. Logout revokes the current session and, when supplied, access JWT JTI. Logout all and password reset/change revoke sessions and invalidate prior JWTs through `token_version`.
- Session listing and individual revocation are limited to the authenticated user. Password reset uses single use expiring email tokens; password change verifies the current password. The change-password flow attempts a notification email, but live SMTP delivery has not been verified.
- Authentication lifecycle endpoints are rate limited. Production Redis failures for rate limiting or JTI revocation fail closed with `503`; there is no production in-memory fallback.

## Real user onboarding

| Method | Path | Access | Purpose |
|---|---|---|---|
| POST | `/api/v1/auth/register` | Public, rate limited | Domain restricted registration; user chooses password; assigned configured `Viewer` role; pending email verification. |
| POST | `/api/v1/auth/verify-email` | Public, rate limited | Consume single use verification token; transitions to pending Admin approval. |
| POST | `/api/v1/auth/resend-verification` | Public, rate limited | Resend verification with generic anti-enumeration response. |
| POST | `/api/v1/auth/invitations/accept` | Public, rate limited | Accept Admin invitation and set own password. |
| POST | `/api/v1/auth/login` | Public, rate limited | Authenticate active, verified, approved user. |
| POST | `/api/v1/auth/forgot-password` | Public, rate limited | Request password reset without disclosing account existence. |
| POST | `/api/v1/auth/reset-password` | Public, rate limited | Consume reset token and revoke prior sessions/tokens. |
| POST | `/api/v1/auth/refresh` | Refresh cookie + CSRF + Origin | Rotate refresh session and issue access JWT. |
| POST | `/api/v1/auth/logout` | CSRF + Origin | Revoke current session and clear cookies. |
| POST | `/api/v1/auth/logout-all` | Authenticated + CSRF + Origin | Revoke all user sessions and access tokens. |
| POST | `/api/v1/auth/change-password` | Authenticated | Change password, revoke sessions and send a best effort notification. |
| GET | `/api/v1/auth/sessions` | Authenticated | List own active sessions without token material. |
| DELETE | `/api/v1/auth/sessions/{session_id}` | Authenticated | Revoke an owned session. |
| GET | `/api/v1/auth/me` | Authenticated | Return current user, configured role and permissions. |

Admin invitation, approval and governance routes are under `/api/v1/users`; invitation and re-invitation require Admin plus `users:manage`. Invitations create passwordless accounts and recipients choose their own password. Self registration requires email verification and Admin approval. Legacy direct creation `POST /api/v1/users` is disabled. Configured roles and permissions are policy configuration, not demo users.

## Authorization, tools and governance

The backend enforces default deny RBAC/PBAC, tool permissions and resource scopes on every tool request. A client supplied identity or role cannot elevate access. Strict RBAC & Escalation Guard is implemented as a control, but its mitigation evaluation status remains **Not Evaluated**. System setting update `PUT /api/v1/settings/{key}` requires both the `Admin` role and `policies:manage`; governance changes protect essential Admin permissions against lockout. Resource matching applies assigned scope constraints.

Tool requests can resolve to `ALLOWED`, `DENIED`, `PENDING_APPROVAL` or `POLICY_ERROR`. Approval is auditable, and approval does not execute by default (`execute_on_approve=false`). Tool execution uses the simulator/sandbox; it is not a connection to enterprise production systems. Duplicate execution returns `409 Conflict`. Audit events record authorization, governance, approval and execution decisions; untrusted arguments and secret-like values are redacted before persistence.

## Other route groups

| Route group | Typical access | Description |
|---|---|---|
| `/tools`, `/authz/decisions` | Permission gated | Tool registry, authorization evaluation, approval review and simulated execution. |
| `/policies`, `/permissions`, `/settings` | Governance permissions | Policy and permission configuration; settings writes also require Admin. |
| `/threat-models`, `/attack-cases`, `/test-runs` | Authenticated/permission gated | Threat catalog and repeatable red-team corpus evaluations. |
| `/audit-logs`, `/prompt-logs` | Permission gated | Redacted security and request history. |
| `/mitigations`, `/metrics`, `/reports` | Permission gated | Evaluation status, aggregate metrics, PDF and CSV exports. CSV untrusted text cells use `sanitize_csv_cell`; PDF behavior is unchanged. |

See router definitions in `backend/app/api/` for endpoint-specific payload schemas and permission dependencies. Errors use JSON with `error`, `status_code`, redacted `detail` and `path`; common statuses are `401`, `403`, `409`, `422`, `429`, `500` and fail-closed `503`.

## Deployment behavior

Production CORS middleware wraps security/rate-limit middleware so CORS headers also accompany early responses. Production startup performs read-only Alembic revision and required-table checks; it never calls `Base.metadata.create_all`. Apply schema changes with Alembic before starting the application.
