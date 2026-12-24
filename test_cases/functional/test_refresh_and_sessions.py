from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import threading
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from app import main as main_module
from app.api import auth as auth_module
from app.core import middleware as mw_module
from app.core import token_revocation as rev_module
from app.core.config import Settings
from app.core.database import SessionLocal
from app.core.rate_limiter import DistributedRateLimiter
from app.core.security import decode_access_token, hash_action_token
from app.core.token_revocation import TokenRevocationStore
from app.main import app
from app.models.entities import AuditEvent, RefreshSession, User
from test_cases.conftest import create_isolated_test_user


class FakeRedisKV:
    """Minimal in-memory Redis mock supporting setex and exists with outage toggle."""

    def __init__(self):
        self.store = {}
        self.fail = False

    def setex(self, key: str, ttl: int, value: bytes) -> bool:
        if self.fail:
            raise RedisError("Simulated Redis outage")
        self.store[key] = (value, ttl)
        return True

    def exists(self, key: str) -> int:
        if self.fail:
            raise RedisError("Simulated Redis outage")
        return 1 if key in self.store else 0


class FakeRedisRateFail:
    def register_script(self, script: str):
        def runner(keys=None, args=None):
            raise RedisError("Simulated Redis rate-limiter outage")

        return runner


def _login_user(client: TestClient, username: str, password: str):
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    csrf_token = resp.headers.get("X-CSRF-Token") or resp.cookies.get("etasp_csrf_token")
    return resp, resp.json()["access_token"], csrf_token


def test_access_jwt_claims_and_cookie_security_attributes(client, db_session):
    assert Settings(_env_file=None).ACCESS_TOKEN_EXPIRE_MINUTES == 15
    resp, access_token, csrf_token = _login_user(client, "admin", "AdminPass!2026")
    body = resp.json()

    # Short-lived ~15 min access token and refresh token NEVER in JSON body
    assert body["expires_in"] == 900
    assert "refresh_token" not in body
    assert csrf_token

    claims = decode_access_token(access_token)
    assert claims is not None
    for req_claim in ("sub", "uid", "role", "jti", "tver", "iat", "exp", "type"):
        assert req_claim in claims
    assert claims["sub"] == "admin"
    assert claims["role"] == "Admin"
    assert claims["type"] == "access"
    assert isinstance(claims["tver"], int)
    assert claims["exp"] - claims["iat"] == 900

    # Inspect Set-Cookie headers for HttpOnly, Path, SameSite
    set_cookies = resp.headers.get_list("set-cookie")
    refresh_cookies = [c for c in set_cookies if c.startswith("etasp_refresh_token=")]
    csrf_cookies = [c for c in set_cookies if c.startswith("etasp_csrf_token=")]
    assert len(refresh_cookies) == 1
    assert len(csrf_cookies) == 1
    rc = refresh_cookies[0]
    assert "HttpOnly" in rc
    assert "Path=/api/v1/auth" in rc
    assert "SameSite=lax" in rc.lower() or "samesite=lax" in rc.lower()
    # Refresh cookie value is stored only hashed in DB
    raw_refresh = resp.cookies.get("etasp_refresh_token")
    assert raw_refresh
    db_row = db_session.query(RefreshSession).filter(
        RefreshSession.token_hash == hash_action_token(raw_refresh)
    ).first()
    assert db_row is not None
    assert db_row.token_hash != raw_refresh

    # Production settings enforce Secure=True, SameSite=None support, and optional Domain
    prod_settings = Settings(
        APP_ENV="production",
        REFRESH_COOKIE_SECURE=False,
        REFRESH_COOKIE_SAMESITE="none",
        REFRESH_COOKIE_DOMAIN=".etasp.example.com",
        CORS_ORIGINS="https://app.etasp.example.com",
    )
    assert prod_settings.refresh_cookie_secure is True
    assert prod_settings.refresh_cookie_samesite == "none"
    assert prod_settings.refresh_cookie_domain == ".etasp.example.com"

    with patch.object(auth_module, "settings", prod_settings):
        with TestClient(app, base_url="https://api.etasp.example.com") as prod_client:
            prod_resp = prod_client.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": "AdminPass!2026"},
            )
            assert prod_resp.status_code == 200
            prod_set_cookies = prod_resp.headers.get_list("set-cookie")
            prod_rc = next(c for c in prod_set_cookies if c.startswith("etasp_refresh_token="))
            assert "HttpOnly" in prod_rc
            assert "Secure" in prod_rc
            assert "samesite=none" in prod_rc.lower()
            assert "domain=.etasp.example.com" in prod_rc.lower()
            assert "Path=/api/v1/auth" in prod_rc


def test_refresh_rotation_expiry_and_reuse_detection_family_revocation(client, db_session):
    # Separate login client for same user (Family B) should remain unaffected by Family A reuse
    with TestClient(app) as client_b:
        _, _, csrf_b = _login_user(client_b, "analyst", "AnalystPass!2026")
        refresh_b = client_b.cookies.get("etasp_refresh_token")

        resp1, access_1, csrf_1 = _login_user(client, "analyst", "AnalystPass!2026")
        refresh_1 = resp1.cookies.get("etasp_refresh_token")
        jti_1 = decode_access_token(access_1)["jti"]

        row_1 = db_session.query(RefreshSession).filter(
            RefreshSession.token_hash == hash_action_token(refresh_1)
        ).first()
        assert row_1 is not None
        family_a = row_1.family_id
        assert family_a != db_session.query(RefreshSession).filter(
            RefreshSession.token_hash == hash_action_token(refresh_b)
        ).first().family_id

        # Valid refresh rotates refresh token and issues new access JWT with distinct JTI
        ref_resp = client.post(
            "/api/v1/auth/refresh",
            headers={"X-CSRF-Token": csrf_1},
        )
        assert ref_resp.status_code == 200, ref_resp.text
        access_2 = ref_resp.json()["access_token"]
        csrf_2 = ref_resp.headers.get("X-CSRF-Token")
        refresh_2 = ref_resp.cookies.get("etasp_refresh_token")
        assert refresh_2 and refresh_2 != refresh_1
        assert decode_access_token(access_2)["jti"] != jti_1

        db_session.expire_all()
        row_1_after = db_session.query(RefreshSession).filter(RefreshSession.id == row_1.id).first()
        row_2 = db_session.query(RefreshSession).filter(
            RefreshSession.token_hash == hash_action_token(refresh_2)
        ).first()
        assert row_1_after.rotated_at is not None
        assert row_1_after.replaced_by_id == row_2.id
        assert row_2.family_id == family_a

        # Replay already-rotated refresh_1 -> REUSE DETECTED, revokes ENTIRE family_a!
        with TestClient(app) as replay_client:
            replay_client.cookies.set("etasp_refresh_token", refresh_1)
            replay_client.cookies.set("etasp_csrf_token", csrf_2)
            reused = replay_client.post(
                "/api/v1/auth/refresh",
                headers={"X-CSRF-Token": csrf_2},
            )
            assert reused.status_code == 401
            assert "reuse detected" in reused.json()["detail"].lower()

        db_session.expire_all()
        family_rows = db_session.query(RefreshSession).filter(
            RefreshSession.family_id == family_a
        ).all()
        assert all(r.revoked_at is not None for r in family_rows)

        reuse_audit = (
            db_session.query(AuditEvent)
            .filter(AuditEvent.event_type == "AUTH_REFRESH_REUSE_DETECTED")
            .order_by(AuditEvent.id.desc())
            .first()
        )
        assert reuse_audit is not None
        assert reuse_audit.severity == "High"
        assert reuse_audit.authorization_result == "DENIED"
        assert reuse_audit.details.get("family_id") == family_a

        # Legitimate refresh_2 from family_a is now revoked too
        revoked_legit = client.post(
            "/api/v1/auth/refresh",
            headers={"X-CSRF-Token": csrf_2},
        )
        assert revoked_legit.status_code == 401

        # Family B remains completely active and refreshes cleanly
        ok_b = client_b.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_b})
        assert ok_b.status_code == 200

    # Expired refresh token is rejected and revoked
    with TestClient(app) as exp_client:
        exp_login, _, exp_csrf = _login_user(exp_client, "analyst", "AnalystPass!2026")
        exp_raw = exp_login.cookies.get("etasp_refresh_token")
        exp_row = db_session.query(RefreshSession).filter(
            RefreshSession.token_hash == hash_action_token(exp_raw)
        ).first()
        exp_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db_session.commit()

        exp_resp = exp_client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": exp_csrf})
        assert exp_resp.status_code == 401
        assert "expired" in exp_resp.json()["detail"].lower()
        db_session.expire_all()
        assert db_session.query(RefreshSession).filter(RefreshSession.id == exp_row.id).first().revoked_at is not None


def test_logout_and_logout_all_session_and_jti_revocation(client, db_session):
    with TestClient(app) as client_a, TestClient(app) as client_b, TestClient(app) as client_c:
        resp_a, access_a, csrf_a = _login_user(client_a, "viewer", "ViewerPass!2026")
        raw_a = resp_a.cookies.get("etasp_refresh_token")

        resp_b, access_b, csrf_b = _login_user(client_b, "viewer", "ViewerPass!2026")
        raw_b = resp_b.cookies.get("etasp_refresh_token")

        resp_c, access_c, csrf_c = _login_user(client_c, "viewer", "ViewerPass!2026")

        # Single-session logout on A revokes A's refresh session and Bearer JTI, clears cookies
        logout_a = client_a.post(
            "/api/v1/auth/logout",
            headers={"X-CSRF-Token": csrf_a, "Authorization": f"Bearer {access_a}"},
        )
        assert logout_a.status_code == 200
        assert logout_a.json()["session_revoked"] is True
        set_cookies = logout_a.headers.get_list("set-cookie")
        assert any(c.startswith("etasp_refresh_token=") and "Max-Age=0" in c for c in set_cookies)

        # Access A is immediately rejected due to JTI revocation
        assert client_a.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access_a}"}).status_code == 401

        db_session.expire_all()
        assert db_session.query(RefreshSession).filter(
            RefreshSession.token_hash == hash_action_token(raw_a)
        ).first().revoked_at is not None

        # Replaying raw_a on refresh fails
        with TestClient(app) as replay_a:
            replay_a.cookies.set("etasp_refresh_token", raw_a)
            replay_a.cookies.set("etasp_csrf_token", csrf_a)
            assert replay_a.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_a}).status_code == 401

        # Session B still works prior to logout-all
        assert client_b.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access_b}"}).status_code == 200

        # Logout-all using Session B Bearer token revokes ALL sessions and bumps token_version
        logout_all_resp = client_b.post(
            "/api/v1/auth/logout-all",
            headers={"Authorization": f"Bearer {access_b}"},
        )
        assert logout_all_resp.status_code == 200
        assert logout_all_resp.json()["revoked_sessions"] >= 2

        # Access B, Access C, Refresh B, and Refresh C are all invalidated
        assert client_b.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access_b}"}).status_code == 401
        assert client_c.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access_c}"}).status_code == 401
        with TestClient(app) as replay_b:
            replay_b.cookies.set("etasp_refresh_token", raw_b)
            replay_b.cookies.set("etasp_csrf_token", csrf_b)
            assert replay_b.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_b}).status_code == 401

        assert (
            db_session.query(AuditEvent)
            .filter(AuditEvent.event_type == "AUTH_LOGOUT_ALL")
            .order_by(AuditEvent.id.desc())
            .first()
            is not None
        )


def test_csrf_and_origin_validation_on_refresh_and_logout(client, db_session):
    resp, access_tok, csrf_tok = _login_user(client, "admin", "AdminPass!2026")
    raw_refresh = resp.cookies.get("etasp_refresh_token")

    # Missing X-CSRF-Token header -> 403
    assert client.post("/api/v1/auth/refresh").status_code == 403
    assert client.post("/api/v1/auth/logout").status_code == 403

    # Mismatched X-CSRF-Token header -> 403
    assert client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": "wrong-csrf"}).status_code == 403

    # Untrusted Origin / Origin: null / untrusted Referer -> 403
    assert (
        client.post(
            "/api/v1/auth/refresh",
            headers={"X-CSRF-Token": csrf_tok, "Origin": "https://evil.attacker.com"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/auth/refresh",
            headers={"X-CSRF-Token": csrf_tok, "Origin": "null"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/auth/logout",
            headers={"X-CSRF-Token": csrf_tok, "Referer": "https://evil.attacker.com/pwn"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/auth/logout-all",
            headers={"Authorization": f"Bearer {access_tok}", "Origin": "https://evil.attacker.com"},
        ).status_code
        == 403
    )

    # CSRF rejections must NOT have revoked the legitimate user's refresh session
    db_session.expire_all()
    row = db_session.query(RefreshSession).filter(
        RefreshSession.token_hash == hash_action_token(raw_refresh)
    ).first()
    assert row is not None and row.revoked_at is None and row.rotated_at is None

    # Trusted Origin + valid double-submit CSRF succeeds
    ok = client.post(
        "/api/v1/auth/refresh",
        headers={"X-CSRF-Token": csrf_tok, "Origin": "http://localhost:5173"},
    )
    assert ok.status_code == 200

    csrf_audits = db_session.query(AuditEvent).filter(AuditEvent.event_type == "AUTH_CSRF_DENIED").all()
    assert len(csrf_audits) >= 4


def test_account_suspension_rejection_role_and_password_changes_invalidate_tokens(client, db_session):
    admin_resp, admin_tok, _ = _login_user(client, "admin", "AdminPass!2026")
    admin_headers = {"Authorization": f"Bearer {admin_tok}"}

    # Create a dedicated isolated test user directly in test DB fixture
    emp_user = create_isolated_test_user(
        db_session,
        username="session_emp",
        email="session_emp@company.com",
        full_name="Session Employee",
        password="EmpPassword!2026",
        role_name="Viewer",
    )
    emp_id = emp_user.id

    with TestClient(app) as emp_client:
        emp_login, emp_tok_1, emp_csrf_1 = _login_user(emp_client, "session_emp", "EmpPassword!2026")
        assert emp_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {emp_tok_1}"}).status_code == 200

        # 1. Role change invalidates access token & refresh sessions
        role_upd = client.put(
            f"/api/v1/users/{emp_id}",
            headers=admin_headers,
            json={"role_name": "Security Analyst"},
        )
        assert role_upd.status_code == 200
        assert emp_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {emp_tok_1}"}).status_code == 401
        assert emp_client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": emp_csrf_1}).status_code == 401

        # 2. Password change invalidates active access token & refresh sessions
        _, emp_tok_2, emp_csrf_2 = _login_user(emp_client, "session_emp", "EmpPassword!2026")
        assert emp_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {emp_tok_2}"}).status_code == 200

        db_session.expire_all()
        emp_user = db_session.query(User).filter(User.id == emp_id).first()
        auth_module.apply_password_change(db_session, emp_user, "NewEmpPass!2026")
        db_session.commit()

        assert emp_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {emp_tok_2}"}).status_code == 401
        assert emp_client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": emp_csrf_2}).status_code == 401

        # 3. Account suspension/deactivation invalidates active access token & refresh sessions
        _, emp_tok_3, emp_csrf_3 = _login_user(emp_client, "session_emp", "NewEmpPass!2026")
        deact = client.post(f"/api/v1/users/{emp_id}/deactivate", headers=admin_headers)
        assert deact.status_code == 200
        assert deact.json()["account_status"] == "suspended"

        assert emp_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {emp_tok_3}"}).status_code == 401
        assert emp_client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": emp_csrf_3}).status_code == 401

    # 4. Account rejection bumps token_version and blocks login
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "reject_sess_emp",
            "email": "reject_sess_emp@company.com",
            "full_name": "Reject Sess",
            "password": "RejectPass!2026",
        },
    )
    assert reg.status_code == 201
    rej_id = reg.json()["id"]
    rej_resp = client.post(
        f"/api/v1/users/{rej_id}/reject",
        headers=admin_headers,
        json={"reason": "Not approved for session access"},
    )
    assert rej_resp.status_code == 200
    db_session.expire_all()
    rej_user = db_session.query(User).filter(User.id == rej_id).first()
    assert rej_user.token_version >= 1


def test_redis_revocation_and_fail_closed_in_production_and_rate_limits(client):
    fake_redis = FakeRedisKV()
    prod_store = TokenRevocationStore(
        backend="redis",
        app_env="production",
        fail_closed=True,
        redis_client=fake_redis,
    )

    _, admin_tok, _ = _login_user(client, "admin", "AdminPass!2026")
    headers = {"Authorization": f"Bearer {admin_tok}"}

    with patch.object(rev_module, "token_revocation_store", prod_store):
        # Healthy Redis allows active token
        assert client.get("/api/v1/auth/me", headers=headers).status_code == 200

        # Redis outage in production MUST fail closed with 503
        fake_redis.fail = True
        failed_me = client.get("/api/v1/auth/me", headers=headers)
        assert failed_me.status_code == 503
        assert "unavailable" in failed_me.json()["detail"].lower()

        failed_logout_all = client.post("/api/v1/auth/logout-all", headers=headers)
        assert failed_logout_all.status_code == 503

        # Recovery restores normal access and revocation
        fake_redis.fail = False
        assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
        assert client.post("/api/v1/auth/logout-all", headers=headers).status_code == 200
        assert len(fake_redis.store) >= 1
        assert client.get("/api/v1/auth/me", headers=headers).status_code == 401

    # Production rate limiter with failing Redis also fails closed 503 on /auth/refresh
    failing_rl = DistributedRateLimiter(
        backend="redis",
        app_env="production",
        fail_closed=True,
        redis_client=FakeRedisRateFail(),
    )
    with patch.object(mw_module, "rate_limiter", failing_rl):
        rl_down = client.post("/api/v1/auth/refresh")
        assert rl_down.status_code == 503

    # Verify /auth/refresh, /auth/logout, /auth/logout-all use the strict auth bucket limit
    strict_auth_rl = DistributedRateLimiter(
        backend="memory",
        max_requests=50,
        auth_max_requests=2,
        auth_window_seconds=60,
    )
    with patch.object(mw_module, "rate_limiter", strict_auth_rl):
        assert client.post("/api/v1/auth/refresh").status_code == 403
        assert client.post("/api/v1/auth/logout").status_code == 403
        assert client.post("/api/v1/auth/logout-all").status_code == 429


def test_production_cors_and_origin_validation_and_cross_origin_cookies():
    # 1. Wildcard CORS origins MUST always be rejected (allow_credentials=True)
    with pytest.raises(ValueError, match="Wildcard"):
        Settings(APP_ENV="development", CORS_ORIGINS="*")
    with pytest.raises(ValueError, match="Wildcard"):
        Settings(APP_ENV="production", CORS_ORIGINS="https://app.etasp.example.com, *")

    # 2. Production startup rejects localhost, 127.0.0.1, non-HTTPS, and malformed origins
    invalid_prod_configs = [
        Settings(
            APP_ENV="production",
            CORS_ORIGINS="http://localhost:5173",
            FRONTEND_BASE_URL="https://app.etasp.example.com",
        ),
        Settings(
            APP_ENV="production",
            CORS_ORIGINS="https://127.0.0.1:5173",
            FRONTEND_BASE_URL="https://app.etasp.example.com",
        ),
        Settings(
            APP_ENV="production",
            CORS_ORIGINS="http://app.etasp.example.com",
            FRONTEND_BASE_URL="https://app.etasp.example.com",
        ),
        Settings(
            APP_ENV="production",
            CORS_ORIGINS="not-a-valid-origin",
            FRONTEND_BASE_URL="https://app.etasp.example.com",
        ),
        Settings(
            APP_ENV="production",
            CORS_ORIGINS="https://app.etasp.example.com",
            FRONTEND_BASE_URL="http://localhost:5173",
        ),
        Settings(
            APP_ENV="production",
            CORS_ORIGINS="https://app.etasp.example.com",
            FRONTEND_BASE_URL="http://app.etasp.example.com",
        ),
    ]
    for bad_cfg in invalid_prod_configs:
        with pytest.raises(ValueError):
            bad_cfg.validate_production_security()
        with patch.object(main_module, "settings", bad_cfg):
            with pytest.raises(ValueError):
                with TestClient(app):
                    pass

    # 3. Valid cross-origin production config auto-uses SameSite=None + Secure=True + HttpOnly
    prod_cfg = Settings(
        APP_ENV="production",
        CORS_ORIGINS="https://app.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
        REFRESH_COOKIE_SECURE=False,
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.prod.internal",
        SMTP_USERNAME="svc_mailer",
        SMTP_PASSWORD="smtp-test-password-val",
        SMTP_FROM_EMAIL="security@etasp.example.com",
        ALLOWED_EMAIL_DOMAINS="etasp.example.com",
    )
    prod_cfg.validate_production_security()
    assert prod_cfg.refresh_cookie_secure is True
    assert prod_cfg.refresh_cookie_samesite == "none"
    assert prod_cfg.cors_origins_list == ["https://app.etasp.example.com"]
    assert prod_cfg.allowed_csrf_origins == ["https://app.etasp.example.com"]

    with patch.object(main_module, "settings", prod_cfg), patch.object(
        auth_module, "settings", prod_cfg
    ), patch.object(main_module, "verify_production_schema", return_value=None):
        with TestClient(app, base_url="https://api.etasp.example.com") as prod_client:
            login_resp = prod_client.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": "AdminPass!2026"},
            )
            assert login_resp.status_code == 200
            csrf_tok = login_resp.headers.get("X-CSRF-Token")
            prod_rc = next(
                c for c in login_resp.headers.get_list("set-cookie") if c.startswith("etasp_refresh_token=")
            )
            assert "HttpOnly" in prod_rc
            assert "Secure" in prod_rc
            assert "samesite=none" in prod_rc.lower()

            # Production requires Origin or Referer for refresh and logout
            no_origin_refresh = prod_client.post(
                "/api/v1/auth/refresh",
                headers={"X-CSRF-Token": csrf_tok},
            )
            assert no_origin_refresh.status_code == 403
            no_origin_logout = prod_client.post(
                "/api/v1/auth/logout",
                headers={"X-CSRF-Token": csrf_tok},
            )
            assert no_origin_logout.status_code == 403

            # Non-HTTPS or untrusted Origin rejected in production
            http_origin_refresh = prod_client.post(
                "/api/v1/auth/refresh",
                headers={"X-CSRF-Token": csrf_tok, "Origin": "http://app.etasp.example.com"},
            )
            assert http_origin_refresh.status_code == 403

            # Trusted HTTPS Origin succeeds and rotates cookies
            ok_refresh = prod_client.post(
                "/api/v1/auth/refresh",
                headers={"X-CSRF-Token": csrf_tok, "Origin": "https://app.etasp.example.com"},
            )
            assert ok_refresh.status_code == 200
            new_csrf = ok_refresh.headers.get("X-CSRF-Token")

            ok_logout = prod_client.post(
                "/api/v1/auth/logout",
                headers={"X-CSRF-Token": new_csrf, "Origin": "https://app.etasp.example.com"},
            )
            assert ok_logout.status_code == 200

    # 4. Local development config preserves Lax & non-Secure defaults
    dev_cfg = Settings(APP_ENV="development")
    dev_cfg.validate_production_security()
    assert dev_cfg.refresh_cookie_samesite == "lax"
    assert dev_cfg.refresh_cookie_secure is False


def test_concurrent_refresh_same_token_atomic_and_revokes_family(client, db_session):
    login_resp, _, csrf_0 = _login_user(client, "analyst", "AnalystPass!2026")
    raw_refresh_0 = login_resp.cookies.get("etasp_refresh_token")
    session_0 = db_session.query(RefreshSession).filter(
        RefreshSession.token_hash == hash_action_token(raw_refresh_0)
    ).first()
    assert session_0 is not None
    family_id = session_0.family_id

    barrier = threading.Barrier(2)

    def fire_concurrent_refresh():
        with TestClient(app) as c:
            c.cookies.set("etasp_refresh_token", raw_refresh_0)
            c.cookies.set("etasp_csrf_token", csrf_0)
            barrier.wait(timeout=5)
            r = c.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_0})
            return r.status_code, r.cookies.get("etasp_refresh_token"), r.headers.get("X-CSRF-Token")

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: fire_concurrent_refresh(), range(2)))

    statuses = sorted(r[0] for r in results)
    # Exactly one wins (200) and the concurrent caller detects reuse (401), never two 200s or 503
    assert statuses == [200, 401], results

    # Entire token family (including the winning replacement!) is now revoked
    db_session.expire_all()
    family_rows = db_session.query(RefreshSession).filter(
        RefreshSession.family_id == family_id
    ).all()
    assert len(family_rows) == 2
    assert all(r.revoked_at is not None for r in family_rows)

    winner = next(r for r in results if r[0] == 200)
    winner_refresh, winner_csrf = winner[1], winner[2]
    assert winner_refresh
    with TestClient(app) as verify_client:
        verify_client.cookies.set("etasp_refresh_token", winner_refresh)
        verify_client.cookies.set("etasp_csrf_token", winner_csrf)
        follow_up = verify_client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": winner_csrf})
        assert follow_up.status_code == 401

    reuse_audit = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.event_type == "AUTH_REFRESH_REUSE_DETECTED")
        .order_by(AuditEvent.id.desc())
        .first()
    )
    assert reuse_audit is not None
    assert reuse_audit.severity == "High"
    assert reuse_audit.details.get("family_id") == family_id

    # Direct verification of atomic CAS rowcount == 0 mid-flight race path:
    # Add a winning replacement session in the same family and force CAS claim to return 0
    login_resp_2, _, csrf_cas = _login_user(client, "analyst", "AnalystPass!2026")
    raw_cas = login_resp_2.cookies.get("etasp_refresh_token")
    db_session.expire_all()
    cas_row = db_session.query(RefreshSession).filter(
        RefreshSession.token_hash == hash_action_token(raw_cas)
    ).first()
    cas_family_id = cas_row.family_id
    db_session.add(
        RefreshSession(
            user_id=cas_row.user_id,
            family_id=cas_family_id,
            token_hash=hash_action_token("simulated-winner-token"),
            jti="simulated-winner-jti",
            expires_at=datetime.now(timezone.utc) + timedelta(days=7),
        )
    )
    db_session.commit()

    with patch.object(auth_module, "_claim_refresh_session_atomic", return_value=0):
        cas_resp = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_cas})
        assert cas_resp.status_code == 401
        assert "reuse detected" in cas_resp.json()["detail"].lower()
        cas_cookies = cas_resp.headers.get_list("set-cookie")
        assert any(c.startswith("etasp_refresh_token=") and "Max-Age=0" in c for c in cas_cookies)

    db_session.expire_all()
    cas_family_rows = db_session.query(RefreshSession).filter(
        RefreshSession.family_id == cas_family_id
    ).all()
    assert len(cas_family_rows) == 2
    assert all(r.revoked_at is not None for r in cas_family_rows)


def test_refresh_database_error_fails_safely_without_leaking_tokens(client):
    login_resp, _, csrf_tok = _login_user(client, "admin", "AdminPass!2026")
    raw_refresh = login_resp.cookies.get("etasp_refresh_token")

    with patch.object(
        auth_module,
        "_claim_refresh_session_atomic",
        side_effect=SQLAlchemyError("internal sqlite syntax secret"),
    ):
        resp = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_tok})
        assert resp.status_code == 503
        body = resp.json()
        assert body["detail"] == "Authentication session service unavailable. Access denied safely."
        assert raw_refresh not in resp.text
        assert "internal sqlite syntax secret" not in resp.text
