from datetime import datetime, timedelta, timezone
import hashlib
import logging
import os
from pathlib import Path
import secrets
import socketserver
import subprocess
import sys
import threading
from unittest.mock import MagicMock, patch

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient
import pytest

from app import main as main_module
from app.api import auth as auth_module
from app.core import middleware as core_middleware
from app.core import token_revocation as revocation_module
from app.core.config import Settings
from app.core.rate_limiter import DistributedRateLimiter
from app.core.security import create_access_token, decode_access_token
from app.core.token_revocation import TokenRevocationStore, TokenRevocationUnavailableError
from app.models.entities import AuditEvent
from app.services.email_service import EmailDeliveryError, EmailService, SMTPEmailSender
import seed as seed_module


ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT_DIR / "backend"


def test_production_settings_validation_matrix():
    # Valid cross-origin production configuration
    valid = Settings(
        APP_ENV="production",
        CORS_ORIGINS="https://app.etasp.example.com, https://admin.etasp.example.com:8443",
        FRONTEND_BASE_URL="https://app.etasp.example.com/portal",
        REFRESH_COOKIE_DOMAIN=".etasp.example.com",
        REFRESH_COOKIE_PATH="invalid-no-leading-slash",
        REFRESH_COOKIE_SECURE=False,
        REDIS_URL="rediss://:super-secret-redis-pw@redis.prod.internal:6380/0",
        SMTP_HOST="smtp.prod.internal",
        SMTP_PORT=587,
        SMTP_USERNAME="svc_mailer",
        SMTP_PASSWORD="super-secret-smtp-pw",
        SMTP_FROM_EMAIL="security@etasp.example.com",
        EMAIL_BACKEND="smtp",
        TRUSTED_PROXY_IPS=" 10.0.0.1 , 10.0.0.2 ",
        ALLOWED_EMAIL_DOMAINS=" Company.COM , @Sec.Example.Org ",
        SEED_DEMO_USERS=True,
    )
    valid.validate_production_security()
    assert valid.is_production is True
    assert valid.demo_accounts_enabled is False
    assert valid.refresh_cookie_secure is True
    assert valid.refresh_cookie_samesite == "none"
    assert valid.refresh_cookie_domain == ".etasp.example.com"
    assert valid.refresh_cookie_path == "/api/v1/auth"
    assert valid.cors_origins_list == [
        "https://app.etasp.example.com",
        "https://admin.etasp.example.com:8443",
    ]
    assert valid.allowed_csrf_origins == [
        "https://app.etasp.example.com",
        "https://admin.etasp.example.com:8443",
    ]
    assert valid.trusted_proxy_ips_list == ["10.0.0.1", "10.0.0.2"]
    assert valid.allowed_email_domains_list == ["company.com", "sec.example.org"]
    assert valid.sanitized_redis_target == "rediss://redis.prod.internal:6380/0"
    assert "super-secret-redis-pw" not in valid.sanitized_redis_target
    assert valid.sanitized_smtp_target == "smtp.prod.internal:587"
    assert "super-secret-smtp-pw" not in valid.sanitized_smtp_target
    assert "svc_mailer" not in valid.sanitized_smtp_target

    # Explicit SameSite=Strict in production keeps Secure=True
    strict_cfg = Settings(
        APP_ENV="production",
        CORS_ORIGINS="https://app.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
        REFRESH_COOKIE_SAMESITE="strict",
        REFRESH_COOKIE_SECURE=False,
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.prod.internal",
        SMTP_USERNAME="svc_mailer",
        SMTP_PASSWORD="smtp-test-password-val",
        SMTP_FROM_EMAIL="security@etasp.example.com",
        ALLOWED_EMAIL_DOMAINS="etasp.example.com",
    )
    strict_cfg.validate_production_security()
    assert strict_cfg.refresh_cookie_samesite == "strict"
    assert strict_cfg.refresh_cookie_secure is True

    # Wildcard CORS must be rejected in both development and production
    for env in ("development", "production"):
        for bad_wildcard in ("*", "https://*.etasp.example.com", "https://app.example.com, *"):
            with pytest.raises(ValueError, match="Wildcard"):
                Settings(APP_ENV=env, CORS_ORIGINS=bad_wildcard)

    # Reject invalid production CORS_ORIGINS & FRONTEND_BASE_URL variants
    bad_cors_values = [
        "",
        "http://app.etasp.example.com",
        "https://localhost:5173",
        "https://127.0.0.1:5173",
        "https://0.0.0.0:8443",
        "https://[::1]:5173",
        "https://tenant.localhost",
        "https://user:pass@app.etasp.example.com",
        "https://app.etasp.example.com/with-path",
        "https://app.etasp.example.com?query=1",
        "https://app.etasp.example.com#frag",
    ]
    for bad_origin in bad_cors_values:
        cfg = Settings(
            APP_ENV="production",
            CORS_ORIGINS=bad_origin,
            FRONTEND_BASE_URL="https://app.etasp.example.com",
        )
        with pytest.raises(ValueError):
            cfg.validate_production_security()

    bad_frontend_urls = [
        "",
        "http://app.etasp.example.com",
        "https://localhost:3000",
        "https://127.0.0.1:3000",
        "https://[::1]:3000",
        "https://user:pass@app.etasp.example.com",
    ]
    for bad_fe in bad_frontend_urls:
        cfg = Settings(
            APP_ENV="production",
            CORS_ORIGINS="https://app.etasp.example.com",
            FRONTEND_BASE_URL=bad_fe,
        )
        with pytest.raises(ValueError):
            cfg.validate_production_security()


def test_production_cors_middleware_https_only_and_credentials():
    # Verify real app middleware wiring retains allow_credentials=True and CSRF header exposure
    cors_layers = [m for m in main_module.app.user_middleware if m.cls is CORSMiddleware]
    assert len(cors_layers) == 1
    assert cors_layers[0].kwargs["allow_credentials"] is True
    assert "X-CSRF-Token" in cors_layers[0].kwargs["allow_headers"]
    assert "X-CSRF-Token" in cors_layers[0].kwargs["expose_headers"]

    prod_cfg = Settings(
        APP_ENV="production",
        CORS_ORIGINS="https://app.etasp.example.com,https://ops.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.prod.internal",
        SMTP_USERNAME="svc_mailer",
        SMTP_PASSWORD="smtp-test-password-val",
        SMTP_FROM_EMAIL="security@etasp.example.com",
        ALLOWED_EMAIL_DOMAINS="etasp.example.com",
    )
    prod_cfg.validate_production_security()

    cors_probe_app = FastAPI()
    cors_probe_app.add_middleware(
        CORSMiddleware,
        allow_origins=prod_cfg.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", prod_cfg.CSRF_HEADER_NAME],
        expose_headers=[prod_cfg.CSRF_HEADER_NAME],
    )

    @cors_probe_app.get("/ping")
    def ping():
        return {"ok": True}

    with TestClient(cors_probe_app) as probe:
        ok_preflight = probe.options(
            "/ping",
            headers={
                "Origin": "https://app.etasp.example.com",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Authorization, X-CSRF-Token",
            },
        )
        assert ok_preflight.status_code == 200
        assert ok_preflight.headers.get("access-control-allow-origin") == "https://app.etasp.example.com"
        assert ok_preflight.headers.get("access-control-allow-credentials") == "true"

        for blocked_origin in (
            "http://app.etasp.example.com",
            "http://localhost:5173",
            "https://untrusted.attacker.example",
        ):
            denied_preflight = probe.options(
                "/ping",
                headers={
                    "Origin": blocked_origin,
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert denied_preflight.headers.get("access-control-allow-origin") is None


def test_production_cookie_csrf_and_demo_user_suppression(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.core.database import Base
    from app.models.entities import User

    prod_cfg = Settings(
        APP_ENV="production",
        CORS_ORIGINS="https://app.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
        REFRESH_COOKIE_DOMAIN=".etasp.example.com",
        REFRESH_COOKIE_SECURE=False,
        SEED_DEMO_USERS=True,
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.prod.internal",
        SMTP_USERNAME="svc_mailer",
        SMTP_PASSWORD="smtp-test-password-val",
        SMTP_FROM_EMAIL="security@etasp.example.com",
        ALLOWED_EMAIL_DOMAINS="etasp.example.com",
    )
    prod_cfg.validate_production_security()
    assert prod_cfg.demo_accounts_enabled is False

    # Verify seed_all creates zero demo users when APP_ENV=production even if SEED_DEMO_USERS=True
    iso_db = tmp_path / "prod_no_demo_seed.db"
    eng = create_engine(f"sqlite:///{iso_db.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    IsoSession = sessionmaker(bind=eng, autocommit=False, autoflush=False)
    with patch.object(seed_module, "engine", eng), patch.object(
        seed_module, "SessionLocal", IsoSession
    ), patch.object(seed_module.config_module, "settings", prod_cfg):
        seed_module.seed_all()
    db = IsoSession()
    try:
        assert db.query(User).count() == 0
    finally:
        db.close()
        eng.dispose()

    # Verify production cookie flags & CSRF/Origin checks on login/refresh/logout
    with patch.object(main_module, "settings", prod_cfg), patch.object(
        auth_module, "settings", prod_cfg
    ), patch.object(main_module, "verify_production_schema", return_value=None):
        with TestClient(main_module.app, base_url="https://api.etasp.example.com") as prod_client:
            login_resp = prod_client.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": "AdminPass!2026"},
            )
            assert login_resp.status_code == 200
            csrf_tok = login_resp.headers.get("X-CSRF-Token")
            assert csrf_tok

            set_cookies = login_resp.headers.get_list("set-cookie")
            refresh_cookie = next(c for c in set_cookies if c.startswith("etasp_refresh_token="))
            csrf_cookie = next(c for c in set_cookies if c.startswith("etasp_csrf_token="))
            assert "HttpOnly" in refresh_cookie
            assert "Secure" in refresh_cookie
            assert "samesite=none" in refresh_cookie.lower()
            assert "Path=/api/v1/auth" in refresh_cookie
            assert "domain=.etasp.example.com" in refresh_cookie.lower()
            assert "Secure" in csrf_cookie
            assert "HttpOnly" not in csrf_cookie

            # Missing Origin/Referer or mismatched CSRF header rejected with 403
            assert (
                prod_client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_tok}).status_code
                == 403
            )
            assert (
                prod_client.post(
                    "/api/v1/auth/refresh",
                    headers={"X-CSRF-Token": "wrong-csrf", "Origin": "https://app.etasp.example.com"},
                ).status_code
                == 403
            )

            # Valid HTTPS Origin + double-submit CSRF rotates refresh cookie cleanly
            ok_refresh = prod_client.post(
                "/api/v1/auth/refresh",
                headers={"X-CSRF-Token": csrf_tok, "Origin": "https://app.etasp.example.com"},
            )
            assert ok_refresh.status_code == 200
            new_csrf = ok_refresh.headers.get("X-CSRF-Token")
            assert prod_client.post(
                "/api/v1/auth/logout",
                headers={"X-CSRF-Token": new_csrf, "Origin": "https://app.etasp.example.com"},
            ).status_code == 200


def test_production_jwt_expiry_and_redis_fail_closed_rate_limit_and_revocation(client, db_session):
    from app.core import security as security_module

    # Verify configurable JWT access expiry & expired/wrong-type rejection
    jwt_cfg = Settings(ACCESS_TOKEN_EXPIRE_MINUTES=15, SECRET_KEY="unit-test-secret-at-least-32-bytes-long")
    with patch.object(security_module, "settings", jwt_cfg):
        tok = create_access_token(subject="admin", role="Admin", user_id=1, token_version=0)
        claims = decode_access_token(tok)
        assert claims is not None
        assert claims["exp"] - claims["iat"] == 15 * 60

        expired_tok = create_access_token(
            subject="admin",
            role="Admin",
            user_id=1,
            token_version=0,
            expires_delta=timedelta(seconds=-10),
        )
        assert decode_access_token(expired_tok) is None

    # Protected route rejects expired access JWT
    real_expired = create_access_token(
        subject="admin",
        role="Admin",
        user_id=1,
        token_version=0,
        expires_delta=timedelta(seconds=-5),
    )
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {real_expired}"}).status_code == 401

    # Production DistributedRateLimiter forces fail_closed=True even if RATE_LIMIT_FAIL_CLOSED=False
    prod_rl = DistributedRateLimiter(
        backend="redis",
        redis_url="redis://127.0.0.1:1/0",
        max_requests=240,
        window_seconds=60,
        auth_max_requests=20,
        auth_window_seconds=60,
        fail_closed=False,
        app_env="production",
    )
    assert prod_rl.fail_closed is True

    orig_limiter = core_middleware.rate_limiter
    core_middleware.rate_limiter = prod_rl
    try:
        # Health endpoints remain exempt for orchestrator readiness probes
        assert client.get("/health").status_code == 200
        assert client.get("/api/v1/health").status_code == 200

        # Protected API and auth endpoints fail closed with HTTP 503
        api_res = client.get("/api/v1/tools")
        assert api_res.status_code == 503
        assert "Retry-After" in api_res.headers
        assert client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass!2026"}).status_code == 503
    finally:
        core_middleware.rate_limiter = orig_limiter

    rl_audit = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.event_type == "RATE_LIMIT_BACKEND_UNAVAILABLE")
        .order_by(AuditEvent.id.desc())
        .first()
    )
    assert rl_audit is not None
    assert rl_audit.severity == "High"

    # Production TokenRevocationStore forces backend='redis' and fail_closed=True
    prod_rev = TokenRevocationStore(
        backend="memory",
        redis_url="",
        fail_closed=False,
        app_env="production",
    )
    assert prod_rev.backend == "redis"
    assert prod_rev.fail_closed is True
    with pytest.raises(TokenRevocationUnavailableError):
        prod_rev.is_revoked("some-jti")
    with pytest.raises(TokenRevocationUnavailableError):
        prod_rev.revoke_jti("some-jti", 60)

    # API deps fails closed cleanly (503) if Redis revocation store is unavailable during request
    login_r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass!2026"})
    assert login_r.status_code == 200
    tok = login_r.json()["access_token"]
    with patch.object(revocation_module, "token_revocation_store", prod_rev):
        me_503 = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"})
        assert me_503.status_code == 503


def test_postgresql_alembic_offline_migration_sql():
    env = dict(
        os.environ,
        DATABASE_URL="postgresql+psycopg2://offline_user:offline_pass@127.0.0.1:5432/offline_only",
    )
    proc = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", "head", "--sql"],
        cwd=str(BACKEND_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"Alembic offline SQL failed:\nSTDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
    sql_out = proc.stdout
    stderr_out = proc.stderr

    assert "PostgresqlImpl" in stderr_out
    assert "BEGIN;" in sql_out and "COMMIT;" in sql_out
    assert "CREATE TABLE roles" in sql_out
    assert "CREATE TABLE permissions" in sql_out
    assert "CREATE TABLE users" in sql_out
    assert "CREATE TABLE authorization_decisions" in sql_out
    assert "CREATE TABLE audit_events" in sql_out
    assert "CREATE TABLE auth_action_tokens" in sql_out
    assert "CREATE TABLE refresh_sessions" in sql_out
    assert "id SERIAL NOT NULL" in sql_out
    assert "TIMESTAMP WITH TIME ZONE" in sql_out
    assert "ALTER TABLE authorization_decisions ADD COLUMN ticket_id" in sql_out
    assert "ALTER TABLE authorization_decisions ADD COLUMN execution_status" in sql_out
    assert "ALTER TABLE users ADD COLUMN account_status" in sql_out
    assert "ALTER TABLE users ADD COLUMN token_version" in sql_out
    assert "ALTER TABLE users ALTER COLUMN hashed_password DROP NOT NULL" in sql_out
    assert "UPDATE users SET account_status='active'" in sql_out
    assert "UPDATE alembic_version SET version_num='3fd28e17b657'" in sql_out


def test_smtp_starttls_ssl_and_local_socket_failure_paths(caplog):
    # 1. STARTTLS path (port 587, use_tls=True, use_ssl=False)
    tls_cfg = Settings(
        _env_file=None,
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.prod.example.com",
        SMTP_PORT=587,
        SMTP_USERNAME="tls_user",
        SMTP_PASSWORD="tls_secret_password_123",
        SMTP_FROM_EMAIL="security@company.com",
        SMTP_USE_TLS=True,
        SMTP_USE_SSL=False,
        FRONTEND_BASE_URL="https://app.etasp.example.com",
    )
    mock_tls = MagicMock()
    tls_ctx = MagicMock()
    tls_ctx.__enter__.return_value = mock_tls
    tls_ctx.__exit__.return_value = False

    with patch("app.services.email_service.smtplib.SMTP", return_value=tls_ctx) as smtp_cls, patch(
        "app.services.email_service.smtplib.SMTP_SSL"
    ) as ssl_cls:
        EmailService.from_settings(tls_cfg).send_verification_email(
            to_email="emp@company.com",
            username="emp",
            token="verify-tok-123",
        )
        smtp_cls.assert_called_once_with("smtp.prod.example.com", 587, timeout=10)
        ssl_cls.assert_not_called()
        assert mock_tls.ehlo.call_count == 2
        mock_tls.starttls.assert_called_once()
        mock_tls.login.assert_called_once_with("tls_user", "tls_secret_password_123")
        mock_tls.send_message.assert_called_once()
        sent_mime = mock_tls.send_message.call_args.args[0]
        assert sent_mime["To"] == "emp@company.com"
        assert "security@company.com" in sent_mime["From"]

    # 2. Implicit SSL path (port 465, use_ssl=True)
    ssl_cfg = Settings(
        _env_file=None,
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.prod.example.com",
        SMTP_PORT=465,
        SMTP_USERNAME="ssl_user",
        SMTP_PASSWORD="ssl_secret_password_456",
        SMTP_FROM_EMAIL="security@company.com",
        SMTP_USE_TLS=False,
        SMTP_USE_SSL=True,
        FRONTEND_BASE_URL="https://app.etasp.example.com",
    )
    mock_ssl = MagicMock()
    ssl_ctx = MagicMock()
    ssl_ctx.__enter__.return_value = mock_ssl
    ssl_ctx.__exit__.return_value = False

    with patch("app.services.email_service.smtplib.SMTP_SSL", return_value=ssl_ctx) as ssl_cls, patch(
        "app.services.email_service.smtplib.SMTP"
    ) as smtp_cls:
        EmailService.from_settings(ssl_cfg).send_password_reset_email(
            to_email="emp@company.com",
            username="emp",
            token="reset-tok-456",
        )
        ssl_cls.assert_called_once_with("smtp.prod.example.com", 465, timeout=10)
        smtp_cls.assert_not_called()
        mock_ssl.starttls.assert_not_called()
        mock_ssl.login.assert_called_once_with("ssl_user", "ssl_secret_password_456")
        mock_ssl.send_message.assert_called_once()

    # 3. Ephemeral isolated loopback SMTP listener verifying real MIME delivery & TLS-rejection redaction
    received_payloads = []

    class _LoopbackSMTPHandler(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"220 localhost ESMTP ETASP-Test\r\n")
            in_data = False
            chunks = []
            while True:
                line = self.rfile.readline()
                if not line:
                    break
                if in_data:
                    if line in (b".\r\n", b".\n"):
                        in_data = False
                        received_payloads.append(b"".join(chunks).decode("utf-8", errors="replace"))
                        chunks.clear()
                        self.wfile.write(b"250 2.0.0 Ok\r\n")
                    else:
                        chunks.append(line)
                    continue
                upper = line.decode("ascii", errors="ignore").strip().upper()
                if upper.startswith("EHLO") or upper.startswith("HELO"):
                    self.wfile.write(b"250-localhost\r\n250 AUTH PLAIN LOGIN\r\n")
                elif upper.startswith("STARTTLS"):
                    self.wfile.write(b"454 TLS not enabled on loopback stub\r\n")
                elif upper.startswith("MAIL FROM") or upper.startswith("RCPT TO"):
                    self.wfile.write(b"250 Ok\r\n")
                elif upper.startswith("DATA"):
                    in_data = True
                    self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                elif upper.startswith("QUIT"):
                    self.wfile.write(b"221 Bye\r\n")
                    break
                else:
                    self.wfile.write(b"250 Ok\r\n")

    class _ReusableTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    with _ReusableTCPServer(("127.0.0.1", 0), _LoopbackSMTPHandler) as srv:
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # 3a. Real TCP MIME transmission (plain loopback mode)
            plain_cfg = Settings(
                _env_file=None,
                EMAIL_BACKEND="smtp",
                SMTP_HOST="127.0.0.1",
                SMTP_PORT=port,
                SMTP_USE_TLS=False,
                SMTP_USE_SSL=False,
                FRONTEND_BASE_URL="https://app.etasp.example.com",
            )
            EmailService.from_settings(plain_cfg).send_invitation_email(
                to_email="new@company.com",
                username="newemp",
                role_name="Viewer",
                token="loopback-inv-token",
                invited_by="admin",
            )
            assert len(received_payloads) == 1
            import email as std_email

            parsed_msg = std_email.message_from_string(received_payloads[0])
            decoded_parts = [
                part.get_payload(decode=True).decode("utf-8")
                for part in parsed_msg.walk()
                if part.get_content_maintype() == "text"
            ]
            combined_body = "\n".join(decoded_parts)
            assert "https://app.etasp.example.com/accept-invite?token=loopback-inv-token" in combined_body

            # 3b. STARTTLS rejected -> fails safely with EmailDeliveryError and zero password leakage
            caplog.clear()
            fail_tls_cfg = Settings(
                _env_file=None,
                EMAIL_BACKEND="smtp",
                SMTP_HOST="127.0.0.1",
                SMTP_PORT=port,
                SMTP_USERNAME="loopback_user",
                SMTP_PASSWORD="never-leak-loopback-password",
                SMTP_USE_TLS=True,
                SMTP_USE_SSL=False,
            )
            with caplog.at_level(logging.ERROR, logger="etasp.email"):
                with pytest.raises(EmailDeliveryError) as exc_info:
                    EmailService.from_settings(fail_tls_cfg).send_verification_email(
                        to_email="new@company.com",
                        username="newemp",
                        token="loopback-verify-token",
                    )
            assert "never-leak-loopback-password" not in str(exc_info.value)
            assert "never-leak-loopback-password" not in caplog.text
        finally:
            srv.shutdown()


def test_production_secret_key_validation_and_dev_fallback_boundary(monkeypatch):
    from app.core import security as security_module

    # Ensure environment / .env do not mask missing SECRET_KEY scenarios
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("ETASP_RUNTIME_SECRET", raising=False)

    # 1. Missing SECRET_KEY in production must NOT receive dev fallback and fails startup validation
    missing_prod = Settings(
        _env_file=None,
        APP_ENV="production",
        CORS_ORIGINS="https://app.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
    )
    assert missing_prod.SECRET_KEY == ""
    with pytest.raises(ValueError, match="explicitly configured"):
        missing_prod.validate_production_security()
    with patch.object(main_module, "settings", missing_prod):
        with pytest.raises(ValueError, match="explicitly configured"):
            with TestClient(main_module.app):
                pass

    for blank in ("", "   "):
        blank_prod = Settings(
            _env_file=None,
            APP_ENV="production",
            SECRET_KEY=blank,
            CORS_ORIGINS="https://app.etasp.example.com",
            FRONTEND_BASE_URL="https://app.etasp.example.com",
        )
        with pytest.raises(ValueError, match="explicitly configured"):
            blank_prod.validate_production_security()

    # 2. Development fallback works in dev/test, and is strictly rejected if reused in production
    dev_cfg = Settings(_env_file=None, APP_ENV="development")
    dev_cfg.validate_production_security()
    assert len(dev_cfg.SECRET_KEY) >= 32
    with patch.object(security_module, "settings", dev_cfg):
        dev_jwt = create_access_token(subject="devuser", role="Viewer", user_id=2, token_version=0)
        assert decode_access_token(dev_jwt)["sub"] == "devuser"

    reused_fallback_prod = Settings(
        _env_file=None,
        APP_ENV="production",
        SECRET_KEY=dev_cfg.SECRET_KEY,
        CORS_ORIGINS="https://app.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
    )
    with pytest.raises(ValueError, match="development fallback"):
        reused_fallback_prod.validate_production_security()

    # ETASP_RUNTIME_SECRET is ignored in production when SECRET_KEY is omitted, and rejected if copied
    monkeypatch.setenv("ETASP_RUNTIME_SECRET", "runtime-dev-only-secret-key-at-least-32-chars")
    omitted_with_runtime_env = Settings(
        _env_file=None,
        APP_ENV="production",
        CORS_ORIGINS="https://app.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
    )
    assert omitted_with_runtime_env.SECRET_KEY == ""
    with pytest.raises(ValueError, match="explicitly configured"):
        omitted_with_runtime_env.validate_production_security()

    copied_runtime_env = Settings(
        _env_file=None,
        APP_ENV="production",
        SECRET_KEY="runtime-dev-only-secret-key-at-least-32-chars",
        CORS_ORIGINS="https://app.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
    )
    with pytest.raises(ValueError, match="development fallback"):
        copied_runtime_env.validate_production_security()
    monkeypatch.delenv("ETASP_RUNTIME_SECRET", raising=False)

    # 3. Known placeholder, short, and low-entropy weak secrets rejected without leaking the secret value
    weak_candidates = [
        "etasp-local-docker-dev-secret-replace-in-prod-32chars",
        "CHANGE_ME_GENERATE_STRONG_RANDOM_SECRET_AT_LEAST_32_CHARS",
        "dev-secret-key",
        "changeme",
        "my-custom-placeholder-key-at-least-32-chars",
        "short-weak-secret-123",
        "a" * 64,
        "0123456789" * 4,
        "0" * 34 + "123456789a",
    ]
    for candidate in weak_candidates:
        weak_cfg = Settings(
            _env_file=None,
            APP_ENV="production",
            SECRET_KEY=candidate,
            CORS_ORIGINS="https://app.etasp.example.com",
            FRONTEND_BASE_URL="https://app.etasp.example.com",
        )
        with pytest.raises(ValueError) as exc_info:
            weak_cfg.validate_production_security()
        assert candidate not in str(exc_info.value)

    # 4. Cryptographically strong generated secrets pass production validation
    for strong_secret in (secrets.token_urlsafe(32), secrets.token_urlsafe(48), secrets.token_hex(32)):
        strong_cfg = Settings(
            _env_file=None,
            APP_ENV="production",
            SECRET_KEY=strong_secret,
            CORS_ORIGINS="https://app.etasp.example.com",
            FRONTEND_BASE_URL="https://app.etasp.example.com",
            EMAIL_BACKEND="smtp",
            SMTP_HOST="smtp.prod.internal",
            SMTP_USERNAME="svc_mailer",
            SMTP_PASSWORD="smtp-test-password-val",
            SMTP_FROM_EMAIL="security@etasp.example.com",
            ALLOWED_EMAIL_DOMAINS="etasp.example.com",
        )
        strong_cfg.validate_production_security()


def test_production_smtp_and_domain_startup_validation():
    base_kwargs = dict(
        _env_file=None,
        APP_ENV="production",
        SECRET_KEY=secrets.token_urlsafe(48),
        CORS_ORIGINS="https://app.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.gmail.com",
        SMTP_PORT=587,
        SMTP_USERNAME="secops@gmail.com",
        SMTP_PASSWORD="app-password-sample-value",
        SMTP_FROM_EMAIL="secops@gmail.com",
        SMTP_USE_TLS=True,
        SMTP_USE_SSL=False,
        ALLOWED_EMAIL_DOMAINS="gmail.com",
    )
    # Valid Gmail STARTTLS production settings pass
    Settings(**base_kwargs).validate_production_security()

    bad_cases = [
        ({"EMAIL_BACKEND": "memory"}, "EMAIL_BACKEND"),
        ({"SMTP_HOST": ""}, "SMTP_HOST"),
        ({"SMTP_USERNAME": ""}, "SMTP_USERNAME"),
        ({"SMTP_PASSWORD": ""}, "SMTP_PASSWORD"),
        ({"SMTP_USE_TLS": True, "SMTP_USE_SSL": True}, "simultaneously"),
        ({"SMTP_USE_TLS": False, "SMTP_USE_SSL": False}, "SMTP_USE_TLS"),
        ({"SMTP_FROM_EMAIL": ""}, "SMTP_FROM_EMAIL"),
        ({"SMTP_FROM_EMAIL": "not-an-email"}, "SMTP_FROM_EMAIL"),
        ({"SMTP_FROM_EMAIL": "no-reply@etasp.local"}, "SMTP_FROM_EMAIL"),
        ({"ALLOWED_EMAIL_DOMAINS": ""}, "ALLOWED_EMAIL_DOMAINS"),
    ]
    for overrides, match_text in bad_cases:
        cfg = Settings(**{**base_kwargs, **overrides})
        with pytest.raises(ValueError, match=match_text) as exc_info:
            cfg.validate_production_security()
        assert "app-password-sample-value" not in str(exc_info.value)

    # Non-production must also reject simultaneous TLS + SSL when SMTP is selected
    dev_both = Settings(
        _env_file=None,
        APP_ENV="development",
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.gmail.com",
        SMTP_USE_TLS=True,
        SMTP_USE_SSL=True,
    )
    with pytest.raises(ValueError, match="simultaneously"):
        dev_both.validate_production_security()
    with pytest.raises(EmailDeliveryError, match="simultaneously"):
        EmailService.from_settings(dev_both).send_verification_email(
            to_email="user@gmail.com",
            username="user",
            token="tok-123",
        )


def test_multiple_production_workers_share_explicit_secret_without_exposure():
    shared_secret = secrets.token_urlsafe(48)
    expected_fp = hashlib.sha256(shared_secret.encode("utf-8")).hexdigest()

    worker_env = dict(
        os.environ,
        APP_ENV="production",
        SECRET_KEY=shared_secret,
        CORS_ORIGINS="https://app.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.prod.internal",
        SMTP_USERNAME="svc_mailer",
        SMTP_PASSWORD="smtp-test-password-val",
        SMTP_FROM_EMAIL="security@etasp.example.com",
        ALLOWED_EMAIL_DOMAINS="etasp.example.com",
    )

    # Worker 1 loads Settings, validates production config, and signs an access JWT without logging SECRET_KEY
    worker1_code = "\n".join(
        [
            "import hashlib",
            "from unittest.mock import patch",
            "from app.core.config import Settings",
            "import app.core.security as sec",
            "cfg = Settings(_env_file=None)",
            "cfg.validate_production_security()",
            "fp = hashlib.sha256(cfg.SECRET_KEY.encode('utf-8')).hexdigest()",
            "with patch.object(sec, 'settings', cfg):",
            "    tok = sec.create_access_token(subject='prod_worker', role='Admin', user_id=7, token_version=1)",
            "print(fp + '|' + tok)",
        ]
    )
    p1 = subprocess.run(
        [sys.executable, "-c", worker1_code],
        cwd=str(BACKEND_DIR),
        env=worker_env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert p1.returncode == 0, p1.stderr
    assert shared_secret not in p1.stdout and shared_secret not in p1.stderr
    fp1, worker1_jwt = p1.stdout.strip().split("|", 1)
    assert fp1 == expected_fp

    # Worker 2 (separate process) loads Settings independently and validates Worker 1's JWT
    worker2_code = "\n".join(
        [
            "import hashlib, sys",
            "from unittest.mock import patch",
            "from app.core.config import Settings",
            "import app.core.security as sec",
            "cfg = Settings(_env_file=None)",
            "cfg.validate_production_security()",
            "fp = hashlib.sha256(cfg.SECRET_KEY.encode('utf-8')).hexdigest()",
            "with patch.object(sec, 'settings', cfg):",
            "    claims = sec.decode_access_token(sys.argv[1])",
            "assert claims is not None and claims['sub'] == 'prod_worker' and claims['uid'] == 7",
            "print(fp)",
        ]
    )
    p2 = subprocess.run(
        [sys.executable, "-c", worker2_code, worker1_jwt],
        cwd=str(BACKEND_DIR),
        env=worker_env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert p2.returncode == 0, p2.stderr
    assert shared_secret not in p2.stdout and shared_secret not in p2.stderr
    assert p2.stdout.strip() == expected_fp


def _run_isolated_alembic_upgrade(db_path: Path, revision: str = "head") -> None:
    from alembic import command as alembic_command
    from alembic.config import Config as AlembicConfig
    from app.core import config as config_module

    alembic_cfg = AlembicConfig(str(BACKEND_DIR / "alembic.ini"))
    alembic_cfg.set_main_option("path_separator", "os")
    alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    with patch.object(config_module.settings, "DATABASE_URL", f"sqlite:///{db_path.as_posix()}"):
        alembic_command.upgrade(alembic_cfg, revision)


def test_openapi_swagger_and_redoc_disabled_only_in_production(client, monkeypatch, tmp_path):
    from sqlalchemy import create_engine

    # 1. Active development/test client keeps /docs, /redoc, and /openapi.json enabled
    assert main_module.app.docs_url == "/docs"
    assert main_module.app.redoc_url == "/redoc"
    assert main_module.app.openapi_url == "/openapi.json"
    assert client.get("/docs").status_code == 200
    assert client.get("/redoc").status_code == 200
    assert client.get("/openapi.json").status_code == 200
    assert client.get("/health").status_code == 200

    # Explicit non-production profiles preserve documentation endpoints
    for env_name in ("development", "testing"):
        non_prod_cfg = Settings(
            _env_file=None,
            APP_ENV=env_name,
            SECRET_KEY=secrets.token_urlsafe(48),
        )
        non_prod_app = main_module.create_app(non_prod_cfg)
        assert non_prod_app.docs_url == "/docs"
        assert non_prod_app.redoc_url == "/redoc"
        assert non_prod_app.openapi_url == "/openapi.json"
        with TestClient(non_prod_app) as np_client:
            assert np_client.get("/docs").status_code == 200
            assert np_client.get("/redoc").status_code == 200
            assert np_client.get("/openapi.json").status_code == 200
            assert np_client.get("/health").status_code == 200

    # 2. Production configuration uses an isolated migrated DB and disables /docs, /redoc, and /openapi.json (404)
    iso_prod_db = tmp_path / "prod_docs_check.db"
    _run_isolated_alembic_upgrade(iso_prod_db, "head")
    prod_eng = create_engine(f"sqlite:///{iso_prod_db.as_posix()}", connect_args={"check_same_thread": False})

    prod_cfg = Settings(
        _env_file=None,
        APP_ENV="PRODUCTION ",  # verifies case-insensitive stripped APP_ENV matching
        SECRET_KEY=secrets.token_urlsafe(48),
        CORS_ORIGINS="https://app.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.prod.internal",
        SMTP_PORT=587,
        SMTP_USERNAME="svc_mailer",
        SMTP_PASSWORD="smtp-test-password-val",
        SMTP_FROM_EMAIL="security@etasp.example.com",
        ALLOWED_EMAIL_DOMAINS="etasp.example.com",
    )
    assert prod_cfg.is_production is True

    # Ensure module-level settings resolution also builds with docs disabled without leaking state
    try:
        with monkeypatch.context() as mp:
            mp.setattr(main_module, "settings", prod_cfg)
            mp.setattr(main_module, "engine", prod_eng)
            prod_app = main_module.create_app()
            assert prod_app.docs_url is None
            assert prod_app.redoc_url is None
            assert prod_app.openapi_url is None

            with TestClient(prod_app) as prod_client:
                assert prod_client.get("/docs").status_code == 404
                assert prod_client.get("/redoc").status_code == 404
                assert prod_client.get("/openapi.json").status_code == 404
                # Health and API routes continue functioning normally
                assert prod_client.get("/health").status_code == 200
                assert prod_client.get("/api/v1/health").status_code == 200
                assert prod_client.get("/api/v1/tools").status_code == 401
    finally:
        prod_eng.dispose()

    # Confirm no env leakage to active module app
    assert main_module.app.docs_url == "/docs"
    assert main_module.app.redoc_url == "/redoc"
    assert main_module.app.openapi_url == "/openapi.json"


def test_production_startup_disables_create_all_and_enforces_alembic_schema(tmp_path):
    from sqlalchemy import create_engine, inspect
    from app.core.database import Base

    prod_cfg = Settings(
        _env_file=None,
        APP_ENV="production",
        SECRET_KEY=secrets.token_urlsafe(48),
        CORS_ORIGINS="https://app.etasp.example.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.prod.internal",
        SMTP_PORT=587,
        SMTP_USERNAME="svc_mailer",
        SMTP_PASSWORD="smtp-test-password-val",
        SMTP_FROM_EMAIL="security@etasp.example.com",
        ALLOWED_EMAIL_DOMAINS="etasp.example.com",
    )

    # 1. Empty unmigrated DB in production: create_all is NOT called and startup fails safely
    empty_db = tmp_path / "empty_prod.db"
    empty_eng = create_engine(f"sqlite:///{empty_db.as_posix()}", connect_args={"check_same_thread": False})
    try:
        prod_app = main_module.create_app(prod_cfg)
        with patch.object(main_module, "engine", empty_eng), patch.object(
            Base.metadata, "create_all"
        ) as create_all_mock:
            with pytest.raises(RuntimeError, match="alembic upgrade head"):
                with TestClient(prod_app):
                    pass
            create_all_mock.assert_not_called()
        assert inspect(empty_eng).get_table_names() == []
    finally:
        empty_eng.dispose()

    # 2. Tables created via create_all WITHOUT alembic_version: production fails safely
    unstamped_db = tmp_path / "unstamped_prod.db"
    unstamped_eng = create_engine(f"sqlite:///{unstamped_db.as_posix()}", connect_args={"check_same_thread": False})
    try:
        Base.metadata.create_all(bind=unstamped_eng)
        prod_app = main_module.create_app(prod_cfg)
        with patch.object(main_module, "engine", unstamped_eng):
            with pytest.raises(RuntimeError, match="alembic upgrade head"):
                with TestClient(prod_app):
                    pass
    finally:
        unstamped_eng.dispose()

    # 3. Stale Alembic revision (not head): production fails safely without mutating DB
    stale_db = tmp_path / "stale_prod.db"
    _run_isolated_alembic_upgrade(stale_db, "9f722b782a28")
    stale_eng = create_engine(f"sqlite:///{stale_db.as_posix()}", connect_args={"check_same_thread": False})
    try:
        prod_app = main_module.create_app(prod_cfg)
        with patch.object(main_module, "engine", stale_eng):
            with pytest.raises(RuntimeError, match="does not match Alembic head"):
                with TestClient(prod_app):
                    pass
    finally:
        stale_eng.dispose()

    # 4. Isolated DB migrated to Alembic head: production starts cleanly WITHOUT calling create_all
    migrated_db = tmp_path / "migrated_prod.db"
    _run_isolated_alembic_upgrade(migrated_db, "head")
    migrated_eng = create_engine(f"sqlite:///{migrated_db.as_posix()}", connect_args={"check_same_thread": False})
    try:
        prod_app = main_module.create_app(prod_cfg)
        with patch.object(main_module, "engine", migrated_eng), patch.object(
            Base.metadata, "create_all"
        ) as create_all_mock:
            with TestClient(prod_app) as prod_client:
                assert prod_client.get("/health").status_code == 200
            create_all_mock.assert_not_called()
    finally:
        migrated_eng.dispose()

    # 5. Development mode retains automatic create_all initialization on standalone empty DB
    dev_db = tmp_path / "dev_auto_init.db"
    dev_eng = create_engine(f"sqlite:///{dev_db.as_posix()}", connect_args={"check_same_thread": False})
    try:
        dev_cfg = Settings(_env_file=None, APP_ENV="development", SECRET_KEY=secrets.token_urlsafe(48))
        dev_app = main_module.create_app(dev_cfg)
        with patch.object(main_module, "engine", dev_eng):
            with TestClient(dev_app) as dev_client:
                assert dev_client.get("/health").status_code == 200
        assert "users" in inspect(dev_eng).get_table_names()
    finally:
        dev_eng.dispose()
