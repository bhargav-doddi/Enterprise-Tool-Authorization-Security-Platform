import logging
from unittest.mock import MagicMock, patch
import pytest

from app.core.config import Settings
from app.services.email_service import EmailDeliveryError, EmailService, SMTPEmailSender


def test_enterprise_auth_settings_defaults_and_production_demo_guard(monkeypatch):
    monkeypatch.delenv("SEED_DEMO_USERS", raising=False)
    monkeypatch.delenv("ALLOWED_EMAIL_DOMAINS", raising=False)
    dev_settings = Settings(_env_file=None, APP_ENV="development")
    assert dev_settings.SEED_DEMO_USERS is False
    assert dev_settings.allowed_email_domains_list == []
    assert dev_settings.demo_accounts_enabled is False
    assert dev_settings.refresh_cookie_secure is False
    assert dev_settings.refresh_cookie_samesite == "lax"

    # Even if SEED_DEMO_USERS=True is passed, demo accounts stay disabled
    forced_demo = Settings(_env_file=None, APP_ENV="development", SEED_DEMO_USERS=True)
    assert forced_demo.demo_accounts_enabled is False

    custom_domains = Settings(_env_file=None, ALLOWED_EMAIL_DOMAINS=" @Acme.COM , sec.example.org ")
    assert custom_domains.allowed_email_domains_list == ["acme.com", "sec.example.org"]

    # Production MUST never expose demo accounts and MUST enforce Secure cookies
    prod_settings = Settings(
        APP_ENV="production",
        SEED_DEMO_USERS=True,
        REFRESH_COOKIE_SECURE=False,
        SMTP_HOST="smtp.acme.internal",
        SMTP_PORT=587,
        SMTP_USERNAME="mailer",
        SMTP_PASSWORD="super-secret-smtp-password",
    )
    assert prod_settings.is_production is True
    assert prod_settings.demo_accounts_enabled is False
    assert prod_settings.refresh_cookie_secure is True
    assert "super-secret-smtp-password" not in prod_settings.sanitized_smtp_target
    assert "mailer" not in prod_settings.sanitized_smtp_target
    assert prod_settings.sanitized_smtp_target == "smtp.acme.internal:587"


def test_email_service_in_memory_templates_and_no_token_logging(caplog):
    svc = EmailService(backend="memory", frontend_base_url="https://app.etasp.local/")
    raw_verify_token = "raw-verify-token-secret-123"
    raw_invite_token = "raw-invite-token-secret-456"
    raw_reset_token = "raw-reset-token-secret-789"

    with caplog.at_level(logging.INFO, logger="etasp.email"):
        v_msg = svc.send_verification_email(
            to_email="alice@company.com",
            username="alice",
            token=raw_verify_token,
        )
        i_msg = svc.send_invitation_email(
            to_email="bob@etasp.local",
            username="bob",
            role_name="Security Analyst",
            token=raw_invite_token,
            invited_by="admin",
        )
        r_msg = svc.send_password_reset_email(
            to_email="alice@company.com",
            username="alice",
            token=raw_reset_token,
        )
        s_msg = svc.send_account_status_email(
            to_email="alice@company.com",
            username="alice",
            status_label="Active",
        )
        pw_msg = svc.send_password_changed_email(
            to_email="alice@company.com",
            username="alice",
        )

    assert "https://app.etasp.local/verify-email?token=raw-verify-token-secret-123" in v_msg.text_body
    assert "https://app.etasp.local/accept-invite?token=raw-invite-token-secret-456" in i_msg.text_body
    assert "Security Analyst" in i_msg.text_body
    assert "https://app.etasp.local/reset-password?token=raw-reset-token-secret-789" in r_msg.text_body
    assert "Active" in s_msg.text_body
    assert pw_msg.template_type == "password_changed"
    assert "password for your ETASP account" in pw_msg.text_body
    assert "contact your ETASP Administrator" in pw_msg.text_body
    assert "contact your ETASP Administrator" in pw_msg.html_body

    assert len(svc.outbox.list_messages()) == 5
    assert len(svc.outbox.list_messages(to_email="alice@company.com")) == 4

    # Ensure raw tokens are never logged
    for secret in (raw_verify_token, raw_invite_token, raw_reset_token):
        assert secret not in caplog.text

    svc.outbox.clear()
    assert len(svc.outbox.list_messages()) == 0


def test_email_service_smtp_mode_requires_host_and_sends_securely(caplog):
    no_host_cfg = Settings(EMAIL_BACKEND="smtp", SMTP_HOST="")
    svc_missing = EmailService.from_settings(no_host_cfg)
    with pytest.raises(EmailDeliveryError):
        svc_missing.send_verification_email(to_email="a@etasp.local", username="a", token="tok")

    smtp_cfg = Settings(
        EMAIL_BACKEND="smtp",
        SMTP_HOST="smtp.etasp.local",
        SMTP_PORT=587,
        SMTP_USERNAME="smtp_user",
        SMTP_PASSWORD="smtp_secret_password_value",
        SMTP_USE_TLS=True,
        SMTP_USE_SSL=False,
    )
    svc = EmailService.from_settings(smtp_cfg)
    mock_smtp = MagicMock()
    mock_ctx = MagicMock()
    mock_ctx.__enter__.return_value = mock_smtp
    mock_ctx.__exit__.return_value = False

    with patch("app.services.email_service.smtplib.SMTP", return_value=mock_ctx) as smtp_cls:
        svc.send_invitation_email(
            to_email="newemp@company.com",
            username="newemp",
            role_name="Viewer",
            token="inv-tok-1",
            invited_by="admin",
        )
        smtp_cls.assert_called_once_with("smtp.etasp.local", 587, timeout=10)
        mock_smtp.starttls.assert_called_once()
        mock_smtp.login.assert_called_once_with("smtp_user", "smtp_secret_password_value")
        mock_smtp.send_message.assert_called_once()

    # Simulate SMTP connection error -> raises EmailDeliveryError without leaking password
    with caplog.at_level(logging.ERROR, logger="etasp.email"):
        with patch("app.services.email_service.smtplib.SMTP", side_effect=OSError("Connection refused")):
            with pytest.raises(EmailDeliveryError):
                SMTPEmailSender(smtp_cfg).send(
                    svc.outbox.list_messages()[0]
                    if svc.outbox.list_messages()
                    else EmailService(backend="memory").send_account_status_email(
                        to_email="x@etasp.local", username="x", status_label="Active"
                    )
                )
    assert "smtp_secret_password_value" not in caplog.text


def test_seed_creates_zero_users_in_development_and_production(tmp_path):
    from pathlib import Path
    from alembic import command as alembic_command
    from alembic.config import Config as AlembicConfig
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app import main as main_module
    from app.core import config as config_module
    from app.models.entities import Role, Tool, User
    import seed as seed_module

    backend_dir = Path(__file__).resolve().parents[2] / "backend"

    for env_name in ("development", "production"):
        iso_db = tmp_path / f"{env_name}_seed_check.db"
        db_url = f"sqlite:///{iso_db.as_posix()}"
        if env_name == "production":
            alembic_cfg = AlembicConfig(str(backend_dir / "alembic.ini"))
            alembic_cfg.set_main_option("path_separator", "os")
            alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
            with patch.object(config_module.settings, "DATABASE_URL", db_url):
                alembic_command.upgrade(alembic_cfg, "head")

        eng = create_engine(db_url, connect_args={"check_same_thread": False})
        IsoSession = sessionmaker(bind=eng, autocommit=False, autoflush=False)
        env_cfg = Settings(
            _env_file=None,
            APP_ENV=env_name,
            SEED_DEMO_USERS=True,
            CORS_ORIGINS="https://app.etasp.example.com" if env_name == "production" else "http://localhost:5173",
            FRONTEND_BASE_URL="https://app.etasp.example.com" if env_name == "production" else "http://localhost:5173",
            SECRET_KEY="test-suite-ephemeral-secret-key-at-least-32-bytes-long",
            EMAIL_BACKEND="smtp" if env_name == "production" else "memory",
            SMTP_HOST="smtp.prod.internal" if env_name == "production" else "",
            SMTP_USERNAME="svc_mailer" if env_name == "production" else "",
            SMTP_PASSWORD="smtp-test-password-val" if env_name == "production" else "",
            SMTP_FROM_EMAIL="security@etasp.example.com" if env_name == "production" else "no-reply@etasp.local",
            ALLOWED_EMAIL_DOMAINS="etasp.example.com" if env_name == "production" else "",
        )

        # Verify normal FastAPI startup (lifespan) creates zero users
        with patch.object(main_module, "engine", eng), patch.object(main_module, "settings", env_cfg):
            with TestClient(main_module.app) as startup_client:
                assert startup_client.get("/health").status_code == 200

        # Verify seed_all() seeds roles/tools/policies/settings but ZERO users
        with patch.object(seed_module, "engine", eng), patch.object(
            seed_module, "SessionLocal", IsoSession
        ):
            seed_module.seed_all()

        s = IsoSession()
        try:
            assert s.query(User).count() == 0, f"startup/seed_all() must not create demo users in {env_name}"
            assert s.query(Role).count() >= 4
            assert s.query(Tool).count() >= 10
        finally:
            s.close()
            eng.dispose()


def test_docker_compose_and_frontend_dockerfile_phase2_3_config():
    from pathlib import Path
    import yaml

    repo_root = Path(__file__).resolve().parents[2]
    compose = yaml.safe_load((repo_root / "docker-compose.yml").read_text(encoding="utf-8"))

    services = compose["services"]
    assert set(services.keys()) == {"postgres", "redis", "backend", "frontend"}
    assert "etasp_pgdata" in compose["volumes"]

    # Preserve existing ports & healthchecks
    assert "5433:5432" in services["postgres"]["ports"]
    assert "6379:6379" in services["redis"]["ports"]
    assert "8000:8000" in services["backend"]["ports"]
    assert "3000:80" in services["frontend"]["ports"]
    for svc_name in ("postgres", "redis", "backend"):
        assert "healthcheck" in services[svc_name]

    backend_env = services["backend"]["environment"]
    required_keys = {
        "APP_ENV",
        "SECRET_KEY",
        "DATABASE_URL",
        "CORS_ORIGINS",
        "RATE_LIMIT_BACKEND",
        "REDIS_URL",
        "RATE_LIMIT_REQUESTS",
        "RATE_LIMIT_WINDOW_SECONDS",
        "RATE_LIMIT_AUTH_REQUESTS",
        "RATE_LIMIT_AUTH_WINDOW_SECONDS",
        "RATE_LIMIT_FAIL_CLOSED",
        "TRUST_PROXY_HEADERS",
        "TRUSTED_PROXY_IPS",
        "ACCESS_TOKEN_EXPIRE_MINUTES",
        "REFRESH_TOKEN_EXPIRE_DAYS",
        "REFRESH_COOKIE_NAME",
        "REFRESH_COOKIE_PATH",
        "REFRESH_COOKIE_DOMAIN",
        "REFRESH_COOKIE_SECURE",
        "REFRESH_COOKIE_SAMESITE",
        "CSRF_COOKIE_NAME",
        "CSRF_HEADER_NAME",
        "ALLOWED_EMAIL_DOMAINS",
        "EMAIL_VERIFY_TOKEN_EXPIRE_HOURS",
        "INVITE_TOKEN_EXPIRE_HOURS",
        "PASSWORD_RESET_TOKEN_EXPIRE_MINUTES",
        "FRONTEND_BASE_URL",
        "SEED_DEMO_USERS",
        "EMAIL_BACKEND",
        "SMTP_HOST",
        "SMTP_PORT",
        "SMTP_USERNAME",
        "SMTP_PASSWORD",
        "SMTP_FROM_EMAIL",
        "SMTP_FROM_NAME",
        "SMTP_USE_TLS",
        "SMTP_USE_SSL",
        "SMTP_TIMEOUT_SECONDS",
        "REPORTS_DIR",
        "ATTACK_CORPUS_DIR",
    }
    missing = required_keys - set(backend_env.keys())
    assert not missing, f"Missing backend env vars in docker-compose.yml: {sorted(missing)}"

    # Ensure SMTP password uses empty variable interpolation rather than a hardcoded secret
    assert str(backend_env["SMTP_PASSWORD"]) == "${SMTP_PASSWORD:-}"
    assert "${SECRET_KEY" in str(backend_env["SECRET_KEY"])
    assert str(backend_env["SEED_DEMO_USERS"]) == "${SEED_DEMO_USERS:-false}"
    assert str(backend_env["ALLOWED_EMAIL_DOMAINS"]) == "${ALLOWED_EMAIL_DOMAINS:-}"

    # Frontend build args & Dockerfile
    fe_args = services["frontend"]["build"]["args"]
    assert "VITE_API_BASE_URL" in fe_args

    dockerfile_fe = (repo_root / "deployment" / "Dockerfile.frontend").read_text(encoding="utf-8")
    assert "ARG VITE_API_BASE_URL=" in dockerfile_fe
    assert "ENV VITE_API_BASE_URL=$VITE_API_BASE_URL" in dockerfile_fe
    assert dockerfile_fe.index("ARG VITE_API_BASE_URL=") < dockerfile_fe.index("RUN npm run build")
