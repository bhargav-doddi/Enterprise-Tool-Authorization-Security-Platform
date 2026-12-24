from concurrent.futures import ThreadPoolExecutor
import logging
import os
import re
import threading
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings
from app.core.database import Base
from app.core.security import hash_action_token
from app.models.entities import AuditEvent, AuthActionToken, Role, User
from app.services.bootstrap_service import (
    BootstrapAlreadyCompletedError,
    BootstrapDeliveryError,
    BootstrapValidationError,
    bootstrap_initial_admin,
    build_admin_role_query,
)
from app.services.email_service import EmailDeliveryError, EmailService
import bootstrap_admin as bootstrap_cli
import seed as seed_module


def _setup_isolated_prod_db(tmp_path, name="bootstrap_iso.db"):
    db_path = tmp_path / name
    eng = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15},
        future=True,
    )

    @event.listens_for(eng, "connect")
    def _fk(conn, _):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=eng)
    IsoSession = sessionmaker(bind=eng, autocommit=False, autoflush=False, future=True)

    prod_cfg = Settings(
        APP_ENV="production",
        SEED_DEMO_USERS=False,
        ALLOWED_EMAIL_DOMAINS="company.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
        CORS_ORIGINS="https://app.etasp.example.com",
        INVITE_TOKEN_EXPIRE_HOURS=48,
    )
    with patch.object(seed_module, "engine", eng), patch.object(
        seed_module, "SessionLocal", IsoSession
    ), patch.object(seed_module.config_module, "settings", prod_cfg):
        seed_module.seed_all()

    return eng, IsoSession, prod_cfg


def test_invitation_only_bootstrap_lifecycle_and_duplicate_prevention(tmp_path, caplog):
    eng, IsoSession, prod_cfg = _setup_isolated_prod_db(tmp_path)
    mailer = EmailService.from_settings(prod_cfg)
    mailer.outbox.clear()

    try:
        s = IsoSession()
        try:
            assert s.query(User).count() == 0

            # Missing ALLOWED_EMAIL_DOMAINS rejected safely
            empty_dom_cfg = Settings(
                APP_ENV="production",
                ALLOWED_EMAIL_DOMAINS="",
                FRONTEND_BASE_URL="https://app.etasp.example.com",
                CORS_ORIGINS="https://app.etasp.example.com",
            )
            with pytest.raises(BootstrapValidationError, match="ALLOWED_EMAIL_DOMAINS"):
                bootstrap_initial_admin(
                    s,
                    username="empty_dom_admin",
                    email="admin@company.com",
                    cfg=empty_dom_cfg,
                    email_svc=mailer,
                )

            # Disallowed domain rejected
            with pytest.raises(BootstrapValidationError, match="ALLOWED_EMAIL_DOMAINS"):
                bootstrap_initial_admin(
                    s,
                    username="sec_admin",
                    email="sec_admin@gmail.com",
                    cfg=prod_cfg,
                    email_svc=mailer,
                )

            # Successful one-time bootstrap creates passwordless invited Admin and hashes invite token
            with caplog.at_level(logging.INFO, logger="etasp"):
                admin_user = bootstrap_initial_admin(
                    s,
                    username="sec_admin",
                    email="Sec.Admin@company.com",
                    full_name="Security Admin",
                    cfg=prod_cfg,
                    email_svc=mailer,
                )

            assert admin_user.username == "sec_admin"
            assert admin_user.email == "sec.admin@company.com"
            assert admin_user.hashed_password is None
            assert admin_user.is_active is False
            assert admin_user.account_status == "invited"
            assert admin_user.email_verified is False

            msgs = mailer.outbox.list_messages(to_email="sec.admin@company.com")
            assert len(msgs) == 1
            m = re.search(r"token=([^\s]+)", msgs[0].text_body)
            assert m is not None
            raw_token = m.group(1)

            # Raw token never appears in logs or audit records
            assert raw_token not in caplog.text
            tok_row = (
                s.query(AuthActionToken)
                .filter(AuthActionToken.token_hash == hash_action_token(raw_token))
                .first()
            )
            assert tok_row is not None
            assert tok_row.token_type == "invite"

            created_audit = (
                s.query(AuditEvent)
                .filter(AuditEvent.event_type == "ADMIN_BOOTSTRAP_CREATED")
                .first()
            )
            assert created_audit is not None
            assert created_audit.authorization_result == "ALLOWED"
            assert raw_token not in str(created_audit.details)

            # Second bootstrap attempt MUST be blocked and audited
            with pytest.raises(BootstrapAlreadyCompletedError):
                bootstrap_initial_admin(
                    s,
                    username="rogue_admin",
                    email="rogue@company.com",
                    cfg=prod_cfg,
                    email_svc=mailer,
                )
            assert s.query(User).count() == 1
            blocked_audit = (
                s.query(AuditEvent)
                .filter(AuditEvent.event_type == "ADMIN_BOOTSTRAP_BLOCKED")
                .first()
            )
            assert blocked_audit is not None
            assert blocked_audit.severity == "High"
            assert blocked_audit.authorization_result == "DENIED"
        finally:
            s.close()
    finally:
        eng.dispose()


def test_concurrent_bootstrap_allows_strictly_one_admin(tmp_path):
    eng, IsoSession, prod_cfg = _setup_isolated_prod_db(tmp_path, "bootstrap_race.db")
    mailer = EmailService.from_settings(prod_cfg)
    mailer.outbox.clear()
    barrier = threading.Barrier(2)

    def attempt(idx: int):
        s = IsoSession()
        try:
            barrier.wait(timeout=5)
            u = bootstrap_initial_admin(
                s,
                username=f"race_admin_{idx}",
                email=f"race_admin_{idx}@company.com",
                cfg=prod_cfg,
                email_svc=mailer,
            )
            return ("created", u.id)
        except BootstrapAlreadyCompletedError:
            return ("blocked", None)
        finally:
            s.close()

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, (1, 2)))

        statuses = sorted(o[0] for o in outcomes)
        assert statuses == ["blocked", "created"], outcomes

        s = IsoSession()
        try:
            admin_role = s.query(Role).filter(Role.name == "Admin").first()
            assert s.query(User).filter(User.role_id == admin_role.id).count() == 1
            assert s.query(AuditEvent).filter(AuditEvent.event_type == "ADMIN_BOOTSTRAP_CREATED").count() == 1
            assert s.query(AuditEvent).filter(AuditEvent.event_type == "ADMIN_BOOTSTRAP_BLOCKED").count() == 1
        finally:
            s.close()
    finally:
        eng.dispose()


def test_bootstrap_smtp_failure_rolls_back_atomically_and_cli_rejects_passwords(tmp_path, capsys):
    eng, IsoSession, prod_cfg = _setup_isolated_prod_db(tmp_path, "bootstrap_rollback.db")
    failing_mailer = EmailService.from_settings(prod_cfg)
    captured_tokens = []

    def fail_with_token(*, to_email, username, role_name, token, invited_by):
        captured_tokens.append(token)
        raise EmailDeliveryError(f"SMTP unreachable while sending token={token}")

    try:
        s = IsoSession()
        try:
            with patch.object(
                failing_mailer,
                "send_invitation_email",
                side_effect=fail_with_token,
            ):
                with pytest.raises(BootstrapDeliveryError) as exc_info:
                    bootstrap_initial_admin(
                        s,
                        username="rollback_admin",
                        email="rollback@company.com",
                        cfg=prod_cfg,
                        email_svc=failing_mailer,
                    )
            assert len(captured_tokens) == 1
            assert captured_tokens[0] not in str(exc_info.value)
        finally:
            s.close()

        # Verify rollback and failure audit persistence using a FRESH session
        fresh_s = IsoSession()
        try:
            assert fresh_s.query(User).count() == 0
            assert fresh_s.query(AuthActionToken).count() == 0
            failed_audit = (
                fresh_s.query(AuditEvent)
                .filter(AuditEvent.event_type == "ADMIN_BOOTSTRAP_FAILED")
                .first()
            )
            assert failed_audit is not None
            assert failed_audit.authorization_result == "DENIED"
            assert captured_tokens[0] not in str(failed_audit.details)
        finally:
            fresh_s.close()

        # CLI forbids password flags and password environment variables
        rc_flag = bootstrap_cli.main(
            ["--username", "cli_admin", "--email", "cli@company.com", "--password", "Secret!2026"]
        )
        assert rc_flag == 2

        with patch.dict(os.environ, {"ETASP_BOOTSTRAP_ADMIN_PASSWORD": "Secret!2026"}):
            rc_env = bootstrap_cli.main(["--username", "cli_admin", "--email", "cli@company.com"])
            assert rc_env == 2

        # CLI succeeds once with APP_ENV=production & EMAIL_BACKEND=smtp, and rejects repeat run
        smtp_prod_cfg = Settings(
            APP_ENV="production",
            SEED_DEMO_USERS=False,
            EMAIL_BACKEND="smtp",
            SMTP_HOST="smtp.etasp.example.com",
            ALLOWED_EMAIL_DOMAINS="company.com",
            FRONTEND_BASE_URL="https://app.etasp.example.com",
            CORS_ORIGINS="https://app.etasp.example.com",
        )
        mailer = EmailService.from_settings(prod_cfg)
        with patch.object(bootstrap_cli, "SessionLocal", IsoSession), patch.object(
            bootstrap_cli, "settings", smtp_prod_cfg
        ), patch("app.services.bootstrap_service.EmailService.from_settings", return_value=mailer):
            # First simulate SMTP failure through CLI -> token must NEVER appear in stderr
            with patch.object(mailer, "send_invitation_email", side_effect=fail_with_token):
                rc_fail = bootstrap_cli.main(["--username", "cli_admin", "--email", "cli@company.com"])
                assert rc_fail == 1
                err_out = capsys.readouterr().err
                assert captured_tokens[-1] not in err_out

            rc1 = bootstrap_cli.main(["--username", "cli_admin", "--email", "cli@company.com"])
            assert rc1 == 0
            out1 = capsys.readouterr().out
            assert "token=" not in out1
            assert "cli_admin" in out1

            rc2 = bootstrap_cli.main(["--username", "cli_admin2", "--email", "cli2@company.com"])
            assert rc2 == 1
    finally:
        eng.dispose()


def test_bootstrap_enforces_prod_env_and_smtp_without_db_access_and_pg_for_update(tmp_path, capsys):
    # 1. Non-production APP_ENV rejected BEFORE SessionLocal is ever touched
    dev_cfg = Settings(APP_ENV="development", EMAIL_BACKEND="smtp", SMTP_HOST="smtp.etasp.local")
    with patch.object(bootstrap_cli, "settings", dev_cfg), patch.object(
        bootstrap_cli, "SessionLocal", side_effect=AssertionError("DB session must not open in dev")
    ):
        rc_dev = bootstrap_cli.main(["--username", "dev_admin", "--email", "dev@company.com"])
        assert rc_dev == 2
        assert "APP_ENV=production" in capsys.readouterr().err

    # 2. Production without EMAIL_BACKEND=smtp rejected BEFORE SessionLocal is ever touched
    mem_prod_cfg = Settings(
        APP_ENV="production",
        EMAIL_BACKEND="memory",
        ALLOWED_EMAIL_DOMAINS="company.com",
        FRONTEND_BASE_URL="https://app.etasp.example.com",
        CORS_ORIGINS="https://app.etasp.example.com",
    )
    with patch.object(bootstrap_cli, "settings", mem_prod_cfg), patch.object(
        bootstrap_cli, "SessionLocal", side_effect=AssertionError("DB session must not open without smtp")
    ):
        rc_mem = bootstrap_cli.main(["--username", "mem_admin", "--email", "mem@company.com"])
        assert rc_mem == 2
        assert "EMAIL_BACKEND=smtp" in capsys.readouterr().err

    # 3. Service function also rejects development env and non-smtp backend (when email_svc omitted)
    eng, IsoSession, prod_cfg = _setup_isolated_prod_db(tmp_path, "bootstrap_guards.db")
    try:
        s = IsoSession()
        try:
            with pytest.raises(BootstrapValidationError, match="APP_ENV=production"):
                bootstrap_initial_admin(s, username="g_admin", email="g@company.com", cfg=dev_cfg)

            with pytest.raises(BootstrapValidationError, match="EMAIL_BACKEND=smtp"):
                bootstrap_initial_admin(s, username="g_admin", email="g@company.com", cfg=mem_prod_cfg)

            # 4. PostgreSQL dialect SQL compilation verifies SELECT ... FOR UPDATE lock
            pg_sql = str(
                build_admin_role_query(s, dialect_name="postgresql").statement.compile(
                    dialect=postgresql.dialect()
                )
            )
            assert "FOR UPDATE" in pg_sql.upper()
        finally:
            s.close()
    finally:
        eng.dispose()


def test_bootstrapped_admin_accepts_invite_and_preserves_last_admin_guard(tmp_path):
    from app.core.database import get_db
    from app.main import app

    eng, IsoSession, prod_cfg = _setup_isolated_prod_db(tmp_path, "bootstrap_e2e.db")
    mailer = EmailService.from_settings(prod_cfg)
    mailer.outbox.clear()

    def override_get_db():
        db = IsoSession()
        try:
            yield db
        finally:
            db.close()

    try:
        s = IsoSession()
        try:
            bootstrap_initial_admin(
                s,
                username="prod_admin",
                email="prod_admin@company.com",
                full_name="Prod Admin",
                cfg=prod_cfg,
                email_svc=mailer,
            )
        finally:
            s.close()

        raw_token = re.search(
            r"token=([^\s]+)",
            mailer.outbox.list_messages(to_email="prod_admin@company.com")[0].text_body,
        ).group(1)

        app.dependency_overrides[get_db] = override_get_db
        try:
            with TestClient(app) as c:
                acc = c.post(
                    "/api/v1/auth/invitations/accept",
                    json={"token": raw_token, "password": "ProdAdminStrong!2026"},
                )
                assert acc.status_code == 200, acc.text
                assert acc.json()["role_name"] == "Admin"
                assert acc.json()["account_status"] == "active"

                login = c.post(
                    "/api/v1/auth/login",
                    json={"username": "prod_admin", "password": "ProdAdminStrong!2026"},
                )
                assert login.status_code == 200, login.text
                tok = login.json()["access_token"]
                uid = login.json()["user"]["id"]
                headers = {"Authorization": f"Bearer {tok}"}

                # Last-active-Admin safeguards apply to bootstrapped Admin
                deact = c.post(f"/api/v1/users/{uid}/deactivate", headers=headers)
                assert deact.status_code == 400
                demote = c.put(f"/api/v1/users/{uid}", headers=headers, json={"role_name": "Viewer"})
                assert demote.status_code == 400
        finally:
            app.dependency_overrides.clear()
    finally:
        eng.dispose()
