from datetime import datetime, timedelta, timezone
import logging
import re
from unittest.mock import patch

from fastapi.testclient import TestClient
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from app.core import middleware as mw_module
from app.core import token_revocation as rev_module
from app.core.config import settings
from app.core.database import SessionLocal, get_db
from app.core.rate_limiter import DistributedRateLimiter
from app.core.security import hash_action_token
from app.core.token_revocation import TokenRevocationStore
from app.main import app
from app.models.entities import AuditEvent, AuthActionToken, RefreshSession, User
from app.services.email_service import EmailDeliveryError, email_service
from test_cases.conftest import create_isolated_test_user


class FakeRedisKV:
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


def _extract_token_from_email(text_body: str) -> str:
    m = re.search(r"token=([^\s]+)", text_body)
    assert m, f"No token found in email body: {text_body}"
    return m.group(1)


def _login_user(client: TestClient, username: str, password: str):
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    csrf = resp.headers.get("X-CSRF-Token") or resp.cookies.get("etasp_csrf_token")
    return resp, resp.json()["access_token"], csrf


def test_forgot_password_anti_enumeration_and_hashed_token_storage(client, db_session, caplog):
    email_service.outbox.clear()

    with caplog.at_level(logging.INFO, logger="etasp.email"):
        # 1. Eligible active user receives reset email & hashed token is stored
        known_resp = client.post(
            "/api/v1/auth/forgot-password",
            json={"email": "Viewer@company.com"},
        )
        assert known_resp.status_code == 200
        msgs = email_service.outbox.list_messages(to_email="viewer@company.com")
        assert len(msgs) == 1
        raw_reset_1 = _extract_token_from_email(msgs[0].text_body)
        assert raw_reset_1 not in caplog.text

        viewer_user = db_session.query(User).filter(User.username == "viewer").first()
        tok_row_1 = (
            db_session.query(AuthActionToken)
            .filter(AuthActionToken.token_hash == hash_action_token(raw_reset_1))
            .first()
        )
        assert tok_row_1 is not None
        assert tok_row_1.token_type == "password_reset"
        assert tok_row_1.token_hash != raw_reset_1
        delta_minutes = (
            tok_row_1.expires_at.replace(tzinfo=timezone.utc)
            - tok_row_1.created_at.replace(tzinfo=timezone.utc)
        ).total_seconds() / 60.0
        assert abs(delta_minutes - settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES) < 0.2

        # 2. Unknown email returns IDENTICAL response and sends NO email
        unknown_resp = client.post(
            "/api/v1/auth/forgot-password",
            json={"email": "nobody_unknown@company.com"},
        )
        assert unknown_resp.status_code == 200
        assert unknown_resp.json() == known_resp.json()
        assert email_service.outbox.list_messages(to_email="nobody_unknown@company.com") == []

        # 3. Unverified / pending account returns IDENTICAL response and sends NO email
        reg_resp = client.post(
            "/api/v1/auth/register",
            json={
                "username": "pending_pw_user",
                "email": "pending_pw_user@company.com",
                "full_name": "Pending PW User",
                "password": "PendingPassword!2026",
            },
        )
        assert reg_resp.status_code == 201
        email_service.outbox.clear()
        pending_resp = client.post(
            "/api/v1/auth/forgot-password",
            json={"email": "pending_pw_user@company.com"},
        )
        assert pending_resp.status_code == 200
        assert pending_resp.json() == known_resp.json()
        assert email_service.outbox.list_messages(to_email="pending_pw_user@company.com") == []

        # 4. Re-requesting forgot-password revokes prior unused reset token
        re_resp = client.post(
            "/api/v1/auth/forgot-password",
            json={"email": "viewer@company.com"},
        )
        assert re_resp.status_code == 200
        db_session.expire_all()
        tok_1_after = db_session.query(AuthActionToken).filter(AuthActionToken.id == tok_row_1.id).first()
        assert tok_1_after.revoked_at is not None


def test_reset_password_validation_expiry_reuse_revocation_and_session_invalidation(client, db_session, caplog):
    create_isolated_test_user(
        db_session,
        username="reset_emp",
        email="reset_emp@company.com",
        full_name="Reset Employee",
        password="InitialPass!2026",
        role_name="Viewer",
    )

    # Login two sessions before password reset
    with TestClient(app) as sess_a, TestClient(app) as sess_b:
        _, access_a, csrf_a = _login_user(sess_a, "reset_emp", "InitialPass!2026")
        _, access_b, csrf_b = _login_user(sess_b, "reset_emp", "InitialPass!2026")

        # 1. Request reset -> get revoked token_1 and fresh token_2
        email_service.outbox.clear()
        client.post("/api/v1/auth/forgot-password", json={"email": "reset_emp@company.com"})
        token_1 = _extract_token_from_email(email_service.outbox.list_messages(to_email="reset_emp@company.com")[-1].text_body)

        email_service.outbox.clear()
        client.post("/api/v1/auth/forgot-password", json={"email": "reset_emp@company.com"})
        token_2 = _extract_token_from_email(email_service.outbox.list_messages(to_email="reset_emp@company.com")[-1].text_body)

        # Revoked token_1 rejected
        rev_res = client.post(
            "/api/v1/auth/reset-password",
            json={"token": token_1, "new_password": "ValidStrong!2026"},
        )
        assert rev_res.status_code == 400
        assert "revoked" in rev_res.json()["detail"].lower()

        # Unknown token rejected
        bad_res = client.post(
            "/api/v1/auth/reset-password",
            json={"token": "nonexistent-reset-token", "new_password": "ValidStrong!2026"},
        )
        assert bad_res.status_code == 400

        # Weak passwords rejected without echoing password back
        for weak in ("Short!1", "alllowercase!1", "ALLUPPERCASE!1", "NoDigitsHere!", "NoSpecialChar123", "Has Space!123"):
            w_res = client.post(
                "/api/v1/auth/reset-password",
                json={"token": token_2, "new_password": weak},
            )
            assert w_res.status_code == 422
            assert weak not in w_res.text

        # Expired token rejected
        row_2 = db_session.query(AuthActionToken).filter(
            AuthActionToken.token_hash == hash_action_token(token_2)
        ).first()
        orig_exp = row_2.expires_at
        row_2.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db_session.commit()
        exp_res = client.post(
            "/api/v1/auth/reset-password",
            json={"token": token_2, "new_password": "ValidStrong!2026"},
        )
        assert exp_res.status_code == 400
        assert "expired" in exp_res.json()["detail"].lower()

        # Restore expiry and perform valid password reset
        row_2.expires_at = orig_exp
        db_session.commit()

        new_secret = "ResetStrongPass!2026"
        with caplog.at_level(logging.INFO):
            ok_res = client.post(
                "/api/v1/auth/reset-password",
                json={"token": token_2, "new_password": new_secret},
            )
            assert ok_res.status_code == 200, ok_res.text
            assert ok_res.json()["revoked_sessions"] >= 2
            assert token_2 not in caplog.text
            assert new_secret not in caplog.text

        # Single-use: replaying token_2 fails
        reuse_res = client.post(
            "/api/v1/auth/reset-password",
            json={"token": token_2, "new_password": "AnotherStrong!2026"},
        )
        assert reuse_res.status_code == 400
        assert "already been used" in reuse_res.json()["detail"].lower()

        # Both old access JWTs and both refresh sessions are now invalid
        assert sess_a.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access_a}"}).status_code == 401
        assert sess_b.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access_b}"}).status_code == 401
        assert sess_a.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_a}).status_code == 401
        assert sess_b.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_b}).status_code == 401

        # Old password fails, new password logs in
        assert client.post("/api/v1/auth/login", json={"username": "reset_emp", "password": "InitialPass!2026"}).status_code == 401
        assert client.post("/api/v1/auth/login", json={"username": "reset_emp", "password": new_secret}).status_code == 200

    # Verify audit events recorded safely
    audits = db_session.query(AuditEvent).filter(AuditEvent.event_type.in_(("AUTH_PASSWORD_RESET_SUCCESS", "AUTH_PASSWORD_RESET_FAILED"))).all()
    assert any(a.event_type == "AUTH_PASSWORD_RESET_SUCCESS" for a in audits)
    assert any(a.event_type == "AUTH_PASSWORD_RESET_FAILED" for a in audits)
    for a in audits:
        assert new_secret not in str(a.details)
        assert token_2 not in str(a.details)


def test_change_password_verification_strength_and_full_session_invalidation(client, db_session):
    # Unauthenticated request rejected
    assert (
        client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "InitialPass!2026", "new_password": "ValidPass!2026"},
        ).status_code
        == 401
    )

    create_isolated_test_user(
        db_session,
        username="changepw_emp",
        email="changepw_emp@company.com",
        full_name="Change PW Emp",
        password="OldStrong!2026",
        role_name="Viewer",
    )

    with TestClient(app) as cur_client, TestClient(app) as other_client:
        cur_resp, cur_tok, cur_csrf = _login_user(cur_client, "changepw_emp", "OldStrong!2026")
        cur_raw_refresh = cur_resp.cookies.get("etasp_refresh_token")
        _, other_tok, other_csrf = _login_user(other_client, "changepw_emp", "OldStrong!2026")
        cur_headers = {"Authorization": f"Bearer {cur_tok}"}
        email_service.outbox.clear()

        # Incorrect current password -> 400 and no email sent
        bad_cur = cur_client.post(
            "/api/v1/auth/change-password",
            headers=cur_headers,
            json={"current_password": "WrongCurrent!2026", "new_password": "NewStrong!2026"},
        )
        assert bad_cur.status_code == 400
        assert email_service.outbox.list_messages(to_email="changepw_emp@company.com") == []

        # Weak new password -> 422 and no email sent
        weak_new = cur_client.post(
            "/api/v1/auth/change-password",
            headers=cur_headers,
            json={"current_password": "OldStrong!2026", "new_password": "weak"},
        )
        assert weak_new.status_code == 422
        assert email_service.outbox.list_messages(to_email="changepw_emp@company.com") == []

        # Same password -> 400 and no email sent
        same_new = cur_client.post(
            "/api/v1/auth/change-password",
            headers=cur_headers,
            json={"current_password": "OldStrong!2026", "new_password": "OldStrong!2026"},
        )
        assert same_new.status_code == 400
        assert email_service.outbox.list_messages(to_email="changepw_emp@company.com") == []

        # Successful change logs out current & all sessions, sends notification email without secrets
        ok_change = cur_client.post(
            "/api/v1/auth/change-password",
            headers=cur_headers,
            json={"current_password": "OldStrong!2026", "new_password": "RotatedStrong!2026"},
        )
        assert ok_change.status_code == 200, ok_change.text
        assert ok_change.json()["reauthentication_required"] is True
        assert ok_change.json()["revoked_sessions"] >= 2
        assert ok_change.json()["notification_sent"] is True
        assert any(c.startswith("etasp_refresh_token=") and "Max-Age=0" in c for c in ok_change.headers.get_list("set-cookie"))

        sent_msgs = email_service.outbox.list_messages(to_email="changepw_emp@company.com")
        assert len(sent_msgs) == 1
        notif = sent_msgs[0]
        assert notif.template_type == "password_changed"
        assert "password for your ETASP account" in notif.text_body
        assert "contact your ETASP Administrator" in notif.text_body
        for secret in ("OldStrong!2026", "RotatedStrong!2026", cur_tok, cur_raw_refresh, cur_csrf):
            assert secret not in notif.subject
            assert secret not in notif.text_body
            assert secret not in notif.html_body

        # Old access JWTs & refresh sessions are ALL invalid immediately
        assert cur_client.get("/api/v1/auth/me", headers=cur_headers).status_code == 401
        assert other_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {other_tok}"}).status_code == 401
        assert other_client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": other_csrf}).status_code == 401
        with TestClient(app) as replay_cur:
            replay_cur.cookies.set("etasp_refresh_token", cur_raw_refresh)
            replay_cur.cookies.set("etasp_csrf_token", cur_csrf)
            assert replay_cur.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": cur_csrf}).status_code == 401

        # Fresh login succeeds only with new password
        assert client.post("/api/v1/auth/login", json={"username": "changepw_emp", "password": "OldStrong!2026"}).status_code == 401
        assert client.post("/api/v1/auth/login", json={"username": "changepw_emp", "password": "RotatedStrong!2026"}).status_code == 200

    changed_audit = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.event_type == "AUTH_PASSWORD_CHANGED")
        .order_by(AuditEvent.id.desc())
        .first()
    )
    assert changed_audit is not None
    assert changed_audit.details.get("notification_sent") is True


def test_change_password_db_failure_does_not_send_notification_email(client, db_session):
    create_isolated_test_user(
        db_session,
        username="changepw_dbfail",
        email="changepw_dbfail@company.com",
        full_name="Change PW DB Fail",
        password="DbFailOld!2026",
        role_name="Viewer",
    )
    _, tok, _ = _login_user(client, "changepw_dbfail", "DbFailOld!2026")
    email_service.outbox.clear()

    def _failing_db():
        db = SessionLocal()
        original_commit = db.commit

        def fail_once_commit():
            db.rollback()
            raise SQLAlchemyError("Simulated DB commit failure")

        db.commit = fail_once_commit
        try:
            yield db
        finally:
            db.commit = original_commit
            db.close()

    app.dependency_overrides[get_db] = _failing_db
    try:
        with TestClient(app, raise_server_exceptions=False) as fail_client:
            resp = fail_client.post(
                "/api/v1/auth/change-password",
                headers={"Authorization": f"Bearer {tok}"},
                json={"current_password": "DbFailOld!2026", "new_password": "DbFailNew!2026"},
            )
            assert resp.status_code == 503
    finally:
        app.dependency_overrides.pop(get_db, None)

    assert email_service.outbox.list_messages(to_email="changepw_dbfail@company.com") == []
    assert client.post("/api/v1/auth/login", json={"username": "changepw_dbfail", "password": "DbFailOld!2026"}).status_code == 200
    assert client.post("/api/v1/auth/login", json={"username": "changepw_dbfail", "password": "DbFailNew!2026"}).status_code == 401


def test_change_password_email_delivery_failure_preserves_password_change(client, db_session, caplog):
    create_isolated_test_user(
        db_session,
        username="changepw_mailfail",
        email="changepw_mailfail@company.com",
        full_name="Change PW Mail Fail",
        password="MailFailOld!2026",
        role_name="Viewer",
    )
    login_resp, tok, csrf = _login_user(client, "changepw_mailfail", "MailFailOld!2026")
    raw_refresh = login_resp.cookies.get("etasp_refresh_token")
    email_service.outbox.clear()

    with caplog.at_level(logging.WARNING, logger="etasp.auth"):
        with patch.object(
            email_service,
            "send_password_changed_email",
            side_effect=EmailDeliveryError("Simulated SMTP delivery outage"),
        ):
            resp = client.post(
                "/api/v1/auth/change-password",
                headers={"Authorization": f"Bearer {tok}"},
                json={"current_password": "MailFailOld!2026", "new_password": "MailFailNew!2026"},
            )

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "password_changed"
    assert body["reauthentication_required"] is True
    assert body["notification_sent"] is False
    assert any(c.startswith("etasp_refresh_token=") and "Max-Age=0" in c for c in resp.headers.get_list("set-cookie"))

    # Committed password change and session revocation remain intact
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401
    with TestClient(app) as replay_client:
        replay_client.cookies.set("etasp_refresh_token", raw_refresh)
        replay_client.cookies.set("etasp_csrf_token", csrf)
        assert replay_client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "changepw_mailfail", "password": "MailFailOld!2026"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "changepw_mailfail", "password": "MailFailNew!2026"}).status_code == 200

    # Failure audited and logged without leaking credentials
    assert "MailFailOld!2026" not in caplog.text
    assert "MailFailNew!2026" not in caplog.text
    assert raw_refresh not in caplog.text

    mail_fail_audit = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.event_type == "AUTH_PASSWORD_CHANGE_NOTIFICATION_FAILED")
        .order_by(AuditEvent.id.desc())
        .first()
    )
    assert mail_fail_audit is not None
    assert mail_fail_audit.details.get("reason") == "EmailDeliveryError"

    pw_changed_audit = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.event_type == "AUTH_PASSWORD_CHANGED")
        .order_by(AuditEvent.id.desc())
        .first()
    )
    assert pw_changed_audit is not None
    assert pw_changed_audit.details.get("notification_sent") is False


def test_session_listing_revocation_ownership_and_audit_events(client, db_session):
    # Unauthenticated checks
    assert client.get("/api/v1/auth/sessions").status_code == 401
    assert client.delete("/api/v1/auth/sessions/1").status_code == 401

    with TestClient(app) as v1, TestClient(app) as v2, TestClient(app) as analyst_client:
        r1, v1_tok, v1_csrf = _login_user(v1, "viewer", "ViewerPass!2026")
        r2, v2_tok, v2_csrf = _login_user(v2, "viewer", "ViewerPass!2026")
        _, a_tok, _ = _login_user(analyst_client, "analyst", "AnalystPass!2026")

        v1_headers = {"Authorization": f"Bearer {v1_tok}"}
        a_headers = {"Authorization": f"Bearer {a_tok}"}

        # List active sessions for viewer from v1
        list_resp = v1.get("/api/v1/auth/sessions", headers=v1_headers)
        assert list_resp.status_code == 200
        sessions = list_resp.json()
        assert len(sessions) >= 2
        current_items = [s for s in sessions if s["is_current"]]
        other_items = [s for s in sessions if not s["is_current"]]
        assert len(current_items) == 1
        assert len(other_items) >= 1

        # Ensure sensitive fields/hashes are NEVER exposed
        raw_v1 = r1.cookies.get("etasp_refresh_token")
        raw_v2 = r2.cookies.get("etasp_refresh_token")
        assert "token_hash" not in list_resp.text
        assert raw_v1 not in list_resp.text
        assert raw_v2 not in list_resp.text

        v2_session = db_session.query(RefreshSession).filter(
            RefreshSession.token_hash == hash_action_token(raw_v2)
        ).first()
        assert v2_session is not None

        # Cross-user revocation denied with 403 and audited
        cross_del = analyst_client.delete(f"/api/v1/auth/sessions/{v2_session.id}", headers=a_headers)
        assert cross_del.status_code == 403
        cross_post = analyst_client.post(f"/api/v1/auth/sessions/{v2_session.id}/revoke", headers=a_headers)
        assert cross_post.status_code == 403

        # Viewer revokes secondary session v2 from v1 without killing v1's session
        rev_v2 = v1.delete(f"/api/v1/auth/sessions/{v2_session.id}", headers=v1_headers)
        assert rev_v2.status_code == 200
        assert rev_v2.json()["cookies_cleared"] is False

        # v2 refresh fails, while v1 refresh still works cleanly
        assert v2.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": v2_csrf}).status_code == 401
        v1_ref = v1.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": v1_csrf})
        assert v1_ref.status_code == 200
        v1_new_tok = v1_ref.json()["access_token"]

        # Viewer revokes its own current rotated session -> clears cookies
        v1_new_headers = {"Authorization": f"Bearer {v1_new_tok}"}
        cur_list = v1.get("/api/v1/auth/sessions", headers=v1_new_headers).json()
        cur_id = next(s["id"] for s in cur_list if s["is_current"])
        rev_cur = v1.post(f"/api/v1/auth/sessions/{cur_id}/revoke", headers=v1_new_headers)
        assert rev_cur.status_code == 200
        assert rev_cur.json()["cookies_cleared"] is True

        # Nonexistent session returns 404
        assert v1.delete("/api/v1/auth/sessions/999999", headers=v1_new_headers).status_code == 404

    assert db_session.query(AuditEvent).filter(AuditEvent.event_type == "AUTH_SESSION_CREATED").first() is not None
    assert db_session.query(AuditEvent).filter(AuditEvent.event_type == "AUTH_SESSION_REVOKED").first() is not None
    assert db_session.query(AuditEvent).filter(AuditEvent.event_type == "AUTH_SESSION_REVOCATION_DENIED").first() is not None


def test_phase36_rate_limiting_and_redis_fail_closed_in_production(client):
    _, admin_tok, _ = _login_user(client, "admin", "AdminPass!2026")
    headers = {"Authorization": f"Bearer {admin_tok}"}

    # 1. Production Redis revocation outage fails closed 503 on change-password and session routes
    fake_redis = FakeRedisKV()
    fake_redis.fail = True
    prod_store = TokenRevocationStore(
        backend="redis",
        app_env="production",
        fail_closed=True,
        redis_client=fake_redis,
    )
    with patch.object(rev_module, "token_revocation_store", prod_store):
        assert client.get("/api/v1/auth/sessions", headers=headers).status_code == 503
        assert client.delete("/api/v1/auth/sessions/1", headers=headers).status_code == 503
        assert (
            client.post(
                "/api/v1/auth/change-password",
                headers=headers,
                json={"current_password": "AdminPass!2026", "new_password": "NewAdmin!2026"},
            ).status_code
            == 503
        )

    # 2. Production Redis rate-limiter outage fails closed 503 on forgot-password & reset-password
    failing_rl = DistributedRateLimiter(
        backend="redis",
        app_env="production",
        fail_closed=True,
        redis_client=FakeRedisRateFail(),
    )
    with patch.object(mw_module, "rate_limiter", failing_rl):
        assert client.post("/api/v1/auth/forgot-password", json={"email": "admin@company.com"}).status_code == 503
        assert client.post("/api/v1/auth/reset-password", json={"token": "abc", "new_password": "NewAdmin!2026"}).status_code == 503

    # 3. Auth bucket rate limit applies across Phase 3.6 endpoints
    strict_auth_rl = DistributedRateLimiter(
        backend="memory",
        max_requests=50,
        auth_max_requests=3,
        auth_window_seconds=60,
    )
    with patch.object(mw_module, "rate_limiter", strict_auth_rl):
        assert client.post("/api/v1/auth/forgot-password", json={"email": "admin@company.com"}).status_code == 200
        assert client.post("/api/v1/auth/reset-password", json={"token": "bad", "new_password": "NewAdmin!2026"}).status_code == 400
        assert client.get("/api/v1/auth/sessions", headers=headers).status_code == 200
        assert client.delete("/api/v1/auth/sessions/1", headers=headers).status_code == 429
