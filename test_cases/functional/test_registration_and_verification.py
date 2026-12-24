from datetime import datetime, timedelta, timezone
import re
from unittest.mock import patch

from app.core import middleware as mw_module
from app.core.rate_limiter import DistributedRateLimiter
from app.core.security import hash_action_token
from app.models.entities import AuditEvent, AuthActionToken, User
from app.services.email_service import email_service
from test_cases.conftest import get_auth_headers


def _extract_token_from_email(text_body: str) -> str:
    m = re.search(r"token=([^\s]+)", text_body)
    assert m, f"No token found in email body: {text_body}"
    return m.group(1)


def test_employee_registration_valid_company_domain_creates_pending_viewer(client, db_session):
    email_service.outbox.clear()
    raw_password = "EmpAlicePassword!2026"
    res = client.post(
        "/api/v1/auth/register",
        json={
            "username": "emp_alice",
            "email": "Emp_Alice@company.com",
            "full_name": "Alice Employee",
            "password": raw_password,
        },
    )
    assert res.status_code == 201, res.text
    data = res.json()
    assert data["username"] == "emp_alice"
    assert data["email"] == "emp_alice@company.com"
    assert data["role_name"] == "Viewer"
    assert data["account_status"] == "pending_email_verification"
    assert data["is_active"] is False
    assert data["email_verified"] is False

    msgs = email_service.outbox.list_messages(to_email="emp_alice@company.com")
    assert len(msgs) == 1
    raw_token = _extract_token_from_email(msgs[0].text_body)

    # DB stores only SHA-256 hash, never raw token
    tok_row = db_session.query(AuthActionToken).filter(AuthActionToken.user_id == data["id"]).first()
    assert tok_row is not None
    assert tok_row.token_type == "email_verify"
    assert tok_row.token_hash == hash_action_token(raw_token)
    assert tok_row.token_hash != raw_token

    # Unverified user cannot log in
    login_res = client.post("/api/v1/auth/login", json={"username": "emp_alice", "password": raw_password})
    assert login_res.status_code == 403
    assert "verif" in login_res.json()["detail"].lower()

    # Audit event must not leak raw token or password
    reg_audit = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.event_type == "USER_REGISTERED", AuditEvent.user_id == data["id"])
        .first()
    )
    assert reg_audit is not None
    assert raw_token not in str(reg_audit.details)
    assert raw_password not in str(reg_audit.details)


def test_registration_rejects_disallowed_email_domain_and_duplicate_email(client, db_session):
    bad_domain = client.post(
        "/api/v1/auth/register",
        json={
            "username": "outsider_user",
            "email": "outsider@gmail.com",
            "full_name": "Outsider",
            "password": "OutsiderPassword!2026",
        },
    )
    assert bad_domain.status_code == 400
    assert "domain" in bad_domain.json()["detail"].lower()

    denied_audit = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.event_type == "USER_REGISTRATION_DENIED", AuditEvent.actor_identifier == "outsider_user")
        .first()
    )
    assert denied_audit is not None
    assert denied_audit.authorization_result == "DENIED"

    # Case-insensitive duplicate email check against emp_alice@company.com
    dup = client.post(
        "/api/v1/auth/register",
        json={
            "username": "emp_alice_dup",
            "email": "EMP_ALICE@COMPANY.COM",
            "full_name": "Duplicate",
            "password": "DupPassword!2026",
        },
    )
    assert dup.status_code == 400


def test_registration_prevents_role_escalation_fields(client, db_session):
    for extra in (
        {"role_name": "Admin"},
        {"role": "Admin"},
        {"is_active": True},
        {"account_status": "active"},
    ):
        payload = {
            "username": "escalate_user",
            "email": "escalate@company.com",
            "full_name": "Escalate",
            "password": "EscalatePassword!2026",
            **extra,
        }
        res = client.post("/api/v1/auth/register", json=payload)
        assert res.status_code == 422

    assert db_session.query(User).filter(User.username == "escalate_user").first() is None


def test_email_verification_transitions_to_pending_admin_approval_and_single_use(client, db_session):
    email_service.outbox.clear()
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "emp_bob",
            "email": "emp_bob@company.com",
            "full_name": "Bob Employee",
            "password": "BobPassword!2026",
        },
    )
    assert reg.status_code == 201
    bob_id = reg.json()["id"]
    raw_token = _extract_token_from_email(email_service.outbox.list_messages("emp_bob@company.com")[0].text_body)

    # Invalid token fails safely
    bad_ver = client.post("/api/v1/auth/verify-email", json={"token": "not-a-valid-token-value"})
    assert bad_ver.status_code == 400

    # Valid verification transitions to pending_admin_approval (NOT active)
    ok_ver = client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert ok_ver.status_code == 200
    vdata = ok_ver.json()
    assert vdata["account_status"] == "pending_admin_approval"
    assert vdata["email_verified"] is True

    db_session.expire_all()
    bob = db_session.query(User).filter(User.id == bob_id).first()
    assert bob.account_status == "pending_admin_approval"
    assert bob.email_verified is True
    assert bob.is_active is False

    # Reusing single-use token is rejected
    reuse = client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert reuse.status_code == 400
    assert "already been used" in reuse.json()["detail"].lower()

    # Pending admin approval account still CANNOT log in
    login_res = client.post("/api/v1/auth/login", json={"username": "emp_bob", "password": "BobPassword!2026"})
    assert login_res.status_code == 403
    assert "approval" in login_res.json()["detail"].lower()

    ver_audit = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.event_type == "EMAIL_VERIFIED", AuditEvent.user_id == bob_id)
        .first()
    )
    assert ver_audit is not None
    assert raw_token not in str(ver_audit.details)


def test_expired_verification_token_rejected(client, db_session):
    email_service.outbox.clear()
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "emp_exp",
            "email": "emp_exp@company.com",
            "full_name": "Expired Token User",
            "password": "ExpPassword!2026",
        },
    )
    assert reg.status_code == 201
    uid = reg.json()["id"]
    raw_token = _extract_token_from_email(email_service.outbox.list_messages("emp_exp@company.com")[0].text_body)

    tok_row = db_session.query(AuthActionToken).filter(AuthActionToken.user_id == uid).first()
    tok_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()

    res = client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert res.status_code == 400
    assert "expired" in res.json()["detail"].lower()

    db_session.expire_all()
    user = db_session.query(User).filter(User.id == uid).first()
    assert user.email_verified is False
    assert user.account_status == "pending_email_verification"


def test_resend_verification_revokes_prior_token_and_prevents_enumeration(client):
    email_service.outbox.clear()
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "emp_carol",
            "email": "emp_carol@company.com",
            "full_name": "Carol Employee",
            "password": "CarolPassword!2026",
        },
    )
    assert reg.status_code == 201
    token1 = _extract_token_from_email(email_service.outbox.list_messages("emp_carol@company.com")[0].text_body)

    resend_ok = client.post("/api/v1/auth/resend-verification", json={"email": "emp_carol@company.com"})
    assert resend_ok.status_code == 200
    msgs = email_service.outbox.list_messages("emp_carol@company.com")
    assert len(msgs) == 2
    token2 = _extract_token_from_email(msgs[1].text_body)
    assert token1 != token2

    # Unknown email returns identical generic 200 response (anti-enumeration)
    resend_unknown = client.post("/api/v1/auth/resend-verification", json={"email": "nonexistent@company.com"})
    assert resend_unknown.status_code == 200
    assert resend_unknown.json() == resend_ok.json()

    # Prior token1 was revoked when token2 was issued
    r1 = client.post("/api/v1/auth/verify-email", json={"token": token1})
    assert r1.status_code == 400
    assert "revoked" in r1.json()["detail"].lower()

    # New token2 succeeds
    r2 = client.post("/api/v1/auth/verify-email", json={"token": token2})
    assert r2.status_code == 200
    assert r2.json()["account_status"] == "pending_admin_approval"


def test_registration_and_verification_rate_limiting_enforced(client):
    email_service.outbox.clear()
    tight_limiter = DistributedRateLimiter(
        backend="memory",
        max_requests=50,
        window_seconds=60,
        auth_max_requests=2,
        auth_window_seconds=60,
    )
    with patch.object(mw_module, "rate_limiter", tight_limiter):
        r1 = client.post("/api/v1/auth/resend-verification", json={"email": "a@company.com"})
        r2 = client.post("/api/v1/auth/verify-email", json={"token": "invalid-tok-123456"})
        r3 = client.post(
            "/api/v1/auth/register",
            json={
                "username": "rl_user",
                "email": "rl_user@company.com",
                "password": "RateLimitPass!2026",
            },
        )
        assert r1.status_code == 200
        assert r2.status_code == 400
        assert r3.status_code == 429


def test_missing_allowed_email_domains_fails_safely(client, db_session):
    from app.api import auth as auth_module
    from app.core.config import Settings

    empty_domain_cfg = Settings(ALLOWED_EMAIL_DOMAINS="", EMAIL_BACKEND="memory")
    assert empty_domain_cfg.allowed_email_domains_list == []
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")

    with patch.object(auth_module, "settings", empty_domain_cfg):
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "username": "unconfigured_domain_emp",
                "email": "emp@example.org",
                "full_name": "Unconfigured Domain Emp",
                "password": "ValidPassword!2026",
            },
        )
        assert reg.status_code == 503
        assert "ALLOWED_EMAIL_DOMAINS" in reg.json()["detail"]

        inv = client.post(
            "/api/v1/users/invite",
            headers=admin_headers,
            json={
                "username": "unconfigured_inv_emp",
                "email": "inv@example.org",
                "full_name": "Unconfigured Inv Emp",
                "role_name": "Viewer",
            },
        )
        assert inv.status_code == 503
        assert "ALLOWED_EMAIL_DOMAINS" in inv.json()["detail"]


def test_isolated_fixture_accounts_login_normally(client):
    for uname, pwd in (
        ("admin", "AdminPass!2026"),
        ("analyst", "AnalystPass!2026"),
        ("redteam", "RedTeamPass!2026"),
        ("viewer", "ViewerPass!2026"),
    ):
        headers = get_auth_headers(client, uname, pwd)
        me = client.get("/api/v1/auth/me", headers=headers)
        assert me.status_code == 200
        assert me.json()["account_status"] == "active"
        assert me.json()["email_verified"] is True
