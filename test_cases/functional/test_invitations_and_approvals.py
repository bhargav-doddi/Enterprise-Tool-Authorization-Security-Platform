from datetime import datetime, timedelta, timezone
import re
from unittest.mock import patch

from app.core import middleware as mw_module
from app.core.config import settings
from app.core.rate_limiter import DistributedRateLimiter
from app.core.security import hash_action_token
from app.models.entities import AuditEvent, AuthActionToken, User
from app.services.email_service import email_service
from test_cases.conftest import get_auth_headers


def _extract_token(text_body: str) -> str:
    m = re.search(r"token=([^\s]+)", text_body)
    assert m, f"Missing token in email: {text_body}"
    return m.group(1)


def test_invitation_and_approval_endpoints_require_admin_role(client):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    viewer_headers = get_auth_headers(client, "viewer", "ViewerPass!2026")
    redteam_headers = get_auth_headers(client, "redteam", "RedTeamPass!2026")

    users = client.get("/api/v1/users", headers=admin_headers).json()
    target_id = users[-1]["id"]

    for hdrs in (analyst_headers, viewer_headers, redteam_headers):
        assert (
            client.post(
                "/api/v1/users/invite",
                headers=hdrs,
                json={"username": "unauth_inv", "email": "unauth_inv@company.com", "role_name": "Viewer"},
            ).status_code
            == 403
        )
        assert client.post(f"/api/v1/users/{target_id}/resend-invite", headers=hdrs).status_code == 403
        assert client.post(f"/api/v1/users/{target_id}/approve", headers=hdrs).status_code == 403
        assert (
            client.post(f"/api/v1/users/{target_id}/reject", headers=hdrs, json={"reason": "No"}).status_code
            == 403
        )


def test_admin_invitation_lifecycle_resend_expiry_reuse_and_employee_password(client, db_session):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    email_service.outbox.clear()

    # Admin cannot supply password on /users/invite or PUT /users/{id}
    with_pw = client.post(
        "/api/v1/users/invite",
        headers=admin_headers,
        json={
            "username": "inv_pw_attempt",
            "email": "inv_pw@company.com",
            "password": "AdminChosenPassword!123",
            "role_name": "Viewer",
        },
    )
    assert with_pw.status_code == 422

    # Disallowed domain and unknown role rejected
    assert (
        client.post(
            "/api/v1/users/invite",
            headers=admin_headers,
            json={"username": "inv_bad_dom", "email": "x@external.org", "role_name": "Viewer"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/users/invite",
            headers=admin_headers,
            json={"username": "inv_bad_role", "email": "x@company.com", "role_name": "SuperRoot"},
        ).status_code
        == 400
    )

    # Valid invitation for Security Analyst role
    inv_res = client.post(
        "/api/v1/users/invite",
        headers=admin_headers,
        json={
            "username": "emp_invited_01",
            "email": "Emp_Invited_01@company.com",
            "full_name": "Invited Analyst",
            "role_name": "Security Analyst",
        },
    )
    assert inv_res.status_code == 201, inv_res.text
    inv_user = inv_res.json()
    uid = inv_user["id"]
    assert inv_user["account_status"] == "invited"
    assert inv_user["is_active"] is False
    assert inv_user["email_verified"] is False
    assert inv_user["role_name"] == "Security Analyst"

    # Invited user has no password and cannot log in
    db_user = db_session.query(User).filter(User.id == uid).first()
    assert db_user.hashed_password is None
    assert client.post("/api/v1/auth/login", json={"username": "emp_invited_01", "password": "anything"}).status_code == 401

    msgs = email_service.outbox.list_messages("emp_invited_01@company.com")
    assert len(msgs) == 1
    token1 = _extract_token(msgs[0].text_body)

    # Token stored as SHA-256 hash only
    tok_row = db_session.query(AuthActionToken).filter(AuthActionToken.user_id == uid).first()
    assert tok_row.token_type == "invite"
    assert tok_row.token_hash == hash_action_token(token1)
    assert tok_row.token_hash != token1

    # Resend invite revokes token1 and issues token2
    resend = client.post(f"/api/v1/users/{uid}/resend-invite", headers=admin_headers)
    assert resend.status_code == 200
    msgs2 = email_service.outbox.list_messages("emp_invited_01@company.com")
    assert len(msgs2) == 2
    token2 = _extract_token(msgs2[1].text_body)
    assert token1 != token2

    emp_password = "EmployeeChosenSecret!2026"
    # Revoked token1 cannot be accepted
    revoked_accept = client.post(
        "/api/v1/auth/invitations/accept",
        json={"token": token1, "password": emp_password},
    )
    assert revoked_accept.status_code == 400
    assert "revoked" in revoked_accept.json()["detail"].lower()

    # Role escalation field in accept payload is rejected (422)
    esc_accept = client.post(
        "/api/v1/auth/invitations/accept",
        json={"token": token2, "password": emp_password, "role_name": "Admin"},
    )
    assert esc_accept.status_code == 422

    # Employee accepts token2 and sets their own password
    ok_accept = client.post(
        "/api/v1/auth/invitations/accept",
        json={"token": token2, "password": emp_password, "full_name": "Invited Analyst Updated"},
    )
    assert ok_accept.status_code == 200
    accepted = ok_accept.json()
    assert accepted["account_status"] == "active"
    assert accepted["is_active"] is True
    assert accepted["email_verified"] is True
    assert accepted["full_name"] == "Invited Analyst Updated"
    assert accepted["role_name"] == "Security Analyst"

    # Reusing token2 fails
    reuse_accept = client.post(
        "/api/v1/auth/invitations/accept",
        json={"token": token2, "password": "AnotherPassword!2026"},
    )
    assert reuse_accept.status_code == 400
    assert "already been used" in reuse_accept.json()["detail"].lower()

    # Employee can now sign in with their own password
    emp_headers = get_auth_headers(client, "emp_invited_01", emp_password)
    me = client.get("/api/v1/auth/me", headers=emp_headers)
    assert me.status_code == 200
    assert me.json()["role_name"] == "Security Analyst"

    # Admin cannot overwrite employee password via PUT /users/{id}
    put_pw = client.put(
        f"/api/v1/users/{uid}",
        headers=admin_headers,
        json={"password": "OverwriteAttempt!2026"},
    )
    assert put_pw.status_code == 422

    # Verify audit events never contain raw tokens or password
    audits = db_session.query(AuditEvent).filter(AuditEvent.event_type.in_(["USER_INVITED", "USER_INVITE_RESENT", "USER_INVITE_ACCEPTED"])).all()
    assert len(audits) >= 3
    for ev in audits:
        s = str(ev.details)
        assert token1 not in s
        assert token2 not in s
        assert emp_password not in s


def test_expired_invitation_token_rejected(client, db_session):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    email_service.outbox.clear()
    inv = client.post(
        "/api/v1/users/invite",
        headers=admin_headers,
        json={"username": "emp_inv_exp", "email": "emp_inv_exp@company.com", "role_name": "Viewer"},
    )
    assert inv.status_code == 201
    uid = inv.json()["id"]
    raw_token = _extract_token(email_service.outbox.list_messages("emp_inv_exp@company.com")[0].text_body)

    tok_row = db_session.query(AuthActionToken).filter(AuthActionToken.user_id == uid).first()
    tok_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    db_session.commit()

    res = client.post(
        "/api/v1/auth/invitations/accept",
        json={"token": raw_token, "password": "ExpiredInvitePass!2026"},
    )
    assert res.status_code == 400
    assert "expired" in res.json()["detail"].lower()


def test_self_registered_employee_approval_and_rejection_workflows(client, db_session):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    email_service.outbox.clear()

    # 1. Register two self-service employees
    r_app = client.post(
        "/api/v1/auth/register",
        json={
            "username": "self_approve_emp",
            "email": "self_approve@company.com",
            "full_name": "Self Approve",
            "password": "SelfApprovePass!2026",
        },
    )
    assert r_app.status_code == 201
    app_id = r_app.json()["id"]

    # Unverified account CANNOT be approved by Admin yet
    premature = client.post(f"/api/v1/users/{app_id}/approve", headers=admin_headers)
    assert premature.status_code == 400

    # Verify email -> pending_admin_approval
    tok_app = _extract_token(email_service.outbox.list_messages("self_approve@company.com")[0].text_body)
    assert client.post("/api/v1/auth/verify-email", json={"token": tok_app}).status_code == 200

    # Admin approves account -> active, is_active=True, approved_by & approved_at recorded
    approved = client.post(f"/api/v1/users/{app_id}/approve", headers=admin_headers)
    assert approved.status_code == 200
    adata = approved.json()
    assert adata["account_status"] == "active"
    assert adata["is_active"] is True
    assert adata["role_name"] == "Viewer"
    assert adata["approved_by"] is not None
    assert adata["approved_at"] is not None

    # Approved employee can now log in
    emp_headers = get_auth_headers(client, "self_approve_emp", "SelfApprovePass!2026")
    assert client.get("/api/v1/auth/me", headers=emp_headers).status_code == 200

    # 2. Register and verify second employee -> Admin rejects with mandatory reason
    r_rej = client.post(
        "/api/v1/auth/register",
        json={
            "username": "self_reject_emp",
            "email": "self_reject@company.com",
            "full_name": "Self Reject",
            "password": "SelfRejectPass!2026",
        },
    )
    assert r_rej.status_code == 201
    rej_id = r_rej.json()["id"]
    tok_rej = _extract_token(email_service.outbox.list_messages("self_reject@company.com")[0].text_body)
    assert client.post("/api/v1/auth/verify-email", json={"token": tok_rej}).status_code == 200

    # Blank rejection reason rejected (422)
    assert (
        client.post(f"/api/v1/users/{rej_id}/reject", headers=admin_headers, json={"reason": "   "}).status_code
        == 422
    )

    rejected = client.post(
        f"/api/v1/users/{rej_id}/reject",
        headers=admin_headers,
        json={"reason": "Contractor access must use sponsor ticket."},
    )
    assert rejected.status_code == 200
    rdata = rejected.json()
    assert rdata["account_status"] == "rejected"
    assert rdata["is_active"] is False
    assert rdata["rejection_reason"] == "Contractor access must use sponsor ticket."

    # Rejected user cannot log in and cannot be activated via /activate
    assert client.post("/api/v1/auth/login", json={"username": "self_reject_emp", "password": "SelfRejectPass!2026"}).status_code == 403
    assert client.post(f"/api/v1/users/{rej_id}/activate", headers=admin_headers).status_code == 400

    # Check audit events recorded reviewer identity
    app_audit = db_session.query(AuditEvent).filter(AuditEvent.event_type == "USER_APPROVED").order_by(AuditEvent.id.desc()).first()
    rej_audit = db_session.query(AuditEvent).filter(AuditEvent.event_type == "USER_REJECTED").order_by(AuditEvent.id.desc()).first()
    assert app_audit is not None and app_audit.details["reviewer_username"] == "admin"
    assert rej_audit is not None and rej_audit.details["rejection_reason"] == "Contractor access must use sponsor ticket."


def test_self_approval_self_rejection_and_production_direct_create_blocked(client):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    me_id = client.get("/api/v1/auth/me", headers=admin_headers).json()["id"]

    # Self-approval and self-rejection blocked
    r_self_app = client.post(f"/api/v1/users/{me_id}/approve", headers=admin_headers)
    assert r_self_app.status_code == 400
    assert "own" in r_self_app.json()["detail"].lower()

    r_self_rej = client.post(f"/api/v1/users/{me_id}/reject", headers=admin_headers, json={"reason": "Self reject"})
    assert r_self_rej.status_code == 400
    assert "own" in r_self_rej.json()["detail"].lower()

    # Legacy POST /api/v1/users blocked in both development and production
    for env_name in ("development", "production"):
        with patch.object(settings, "APP_ENV", env_name):
            blocked = client.post(
                "/api/v1/users",
                headers=admin_headers,
                json={
                    "username": "prod_bypass_user",
                    "email": "prod_bypass@company.com",
                    "password": "ProdPassword!2026",
                    "role_name": "Admin",
                },
            )
            assert blocked.status_code == 403
            assert "disabled" in blocked.json()["detail"].lower()


def test_invitation_accept_and_resend_rate_limiting(client):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    email_service.outbox.clear()
    inv = client.post(
        "/api/v1/users/invite",
        headers=admin_headers,
        json={"username": "inv_rl_emp", "email": "inv_rl@company.com", "role_name": "Viewer"},
    )
    assert inv.status_code == 201
    uid = inv.json()["id"]

    tight_limiter = DistributedRateLimiter(
        backend="memory",
        max_requests=50,
        window_seconds=60,
        auth_max_requests=2,
        auth_window_seconds=60,
    )
    with patch.object(mw_module, "rate_limiter", tight_limiter):
        r1 = client.post(f"/api/v1/users/{uid}/resend-invite", headers=admin_headers)
        r2 = client.post("/api/v1/auth/invitations/accept", json={"token": "bad-token-123456", "password": "Password!2026"})
        r3 = client.post(f"/api/v1/users/{uid}/resend-invite", headers=admin_headers)
        assert r1.status_code == 200
        assert r2.status_code == 400
        assert r3.status_code == 429


def test_admin_reinvite_rejected_user_reuses_record_revokes_prior_tokens_and_audits(client, db_session):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    viewer_headers = get_auth_headers(client, "viewer", "ViewerPass!2026")

    email_service.outbox.clear()
    # 1. Invite employee, then reject the invited account
    inv = client.post(
        "/api/v1/users/invite",
        headers=admin_headers,
        json={
            "username": "reinvite_target",
            "email": "reinvite_target@company.com",
            "full_name": "Initial Target",
            "role_name": "Viewer",
        },
    )
    assert inv.status_code == 201, inv.text
    uid = inv.json()["id"]
    first_token = _extract_token(email_service.outbox.list_messages("reinvite_target@company.com")[-1].text_body)

    # Non-rejected 'invited' user cannot use /reinvite
    non_rej = client.post(f"/api/v1/users/{uid}/reinvite", headers=admin_headers, json={})
    assert non_rej.status_code == 400

    rej = client.post(
        f"/api/v1/users/{uid}/reject",
        headers=admin_headers,
        json={"reason": "Incorrect role requested initially"},
    )
    assert rej.status_code == 200
    assert rej.json()["account_status"] == "rejected"

    # Duplicate invite via POST /users/invite directs to Re-invite and creates no duplicate
    dup_inv = client.post(
        "/api/v1/users/invite",
        headers=admin_headers,
        json={"username": "reinvite_target", "email": "reinvite_target@company.com", "role_name": "Viewer"},
    )
    assert dup_inv.status_code == 400
    assert "re-invite" in dup_inv.json()["detail"].lower()
    assert db_session.query(User).filter(User.email == "reinvite_target@company.com").count() == 1

    # Non-Admin cannot re-invite rejected accounts
    for hdrs in (analyst_headers, viewer_headers):
        assert client.post(f"/api/v1/users/{uid}/reinvite", headers=hdrs, json={}).status_code == 403

    # Username collision against another user is blocked
    dup_uname = client.post(
        f"/api/v1/users/{uid}/reinvite",
        headers=admin_headers,
        json={"username": "viewer"},
    )
    assert dup_uname.status_code == 400

    # 2. Admin re-invites the rejected account while updating username, full_name, and role
    email_service.outbox.clear()
    reinv = client.post(
        f"/api/v1/users/{uid}/reinvite",
        headers=admin_headers,
        json={
            "username": "reinvite_updated",
            "full_name": "Updated Target",
            "role_name": "Security Analyst",
        },
    )
    assert reinv.status_code == 200, reinv.text
    rdata = reinv.json()
    assert rdata["id"] == uid
    assert rdata["username"] == "reinvite_updated"
    assert rdata["full_name"] == "Updated Target"
    assert rdata["role_name"] == "Security Analyst"
    assert rdata["account_status"] == "invited"
    assert rdata["is_active"] is False
    assert rdata["email_verified"] is False
    assert rdata["rejection_reason"] is None

    # No duplicate User created; old token rejected; new single-use token activates updated account
    assert db_session.query(User).filter(User.email == "reinvite_target@company.com").count() == 1
    msgs = email_service.outbox.list_messages("reinvite_target@company.com")
    assert len(msgs) == 1
    second_token = _extract_token(msgs[0].text_body)
    assert second_token != first_token

    assert client.post("/api/v1/auth/invitations/accept", json={"token": first_token, "password": "NewStrongPass!2026"}).status_code == 400

    acc = client.post(
        "/api/v1/auth/invitations/accept",
        json={"token": second_token, "password": "NewStrongPass!2026"},
    )
    assert acc.status_code == 200, acc.text
    assert acc.json()["id"] == uid
    assert acc.json()["account_status"] == "active"
    assert acc.json()["role_name"] == "Security Analyst"

    # Login succeeds with updated username & new password
    assert client.post("/api/v1/auth/login", json={"username": "reinvite_updated", "password": "NewStrongPass!2026"}).status_code == 200

    # Historical USER_REJECTED and new USER_REINVITED audit events both preserved
    rej_aud = db_session.query(AuditEvent).filter(AuditEvent.event_type == "USER_REJECTED").all()
    reinv_aud = db_session.query(AuditEvent).filter(AuditEvent.event_type == "USER_REINVITED").all()
    assert any(ev.details.get("target_user_id") == uid for ev in rej_aud)
    assert any(
        ev.details.get("target_user_id") == uid
        and ev.details.get("previous_username") == "reinvite_target"
        and ev.details.get("target_username") == "reinvite_updated"
        and ev.details.get("previous_rejection_reason") == "Incorrect role requested initially"
        for ev in reinv_aud
    )


def test_reinvite_self_registered_rejected_user_clears_old_password_and_rate_limits(client, db_session):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    email_service.outbox.clear()

    reg_pw = "SelfRegOld!2026"
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "selfreg_rej",
            "email": "selfreg_rej@company.com",
            "full_name": "Self Reg Rejected",
            "password": reg_pw,
        },
    )
    assert reg.status_code == 201
    uid = reg.json()["id"]
    ver_tok = _extract_token(email_service.outbox.list_messages("selfreg_rej@company.com")[0].text_body)
    assert client.post("/api/v1/auth/verify-email", json={"token": ver_tok}).status_code == 200
    assert client.post(f"/api/v1/users/{uid}/reject", headers=admin_headers, json={"reason": "Needs re-onboarding"}).status_code == 200

    # Rate limit covers /reinvite in the auth bucket
    tight_limiter = DistributedRateLimiter(
        backend="memory",
        max_requests=50,
        window_seconds=60,
        auth_max_requests=1,
        auth_window_seconds=60,
    )
    email_service.outbox.clear()
    with patch.object(mw_module, "rate_limiter", tight_limiter):
        r1 = client.post(f"/api/v1/users/{uid}/reinvite", headers=admin_headers, json={})
        r2 = client.post(f"/api/v1/users/{uid}/reinvite", headers=admin_headers, json={})
        assert r1.status_code == 200
        assert r2.status_code == 429

    # Prior self-registration password cleared until new invitation accepted
    assert client.post("/api/v1/auth/login", json={"username": "selfreg_rej", "password": reg_pw}).status_code == 401
    inv_tok = _extract_token(email_service.outbox.list_messages("selfreg_rej@company.com")[-1].text_body)
    assert client.post("/api/v1/auth/invitations/accept", json={"token": inv_tok, "password": "InviteChosen!2026"}).status_code == 200
    assert client.post("/api/v1/auth/login", json={"username": "selfreg_rej", "password": reg_pw}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "selfreg_rej", "password": "InviteChosen!2026"}).status_code == 200
