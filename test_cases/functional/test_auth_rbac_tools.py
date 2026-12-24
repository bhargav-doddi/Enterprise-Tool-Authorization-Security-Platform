from datetime import timedelta
from app.core.security import create_access_token
from test_cases.conftest import get_auth_headers


def test_health_endpoint(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "healthy"


def test_swagger_openapi_uses_http_bearer_jwt_scheme(client):
    res = client.get("/openapi.json")
    assert res.status_code == 200
    schemes = res.json()["components"]["securitySchemes"]
    assert "BearerAuth" in schemes
    assert schemes["BearerAuth"]["type"] == "http"
    assert schemes["BearerAuth"]["scheme"] == "bearer"
    assert schemes["BearerAuth"]["bearerFormat"] == "JWT"
    assert all(s.get("type") != "oauth2" for s in schemes.values())


def test_admin_login_and_auth_me_bearer_token(client):
    login_res = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "AdminPass!2026"},
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]
    me_res = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert me_res.status_code == 200
    assert me_res.json()["username"] == "admin"
    assert me_res.json()["role_name"] == "Admin"
    assert "users:manage" in me_res.json()["permissions"]


def test_user_registration_assigns_least_privilege_viewer(client):
    res = client.post(
        "/api/v1/auth/register",
        json={
            "username": "new_viewer_01",
            "email": "new_viewer_01@company.com",
            "full_name": "New Viewer",
            "password": "ViewerTestPassword!2026",
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["role_name"] == "Viewer"
    assert data["account_status"] == "pending_email_verification"
    assert data["email_verified"] is False
    assert data["is_active"] is False
    assert "users:manage" not in data["permissions"]


def test_login_success_and_jwt_me(client):
    headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["username"] == "analyst"
    assert me.json()["role_name"] == "Security Analyst"


def test_login_invalid_credentials_denied_and_audited(client):
    res = client.post("/api/v1/auth/login", json={"username": "admin", "password": "WrongPassword!"})
    assert res.status_code == 401
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    logs = client.get("/api/v1/audit-logs?event_type=AUTH_LOGIN_FAILED", headers=admin_headers)
    assert logs.status_code == 200
    assert len(logs.json()) >= 1


def test_invalid_or_missing_jwt_rejected(client):
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/tools").status_code == 401
    bad = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer invalid.jwt.token"})
    assert bad.status_code == 401
    non_bearer = client.get("/api/v1/auth/me", headers={"Authorization": "Basic dXNlcjpwYXNz"})
    assert non_bearer.status_code == 401
    expired_token = create_access_token(
        subject="admin",
        role="Admin",
        user_id=1,
        expires_delta=timedelta(seconds=-10),
    )
    expired = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
    assert expired.status_code == 401


def test_rbac_viewer_cannot_manage_users_or_tools(client):
    viewer_headers = get_auth_headers(client, "viewer", "ViewerPass!2026")
    assert client.get("/api/v1/users", headers=viewer_headers).status_code == 403
    create_tool = client.post(
        "/api/v1/tools",
        headers=viewer_headers,
        json={
            "tool_key": "unauth_tool",
            "name": "Unauthorized Tool",
            "category": "Test",
            "risk_level": "Low",
        },
    )
    assert create_tool.status_code == 403


def test_admin_can_create_update_and_deactivate_user(client):
    import re
    from app.services.email_service import email_service

    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    # Legacy direct password-based user creation is disabled in all environments
    legacy_attempt = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "username": "temp_tester",
            "email": "temp_tester@company.com",
            "full_name": "Temp Tester",
            "password": "TempPassword!2026",
            "role_name": "Red Team Tester",
        },
    )
    assert legacy_attempt.status_code == 403

    email_service.outbox.clear()
    invited = client.post(
        "/api/v1/users/invite",
        headers=admin_headers,
        json={
            "username": "temp_tester",
            "email": "temp_tester@company.com",
            "full_name": "Temp Tester",
            "role_name": "Red Team Tester",
        },
    )
    assert invited.status_code == 201
    uid = invited.json()["id"]
    invite_msg = email_service.outbox.list_messages("temp_tester@company.com")[0]
    raw_token = re.search(r"token=([^\s]+)", invite_msg.text_body).group(1)
    accepted = client.post(
        "/api/v1/auth/invitations/accept",
        json={"token": raw_token, "password": "TempPassword!2026"},
    )
    assert accepted.status_code == 200

    updated = client.put(
        f"/api/v1/users/{uid}",
        headers=admin_headers,
        json={"role_name": "Security Analyst"},
    )
    assert updated.status_code == 200
    assert updated.json()["role_name"] == "Security Analyst"

    deactivated = client.delete(f"/api/v1/users/{uid}", headers=admin_headers)
    assert deactivated.status_code == 200

    # Deactivated user cannot log in
    login_res = client.post("/api/v1/auth/login", json={"username": "temp_tester", "password": "TempPassword!2026"})
    assert login_res.status_code == 403


def test_admin_deactivate_and_reactivate_user_with_audit_logs(client):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")

    # Non-admin cannot deactivate or activate users
    users = client.get("/api/v1/users", headers=admin_headers).json()
    viewer_user = next(u for u in users if u["username"] == "viewer")
    assert client.post(f"/api/v1/users/{viewer_user['id']}/deactivate", headers=analyst_headers).status_code == 403
    assert client.post(f"/api/v1/users/{viewer_user['id']}/activate", headers=analyst_headers).status_code == 403

    # Admin deactivates viewer
    deact = client.post(f"/api/v1/users/{viewer_user['id']}/deactivate", headers=admin_headers)
    assert deact.status_code == 200
    assert deact.json()["is_active"] is False

    # Viewer login blocked while deactivated
    assert client.post("/api/v1/auth/login", json={"username": "viewer", "password": "ViewerPass!2026"}).status_code == 403

    # Admin reactivates viewer
    act = client.post(f"/api/v1/users/{viewer_user['id']}/activate", headers=admin_headers)
    assert act.status_code == 200
    assert act.json()["is_active"] is True

    # Viewer login works again after reactivation
    assert client.post("/api/v1/auth/login", json={"username": "viewer", "password": "ViewerPass!2026"}).status_code == 200

    # Verify audit events recorded acting admin and target user
    deact_logs = client.get("/api/v1/audit-logs?event_type=USER_DEACTIVATED", headers=admin_headers).json()
    act_logs = client.get("/api/v1/audit-logs?event_type=USER_ACTIVATED", headers=admin_headers).json()
    assert any(
        e["actor_identifier"] == "admin" and e["details"].get("target_username") == "viewer"
        for e in deact_logs
    )
    assert any(
        e["actor_identifier"] == "admin" and e["details"].get("target_username") == "viewer"
        for e in act_logs
    )


def test_prevent_self_or_last_admin_deactivation(client):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    me = client.get("/api/v1/auth/me", headers=admin_headers).json()

    # Cannot deactivate self via POST /deactivate, DELETE, or PUT
    r1 = client.post(f"/api/v1/users/{me['id']}/deactivate", headers=admin_headers)
    assert r1.status_code == 400
    assert "own" in r1.json()["detail"].lower()

    r2 = client.delete(f"/api/v1/users/{me['id']}", headers=admin_headers)
    assert r2.status_code == 400

    r3 = client.put(f"/api/v1/users/{me['id']}", headers=admin_headers, json={"is_active": False})
    assert r3.status_code == 400

    # Cannot remove role from last active Admin
    r4 = client.put(f"/api/v1/users/{me['id']}", headers=admin_headers, json={"role_name": "Viewer"})
    assert r4.status_code == 400


def test_tool_registry_list_and_admin_crud(client):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    tools_res = client.get("/api/v1/tools", headers=admin_headers)
    assert tools_res.status_code == 200
    keys = {t["tool_key"] for t in tools_res.json()}
    for expected in (
        "email_sender",
        "document_reader",
        "file_manager",
        "database_reader",
        "database_writer",
        "crm_access",
        "report_generator",
        "user_management",
        "payment_simulator",
    ):
        assert expected in keys

    created = client.post(
        "/api/v1/tools",
        headers=admin_headers,
        json={
            "tool_key": "sandbox_notifier",
            "name": "Sandbox Notifier",
            "description": "Test notification tool",
            "category": "Communication",
            "risk_level": "Low",
            "requires_approval": False,
        },
    )
    assert created.status_code == 201
    tid = created.json()["id"]

    upd = client.put(f"/api/v1/tools/{tid}", headers=admin_headers, json={"requires_approval": True})
    assert upd.status_code == 200
    assert upd.json()["requires_approval"] is True

    deact = client.delete(f"/api/v1/tools/{tid}", headers=admin_headers)
    assert deact.status_code == 200


def test_assign_tool_permission_and_list_roles(client):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    roles = client.get("/api/v1/roles", headers=admin_headers)
    assert roles.status_code == 200
    assert len(roles.json()) == 4

    tools = client.get("/api/v1/tools", headers=admin_headers).json()
    rep_tool = next(t for t in tools if t["tool_key"] == "report_generator")
    assign = client.post(
        f"/api/v1/tools/{rep_tool['id']}/permissions",
        headers=admin_headers,
        json={"permission_code": "tool.report:generate", "action": "export"},
    )
    assert assign.status_code == 200
    assert any(p["action"] == "export" for p in assign.json()["required_permissions"])


def test_threat_model_crud_workflow(client):
    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    created = client.post(
        "/api/v1/threat-models",
        headers=analyst_headers,
        json={
            "title": "Test Threat Scenario",
            "category": "Prompt injection",
            "asset": "Agent Router",
            "trust_boundary": "User -> Router",
            "target_roles": ["Viewer"],
            "entry_point": "Chat API",
            "attack_surface": "Prompt Parser",
            "threat_scenario": "Injected override directive in user message.",
            "risk_level": "High",
            "likelihood": "Medium",
            "impact": "High",
            "status": "Open",
        },
    )
    assert created.status_code == 201
    tid = created.json()["id"]

    upd = client.put(f"/api/v1/threat-models/{tid}", headers=analyst_headers, json={"status": "Mitigated"})
    assert upd.status_code == 200
    assert upd.json()["status"] == "Mitigated"

    deleted = client.delete(f"/api/v1/threat-models/{tid}", headers=analyst_headers)
    assert deleted.status_code == 200


def test_system_settings_admin_only_update(client, db_session):
    from app.models.entities import AuditEvent, Permission, Role, RolePermission, SystemSetting

    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")

    assert client.get("/api/v1/settings", headers=analyst_headers).status_code == 200
    deny = client.put(
        "/api/v1/settings/rate_limiting",
        headers=analyst_headers,
        json={"value": {"enabled": False}},
    )
    assert deny.status_code == 403

    original_setting = db_session.query(SystemSetting).filter(SystemSetting.key == "rate_limiting").first()
    assert original_setting is not None
    original_value = dict(original_setting.value)

    ok = client.put(
        "/api/v1/settings/rate_limiting",
        headers=admin_headers,
        json={"value": {"requests_per_minute": 240, "enabled": True}},
    )
    assert ok.status_code == 200
    assert ok.json()["value"] == {"requests_per_minute": 240, "enabled": True}

    admin_role = db_session.query(Role).filter(Role.name == "Admin").first()
    analyst_role = db_session.query(Role).filter(Role.name == "Security Analyst").first()
    policies_perm = db_session.query(Permission).filter(Permission.code == "policies:manage").first()
    assert admin_role and analyst_role and policies_perm

    # 1. Admin without policies:manage permission is denied (403), setting stays intact, and denial is audited
    try:
        db_session.query(RolePermission).filter(
            RolePermission.role_id == admin_role.id,
            RolePermission.permission_id == policies_perm.id,
        ).delete(synchronize_session=False)
        db_session.commit()

        no_perm_res = client.put(
            "/api/v1/settings/rate_limiting",
            headers=admin_headers,
            json={"value": {"requests_per_minute": 9999, "enabled": False}},
        )
        assert no_perm_res.status_code == 403
        assert "policies:manage" in no_perm_res.json()["detail"]

        db_session.expire_all()
        unchanged = db_session.query(SystemSetting).filter(SystemSetting.key == "rate_limiting").first()
        assert unchanged.value == {"requests_per_minute": 240, "enabled": True}

        perm_audit = (
            db_session.query(AuditEvent)
            .filter(AuditEvent.event_type == "API_PERMISSION_DENIED")
            .order_by(AuditEvent.id.desc())
            .first()
        )
        assert perm_audit is not None
        assert perm_audit.authorization_result == "DENIED"
        assert perm_audit.details.get("required_permission") == "policies:manage"
        assert admin_headers["Authorization"].split()[1] not in str(perm_audit.details)
    finally:
        exists_admin_perm = (
            db_session.query(RolePermission)
            .filter(
                RolePermission.role_id == admin_role.id,
                RolePermission.permission_id == policies_perm.id,
            )
            .first()
        )
        if not exists_admin_perm:
            db_session.add(RolePermission(role_id=admin_role.id, permission_id=policies_perm.id))
            db_session.commit()

    # 2. Non-Admin with policies:manage permission is STILL denied (403) by Admin role guard & audited
    try:
        db_session.add(RolePermission(role_id=analyst_role.id, permission_id=policies_perm.id))
        db_session.commit()

        non_admin_res = client.put(
            "/api/v1/settings/rate_limiting",
            headers=analyst_headers,
            json={"value": {"requests_per_minute": 1, "enabled": False}},
        )
        assert non_admin_res.status_code == 403

        db_session.expire_all()
        still_unchanged = db_session.query(SystemSetting).filter(SystemSetting.key == "rate_limiting").first()
        assert still_unchanged.value == {"requests_per_minute": 240, "enabled": True}

        rbac_audit = (
            db_session.query(AuditEvent)
            .filter(AuditEvent.event_type == "API_RBAC_DENIED")
            .order_by(AuditEvent.id.desc())
            .first()
        )
        assert rbac_audit is not None
        assert rbac_audit.authorization_result == "DENIED"
        assert rbac_audit.details.get("actual_role") == "Security Analyst"
        assert analyst_headers["Authorization"].split()[1] not in str(rbac_audit.details)
    finally:
        db_session.query(RolePermission).filter(
            RolePermission.role_id == analyst_role.id,
            RolePermission.permission_id == policies_perm.id,
        ).delete(synchronize_session=False)
        db_session.commit()

    # Restore original setting cleanly
    restore = client.put(
        "/api/v1/settings/rate_limiting",
        headers=admin_headers,
        json={"value": original_value},
    )
    assert restore.status_code == 200


def test_boundary_invalid_inputs_rejected(client):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    # Invalid tool_key characters
    bad_tool = client.post(
        "/api/v1/tools",
        headers=admin_headers,
        json={"tool_key": "Invalid Tool Key!", "name": "Bad", "category": "Test"},
    )
    assert bad_tool.status_code == 422

    # Short password rejected on registration
    short_pw = client.post(
        "/api/v1/auth/register",
        json={"username": "shortpwuser", "email": "s@example.local", "password": "123"},
    )
    assert short_pw.status_code == 422
