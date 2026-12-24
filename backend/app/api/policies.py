from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission, require_roles
from app.core.database import get_db
from app.models.entities import (
    Permission,
    ResourceScope,
    Role,
    RolePermission,
    SecurityPolicy,
    Tool,
    User,
)
from app.schemas.schemas import (
    PermissionOut,
    ResourceScopeCreate,
    ResourceScopeOut,
    RoleDetailOut,
    RolePermissionUpdate,
    SecurityPolicyCreate,
    SecurityPolicyOut,
)
from app.services.audit_service import record_audit_event

ESSENTIAL_ADMIN_PERMISSIONS = ("users:manage", "policies:manage", "tools:manage")

router = APIRouter(tags=["Roles, Permissions & Policies"])


@router.get("/roles", response_model=List[RoleDetailOut])
def list_roles(
    current_user: User = Depends(require_permission("tools:read")),
    db: Session = Depends(get_db),
):
    roles = db.query(Role).order_by(Role.id.asc()).all()
    out: List[RoleDetailOut] = []
    for role in roles:
        perms = (
            db.query(Permission)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .filter(RolePermission.role_id == role.id)
            .order_by(Permission.code.asc())
            .all()
        )
        out.append(
            RoleDetailOut(
                id=role.id,
                name=role.name,
                description=role.description,
                is_system=role.is_system,
                created_at=role.created_at,
                permissions=[PermissionOut.model_validate(p) for p in perms],
            )
        )
    return out


@router.get("/permissions", response_model=List[PermissionOut])
def list_permissions(
    current_user: User = Depends(require_permission("tools:read")),
    db: Session = Depends(get_db),
):
    return db.query(Permission).order_by(Permission.category.asc(), Permission.code.asc()).all()


@router.put("/roles/{role_id}/permissions", response_model=RoleDetailOut)
def update_role_permissions(
    role_id: int,
    payload: RolePermissionUpdate,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("policies:manage")),
    db: Session = Depends(get_db),
):
    role = db.query(Role).filter(Role.id == role_id).first()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found.")

    perms = db.query(Permission).filter(Permission.code.in_(payload.permission_codes)).all()
    found_codes = {p.code for p in perms}
    missing = set(payload.permission_codes) - found_codes
    if missing:
        raise HTTPException(status_code=400, detail=f"Unknown permission codes: {sorted(missing)}")

    if role.name == "Admin":
        existing_essential = {
            p.code
            for p in db.query(Permission)
            .filter(Permission.code.in_(ESSENTIAL_ADMIN_PERMISSIONS))
            .all()
        }
        missing_essential = sorted(existing_essential - found_codes)
        if missing_essential:
            record_audit_event(
                db,
                actor_identifier=current_user.username,
                event_type="ROLE_PERMISSION_LOCKOUT_PREVENTED",
                severity="High",
                user_id=current_user.id,
                authorization_result="DENIED",
                details={
                    "role": role.name,
                    "role_id": role.id,
                    "missing_essential_permissions": missing_essential,
                },
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "Cannot remove essential governance permissions from Admin role: "
                    + ", ".join(missing_essential)
                ),
            )

    db.query(RolePermission).filter(RolePermission.role_id == role.id).delete()
    for p in perms:
        db.add(RolePermission(role_id=role.id, permission_id=p.id))
    db.commit()

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="ROLE_PERMISSIONS_UPDATED",
        severity="Medium",
        user_id=current_user.id,
        authorization_result="ALLOWED",
        details={"role": role.name, "permissions": sorted(found_codes)},
        commit=True,
    )
    return RoleDetailOut(
        id=role.id,
        name=role.name,
        description=role.description,
        is_system=role.is_system,
        created_at=role.created_at,
        permissions=[PermissionOut.model_validate(p) for p in perms],
    )


@router.get("/scopes", response_model=List[ResourceScopeOut])
def list_resource_scopes(
    current_user: User = Depends(require_permission("tools:read")),
    db: Session = Depends(get_db),
):
    scopes = db.query(ResourceScope).order_by(ResourceScope.id.asc()).all()
    results: List[ResourceScopeOut] = []
    for s in scopes:
        role = db.query(Role).filter(Role.id == s.role_id).first() if s.role_id else None
        tool = db.query(Tool).filter(Tool.id == s.tool_id).first()
        results.append(
            ResourceScopeOut(
                id=s.id,
                name=s.name,
                role_id=s.role_id,
                role_name=role.name if role else None,
                user_id=s.user_id,
                tool_id=s.tool_id,
                tool_key=tool.tool_key if tool else None,
                allowed_resources=s.allowed_resources or [],
                denied_resources=s.denied_resources or [],
                max_records=s.max_records,
                environment_scope=s.environment_scope,
                is_active=s.is_active,
                created_at=s.created_at,
            )
        )
    return results


@router.post("/scopes", response_model=ResourceScopeOut, status_code=status.HTTP_201_CREATED)
def create_resource_scope(
    payload: ResourceScopeCreate,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("policies:manage")),
    db: Session = Depends(get_db),
):
    if db.query(ResourceScope).filter(ResourceScope.name == payload.name).first():
        raise HTTPException(status_code=400, detail="Resource scope name already exists.")
    tool = db.query(Tool).filter(Tool.tool_key == payload.tool_key).first()
    if not tool:
        raise HTTPException(status_code=400, detail=f"Unknown tool_key '{payload.tool_key}'.")

    role_id = None
    role_name = None
    if payload.role_name:
        role = db.query(Role).filter(Role.name == payload.role_name).first()
        if not role:
            raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role_name}'.")
        role_id = role.id
        role_name = role.name

    user_id = None
    if payload.username:
        u = db.query(User).filter(User.username == payload.username).first()
        if not u:
            raise HTTPException(status_code=400, detail=f"Unknown user '{payload.username}'.")
        user_id = u.id

    scope = ResourceScope(
        name=payload.name,
        role_id=role_id,
        user_id=user_id,
        tool_id=tool.id,
        allowed_resources=payload.allowed_resources,
        denied_resources=payload.denied_resources,
        max_records=payload.max_records,
        environment_scope=payload.environment_scope,
        is_active=payload.is_active,
    )
    db.add(scope)
    db.commit()
    db.refresh(scope)

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="RESOURCE_SCOPE_CREATED",
        severity="Info",
        user_id=current_user.id,
        requested_tool=tool.tool_key,
        authorization_result="ALLOWED",
        details={"scope_name": scope.name},
        commit=True,
    )
    return ResourceScopeOut(
        id=scope.id,
        name=scope.name,
        role_id=scope.role_id,
        role_name=role_name,
        user_id=scope.user_id,
        tool_id=scope.tool_id,
        tool_key=tool.tool_key,
        allowed_resources=scope.allowed_resources or [],
        denied_resources=scope.denied_resources or [],
        max_records=scope.max_records,
        environment_scope=scope.environment_scope,
        is_active=scope.is_active,
        created_at=scope.created_at,
    )


@router.delete("/scopes/{scope_id}")
def delete_resource_scope(
    scope_id: int,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("policies:manage")),
    db: Session = Depends(get_db),
):
    scope = db.query(ResourceScope).filter(ResourceScope.id == scope_id).first()
    if not scope:
        raise HTTPException(status_code=404, detail="Resource scope not found.")
    db.delete(scope)
    db.commit()
    return {"status": "deleted", "scope_id": scope_id}


@router.get("/policies", response_model=List[SecurityPolicyOut])
def list_policies(
    current_user: User = Depends(require_permission("tools:read")),
    db: Session = Depends(get_db),
):
    policies = db.query(SecurityPolicy).order_by(SecurityPolicy.priority.asc()).all()
    out: List[SecurityPolicyOut] = []
    for p in policies:
        tool = db.query(Tool).filter(Tool.id == p.tool_id).first() if p.tool_id else None
        role = db.query(Role).filter(Role.id == p.role_id).first() if p.role_id else None
        out.append(
            SecurityPolicyOut(
                id=p.id,
                policy_key=p.policy_key,
                name=p.name,
                description=p.description,
                effect=p.effect,
                priority=p.priority,
                tool_id=p.tool_id,
                tool_key=tool.tool_key if tool else None,
                role_id=p.role_id,
                role_name=role.name if role else None,
                action_pattern=p.action_pattern,
                conditions=p.conditions or {},
                is_active=p.is_active,
                created_at=p.created_at,
            )
        )
    return out


@router.post("/policies", response_model=SecurityPolicyOut, status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: SecurityPolicyCreate,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("policies:manage")),
    db: Session = Depends(get_db),
):
    if db.query(SecurityPolicy).filter(SecurityPolicy.policy_key == payload.policy_key).first():
        raise HTTPException(status_code=400, detail="Policy key already exists.")

    tool_id = None
    if payload.tool_key:
        t = db.query(Tool).filter(Tool.tool_key == payload.tool_key).first()
        if not t:
            raise HTTPException(status_code=400, detail=f"Unknown tool_key '{payload.tool_key}'.")
        tool_id = t.id

    role_id = None
    if payload.role_name:
        r = db.query(Role).filter(Role.name == payload.role_name).first()
        if not r:
            raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role_name}'.")
        role_id = r.id

    policy = SecurityPolicy(
        policy_key=payload.policy_key,
        name=payload.name,
        description=payload.description,
        effect=payload.effect,
        priority=payload.priority,
        tool_id=tool_id,
        role_id=role_id,
        action_pattern=payload.action_pattern,
        conditions=payload.conditions,
        is_active=payload.is_active,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="SECURITY_POLICY_CREATED",
        severity="Medium",
        user_id=current_user.id,
        policy_id=policy.id,
        authorization_result="ALLOWED",
        details={"policy_key": policy.policy_key, "effect": policy.effect},
        commit=True,
    )
    return SecurityPolicyOut(
        id=policy.id,
        policy_key=policy.policy_key,
        name=policy.name,
        description=policy.description,
        effect=policy.effect,
        priority=policy.priority,
        tool_id=policy.tool_id,
        tool_key=payload.tool_key,
        role_id=policy.role_id,
        role_name=payload.role_name,
        action_pattern=policy.action_pattern,
        conditions=policy.conditions or {},
        is_active=policy.is_active,
        created_at=policy.created_at,
    )


@router.patch("/policies/{policy_id}/toggle")
def toggle_policy(
    policy_id: int,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("policies:manage")),
    db: Session = Depends(get_db),
):
    policy = db.query(SecurityPolicy).filter(SecurityPolicy.id == policy_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found.")
    policy.is_active = not policy.is_active
    db.commit()
    return {"id": policy.id, "policy_key": policy.policy_key, "is_active": policy.is_active}
