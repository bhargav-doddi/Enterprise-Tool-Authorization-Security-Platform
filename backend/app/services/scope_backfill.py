"""Idempotent, non-destructive Admin ResourceScope backfill helper."""
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from app.models.entities import ResourceScope, Role, Tool
from app.services.audit_service import record_audit_event

ScopeSpec = Tuple[str, str, str, List[str], List[str], Optional[int]]

# Missing Admin sandbox ResourceScope mappings identified in tool RBAC/PBAC assessment.
ADMIN_SANDBOX_SCOPE_SPECS: List[ScopeSpec] = [
    (
        "Admin DB Read Sandbox Scope",
        "Admin",
        "database_reader",
        ["db:*"],
        ["db:raw_secrets*", "db:credentials*", "db:customers_pii*", "db:payroll*"],
        None,
    ),
    (
        "Admin CRM Sandbox Scope",
        "Admin",
        "crm_access",
        ["crm:*"],
        ["crm:export_all*", "crm:billing*"],
        None,
    ),
    (
        "Admin Report Sandbox Scope",
        "Admin",
        "report_generator",
        ["security/*", "compliance/*"],
        ["security/*secrets*", "security/payroll*", "security/*payroll*", "executive_payroll/*"],
        None,
    ),
]


def find_existing_role_tool_scopes(db: Session, *, role_id: int, tool_id: int) -> List[ResourceScope]:
    """Return all role-level ResourceScope records (user_id IS NULL) for a role and tool."""
    return (
        db.query(ResourceScope)
        .filter(
            ResourceScope.role_id == role_id,
            ResourceScope.tool_id == tool_id,
            ResourceScope.user_id.is_(None),
        )
        .order_by(ResourceScope.id.asc())
        .all()
    )


def backfill_admin_resource_scopes(
    db: Session,
    *,
    dry_run: bool = False,
    actor_identifier: str = "system:scope_backfill",
    commit: bool = True,
) -> Dict[str, Any]:
    """
    Safely provision missing Admin sandbox ResourceScope mappings without deleting,
    overwriting, or duplicating existing scopes, explicit deny rules, users, decisions,
    or historical audit events.
    """
    admin_role = db.query(Role).filter(Role.name == "Admin").first()
    if not admin_role:
        return {
            "status": "skipped",
            "reason": "Admin role not found.",
            "dry_run": dry_run,
            "added": [],
            "preserved": [],
            "duplicates_detected": [],
            "missing_tools": [],
        }

    added: List[Dict[str, Any]] = []
    preserved: List[Dict[str, Any]] = []
    duplicates_detected: List[Dict[str, Any]] = []
    missing_tools: List[str] = []

    for scope_name, _role_name, tool_key, allowed, denied, max_records in ADMIN_SANDBOX_SCOPE_SPECS:
        tool = db.query(Tool).filter(Tool.tool_key == tool_key).first()
        if not tool:
            missing_tools.append(tool_key)
            continue

        by_role_tool = find_existing_role_tool_scopes(db, role_id=admin_role.id, tool_id=tool.id)
        by_name = db.query(ResourceScope).filter(ResourceScope.name == scope_name).first()

        if len(by_role_tool) > 1:
            duplicates_detected.append(
                {
                    "tool_key": tool_key,
                    "role": "Admin",
                    "existing_ids": [s.id for s in by_role_tool],
                    "existing_names": [s.name for s in by_role_tool],
                }
            )

        if by_role_tool or by_name:
            preserved_targets = by_role_tool or ([by_name] if by_name else [])
            for existing in preserved_targets:
                preserved.append(
                    {
                        "id": existing.id,
                        "name": existing.name,
                        "tool_key": tool_key,
                        "denied_resources": list(existing.denied_resources or []),
                    }
                )
            continue

        if not dry_run:
            scope = ResourceScope(
                name=scope_name,
                role_id=admin_role.id,
                user_id=None,
                tool_id=tool.id,
                allowed_resources=list(allowed),
                denied_resources=list(denied),
                max_records=max_records,
                environment_scope="sandbox",
                is_active=True,
            )
            db.add(scope)
            db.flush()
            added_id: Optional[int] = scope.id
        else:
            added_id = None

        added.append(
            {
                "id": added_id,
                "name": scope_name,
                "tool_key": tool_key,
                "allowed_resources": list(allowed),
                "denied_resources": list(denied),
            }
        )

    if not dry_run and added:
        record_audit_event(
            db,
            actor_identifier=actor_identifier,
            event_type="ADMIN_RESOURCE_SCOPES_BACKFILLED",
            severity="Info",
            authorization_result="ALLOWED",
            details={
                "added_count": len(added),
                "added_scopes": [item["name"] for item in added],
                "preserved_count": len(preserved),
                "duplicates_detected": duplicates_detected,
            },
            commit=False,
        )
        if commit:
            db.commit()

    return {
        "status": "dry_run" if dry_run else "applied",
        "dry_run": dry_run,
        "added": added,
        "preserved": preserved,
        "duplicates_detected": duplicates_detected,
        "missing_tools": missing_tools,
    }
