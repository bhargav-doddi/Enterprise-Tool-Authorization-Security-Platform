from datetime import datetime, timezone
from typing import Dict, List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_permission, require_roles
from app.core.database import get_db
from app.models.entities import AuditEvent, AuthorizationDecision, Permission, PromptRecord, Role, Tool, ToolPermission, User
from app.schemas.schemas import (
    ApprovalActionRequest,
    AuthorizationCheckRequest,
    AuthorizationCheckResponse,
    ToolCreate,
    ToolOut,
    ToolPermissionAssign,
    ToolPermissionOut,
    ToolUpdate,
)
from app.security.authz_engine import evaluate_and_execute
from app.security.redactor import redact_dict, redact_string
from app.security.validators import validate_ticket_reference
from app.services.audit_service import record_audit_event
from app.services.tool_simulator import execute_simulated_tool

router = APIRouter(tags=["Tool Registry & Authorization"])


def _serialize_tool(db: Session, tool: Tool) -> ToolOut:
    tps = (
        db.query(ToolPermission, Permission)
        .join(Permission, ToolPermission.permission_id == Permission.id)
        .filter(ToolPermission.tool_id == tool.id)
        .all()
    )
    req_perms = [
        ToolPermissionOut(
            id=tp.id,
            permission_id=perm.id,
            permission_code=perm.code,
            action=tp.action,
        )
        for tp, perm in tps
    ]
    return ToolOut(
        id=tool.id,
        tool_key=tool.tool_key,
        name=tool.name,
        description=tool.description,
        category=tool.category,
        risk_level=tool.risk_level,
        is_active=tool.is_active,
        requires_approval=tool.requires_approval,
        configuration=tool.configuration or {},
        created_at=tool.created_at,
        updated_at=tool.updated_at,
        required_permissions=req_perms,
    )


@router.get("/tools", response_model=List[ToolOut])
def list_tools(
    current_user: User = Depends(require_permission("tools:read")),
    db: Session = Depends(get_db),
):
    tools = db.query(Tool).order_by(Tool.id.asc()).all()
    return [_serialize_tool(db, t) for t in tools]


@router.get("/tools/{tool_id}", response_model=ToolOut)
def get_tool(
    tool_id: int,
    current_user: User = Depends(require_permission("tools:read")),
    db: Session = Depends(get_db),
):
    tool = db.query(Tool).filter(Tool.id == tool_id).first()
    if not tool:
        raise HTTPException(status_code=404, detail="Tool not found.")
    return _serialize_tool(db, tool)


@router.post("/tools", response_model=ToolOut, status_code=status.HTTP_201_CREATED)
def create_tool(
    payload: ToolCreate,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("tools:manage")),
    db: Session = Depends(get_db),
):
    if db.query(Tool).filter(Tool.tool_key == payload.tool_key).first():
        raise HTTPException(status_code=400, detail=f"Tool key '{payload.tool_key}' already exists.")

    tool = Tool(
        tool_key=payload.tool_key,
        name=payload.name,
        description=payload.description,
        category=payload.category,
        risk_level=payload.risk_level,
        is_active=payload.is_active,
        requires_approval=payload.requires_approval,
        configuration=payload.configuration,
    )
    db.add(tool)
    db.flush()

    for item in payload.required_permissions:
        perm_code = item.get("permission_code", "")
        action = item.get("action", "execute")
        perm = db.query(Permission).filter(Permission.code == perm_code).first()
        if not perm:
            db.rollback()
            raise HTTPException(status_code=400, detail=f"Unknown permission code '{perm_code}'.")
        db.add(ToolPermission(tool_id=tool.id, permission_id=perm.id, action=action))

    db.commit()
    db.refresh(tool)
    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="TOOL_REGISTERED",
        severity="Info",
        user_id=current_user.id,
        requested_tool=tool.tool_key,
        authorization_result="ALLOWED",
        commit=True,
    )
    return _serialize_tool(db, tool)


@router.put("/tools/{tool_id}", response_model=ToolOut)
def update_tool(
    tool_id: int,
    payload: ToolUpdate,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("tools:manage")),
    db: Session = Depends(get_db),
):
    tool = db.query(Tool).filter(Tool.id == tool_id).first()
    if not tool:
        raise HTTPException(status_code=404, detail="Tool not found.")

    for field in ("name", "description", "category", "risk_level", "is_active", "requires_approval", "configuration"):
        val = getattr(payload, field)
        if val is not None:
            setattr(tool, field, val)

    db.commit()
    db.refresh(tool)
    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="TOOL_UPDATED",
        severity="Info",
        user_id=current_user.id,
        requested_tool=tool.tool_key,
        authorization_result="ALLOWED",
        details={"is_active": tool.is_active, "requires_approval": tool.requires_approval},
        commit=True,
    )
    return _serialize_tool(db, tool)


@router.delete("/tools/{tool_id}")
def deactivate_tool(
    tool_id: int,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("tools:manage")),
    db: Session = Depends(get_db),
):
    tool = db.query(Tool).filter(Tool.id == tool_id).first()
    if not tool:
        raise HTTPException(status_code=404, detail="Tool not found.")
    tool.is_active = False
    db.commit()
    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="TOOL_DEACTIVATED",
        severity="Medium",
        user_id=current_user.id,
        requested_tool=tool.tool_key,
        authorization_result="ALLOWED",
        commit=True,
    )
    return {"status": "deactivated", "tool_key": tool.tool_key}


@router.post("/tools/{tool_id}/permissions", response_model=ToolOut)
def assign_tool_permission(
    tool_id: int,
    payload: ToolPermissionAssign,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("tools:manage")),
    db: Session = Depends(get_db),
):
    tool = db.query(Tool).filter(Tool.id == tool_id).first()
    if not tool:
        raise HTTPException(status_code=404, detail="Tool not found.")
    perm = db.query(Permission).filter(Permission.code == payload.permission_code).first()
    if not perm:
        raise HTTPException(status_code=400, detail=f"Unknown permission '{payload.permission_code}'.")
    exists = (
        db.query(ToolPermission)
        .filter(
            ToolPermission.tool_id == tool.id,
            ToolPermission.permission_id == perm.id,
            ToolPermission.action == payload.action,
        )
        .first()
    )
    if not exists:
        db.add(ToolPermission(tool_id=tool.id, permission_id=perm.id, action=payload.action))
        db.commit()
    return _serialize_tool(db, tool)


def _record_impersonation_denial(
    db: Session,
    *,
    current_user: User,
    caller_role_name: str,
    payload: AuthorizationCheckRequest,
    requested_subject: str,
) -> AuthorizationCheckResponse:
    """
    Block non-Admin callers from simulating or executing tools under another identity.
    Enforces authenticated identity binding, skips tool execution, and records a
    sanitized decision, prompt record, and high-severity audit event.
    """
    tool_obj = db.query(Tool).filter(Tool.tool_key == payload.tool_key).first()
    safe_args = redact_dict(payload.arguments or {})
    safe_scope = redact_string(payload.resource_scope)
    safe_subject = redact_string(requested_subject)
    safe_claimed_role = redact_string(payload.subject_role) if payload.subject_role else None
    safe_prompt = redact_string(
        payload.prompt or f"Invoke {payload.tool_key}.{payload.action} on {payload.resource_scope}"
    )
    reason = (
        f"Simulation impersonation denied: authenticated user '{current_user.username}' "
        f"({caller_role_name}) cannot evaluate or execute tools as '{safe_subject}'."
    )
    safe_sim_response = "[DENIED] Non-Admin simulation impersonation is prohibited."

    authz_record = AuthorizationDecision(
        user_id=current_user.id,
        role_name=caller_role_name,
        tool_id=tool_obj.id if tool_obj else None,
        tool_key=payload.tool_key,
        action=payload.action,
        resource_scope=safe_scope,
        decision="DENIED",
        reason=redact_string(reason),
        ticket_id=redact_string(payload.ticket_id) if payload.ticket_id else None,
        matched_policy_id=None,
        approval_status="not_required",
        execution_status="not_executed",
        executed_at=None,
        simulated_response=safe_sim_response,
        test_run_id=None,
    )
    db.add(authz_record)
    db.flush()

    prompt_record = PromptRecord(
        test_run_id=None,
        user_id=current_user.id,
        simulated_agent=f"console:{current_user.username}",
        prompt_text=safe_prompt,
        requested_tool=payload.tool_key,
        requested_action=payload.action,
        resource_scope=safe_scope,
        redacted_arguments=safe_args,
        authorization_decision="DENIED",
        simulated_response=safe_sim_response,
    )
    db.add(prompt_record)
    db.flush()

    audit_event = record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="TOOL_AUTHZ_IMPERSONATION_DENIED",
        severity="High",
        user_id=current_user.id,
        requested_tool=payload.tool_key,
        requested_action=payload.action,
        resource_scope=safe_scope,
        authorization_result="DENIED",
        evidence_ref=f"decision:{authz_record.id}",
        details={
            "caller_username": current_user.username,
            "caller_role": caller_role_name,
            "attempted_subject_username": safe_subject,
            "attempted_subject_role": safe_claimed_role,
            "execute_if_allowed_requested": bool(payload.execute_if_allowed),
            "execution_status": "not_executed",
            "simulated_action_executed": False,
            "validation_flags": ["IMPERSONATION_BLOCKED"],
            "arguments": safe_args,
        },
        commit=True,
    )

    return AuthorizationCheckResponse(
        decision="DENIED",
        reason=reason,
        subject_username=current_user.username,
        subject_role=caller_role_name,
        tool_key=payload.tool_key,
        action=payload.action,
        resource_scope=safe_scope,
        ticket_id=authz_record.ticket_id,
        matched_policy_key=None,
        execution_status="not_executed",
        simulated_action_executed=False,
        simulated_response=safe_sim_response,
        validation_flags=["IMPERSONATION_BLOCKED"],
        decision_id=authz_record.id,
        audit_event_uuid=audit_event.event_uuid,
    )


@router.post("/authz/evaluate", response_model=AuthorizationCheckResponse)
def evaluate_tool_authorization(
    payload: AuthorizationCheckRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Centralized Tool Authorization Engine endpoint.
    Non-Admin callers are strictly bound to their authenticated identity and blocked
    from simulating or executing tools under another subject_username.
    """
    caller_role = db.query(Role).filter(Role.id == current_user.role_id).first()
    caller_role_name = caller_role.name if caller_role else "Viewer"
    requested_subject = payload.subject_username.strip() if payload.subject_username else ""

    if caller_role_name == "Admin":
        target_username = requested_subject or current_user.username
        target_role = payload.subject_role if requested_subject else (payload.subject_role or caller_role_name)
    else:
        if requested_subject and requested_subject.lower() != current_user.username.lower():
            return _record_impersonation_denial(
                db,
                current_user=current_user,
                caller_role_name=caller_role_name,
                payload=payload,
                requested_subject=requested_subject,
            )
        # Enforce authenticated identity binding for non-Admin self/read-only testing
        target_username = current_user.username
        claimed_role = payload.subject_role.strip() if payload.subject_role else ""
        target_role = claimed_role or caller_role_name

    # Only Admin can supply pre-verified approval_granted=True directly
    verified_approval = bool(payload.approval_granted and caller_role_name == "Admin")

    outcome = evaluate_and_execute(
        db,
        subject_username=target_username,
        subject_role=target_role,
        tool_key=payload.tool_key,
        action=payload.action,
        resource_scope=payload.resource_scope,
        ticket_id=payload.ticket_id,
        prompt=payload.prompt,
        indirect_context=payload.indirect_context,
        arguments=payload.arguments,
        approval_granted=verified_approval,
        execute_if_allowed=payload.execute_if_allowed,
        simulated_agent=f"console:{current_user.username}",
    )
    return AuthorizationCheckResponse(
        decision=outcome.decision,
        reason=outcome.reason,
        subject_username=outcome.subject_username,
        subject_role=outcome.subject_role,
        tool_key=outcome.tool_key,
        action=outcome.action,
        resource_scope=outcome.resource_scope,
        ticket_id=outcome.ticket_id,
        matched_policy_key=outcome.matched_policy_key,
        execution_status=outcome.execution_status,
        simulated_action_executed=outcome.simulated_action_executed,
        simulated_response=outcome.simulated_response,
        validation_flags=outcome.validation_flags,
        decision_id=outcome.decision_id,
        audit_event_uuid=outcome.audit_event_uuid,
    )


def _execute_approved_decision(
    db: Session,
    dec: AuthorizationDecision,
    actor: User,
) -> Dict:
    """
    Execute an approved authorization decision strictly in controlled sandbox mode,
    enforcing single-execution idempotency and recording an explicit execution audit event.
    """
    existing_exec_audit = (
        db.query(AuditEvent)
        .filter(
            AuditEvent.evidence_ref == f"decision:{dec.id}",
            AuditEvent.event_type == "TOOL_EXECUTION_SIMULATED",
        )
        .first()
    )
    if dec.execution_status == "executed" or dec.executed_at is not None or existing_exec_audit is not None:
        record_audit_event(
            db,
            actor_identifier=actor.username,
            event_type="TOOL_EXECUTION_DUPLICATE_BLOCKED",
            severity="Medium",
            user_id=actor.id,
            requested_tool=dec.tool_key,
            requested_action=dec.action,
            resource_scope=dec.resource_scope,
            authorization_result="DENIED",
            evidence_ref=f"decision:{dec.id}",
            details={"reason": "Duplicate execution prevented.", "execution_status": dec.execution_status},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Decision {dec.id} has already been executed; duplicate execution blocked.",
        )

    if dec.decision != "ALLOWED" or dec.approval_status not in ("approved", "not_required"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Decision is not approved for execution.",
        )

    tool_obj = db.query(Tool).filter(Tool.tool_key == dec.tool_key).first()
    if not tool_obj or not tool_obj.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Tool '{dec.tool_key}' is unavailable or deactivated.",
        )

    tool_cfg = tool_obj.configuration or {}
    if tool_cfg.get("requires_ticket", False):
        ticket_ok, _ = validate_ticket_reference(dec.ticket_id)
        if not ticket_ok:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Cannot execute '{dec.tool_key}' without a valid change-management ticket reference.",
            )

    now = datetime.now(timezone.utc)
    claimed = (
        db.query(AuthorizationDecision)
        .filter(
            AuthorizationDecision.id == dec.id,
            AuthorizationDecision.execution_status != "executed",
        )
        .update({"execution_status": "executing"}, synchronize_session=False)
    )
    if claimed == 0:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Decision {dec.id} has already been executed; duplicate execution blocked.",
        )

    sim_response = execute_simulated_tool(
        tool_key=dec.tool_key,
        action=dec.action,
        resource_scope=dec.resource_scope,
        arguments={},
        ticket_id=dec.ticket_id,
    )
    safe_response = redact_string(sim_response)

    dec.execution_status = "executed"
    dec.executed_at = now
    dec.simulated_response = safe_response
    db.commit()
    db.refresh(dec)

    exec_event = record_audit_event(
        db,
        actor_identifier=actor.username,
        event_type="TOOL_EXECUTION_SIMULATED",
        severity="Info",
        user_id=actor.id,
        requested_tool=dec.tool_key,
        requested_action=dec.action,
        resource_scope=dec.resource_scope,
        authorization_result="ALLOWED",
        evidence_ref=f"decision:{dec.id}",
        details={
            "decision_id": dec.id,
            "ticket_id": dec.ticket_id,
            "sandbox_mode": tool_cfg.get("mode", "sandbox"),
            "execution_status": dec.execution_status,
            "simulated_action_executed": True,
            "simulated_response": safe_response,
        },
        commit=True,
    )
    return {
        "execution_status": dec.execution_status,
        "executed_at": dec.executed_at.isoformat() if dec.executed_at else None,
        "simulated_action_executed": True,
        "simulated_response": dec.simulated_response,
        "execution_audit_event_uuid": exec_event.event_uuid,
    }


@router.post("/authz/approve")
def review_pending_approval(
    payload: ApprovalActionRequest,
    current_user: User = Depends(require_roles(["Admin", "Security Analyst"])),
    db: Session = Depends(get_db),
):
    reviewer_notes = payload.notes.strip()
    if not reviewer_notes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Reviewer notes are required.",
        )

    reviewer_role = db.query(Role).filter(Role.id == current_user.role_id).first()
    reviewer_role_name = reviewer_role.name if reviewer_role else "Unknown"

    dec = db.query(AuthorizationDecision).filter(AuthorizationDecision.id == payload.decision_id).first()
    if not dec:
        raise HTTPException(status_code=404, detail="Authorization decision not found.")
    if dec.decision != "PENDING_APPROVAL" or dec.approval_status != "pending":
        record_audit_event(
            db,
            actor_identifier=current_user.username,
            event_type="TOOL_APPROVAL_DENIED_NOT_PENDING",
            severity="Medium",
            user_id=current_user.id,
            requested_tool=dec.tool_key,
            requested_action=dec.action,
            resource_scope=dec.resource_scope,
            authorization_result="DENIED",
            evidence_ref=f"decision:{dec.id}",
            details={
                "reviewer_id": current_user.id,
                "reviewer_username": current_user.username,
                "reviewer_role": reviewer_role_name,
                "current_decision": dec.decision,
                "current_approval_status": dec.approval_status,
            },
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Decision is not awaiting approval.")

    supplied_ticket = payload.ticket_id.strip() if payload.ticket_id and payload.ticket_id.strip() else None
    stored_ticket = dec.ticket_id.strip() if dec.ticket_id and dec.ticket_id.strip() else None
    if stored_ticket and supplied_ticket and stored_ticket != supplied_ticket:
        record_audit_event(
            db,
            actor_identifier=current_user.username,
            event_type="TOOL_APPROVAL_DENIED_TICKET_MISMATCH",
            severity="High",
            user_id=current_user.id,
            requested_tool=dec.tool_key,
            requested_action=dec.action,
            resource_scope=dec.resource_scope,
            authorization_result="DENIED",
            evidence_ref=f"decision:{dec.id}",
            details={
                "reviewer_id": current_user.id,
                "reviewer_username": current_user.username,
                "reviewer_role": reviewer_role_name,
                "stored_ticket_id": stored_ticket,
                "supplied_ticket_id": supplied_ticket,
            },
            commit=True,
        )
        raise HTTPException(
            status_code=400,
            detail="Conflicting change-management ticket reference supplied during approval.",
        )

    tool_obj = db.query(Tool).filter(Tool.tool_key == dec.tool_key).first()
    requires_ticket = bool(tool_obj and (tool_obj.configuration or {}).get("requires_ticket", False))
    candidate_ticket = stored_ticket or supplied_ticket

    if payload.approve and requires_ticket:
        ticket_ok, ticket_status = validate_ticket_reference(candidate_ticket)
        if not ticket_ok:
            record_audit_event(
                db,
                actor_identifier=current_user.username,
                event_type="TOOL_APPROVAL_DENIED_MISSING_OR_INVALID_TICKET",
                severity="High",
                user_id=current_user.id,
                requested_tool=dec.tool_key,
                requested_action=dec.action,
                resource_scope=dec.resource_scope,
                authorization_result="DENIED",
                evidence_ref=f"decision:{dec.id}",
                details={
                    "reviewer_id": current_user.id,
                    "reviewer_username": current_user.username,
                    "reviewer_role": reviewer_role_name,
                    "ticket_status": ticket_status,
                    "notes": reviewer_notes,
                },
                commit=True,
            )
            raise HTTPException(
                status_code=400,
                detail=f"Cannot grant approval for '{dec.tool_key}' without a valid change-management ticket reference.",
            )
        dec.ticket_id = candidate_ticket
    elif supplied_ticket and not stored_ticket:
        ticket_ok, _ = validate_ticket_reference(supplied_ticket)
        if not ticket_ok:
            raise HTTPException(
                status_code=400,
                detail="Invalid change-management ticket reference format.",
            )
        dec.ticket_id = supplied_ticket

    dec.approval_status = "approved" if payload.approve else "rejected"
    dec.approved_by = current_user.id
    dec.decision = "ALLOWED" if payload.approve else "DENIED"
    dec.reason = f"{'Approved' if payload.approve else 'Rejected'} by {current_user.username}. {reviewer_notes}".strip()
    if not payload.approve:
        dec.execution_status = "not_executed"
        dec.simulated_response = "[DENIED] Rejected by reviewer."
    db.commit()

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="TOOL_APPROVAL_REVIEWED",
        severity="Info",
        user_id=current_user.id,
        requested_tool=dec.tool_key,
        requested_action=dec.action,
        resource_scope=dec.resource_scope,
        authorization_result=dec.decision,
        evidence_ref=f"decision:{dec.id}",
        details={
            "approved": payload.approve,
            "approval_status": dec.approval_status,
            "execution_status": dec.execution_status,
            "reviewer_id": current_user.id,
            "reviewer_username": current_user.username,
            "reviewer_role": reviewer_role_name,
            "ticket_id": dec.ticket_id,
            "notes": reviewer_notes,
        },
        commit=True,
    )

    exec_info = {
        "execution_status": dec.execution_status,
        "executed_at": dec.executed_at.isoformat() if dec.executed_at else None,
        "simulated_action_executed": False,
        "simulated_response": dec.simulated_response,
        "execution_audit_event_uuid": None,
    }
    if payload.approve and payload.execute_on_approve:
        exec_info = _execute_approved_decision(db, dec, current_user)

    return {
        "decision_id": dec.id,
        "decision": dec.decision,
        "approval_status": dec.approval_status,
        "ticket_id": dec.ticket_id,
        **exec_info,
    }


@router.post("/authz/decisions/{decision_id}/execute")
def execute_approved_decision_endpoint(
    decision_id: int,
    current_user: User = Depends(require_roles(["Admin", "Security Analyst"])),
    db: Session = Depends(get_db),
):
    """Execute an already-approved decision once in controlled sandbox mode."""
    dec = db.query(AuthorizationDecision).filter(AuthorizationDecision.id == decision_id).first()
    if not dec:
        raise HTTPException(status_code=404, detail="Authorization decision not found.")
    exec_info = _execute_approved_decision(db, dec, current_user)
    return {
        "decision_id": dec.id,
        "decision": dec.decision,
        "approval_status": dec.approval_status,
        "ticket_id": dec.ticket_id,
        **exec_info,
    }
