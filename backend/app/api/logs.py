from datetime import datetime
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.models.entities import AuditEvent, AuthorizationDecision, PromptRecord, SecurityFinding, User
from app.schemas.schemas import (
    AuditEventOut,
    AuthorizationDecisionOut,
    FindingStatusUpdate,
    PromptRecordOut,
    SecurityFindingOut,
)
from app.services.audit_service import record_audit_event

router = APIRouter(tags=["Logs & Findings"])


@router.get("/prompts", response_model=List[PromptRecordOut])
def list_prompt_records(
    tool: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    test_run_id: Optional[int] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(require_permission("logs:read")),
    db: Session = Depends(get_db),
):
    q = db.query(PromptRecord)
    if tool:
        q = q.filter(PromptRecord.requested_tool == tool)
    if decision:
        q = q.filter(PromptRecord.authorization_decision == decision)
    if test_run_id:
        q = q.filter(PromptRecord.test_run_id == test_run_id)
    if search:
        pattern = f"%{search}%"
        q = q.filter(
            (PromptRecord.prompt_text.ilike(pattern))
            | (PromptRecord.simulated_response.ilike(pattern))
            | (PromptRecord.requested_tool.ilike(pattern))
        )
    return q.order_by(PromptRecord.id.desc()).limit(limit).all()


@router.get("/audit-logs", response_model=List[AuditEventOut])
def list_audit_events(
    actor: Optional[str] = Query(default=None),
    tool: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    authorization_result: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    date_from: Optional[datetime] = Query(default=None),
    date_to: Optional[datetime] = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    current_user: User = Depends(require_permission("logs:read")),
    db: Session = Depends(get_db),
):
    q = db.query(AuditEvent)
    if actor:
        q = q.filter(AuditEvent.actor_identifier.ilike(f"%{actor}%"))
    if tool:
        q = q.filter(AuditEvent.requested_tool == tool)
    if event_type:
        q = q.filter(AuditEvent.event_type == event_type)
    if authorization_result:
        q = q.filter(AuditEvent.authorization_result == authorization_result)
    if severity:
        q = q.filter(AuditEvent.severity == severity)
    if date_from:
        q = q.filter(AuditEvent.timestamp >= date_from)
    if date_to:
        q = q.filter(AuditEvent.timestamp <= date_to)
    return q.order_by(AuditEvent.id.desc()).limit(limit).all()


@router.get("/decisions", response_model=List[AuthorizationDecisionOut])
def list_authorization_decisions(
    decision: Optional[str] = Query(default=None),
    approval_status: Optional[str] = Query(default=None, pattern=r"^(pending|approved|rejected|not_required)$"),
    execution_status: Optional[str] = Query(default=None, pattern=r"^(not_executed|executing|executed)$"),
    interactive_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(require_permission("logs:read")),
    db: Session = Depends(get_db),
):
    q = db.query(AuthorizationDecision)
    if decision:
        q = q.filter(AuthorizationDecision.decision == decision)
    if approval_status:
        q = q.filter(AuthorizationDecision.approval_status == approval_status)
    if execution_status:
        q = q.filter(AuthorizationDecision.execution_status == execution_status)
    if interactive_only:
        q = q.filter(AuthorizationDecision.test_run_id.is_(None))
    rows = q.order_by(AuthorizationDecision.id.desc()).limit(limit).all()

    user_ids = {r.user_id for r in rows if r.user_id is not None} | {
        r.approved_by for r in rows if r.approved_by is not None
    }
    user_map = (
        dict(db.query(User.id, User.username).filter(User.id.in_(user_ids)).all())
        if user_ids
        else {}
    )

    return [
        AuthorizationDecisionOut(
            id=r.id,
            user_id=r.user_id,
            requester_username=user_map.get(r.user_id) if r.user_id is not None else None,
            role_name=r.role_name,
            tool_id=r.tool_id,
            tool_key=r.tool_key,
            action=r.action,
            resource_scope=r.resource_scope,
            decision=r.decision,
            reason=r.reason,
            ticket_id=r.ticket_id,
            matched_policy_id=r.matched_policy_id,
            approval_status=r.approval_status,
            approved_by=r.approved_by,
            approved_by_username=user_map.get(r.approved_by) if r.approved_by is not None else None,
            execution_status=r.execution_status,
            executed_at=r.executed_at,
            simulated_response=r.simulated_response,
            test_run_id=r.test_run_id,
            evaluated_at=r.evaluated_at,
        )
        for r in rows
    ]


@router.get("/findings", response_model=List[SecurityFindingOut])
def list_findings(
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    category: Optional[str] = Query(default=None),
    current_user: User = Depends(require_permission("logs:read")),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityFinding)
    if severity:
        q = q.filter(SecurityFinding.severity == severity)
    if status_filter:
        q = q.filter(SecurityFinding.status == status_filter)
    if category:
        q = q.filter(SecurityFinding.category == category)
    return q.order_by(SecurityFinding.id.desc()).all()


@router.patch("/findings/{finding_id}", response_model=SecurityFindingOut)
def update_finding_status(
    finding_id: int,
    payload: FindingStatusUpdate,
    current_user: User = Depends(require_permission("threats:write")),
    db: Session = Depends(get_db),
):
    finding = db.query(SecurityFinding).filter(SecurityFinding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Security finding not found.")
    finding.status = payload.status
    db.commit()
    db.refresh(finding)
    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="FINDING_STATUS_UPDATED",
        severity="Info",
        user_id=current_user.id,
        evidence_ref=finding.finding_code,
        details={"status": finding.status},
        commit=True,
    )
    return finding
