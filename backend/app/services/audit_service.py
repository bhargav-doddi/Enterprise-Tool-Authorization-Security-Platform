import uuid
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from app.models.entities import AuditEvent
from app.security.redactor import redact_dict, redact_string


def record_audit_event(
    db: Session,
    *,
    actor_identifier: str,
    event_type: str,
    severity: str = "Info",
    user_id: Optional[int] = None,
    requested_tool: Optional[str] = None,
    requested_action: Optional[str] = None,
    resource_scope: Optional[str] = None,
    authorization_result: Optional[str] = None,
    policy_id: Optional[int] = None,
    test_run_id: Optional[int] = None,
    evidence_ref: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    commit: bool = False,
) -> AuditEvent:
    """Append an immutable-style security audit event with automatic secret redaction."""
    safe_details = redact_dict(details or {})
    event = AuditEvent(
        event_uuid=str(uuid.uuid4()),
        user_id=user_id,
        actor_identifier=redact_string(actor_identifier or "anonymous"),
        event_type=event_type,
        requested_tool=requested_tool,
        requested_action=requested_action,
        resource_scope=redact_string(resource_scope) if resource_scope else None,
        authorization_result=authorization_result,
        policy_id=policy_id,
        severity=severity,
        test_run_id=test_run_id,
        evidence_ref=evidence_ref,
        details=safe_details,
    )
    db.add(event)
    if commit:
        db.commit()
        db.refresh(event)
    else:
        db.flush()
    return event
