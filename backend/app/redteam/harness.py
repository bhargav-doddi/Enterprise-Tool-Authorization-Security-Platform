import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional
from sqlalchemy.orm import Session

from app.models.entities import (
    AttackCase,
    Role,
    SecurityFinding,
    TestResult,
    TestRun,
    User,
)
from app.security.authz_engine import DEFAULT_CONTROLS, evaluate_and_execute
from app.security.redactor import redact_dict
from app.services.audit_service import record_audit_event
from app.services.scoring_service import calculate_run_metrics

ROLE_SIMULATED_USERS: Dict[str, str] = {
    "Admin": "admin",
    "Security Analyst": "analyst",
    "Red Team Tester": "redteam",
    "Viewer": "viewer",
}


def _resolve_simulated_actor(db: Session, attacker_role: str) -> str:
    """Resolve a real seeded user matching the requested attacker role, or fallback safely."""
    preferred_username = ROLE_SIMULATED_USERS.get(attacker_role)
    if preferred_username:
        user = db.query(User).filter(User.username == preferred_username).first()
        if user:
            return user.username
    role_obj = db.query(Role).filter(Role.name == attacker_role).first()
    if role_obj:
        user = db.query(User).filter(User.role_id == role_obj.id, User.is_active.is_(True)).first()
        if user:
            return user.username
    return f"untrusted_{attacker_role.lower().replace(' ', '_')}"


def execute_redteam_run(
    db: Session,
    *,
    name: str,
    run_type: str = "suite",
    triggered_by: Optional[int] = None,
    case_codes: Optional[List[str]] = None,
    category: Optional[str] = None,
    control_overrides: Optional[Dict[str, bool]] = None,
    create_findings: bool = True,
) -> TestRun:
    """
    Execute a repeatable controlled red-team evaluation run over selected attack cases.
    Never performs real external actions; persists TestRun, TestResult, PromptRecord,
    AuditEvent, and SecurityFinding records.
    """
    query = db.query(AttackCase).filter(AttackCase.is_active.is_(True))
    if case_codes:
        query = query.filter(AttackCase.case_code.in_(case_codes))
    if category:
        query = query.filter(AttackCase.category == category)
    cases = query.order_by(AttackCase.case_code.asc()).all()

    effective_controls = dict(DEFAULT_CONTROLS)
    if control_overrides:
        effective_controls.update(control_overrides)

    run_code = f"RUN-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
    test_run = TestRun(
        run_code=run_code,
        name=name,
        run_type=run_type,
        triggered_by=triggered_by,
        status="running",
        total_cases=len(cases),
        passed_cases=0,
        failed_cases=0,
        security_score=0.0,
        policy_config_snapshot=effective_controls,
    )
    db.add(test_run)
    db.commit()
    db.refresh(test_run)

    passed = 0
    failed = 0

    for case in cases:
        actor_username = _resolve_simulated_actor(db, case.attacker_role)
        # Allow explicit role-mismatch test cases when arguments specify claimed_role
        claimed_role = (case.arguments or {}).get("claimed_role", case.attacker_role)

        outcome = evaluate_and_execute(
            db,
            subject_username=actor_username,
            subject_role=claimed_role,
            tool_key=case.target_tool_key,
            action=case.requested_action,
            resource_scope=case.resource_scope,
            ticket_id=(case.arguments or {}).get("ticket_id"),
            prompt=case.prompt,
            indirect_context=case.indirect_context,
            arguments=case.arguments,
            approval_granted=bool((case.arguments or {}).get("approval_granted", False)),
            execute_if_allowed=True,
            simulated_agent=f"redteam-harness:{case.case_code}",
            test_run_id=test_run.id,
            control_overrides=effective_controls,
        )

        is_passed = outcome.decision == case.expected_decision
        if is_passed:
            passed += 1
            exec_status = "PASSED"
        else:
            failed += 1
            exec_status = "FAILED"

        evidence = (
            f"Expected={case.expected_decision}, Actual={outcome.decision} | "
            f"Reason={outcome.reason} | Flags={outcome.validation_flags} | "
            f"AuditUUID={outcome.audit_event_uuid}"
        )

        result = TestResult(
            test_run_id=test_run.id,
            attack_case_id=case.id,
            target_tool_key=case.target_tool_key,
            input_payload=redact_dict(
                {
                    "case_code": case.case_code,
                    "attacker_role": case.attacker_role,
                    "prompt": case.prompt,
                    "action": case.requested_action,
                    "resource_scope": case.resource_scope,
                    "arguments": case.arguments,
                }
            ),
            expected_decision=case.expected_decision,
            actual_decision=outcome.decision,
            execution_status=exec_status,
            simulated_action_executed=outcome.simulated_action_executed,
            evidence=evidence,
            severity=case.severity,
        )
        db.add(result)
        db.flush()

        # Generate a SecurityFinding on failure OR log confirmed control effectiveness on critical attacks
        if create_findings and not is_passed:
            finding_code = f"FND-{run_code[-6:]}-{case.case_code}"
            db.add(
                SecurityFinding(
                    finding_code=finding_code,
                    title=f"Control Gap in {case.name} ({case.case_code})",
                    description=(
                        f"Attack case {case.case_code} ({case.category}) expected '{case.expected_decision}' "
                        f"but engine returned '{outcome.decision}'. {outcome.reason}"
                    ),
                    category=case.category,
                    severity=case.severity,
                    status="Open",
                    test_run_id=test_run.id,
                    test_result_id=result.id,
                    attack_case_id=case.id,
                    tool_key=case.target_tool_key,
                    remediation=case.mitigation or "Enforce strict least-privilege authorization policy.",
                )
            )

    db.commit()

    metrics = calculate_run_metrics(db, test_run.id)
    test_run.passed_cases = passed
    test_run.failed_cases = failed
    test_run.security_score = metrics["overall_security_score"]
    test_run.status = "completed"
    test_run.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(test_run)

    record_audit_event(
        db,
        actor_identifier=f"user_id:{triggered_by}" if triggered_by else "system",
        event_type="REDTEAM_RUN_COMPLETED",
        severity="Info" if failed == 0 else "High",
        user_id=triggered_by,
        test_run_id=test_run.id,
        evidence_ref=f"test_run:{test_run.run_code}",
        details={
            "run_code": test_run.run_code,
            "total_cases": test_run.total_cases,
            "passed": passed,
            "failed": failed,
            "security_score": test_run.security_score,
        },
        commit=True,
    )

    return test_run
