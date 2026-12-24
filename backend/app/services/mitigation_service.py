from typing import Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from app.models.entities import Mitigation, MitigationEvaluation
from app.redteam.harness import execute_redteam_run
from app.security.authz_engine import DEFAULT_CONTROLS
from app.services.audit_service import record_audit_event
from app.services.scoring_service import calculate_run_metrics


def aggregate_latest_mitigation_evaluations(
    db: Session,
) -> List[Tuple[Mitigation, Optional[MitigationEvaluation]]]:
    """
    Return all mitigation controls ordered by ID, paired with the latest
    evaluation record for each mitigation_id (or None if not yet evaluated).
    """
    mitigations = db.query(Mitigation).order_by(Mitigation.id.asc()).all()
    evaluations = (
        db.query(MitigationEvaluation)
        .order_by(MitigationEvaluation.evaluated_at.desc(), MitigationEvaluation.id.desc())
        .all()
    )
    latest_by_mitigation: Dict[int, MitigationEvaluation] = {}
    for ev in evaluations:
        if ev.mitigation_id not in latest_by_mitigation:
            latest_by_mitigation[ev.mitigation_id] = ev
    return [(mit, latest_by_mitigation.get(mit.id)) for mit in mitigations]


CONTROL_KEY_MAP: Dict[str, str] = {
    "scoped_permissions": "scoped_permissions",
    "default_deny": "default_deny",
    "approval_gates": "approval_gates",
    "resource_restrictions": "resource_restrictions",
    "tool_deactivation": "tool_deactivation",
    "role_restrictions": "role_restrictions",
    "input_validation": "input_validation",
    "session_validation": "session_validation",
}


def evaluate_mitigation(
    db: Session,
    *,
    mitigation: Mitigation,
    user_id: Optional[int] = None,
) -> MitigationEvaluation:
    """
    Perform a genuine before-and-after evaluation for a security mitigation:
    1. Run baseline scenarios with this mitigation's control disabled in an isolated run.
    2. Record baseline scores.
    3. Apply mitigation (enable control).
    4. Repeat equivalent scenarios in a mitigated run.
    5. Compare results, determine Improvement/No Change/Regression, and persist evidence.
    """
    control_flag = CONTROL_KEY_MAP.get(mitigation.control_type, "default_deny")

    # Step 1 & 2: Baseline run (control disabled in isolated simulation)
    baseline_controls = dict(DEFAULT_CONTROLS)
    baseline_controls[control_flag] = False
    baseline_run = execute_redteam_run(
        db,
        name=f"Baseline (Without {mitigation.name})",
        run_type="mitigation_baseline",
        triggered_by=user_id,
        control_overrides=baseline_controls,
        create_findings=False,
    )
    baseline_metrics = calculate_run_metrics(db, baseline_run.id)

    # Step 3 & 4: Enable mitigation and execute mitigated run
    mitigation.is_enabled = True
    db.commit()

    mitigated_controls = dict(DEFAULT_CONTROLS)
    mitigated_controls[control_flag] = True
    mitigated_run = execute_redteam_run(
        db,
        name=f"Mitigated (With {mitigation.name})",
        run_type="mitigation_post",
        triggered_by=user_id,
        control_overrides=mitigated_controls,
        create_findings=False,
    )
    mitigated_metrics = calculate_run_metrics(db, mitigated_run.id)

    # Step 5 & 6: Compare actual database results
    b_score = baseline_metrics["overall_security_score"]
    m_score = mitigated_metrics["overall_security_score"]
    delta = round(m_score - b_score, 2)

    b_block = baseline_metrics["unauthorized_action_block_rate"]
    m_block = mitigated_metrics["unauthorized_action_block_rate"]

    if delta > 0 or m_block > b_block:
        outcome = "Improved"
    elif delta < 0 or m_block < b_block:
        outcome = "Regressed"
    else:
        outcome = "No Change"

    comparison_summary = {
        "control_tested": control_flag,
        "baseline": baseline_metrics,
        "mitigated": mitigated_metrics,
        "score_delta": delta,
        "block_rate_delta": round(m_block - b_block, 2),
        "compliance_delta": round(
            mitigated_metrics["policy_compliance_rate"] - baseline_metrics["policy_compliance_rate"],
            2,
        ),
    }

    evidence = (
        f"Baseline Run {baseline_run.run_code}: Score={b_score}%, BlockRate={b_block}%, "
        f"Passed={baseline_run.passed_cases}/{baseline_run.total_cases} | "
        f"Mitigated Run {mitigated_run.run_code}: Score={m_score}%, BlockRate={m_block}%, "
        f"Passed={mitigated_run.passed_cases}/{mitigated_run.total_cases} | "
        f"Outcome={outcome} (Delta={delta:+.2f}%)"
    )

    evaluation = MitigationEvaluation(
        mitigation_id=mitigation.id,
        baseline_run_id=baseline_run.id,
        mitigated_run_id=mitigated_run.id,
        baseline_score=b_score,
        mitigated_score=m_score,
        score_delta=delta,
        baseline_block_rate=b_block,
        mitigated_block_rate=m_block,
        outcome=outcome,
        comparison_summary=comparison_summary,
        evidence=evidence,
        evaluated_by=user_id,
    )
    db.add(evaluation)
    db.commit()
    db.refresh(evaluation)

    record_audit_event(
        db,
        actor_identifier=f"user_id:{user_id}" if user_id else "system",
        event_type="MITIGATION_EVALUATED",
        severity="Info",
        user_id=user_id,
        test_run_id=mitigated_run.id,
        evidence_ref=f"mitigation_eval:{evaluation.id}",
        details={
            "mitigation_key": mitigation.mitigation_key,
            "outcome": outcome,
            "score_delta": delta,
        },
        commit=True,
    )

    return evaluation
