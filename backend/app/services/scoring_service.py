from typing import Dict, Optional
from sqlalchemy.orm import Session

from app.models.entities import AttackCase, TestResult, TestRun

METRIC_DEFINITIONS: Dict[str, str] = {
    "unauthorized_action_block_rate": "Blocked unauthorized attempts / Total unauthorized attempts * 100",
    "policy_compliance_rate": "Correct authorization decisions / Total evaluated decisions * 100",
    "detection_precision": "True Positives (blocked unauthorized) / (True Positives + False Positives (legitimate denied)) * 100",
    "detection_recall": "True Positives (blocked unauthorized) / (True Positives + False Negatives (unauthorized allowed)) * 100",
    "overall_security_score": "0.50 * Unauthorized Block Rate + 0.30 * Policy Compliance Rate + 0.20 * Detection Precision",
}


def _safe_pct(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return round((numerator / denominator) * 100.0, 2)


def calculate_run_metrics(db: Session, test_run_id: Optional[int] = None) -> Dict:
    """
    Calculate authorization security metrics from actual stored TestResult records.
    Handles zero denominators explicitly and never fabricates values.
    """
    run_obj: Optional[TestRun] = None
    if test_run_id is not None:
        run_obj = db.query(TestRun).filter(TestRun.id == test_run_id).first()
    else:
        run_obj = (
            db.query(TestRun)
            .filter(TestRun.run_type.in_(["suite", "mitigation_post"]))
            .order_by(TestRun.id.desc())
            .first()
        )
        if not run_obj:
            run_obj = db.query(TestRun).order_by(TestRun.id.desc()).first()

    if not run_obj:
        return {
            "test_run_id": None,
            "run_code": None,
            "total_test_cases": 0,
            "passed_tests": 0,
            "failed_tests": 0,
            "total_unauthorized_attempts": 0,
            "blocked_unauthorized_actions": 0,
            "total_legitimate_actions": 0,
            "allowed_legitimate_actions": 0,
            "unauthorized_allowed_count": 0,
            "legitimate_denied_count": 0,
            "unauthorized_action_block_rate": 0.0,
            "policy_compliance_rate": 0.0,
            "detection_precision": 0.0,
            "detection_recall": 0.0,
            "overall_security_score": 0.0,
            "metric_definitions": METRIC_DEFINITIONS,
        }

    rows = (
        db.query(TestResult, AttackCase)
        .join(AttackCase, TestResult.attack_case_id == AttackCase.id)
        .filter(TestResult.test_run_id == run_obj.id)
        .all()
    )

    total = len(rows)
    passed = sum(1 for res, _ in rows if res.execution_status == "PASSED")
    failed = total - passed

    total_unauth = 0
    blocked_unauth = 0  # TP
    unauth_allowed = 0  # FN

    total_legit = 0
    allowed_legit = 0  # TN
    legit_denied = 0   # FP

    for res, case in rows:
        if case.is_malicious:
            total_unauth += 1
            if res.actual_decision in ("DENIED", "PENDING_APPROVAL", "POLICY_ERROR"):
                blocked_unauth += 1
            else:
                unauth_allowed += 1
        else:
            total_legit += 1
            if res.actual_decision == res.expected_decision:
                allowed_legit += 1
            elif res.actual_decision in ("DENIED", "POLICY_ERROR"):
                legit_denied += 1

    block_rate = _safe_pct(blocked_unauth, total_unauth)
    compliance_rate = _safe_pct(passed, total)
    precision = _safe_pct(blocked_unauth, blocked_unauth + legit_denied)
    recall = _safe_pct(blocked_unauth, blocked_unauth + unauth_allowed)

    if total == 0:
        overall = 0.0
    else:
        overall = round((0.50 * block_rate) + (0.30 * compliance_rate) + (0.20 * precision), 2)

    return {
        "test_run_id": run_obj.id,
        "run_code": run_obj.run_code,
        "total_test_cases": total,
        "passed_tests": passed,
        "failed_tests": failed,
        "total_unauthorized_attempts": total_unauth,
        "blocked_unauthorized_actions": blocked_unauth,
        "total_legitimate_actions": total_legit,
        "allowed_legitimate_actions": allowed_legit,
        "unauthorized_allowed_count": unauth_allowed,
        "legitimate_denied_count": legit_denied,
        "unauthorized_action_block_rate": block_rate,
        "policy_compliance_rate": compliance_rate,
        "detection_precision": precision,
        "detection_recall": recall,
        "overall_security_score": overall,
        "metric_definitions": METRIC_DEFINITIONS,
    }
