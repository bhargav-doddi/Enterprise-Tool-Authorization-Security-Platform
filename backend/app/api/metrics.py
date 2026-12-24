from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.entities import (
    AttackCase,
    AuditEvent,
    AuthorizationDecision,
    SecurityFinding,
    TestResult,
    TestRun,
    ThreatModel,
    Tool,
    User,
)
from app.schemas.schemas import SecurityScoreMetrics
from app.services.scoring_service import calculate_run_metrics

router = APIRouter(tags=["Metrics & Dashboard"])


@router.get("/metrics/scores", response_model=SecurityScoreMetrics)
def get_security_scores(
    test_run_id: Optional[int] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return calculate_run_metrics(db, test_run_id=test_run_id)


@router.get("/metrics/dashboard")
def get_dashboard_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    total_tools = db.query(func.count(Tool.id)).scalar() or 0
    active_tools = db.query(func.count(Tool.id)).filter(Tool.is_active.is_(True)).scalar() or 0
    total_test_cases = db.query(func.count(AttackCase.id)).scalar() or 0
    executed_tests = db.query(func.count(TestResult.id)).scalar() or 0
    blocked_unauthorized = (
        db.query(func.count(AuthorizationDecision.id))
        .filter(AuthorizationDecision.decision.in_(["DENIED", "PENDING_APPROVAL", "POLICY_ERROR"]))
        .scalar()
        or 0
    )
    critical_findings = (
        db.query(func.count(SecurityFinding.id))
        .filter(
            SecurityFinding.severity == "Critical",
            SecurityFinding.status.in_(["Open", "Confirmed"]),
        )
        .scalar()
        or 0
    )
    scores = calculate_run_metrics(db)

    recent_events = (
        db.query(AuditEvent)
        .order_by(AuditEvent.id.desc())
        .limit(10)
        .all()
    )

    recent_runs = (
        db.query(TestRun)
        .order_by(TestRun.id.desc())
        .limit(8)
        .all()
    )

    category_breakdown = (
        db.query(AttackCase.category, func.count(AttackCase.id))
        .group_by(AttackCase.category)
        .all()
    )

    decision_breakdown = (
        db.query(AuthorizationDecision.decision, func.count(AuthorizationDecision.id))
        .group_by(AuthorizationDecision.decision)
        .all()
    )

    threat_risk_breakdown = (
        db.query(ThreatModel.risk_level, func.count(ThreatModel.id))
        .group_by(ThreatModel.risk_level)
        .all()
    )

    return {
        "widgets": {
            "total_tools": total_tools,
            "active_tools": active_tools,
            "total_test_cases": total_test_cases,
            "executed_tests": executed_tests,
            "blocked_unauthorized_requests": blocked_unauthorized,
            "critical_findings": critical_findings,
            "security_score": scores["overall_security_score"],
        },
        "scores": scores,
        "charts": {
            "category_distribution": [
                {"category": cat, "count": cnt} for cat, cnt in category_breakdown
            ],
            "decision_distribution": [
                {"decision": dec, "count": cnt} for dec, cnt in decision_breakdown
            ],
            "threat_risk_distribution": [
                {"risk_level": risk, "count": cnt} for risk, cnt in threat_risk_breakdown
            ],
            "run_score_trend": [
                {
                    "run_code": r.run_code,
                    "name": r.name,
                    "security_score": r.security_score,
                    "passed": r.passed_cases,
                    "failed": r.failed_cases,
                }
                for r in reversed(recent_runs)
            ],
        },
        "recent_events": [
            {
                "id": e.id,
                "event_uuid": e.event_uuid,
                "timestamp": e.timestamp.isoformat(),
                "actor": e.actor_identifier,
                "event_type": e.event_type,
                "tool": e.requested_tool,
                "result": e.authorization_result,
                "severity": e.severity,
            }
            for e in recent_events
        ],
    }
