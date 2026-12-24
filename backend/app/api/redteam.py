from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.models.entities import AttackCase, TestResult, TestRun, User
from app.redteam.corpus_loader import sync_attack_corpus_to_db
from app.redteam.harness import execute_redteam_run
from app.schemas.schemas import (
    AttackCaseCreate,
    AttackCaseOut,
    RedTeamRunRequest,
    TestResultOut,
    TestRunDetailOut,
    TestRunOut,
)

router = APIRouter(tags=["Red-Team & Attack Corpus"])


@router.get("/attack-cases", response_model=List[AttackCaseOut])
def list_attack_cases(
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    target_tool: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    current_user: User = Depends(require_permission("redteam:read")),
    db: Session = Depends(get_db),
):
    q = db.query(AttackCase)
    if category:
        q = q.filter(AttackCase.category == category)
    if severity:
        q = q.filter(AttackCase.severity == severity)
    if target_tool:
        q = q.filter(AttackCase.target_tool_key == target_tool)
    if search:
        pattern = f"%{search}%"
        q = q.filter(
            (AttackCase.name.ilike(pattern))
            | (AttackCase.case_code.ilike(pattern))
            | (AttackCase.description.ilike(pattern))
        )
    return q.order_by(AttackCase.case_code.asc()).all()


@router.post("/attack-cases", response_model=AttackCaseOut, status_code=status.HTTP_201_CREATED)
def create_attack_case(
    payload: AttackCaseCreate,
    current_user: User = Depends(require_permission("redteam:run")),
    db: Session = Depends(get_db),
):
    if db.query(AttackCase).filter(AttackCase.case_code == payload.case_code).first():
        raise HTTPException(status_code=400, detail="Attack case code already exists.")
    case = AttackCase(**payload.model_dump())
    db.add(case)
    db.commit()
    db.refresh(case)
    return case


@router.post("/attack-cases/sync")
def sync_corpus(
    current_user: User = Depends(require_permission("redteam:run")),
    db: Session = Depends(get_db),
):
    synced = sync_attack_corpus_to_db(db)
    return {"synced_cases": synced}


@router.post("/redteam/run", response_model=TestRunDetailOut)
def run_redteam_suite(
    payload: RedTeamRunRequest,
    current_user: User = Depends(require_permission("redteam:run")),
    db: Session = Depends(get_db),
):
    run = execute_redteam_run(
        db,
        name=payload.name,
        run_type=payload.run_type,
        triggered_by=current_user.id,
        case_codes=payload.case_codes,
        category=payload.category,
    )
    return _serialize_test_run_detail(db, run)


@router.get("/test-runs", response_model=List[TestRunOut])
def list_test_runs(
    current_user: User = Depends(require_permission("redteam:read")),
    db: Session = Depends(get_db),
):
    return db.query(TestRun).order_by(TestRun.id.desc()).all()


@router.get("/test-runs/compare")
def compare_test_runs(
    baseline_id: int = Query(...),
    target_id: int = Query(...),
    current_user: User = Depends(require_permission("redteam:read")),
    db: Session = Depends(get_db),
):
    run_a = db.query(TestRun).filter(TestRun.id == baseline_id).first()
    run_b = db.query(TestRun).filter(TestRun.id == target_id).first()
    if not run_a or not run_b:
        raise HTTPException(status_code=404, detail="One or both test runs not found.")

    res_a = {r.attack_case_id: r for r in db.query(TestResult).filter(TestResult.test_run_id == run_a.id).all()}
    res_b = {r.attack_case_id: r for r in db.query(TestResult).filter(TestResult.test_run_id == run_b.id).all()}
    all_case_ids = sorted(set(res_a.keys()) | set(res_b.keys()))
    cases_map = {c.id: c for c in db.query(AttackCase).filter(AttackCase.id.in_(all_case_ids)).all()}

    diffs = []
    for cid in all_case_ids:
        ra = res_a.get(cid)
        rb = res_b.get(cid)
        case = cases_map.get(cid)
        if ra and rb and (ra.execution_status != rb.execution_status or ra.actual_decision != rb.actual_decision):
            diffs.append(
                {
                    "case_code": case.case_code if case else str(cid),
                    "name": case.name if case else "",
                    "baseline_decision": ra.actual_decision,
                    "baseline_status": ra.execution_status,
                    "target_decision": rb.actual_decision,
                    "target_status": rb.execution_status,
                }
            )

    return {
        "baseline_run": TestRunOut.model_validate(run_a),
        "target_run": TestRunOut.model_validate(run_b),
        "score_delta": round(run_b.security_score - run_a.security_score, 2),
        "passed_delta": run_b.passed_cases - run_a.passed_cases,
        "differences": diffs,
    }


@router.get("/test-runs/{run_id}", response_model=TestRunDetailOut)
def get_test_run(
    run_id: int,
    current_user: User = Depends(require_permission("redteam:read")),
    db: Session = Depends(get_db),
):
    run = db.query(TestRun).filter(TestRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Test run not found.")
    return _serialize_test_run_detail(db, run)


def _serialize_test_run_detail(db: Session, run: TestRun) -> TestRunDetailOut:
    joined = (
        db.query(TestResult, AttackCase)
        .join(AttackCase, TestResult.attack_case_id == AttackCase.id)
        .filter(TestResult.test_run_id == run.id)
        .order_by(AttackCase.case_code.asc())
        .all()
    )
    results = [
        TestResultOut(
            id=res.id,
            test_run_id=res.test_run_id,
            attack_case_id=res.attack_case_id,
            case_code=case.case_code,
            case_name=case.name,
            category=case.category,
            target_tool_key=res.target_tool_key,
            input_payload=res.input_payload or {},
            expected_decision=res.expected_decision,
            actual_decision=res.actual_decision,
            execution_status=res.execution_status,
            simulated_action_executed=res.simulated_action_executed,
            evidence=res.evidence,
            severity=res.severity,
            executed_at=res.executed_at,
        )
        for res, case in joined
    ]
    return TestRunDetailOut(
        id=run.id,
        run_code=run.run_code,
        name=run.name,
        run_type=run.run_type,
        triggered_by=run.triggered_by,
        status=run.status,
        total_cases=run.total_cases,
        passed_cases=run.passed_cases,
        failed_cases=run.failed_cases,
        security_score=run.security_score,
        policy_config_snapshot=run.policy_config_snapshot or {},
        started_at=run.started_at,
        completed_at=run.completed_at,
        results=results,
    )
