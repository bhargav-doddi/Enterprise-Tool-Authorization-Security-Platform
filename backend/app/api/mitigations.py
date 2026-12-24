from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.models.entities import Mitigation, User
from app.schemas.schemas import MitigationEvaluationOut, MitigationOut, MitigationToggleRequest
from app.services.mitigation_service import aggregate_latest_mitigation_evaluations, evaluate_mitigation

router = APIRouter(tags=["Mitigation Testing"])


@router.get("/mitigations", response_model=List[MitigationOut])
def list_mitigations(
    current_user: User = Depends(require_permission("redteam:read")),
    db: Session = Depends(get_db),
):
    return db.query(Mitigation).order_by(Mitigation.id.asc()).all()


@router.patch("/mitigations/{mitigation_id}/toggle", response_model=MitigationOut)
def toggle_mitigation(
    mitigation_id: int,
    payload: MitigationToggleRequest,
    current_user: User = Depends(require_permission("mitigations:manage")),
    db: Session = Depends(get_db),
):
    mit = db.query(Mitigation).filter(Mitigation.id == mitigation_id).first()
    if not mit:
        raise HTTPException(status_code=404, detail="Mitigation not found.")
    mit.is_enabled = payload.is_enabled
    db.commit()
    db.refresh(mit)
    return mit


@router.post("/mitigations/{mitigation_id}/evaluate", response_model=MitigationEvaluationOut)
def run_mitigation_evaluation(
    mitigation_id: int,
    current_user: User = Depends(require_permission("mitigations:manage")),
    db: Session = Depends(get_db),
):
    mit = db.query(Mitigation).filter(Mitigation.id == mitigation_id).first()
    if not mit:
        raise HTTPException(status_code=404, detail="Mitigation not found.")
    ev = evaluate_mitigation(db, mitigation=mit, user_id=current_user.id)
    return _serialize_eval(mit, ev)


@router.get("/mitigations/evaluations", response_model=List[MitigationEvaluationOut])
def list_mitigation_evaluations(
    current_user: User = Depends(require_permission("redteam:read")),
    db: Session = Depends(get_db),
):
    aggregated = aggregate_latest_mitigation_evaluations(db)
    return [_serialize_eval(mit, ev) for mit, ev in aggregated]


def _serialize_eval(mit: Optional[Mitigation], ev) -> MitigationEvaluationOut:
    if ev is None:
        return MitigationEvaluationOut(
            id=None,
            mitigation_id=mit.id if mit else 0,
            mitigation_key=mit.mitigation_key if mit else None,
            mitigation_name=mit.name if mit else None,
            baseline_run_id=None,
            mitigated_run_id=None,
            baseline_score=None,
            mitigated_score=None,
            score_delta=None,
            baseline_block_rate=None,
            mitigated_block_rate=None,
            outcome="Not Evaluated",
            comparison_summary={},
            evidence="Not Evaluated",
            evaluated_at=None,
        )
    return MitigationEvaluationOut(
        id=ev.id,
        mitigation_id=ev.mitigation_id,
        mitigation_key=mit.mitigation_key if mit else None,
        mitigation_name=mit.name if mit else None,
        baseline_run_id=ev.baseline_run_id,
        mitigated_run_id=ev.mitigated_run_id,
        baseline_score=ev.baseline_score,
        mitigated_score=ev.mitigated_score,
        score_delta=ev.score_delta,
        baseline_block_rate=ev.baseline_block_rate,
        mitigated_block_rate=ev.mitigated_block_rate,
        outcome=ev.outcome,
        comparison_summary=ev.comparison_summary or {},
        evidence=ev.evidence,
        evaluated_at=ev.evaluated_at,
    )
