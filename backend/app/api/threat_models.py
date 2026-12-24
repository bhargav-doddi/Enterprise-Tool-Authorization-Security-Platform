from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.models.entities import ThreatModel, User
from app.schemas.schemas import ThreatModelCreate, ThreatModelOut, ThreatModelUpdate
from app.services.audit_service import record_audit_event

router = APIRouter(tags=["Threat Model"])


@router.get("/threat-models", response_model=List[ThreatModelOut])
def list_threat_models(
    category: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    current_user: User = Depends(require_permission("threats:read")),
    db: Session = Depends(get_db),
):
    q = db.query(ThreatModel)
    if category:
        q = q.filter(ThreatModel.category == category)
    if risk_level:
        q = q.filter(ThreatModel.risk_level == risk_level)
    if status_filter:
        q = q.filter(ThreatModel.status == status_filter)
    return q.order_by(ThreatModel.id.asc()).all()


@router.post("/threat-models", response_model=ThreatModelOut, status_code=status.HTTP_201_CREATED)
def create_threat_model(
    payload: ThreatModelCreate,
    current_user: User = Depends(require_permission("threats:write")),
    db: Session = Depends(get_db),
):
    tm = ThreatModel(
        title=payload.title,
        category=payload.category,
        asset=payload.asset,
        trust_boundary=payload.trust_boundary,
        target_roles=payload.target_roles,
        entry_point=payload.entry_point,
        attack_surface=payload.attack_surface,
        threat_scenario=payload.threat_scenario,
        existing_controls=payload.existing_controls,
        risk_level=payload.risk_level,
        likelihood=payload.likelihood,
        impact=payload.impact,
        mitigation_recommendations=payload.mitigation_recommendations,
        status=payload.status,
        created_by=current_user.id,
    )
    db.add(tm)
    db.commit()
    db.refresh(tm)

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="THREAT_MODEL_CREATED",
        severity="Info",
        user_id=current_user.id,
        authorization_result="ALLOWED",
        details={"threat_id": tm.id, "title": tm.title, "risk_level": tm.risk_level},
        commit=True,
    )
    return tm


@router.put("/threat-models/{threat_id}", response_model=ThreatModelOut)
def update_threat_model(
    threat_id: int,
    payload: ThreatModelUpdate,
    current_user: User = Depends(require_permission("threats:write")),
    db: Session = Depends(get_db),
):
    tm = db.query(ThreatModel).filter(ThreatModel.id == threat_id).first()
    if not tm:
        raise HTTPException(status_code=404, detail="Threat model entry not found.")

    for field, val in payload.model_dump(exclude_unset=True).items():
        setattr(tm, field, val)

    db.commit()
    db.refresh(tm)

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="THREAT_MODEL_UPDATED",
        severity="Info",
        user_id=current_user.id,
        authorization_result="ALLOWED",
        details={"threat_id": tm.id, "status": tm.status},
        commit=True,
    )
    return tm


@router.delete("/threat-models/{threat_id}")
def delete_threat_model(
    threat_id: int,
    current_user: User = Depends(require_permission("threats:write")),
    db: Session = Depends(get_db),
):
    tm = db.query(ThreatModel).filter(ThreatModel.id == threat_id).first()
    if not tm:
        raise HTTPException(status_code=404, detail="Threat model entry not found.")
    db.delete(tm)
    db.commit()
    return {"status": "deleted", "id": threat_id}
