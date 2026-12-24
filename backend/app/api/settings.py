from typing import List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_permission, require_roles
from app.core.database import get_db
from app.models.entities import SystemSetting, User
from app.schemas.schemas import SystemSettingOut, SystemSettingUpdate
from app.services.audit_service import record_audit_event

router = APIRouter(tags=["System Settings"])


@router.get("/settings", response_model=List[SystemSettingOut])
def list_settings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(SystemSetting).order_by(SystemSetting.key.asc()).all()


@router.put("/settings/{key}", response_model=SystemSettingOut)
def update_setting(
    key: str,
    payload: SystemSettingUpdate,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("policies:manage")),
    db: Session = Depends(get_db),
):
    setting = db.query(SystemSetting).filter(SystemSetting.key == key).first()
    if not setting:
        raise HTTPException(status_code=404, detail="Setting key not found.")
    setting.value = payload.value
    db.commit()
    db.refresh(setting)
    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="SYSTEM_SETTING_UPDATED",
        severity="Medium",
        user_id=current_user.id,
        authorization_result="ALLOWED",
        details={"key": key, "value": payload.value},
        commit=True,
    )
    return setting
