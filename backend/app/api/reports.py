from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.models.entities import User
from app.reporting.report_generator import (
    build_security_report_data,
    export_report_csv,
    export_report_pdf,
    save_report_to_disk,
)
from app.services.audit_service import record_audit_event

router = APIRouter(tags=["Security Reports"])


@router.get("/reports/preview")
def preview_security_report(
    test_run_id: Optional[int] = Query(default=None),
    current_user: User = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
):
    return build_security_report_data(db, test_run_id=test_run_id)


@router.get("/reports/export/csv")
def download_csv_report(
    test_run_id: Optional[int] = Query(default=None),
    current_user: User = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
):
    data = build_security_report_data(db, test_run_id=test_run_id)
    csv_bytes = export_report_csv(data)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"etasp_security_report_{ts}.csv"
    save_report_to_disk(filename, csv_bytes)
    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="REPORT_EXPORTED_CSV",
        severity="Info",
        user_id=current_user.id,
        evidence_ref=filename,
        commit=True,
    )
    return Response(
        content=csv_bytes,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/reports/export/pdf")
def download_pdf_report(
    test_run_id: Optional[int] = Query(default=None),
    current_user: User = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
):
    data = build_security_report_data(db, test_run_id=test_run_id)
    pdf_bytes = export_report_pdf(data)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"etasp_security_report_{ts}.pdf"
    save_report_to_disk(filename, pdf_bytes)
    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="REPORT_EXPORTED_PDF",
        severity="Info",
        user_id=current_user.id,
        evidence_ref=filename,
        commit=True,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
