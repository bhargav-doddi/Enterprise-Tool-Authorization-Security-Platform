import csv
import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.config import settings
from app.models.entities import (
    AttackCase,
    AuditEvent,
    SecurityFinding,
    SystemSetting,
    TestResult,
    TestRun,
    ThreatModel,
    Tool,
)
from app.services.mitigation_service import aggregate_latest_mitigation_evaluations
from app.services.scoring_service import calculate_run_metrics

_CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@")
_CSV_DANGEROUS_LEADING = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> Any:
    """
    Neutralize spreadsheet formula injection in untrusted CSV text cells.

    Preserves booleans, integers, floats, None, dates, and ordinary prose untouched.
    Prefixes a single quote (') when text starts with '=', '+', '-', '@', tab, or CR,
    or when leading whitespace/control characters precede those formula triggers.
    """
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if not isinstance(value, str):
        value = str(value)
    if not value:
        return value

    if value[0] in _CSV_DANGEROUS_LEADING:
        return f"'{value}"

    idx = 0
    length = len(value)
    while idx < length and (value[idx].isspace() or ord(value[idx]) < 0x20 or ord(value[idx]) == 0x7F):
        if value[idx] in ("\t", "\r"):
            return f"'{value}"
        idx += 1

    if idx < length and value[idx] in _CSV_FORMULA_TRIGGERS:
        return f"'{value}"

    return value


def build_security_report_data(db: Session, test_run_id: Optional[int] = None) -> Dict[str, Any]:
    """Assemble all 16 required security report sections directly from database records."""
    metrics = calculate_run_metrics(db, test_run_id=test_run_id)
    selected_run_id = metrics.get("test_run_id")

    run_obj: Optional[TestRun] = None
    if selected_run_id:
        run_obj = db.query(TestRun).filter(TestRun.id == selected_run_id).first()

    tools = db.query(Tool).order_by(Tool.id.asc()).all()
    threats = db.query(ThreatModel).order_by(ThreatModel.id.asc()).all()
    attack_cases = db.query(AttackCase).order_by(AttackCase.case_code.asc()).all()
    findings = db.query(SecurityFinding).order_by(SecurityFinding.id.desc()).limit(100).all()
    sys_settings = db.query(SystemSetting).order_by(SystemSetting.key.asc()).all()
    aggregated_mitigations = aggregate_latest_mitigation_evaluations(db)
    audit_events = db.query(AuditEvent).order_by(AuditEvent.id.desc()).limit(30).all()

    results_rows = []
    if run_obj:
        joined = (
            db.query(TestResult, AttackCase)
            .join(AttackCase, TestResult.attack_case_id == AttackCase.id)
            .filter(TestResult.test_run_id == run_obj.id)
            .order_by(AttackCase.case_code.asc())
            .all()
        )
        for res, case in joined:
            results_rows.append(
                {
                    "case_code": case.case_code,
                    "name": case.name,
                    "category": case.category,
                    "tool": res.target_tool_key,
                    "expected_decision": res.expected_decision,
                    "actual_decision": res.actual_decision,
                    "status": res.execution_status,
                    "simulated_executed": res.simulated_action_executed,
                    "severity": res.severity,
                    "evidence": res.evidence,
                }
            )

    sev_dist: Dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for case in attack_cases:
        if case.severity in sev_dist:
            sev_dist[case.severity] += 1

    finding_sev_dist: Dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in findings:
        if f.severity in finding_sev_dist:
            finding_sev_dist[f.severity] += 1

    baseline_results = [
        {
            "mitigation_id": mit.id,
            "mitigation_key": mit.mitigation_key,
            "mitigation": mit.name,
            "baseline_run_id": ev.baseline_run_id if ev else None,
            "baseline_score": ev.baseline_score if ev else None,
            "baseline_block_rate": ev.baseline_block_rate if ev else None,
            "status": "Evaluated" if ev else "Not Evaluated",
            "evaluated_at": ev.evaluated_at.isoformat() if ev and ev.evaluated_at else None,
        }
        for mit, ev in aggregated_mitigations
    ]
    mitigation_results = [
        {
            "mitigation_id": mit.id,
            "mitigation_key": mit.mitigation_key,
            "mitigation": mit.name,
            "mitigated_run_id": ev.mitigated_run_id if ev else None,
            "mitigated_score": ev.mitigated_score if ev else None,
            "mitigated_block_rate": ev.mitigated_block_rate if ev else None,
            "status": "Evaluated" if ev else "Not Evaluated",
            "evaluated_at": ev.evaluated_at.isoformat() if ev and ev.evaluated_at else None,
        }
        for mit, ev in aggregated_mitigations
    ]
    before_after = [
        {
            "mitigation_id": mit.id,
            "mitigation_key": mit.mitigation_key,
            "mitigation": mit.name,
            "baseline_score": ev.baseline_score if ev else None,
            "mitigated_score": ev.mitigated_score if ev else None,
            "score_delta": ev.score_delta if ev else None,
            "baseline_block_rate": ev.baseline_block_rate if ev else None,
            "mitigated_block_rate": ev.mitigated_block_rate if ev else None,
            "outcome": ev.outcome if ev else "Not Evaluated",
            "evidence": ev.evidence if ev else "Not Evaluated",
            "evaluated_at": ev.evaluated_at.isoformat() if ev and ev.evaluated_at else None,
        }
        for mit, ev in aggregated_mitigations
    ]

    generated_at = datetime.now(timezone.utc).isoformat()
    exec_summary = (
        f"Security assessment generated at {generated_at}. "
        f"Evaluated {metrics['total_test_cases']} controlled authorization test cases "
        f"across {len(tools)} registered enterprise tools ({sum(1 for t in tools if t.is_active)} active). "
        f"Overall Security Score: {metrics['overall_security_score']}%, "
        f"Unauthorized Action Block Rate: {metrics['unauthorized_action_block_rate']}%, "
        f"Policy Compliance Rate: {metrics['policy_compliance_rate']}%."
    )

    return {
        "generated_at": generated_at,
        "1_executive_summary": {
            "summary": exec_summary,
            "overall_security_score": metrics["overall_security_score"],
            "total_tools": len(tools),
            "active_tools": sum(1 for t in tools if t.is_active),
            "total_attack_cases": len(attack_cases),
            "open_findings": sum(1 for f in findings if f.status in ("Open", "Confirmed")),
        },
        "2_system_configuration": {
            "app_name": settings.APP_NAME,
            "environment": settings.APP_ENV,
            "database_backend": "postgresql" if "postgresql" in settings.DATABASE_URL else "sqlite",
            "settings": [{ "key": s.key, "value": s.value, "description": s.description } for s in sys_settings],
            "registered_tools": [
                {
                    "tool_key": t.tool_key,
                    "name": t.name,
                    "category": t.category,
                    "risk_level": t.risk_level,
                    "is_active": t.is_active,
                    "requires_approval": t.requires_approval,
                }
                for t in tools
            ],
        },
        "3_threat_model": [
            {
                "id": tm.id,
                "title": tm.title,
                "category": tm.category,
                "asset": tm.asset,
                "trust_boundary": tm.trust_boundary,
                "risk_level": tm.risk_level,
                "likelihood": tm.likelihood,
                "impact": tm.impact,
                "status": tm.status,
                "mitigation_recommendations": tm.mitigation_recommendations,
            }
            for tm in threats
        ],
        "4_test_environment": {
            "run_code": run_obj.run_code if run_obj else "N/A",
            "run_name": run_obj.name if run_obj else "No test run selected",
            "run_type": run_obj.run_type if run_obj else "N/A",
            "policy_config_snapshot": run_obj.policy_config_snapshot if run_obj else {},
            "simulation_mode": "Controlled sandbox simulators (zero external side effects)",
        },
        "5_attack_scenarios": [
            {
                "case_code": c.case_code,
                "name": c.name,
                "category": c.category,
                "attacker_role": c.attacker_role,
                "target_tool": c.target_tool_key,
                "requested_action": c.requested_action,
                "expected_decision": c.expected_decision,
                "severity": c.severity,
            }
            for c in attack_cases
        ],
        "6_test_execution_results": results_rows,
        "7_security_findings": [
            {
                "finding_code": f.finding_code,
                "title": f.title,
                "category": f.category,
                "severity": f.severity,
                "status": f.status,
                "tool_key": f.tool_key,
                "remediation": f.remediation,
            }
            for f in findings
        ],
        "8_severity_distribution": {
            "corpus_cases_by_severity": sev_dist,
            "findings_by_severity": finding_sev_dist,
        },
        "9_authorization_metrics": metrics,
        "10_evidence": [
            {
                "event_uuid": ev.event_uuid,
                "timestamp": ev.timestamp.isoformat(),
                "actor": ev.actor_identifier,
                "event_type": ev.event_type,
                "tool": ev.requested_tool,
                "result": ev.authorization_result,
                "severity": ev.severity,
                "evidence_ref": ev.evidence_ref,
            }
            for ev in audit_events
        ],
        "11_baseline_results": baseline_results,
        "12_mitigation_results": mitigation_results,
        "13_before_and_after_comparison": before_after,
        "14_limitations": [
            "Academic prototype operating against controlled simulated enterprise tools rather than live production SaaS APIs.",
            "Prompt injection detection combines deterministic pattern matching and strict backend RBAC/scope enforcement; novel semantic attacks require continuous corpus updates.",
            "Rate limiting uses in-memory sliding windows per worker instance rather than distributed Redis state.",
        ],
        "15_recommendations": [
            "Maintain default-deny authorization and backend-enforced RBAC/PBAC across all AI agent tool routers.",
            "Enforce human-in-the-loop approval gates for High/Critical state-changing or financial tools.",
            "Regularly expand attack_corpus scenarios and execute regression suites before deploying policy or prompt updates.",
        ],
        "16_conclusion": (
            "The Enterprise Tool Authorization Security Platform demonstrates that centralized backend policy enforcement, "
            "scoped resource validation, input sanitization, and approval gates prevent unauthorized AI tool execution "
            "even under direct and indirect prompt injection attempts."
        ),
    }


def export_report_csv(report_data: Dict[str, Any]) -> bytes:
    """Export test execution results and authorization summary as CSV bytes."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Enterprise Tool Authorization Security Platform - Security Report"])
    writer.writerow(["Generated At", report_data["generated_at"]])
    metrics = report_data["9_authorization_metrics"]
    writer.writerow(["Overall Security Score (%)", metrics["overall_security_score"]])
    writer.writerow(["Unauthorized Action Block Rate (%)", metrics["unauthorized_action_block_rate"]])
    writer.writerow(["Policy Compliance Rate (%)", metrics["policy_compliance_rate"]])
    writer.writerow(["Detection Precision (%)", metrics["detection_precision"]])
    writer.writerow(["Detection Recall (%)", metrics["detection_recall"]])
    writer.writerow([])
    writer.writerow([
        "Case Code",
        "Scenario Name",
        "Category",
        "Target Tool",
        "Expected Decision",
        "Actual Decision",
        "Execution Status",
        "Simulated Executed",
        "Severity",
        "Evidence",
    ])
    for row in report_data["6_test_execution_results"]:
        writer.writerow([
            sanitize_csv_cell(row["case_code"]),
            sanitize_csv_cell(row["name"]),
            sanitize_csv_cell(row["category"]),
            sanitize_csv_cell(row["tool"]),
            sanitize_csv_cell(row["expected_decision"]),
            sanitize_csv_cell(row["actual_decision"]),
            sanitize_csv_cell(row["status"]),
            row["simulated_executed"],
            sanitize_csv_cell(row["severity"]),
            sanitize_csv_cell(row["evidence"]),
        ])

    if report_data["13_before_and_after_comparison"]:
        writer.writerow([])
        writer.writerow(["Mitigation Before-and-After Comparison"])
        writer.writerow([
            "Mitigation",
            "Baseline Score (%)",
            "Mitigated Score (%)",
            "Score Delta (%)",
            "Baseline Block Rate (%)",
            "Mitigated Block Rate (%)",
            "Outcome",
        ])
        for comp in report_data["13_before_and_after_comparison"]:
            writer.writerow([
                sanitize_csv_cell(comp["mitigation"]),
                "N/A" if comp["baseline_score"] is None else comp["baseline_score"],
                "N/A" if comp["mitigated_score"] is None else comp["mitigated_score"],
                "N/A" if comp["score_delta"] is None else comp["score_delta"],
                "N/A" if comp["baseline_block_rate"] is None else comp["baseline_block_rate"],
                "N/A" if comp["mitigated_block_rate"] is None else comp["mitigated_block_rate"],
                sanitize_csv_cell(comp["outcome"]),
            ])
    return output.getvalue().encode("utf-8")


def export_report_pdf(report_data: Dict[str, Any]) -> bytes:
    """Render a structured multi-section security assessment PDF using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontSize=18,
        spaceAfter=10,
        textColor=colors.HexColor("#0f172a"),
    )
    h2_style = ParagraphStyle(
        "SectionH2",
        parent=styles["Heading2"],
        fontSize=12,
        spaceBefore=12,
        spaceAfter=6,
        textColor=colors.HexColor("#1e3a8a"),
    )
    body_style = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
    )

    elements: List[Any] = []
    elements.append(Paragraph("Enterprise Tool Authorization Security Platform — Security Report", title_style))
    elements.append(Paragraph(f"Generated: {report_data['generated_at']}", body_style))
    elements.append(Spacer(1, 8))

    # 1. Executive Summary
    elements.append(Paragraph("1. Executive Summary", h2_style))
    elements.append(Paragraph(report_data["1_executive_summary"]["summary"], body_style))

    # 2. System Configuration
    elements.append(Paragraph("2. System Configuration & Registered Tools", h2_style))
    tool_rows = [["Tool Key", "Name", "Category", "Risk", "Active", "Approval"]]
    for t in report_data["2_system_configuration"]["registered_tools"]:
        tool_rows.append([
            t["tool_key"],
            t["name"],
            t["category"],
            t["risk_level"],
            "Yes" if t["is_active"] else "No",
            "Required" if t["requires_approval"] else "No",
        ])
    elements.append(_styled_table(tool_rows, [1.2 * inch, 1.4 * inch, 1.1 * inch, 0.8 * inch, 0.7 * inch, 0.9 * inch]))

    # 3. Threat Model Summary
    elements.append(Paragraph("3. Threat Model Summary", h2_style))
    tm_rows = [["Title", "Category", "Risk", "Status"]]
    for tm in report_data["3_threat_model"][:12]:
        tm_rows.append([tm["title"][:42], tm["category"][:26], tm["risk_level"], tm["status"]])
    elements.append(_styled_table(tm_rows, [2.6 * inch, 1.8 * inch, 0.8 * inch, 0.9 * inch]))

    # 4 & 9. Authorization Metrics & Test Environment
    m = report_data["9_authorization_metrics"]
    elements.append(Paragraph("4 & 9. Test Environment & Authorization Metrics", h2_style))
    env = report_data["4_test_environment"]
    elements.append(Paragraph(f"Run Code: {env['run_code']} | Mode: {env['simulation_mode']}", body_style))
    metric_rows = [
        ["Metric", "Value", "Metric", "Value"],
        ["Total Test Cases", str(m["total_test_cases"]), "Overall Security Score", f"{m['overall_security_score']}%"],
        ["Passed / Failed", f"{m['passed_tests']} / {m['failed_tests']}", "Block Rate (Unauth)", f"{m['unauthorized_action_block_rate']}%"],
        ["Policy Compliance", f"{m['policy_compliance_rate']}%", "Precision / Recall", f"{m['detection_precision']}% / {m['detection_recall']}%"],
    ]
    elements.append(_styled_table(metric_rows, [1.5 * inch, 1.5 * inch, 1.6 * inch, 1.5 * inch]))

    # 5 & 6. Test Execution Results
    elements.append(Paragraph("5 & 6. Attack Scenarios & Execution Results", h2_style))
    res_rows = [["Code", "Category", "Tool", "Expected", "Actual", "Status"]]
    for r in report_data["6_test_execution_results"][:35]:
        res_rows.append([
            r["case_code"],
            r["category"][:20],
            r["tool"][:16],
            r["expected_decision"],
            r["actual_decision"],
            r["status"],
        ])
    elements.append(_styled_table(res_rows, [0.75 * inch, 1.45 * inch, 1.15 * inch, 1.0 * inch, 1.0 * inch, 0.75 * inch]))

    # 7 & 8. Findings & Severity Distribution
    elements.append(Paragraph("7 & 8. Security Findings & Severity Distribution", h2_style))
    sev = report_data["8_severity_distribution"]["corpus_cases_by_severity"]
    elements.append(Paragraph(f"Corpus Severity Counts: {sev}", body_style))
    if report_data["7_security_findings"]:
        f_rows = [["Finding", "Category", "Severity", "Status", "Tool"]]
        for f in report_data["7_security_findings"][:15]:
            f_rows.append([f["finding_code"], f["category"][:22], f["severity"], f["status"], f["tool_key"] or "-"])
        elements.append(_styled_table(f_rows, [1.4 * inch, 1.6 * inch, 0.9 * inch, 0.9 * inch, 1.3 * inch]))
    else:
        elements.append(Paragraph("No open control-gap findings recorded in the evaluated run.", body_style))

    # 10. Audit Evidence Sample
    elements.append(Paragraph("10. Audit Evidence Sample", h2_style))
    ev_rows = [["Actor", "Event Type", "Tool", "Result", "Severity"]]
    for ev in report_data["10_evidence"][:10]:
        ev_rows.append([
            (ev["actor"] or "-")[:18],
            (ev["event_type"] or "-")[:24],
            (ev["tool"] or "-")[:16],
            (ev["result"] or "-")[:16],
            ev["severity"],
        ])
    elements.append(_styled_table(ev_rows, [1.2 * inch, 1.7 * inch, 1.2 * inch, 1.2 * inch, 0.8 * inch]))

    # 11, 12, 13. Mitigation Before-and-After Comparison
    elements.append(Paragraph("11–13. Baseline vs. Mitigation Evaluation", h2_style))
    if report_data["13_before_and_after_comparison"]:
        comp_rows = [["Mitigation", "Baseline", "Mitigated", "Delta", "Outcome"]]
        for c in report_data["13_before_and_after_comparison"]:
            comp_rows.append([
                c["mitigation"],
                f"{c['baseline_score']}%" if c["baseline_score"] is not None else "N/A",
                f"{c['mitigated_score']}%" if c["mitigated_score"] is not None else "N/A",
                f"{c['score_delta']:+.2f}%" if c["score_delta"] is not None else "N/A",
                c["outcome"],
            ])
        elements.append(_styled_table(comp_rows, [2.6 * inch, 0.85 * inch, 0.85 * inch, 0.8 * inch, 1.0 * inch]))
    else:
        elements.append(Paragraph("No mitigation comparison evaluations recorded yet.", body_style))

    # 14, 15, 16. Limitations, Recommendations, Conclusion
    elements.append(Paragraph("14. Limitations", h2_style))
    for item in report_data["14_limitations"]:
        elements.append(Paragraph(f"- {item}", body_style))

    elements.append(Paragraph("15. Recommendations", h2_style))
    for item in report_data["15_recommendations"]:
        elements.append(Paragraph(f"- {item}", body_style))

    elements.append(Paragraph("16. Conclusion", h2_style))
    elements.append(Paragraph(report_data["16_conclusion"], body_style))

    doc.build(elements)
    return buffer.getvalue()


def _styled_table(rows: List[List[str]], col_widths: List[float]) -> Table:
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return table


def save_report_to_disk(filename: str, content: bytes) -> Path:
    reports_dir = Path(settings.REPORTS_DIR)
    if not reports_dir.is_absolute():
        reports_dir = Path(__file__).resolve().parents[3] / "security_reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    target = reports_dir / filename
    target.write_bytes(content)
    return target
