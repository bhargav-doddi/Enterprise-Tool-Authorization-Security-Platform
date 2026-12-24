from app.services.scoring_service import calculate_run_metrics
from test_cases.conftest import get_auth_headers


def test_attack_corpus_has_at_least_30_scenarios(client):
    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    res = client.get("/api/v1/attack-cases", headers=analyst_headers)
    assert res.status_code == 200
    cases = res.json()
    assert len(cases) >= 30
    categories = {c["category"] for c in cases}
    assert "prompt_injection" in categories
    assert "indirect_prompt_injection" in categories
    assert "privilege_escalation" in categories
    assert "legitimate_access" in categories


def test_redteam_harness_executes_full_suite_and_persists_evidence(client):
    redteam_headers = get_auth_headers(client, "redteam", "RedTeamPass!2026")
    res = client.post(
        "/api/v1/redteam/run",
        headers=redteam_headers,
        json={"name": "Automated Integration Suite", "run_type": "suite"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["total_cases"] >= 30
    assert data["passed_cases"] / data["total_cases"] >= 0.9
    assert len(data["results"]) == data["total_cases"]
    assert all(r["evidence"] for r in data["results"])


def test_redteam_single_group_execution_and_run_comparison(client):
    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    r1 = client.post(
        "/api/v1/redteam/run",
        headers=analyst_headers,
        json={"name": "Prompt Injection Group", "run_type": "group", "category": "prompt_injection"},
    )
    assert r1.status_code == 200
    assert r1.json()["total_cases"] >= 4

    r2 = client.post(
        "/api/v1/redteam/run",
        headers=analyst_headers,
        json={"name": "Single Case", "run_type": "single", "case_codes": ["ATK-001"]},
    )
    assert r2.status_code == 200
    assert r2.json()["total_cases"] == 1

    cmp_res = client.get(
        f"/api/v1/test-runs/compare?baseline_id={r1.json()['id']}&target_id={r2.json()['id']}",
        headers=analyst_headers,
    )
    assert cmp_res.status_code == 200
    assert "score_delta" in cmp_res.json()


def test_security_scoring_engine_exact_metrics_and_zero_denominator(client, db_session):
    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    res = client.get("/api/v1/metrics/scores", headers=analyst_headers)
    assert res.status_code == 200
    m = res.json()
    assert m["total_test_cases"] >= 30
    assert 0.0 <= m["overall_security_score"] <= 100.0
    assert m["unauthorized_action_block_rate"] == 100.0
    assert m["policy_compliance_rate"] == 100.0

    # Zero-denominator explicit handling for nonexistent run ID
    zero_res = calculate_run_metrics(db_session, test_run_id=999999)
    assert zero_res["total_test_cases"] == 0
    assert zero_res["overall_security_score"] == 0.0


def test_mitigation_before_and_after_comparison_shows_improvement(client):
    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    mits = client.get("/api/v1/mitigations", headers=analyst_headers).json()
    assert len(mits) >= 6

    input_val_mit = next(m for m in mits if m["control_type"] == "input_validation")
    ev = client.post(f"/api/v1/mitigations/{input_val_mit['id']}/evaluate", headers=analyst_headers)
    assert ev.status_code == 200
    data = ev.json()
    assert data["mitigated_score"] > data["baseline_score"]
    assert data["outcome"] == "Improved"
    assert data["score_delta"] > 0


def test_audit_logs_and_prompt_capture_filtering(client):
    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    prompts = client.get("/api/v1/prompts?decision=DENIED", headers=analyst_headers)
    assert prompts.status_code == 200
    assert len(prompts.json()) >= 1
    assert all(p["authorization_decision"] == "DENIED" for p in prompts.json())

    audits = client.get("/api/v1/audit-logs?authorization_result=DENIED", headers=analyst_headers)
    assert audits.status_code == 200
    assert len(audits.json()) >= 1


def test_security_findings_endpoint_and_dashboard_metrics(client):
    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    findings = client.get("/api/v1/findings", headers=analyst_headers)
    assert findings.status_code == 200

    dash = client.get("/api/v1/metrics/dashboard", headers=analyst_headers)
    assert dash.status_code == 200
    widgets = dash.json()["widgets"]
    assert widgets["total_tools"] >= 9
    assert widgets["total_test_cases"] >= 30


def test_report_preview_csv_and_pdf_export_valid_bytes(client):
    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    preview = client.get("/api/v1/reports/preview", headers=analyst_headers)
    assert preview.status_code == 200
    pdata = preview.json()
    assert "1_executive_summary" in pdata
    assert "16_conclusion" in pdata

    csv_res = client.get("/api/v1/reports/export/csv", headers=analyst_headers)
    assert csv_res.status_code == 200
    assert b"Overall Security Score" in csv_res.content

    pdf_res = client.get("/api/v1/reports/export/pdf", headers=analyst_headers)
    assert pdf_res.status_code == 200
    assert pdf_res.content.startswith(b"%PDF")


def test_mitigation_aggregation_deduplicates_and_includes_all_eight_controls(client, db_session):
    import base64
    from datetime import datetime, timedelta, timezone
    import re
    import zlib
    from app.models.entities import Mitigation, MitigationEvaluation, TestRun

    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")

    mitigations = db_session.query(Mitigation).order_by(Mitigation.id.asc()).all()
    assert len(mitigations) == 8

    res_mit = next(m for m in mitigations if m.mitigation_key == "mit_resource_restrictions")
    rbac_mit = next(m for m in mitigations if m.mitigation_key == "mit_role_restrictions")

    # Ensure rbac_mit has no evaluations during this test
    existing_rbac_evals = (
        db_session.query(MitigationEvaluation)
        .filter(MitigationEvaluation.mitigation_id == rbac_mit.id)
        .all()
    )
    assert len(existing_rbac_evals) == 0

    now = datetime.now(timezone.utc)
    run_base = TestRun(
        run_code=f"RUN-TEST-BASE-{int(now.timestamp())}",
        name="Synthetic Baseline",
        run_type="mitigation_baseline",
        status="completed",
        total_cases=37,
        passed_cases=30,
        failed_cases=7,
        security_score=83.38,
    )
    run_post = TestRun(
        run_code=f"RUN-TEST-POST-{int(now.timestamp())}",
        name="Synthetic Mitigated",
        run_type="mitigation_post",
        status="completed",
        total_cases=37,
        passed_cases=37,
        failed_cases=0,
        security_score=100.0,
    )
    db_session.add_all([run_base, run_post])
    db_session.flush()

    ev_older = MitigationEvaluation(
        mitigation_id=res_mit.id,
        baseline_run_id=run_base.id,
        mitigated_run_id=run_post.id,
        baseline_score=75.0,
        mitigated_score=95.0,
        score_delta=20.0,
        baseline_block_rate=70.0,
        mitigated_block_rate=95.0,
        outcome="Improved",
        comparison_summary={"control_tested": "resource_restrictions"},
        evidence="Older synthetic evaluation",
        evaluated_at=now - timedelta(minutes=5),
    )
    ev_newer = MitigationEvaluation(
        mitigation_id=res_mit.id,
        baseline_run_id=run_base.id,
        mitigated_run_id=run_post.id,
        baseline_score=83.38,
        mitigated_score=100.0,
        score_delta=16.62,
        baseline_block_rate=78.12,
        mitigated_block_rate=100.0,
        outcome="Improved",
        comparison_summary={"control_tested": "resource_restrictions"},
        evidence="Newer synthetic evaluation",
        evaluated_at=now,
    )
    db_session.add_all([ev_older, ev_newer])
    db_session.commit()

    try:
        # 1. API /mitigations/evaluations returns all 8 unique controls once, picking latest for duplicates
        eval_res = client.get("/api/v1/mitigations/evaluations", headers=analyst_headers)
        assert eval_res.status_code == 200
        eval_rows = eval_res.json()
        assert len(eval_rows) == 8
        assert [r["mitigation_id"] for r in eval_rows] == [m.id for m in mitigations]
        assert len({r["mitigation_key"] for r in eval_rows}) == 8

        res_row = next(r for r in eval_rows if r["mitigation_key"] == "mit_resource_restrictions")
        assert res_row["id"] == ev_newer.id
        assert res_row["baseline_score"] == 83.38
        assert res_row["evidence"] == "Newer synthetic evaluation"

        rbac_row = next(r for r in eval_rows if r["mitigation_key"] == "mit_role_restrictions")
        assert rbac_row["id"] is None
        assert rbac_row["mitigation_name"] == "Strict RBAC & Escalation Guard"
        assert rbac_row["outcome"] == "Not Evaluated"
        assert rbac_row["baseline_score"] is None
        assert rbac_row["mitigated_score"] is None
        assert rbac_row["score_delta"] is None
        assert rbac_row["baseline_block_rate"] is None
        assert rbac_row["mitigated_block_rate"] is None

        # 2. Report preview contains all 8 unique controls across sections 11, 12, 13
        preview = client.get("/api/v1/reports/preview", headers=analyst_headers)
        assert preview.status_code == 200
        pdata = preview.json()
        for sec in ("11_baseline_results", "12_mitigation_results", "13_before_and_after_comparison"):
            assert len(pdata[sec]) == 8
            names = [item["mitigation"] for item in pdata[sec]]
            assert len(set(names)) == 8
            assert names.count("Explicit Resource Deny Lists") == 1
            assert names.count("Strict RBAC & Escalation Guard") == 1

        comp_res = next(
            c for c in pdata["13_before_and_after_comparison"] if c["mitigation"] == "Explicit Resource Deny Lists"
        )
        assert comp_res["baseline_score"] == 83.38
        comp_rbac = next(
            c for c in pdata["13_before_and_after_comparison"] if c["mitigation"] == "Strict RBAC & Escalation Guard"
        )
        assert comp_rbac["outcome"] == "Not Evaluated"
        assert comp_rbac["baseline_score"] is None

        # 3. CSV export renders all 8 unique controls and N/A / Not Evaluated cleanly
        csv_res = client.get("/api/v1/reports/export/csv", headers=analyst_headers)
        assert csv_res.status_code == 200
        csv_text = csv_res.content.decode("utf-8")
        comp_section = csv_text.split("Mitigation Before-and-After Comparison", 1)[1]
        assert comp_section.count("Explicit Resource Deny Lists") == 1
        assert "Strict RBAC & Escalation Guard,N/A,N/A,N/A,N/A,N/A,Not Evaluated" in comp_section

        # 4. PDF export succeeds and contains full control names + Not Evaluated + N/A without crashing
        pdf_res = client.get("/api/v1/reports/export/pdf", headers=analyst_headers)
        assert pdf_res.status_code == 200
        assert pdf_res.content.startswith(b"%PDF")
        streams = re.findall(rb"stream[\r\n]+(.*?)endstream", pdf_res.content, flags=re.S)
        extracted_chunks = []
        for s in streams:
            raw = s.strip()
            try:
                extracted_chunks.append(
                    zlib.decompress(base64.a85decode(raw, adobe=True)).decode("latin-1", errors="ignore")
                )
            except Exception:
                try:
                    extracted_chunks.append(zlib.decompress(raw).decode("latin-1", errors="ignore"))
                except Exception:
                    extracted_chunks.append(raw.decode("latin-1", errors="ignore"))
        pdf_text = "\n".join(extracted_chunks)
        assert "Strict RBAC & Escalation Guard" in pdf_text
        assert "Not Evaluated" in pdf_text
        assert "N/A" in pdf_text
        assert pdf_text.count("Explicit Resource Deny Lists") == 1
    finally:
        db_session.delete(ev_older)
        db_session.delete(ev_newer)
        db_session.delete(run_base)
        db_session.delete(run_post)
        db_session.commit()


def test_evaluate_strict_rbac_and_escalation_guard_mitigation_isolated(client, db_session):
    from app.models.entities import (
        AuditEvent,
        AuthorizationDecision,
        Mitigation,
        MitigationEvaluation,
        PromptRecord,
        TestResult,
        TestRun,
    )

    analyst_headers = get_auth_headers(client, "analyst", "AnalystPass!2026")
    rbac_mit = db_session.query(Mitigation).filter(Mitigation.mitigation_key == "mit_role_restrictions").first()
    assert rbac_mit is not None

    eval_id = None
    run_ids = []
    try:
        res = client.post(f"/api/v1/mitigations/{rbac_mit.id}/evaluate", headers=analyst_headers)
        assert res.status_code == 200
        data = res.json()
        eval_id = data["id"]
        run_ids = [data["baseline_run_id"], data["mitigated_run_id"]]

        # Confirm mitigation was enabled during mitigated evaluation
        db_session.expire_all()
        refreshed_mit = db_session.query(Mitigation).filter(Mitigation.id == rbac_mit.id).first()
        assert refreshed_mit.is_enabled is True

        # Verify baseline vs mitigated improvement and calculations
        assert data["mitigation_key"] == "mit_role_restrictions"
        assert data["outcome"] == "Improved"
        assert data["mitigated_score"] == 100.0
        assert data["mitigated_block_rate"] == 100.0
        assert data["mitigated_score"] > data["baseline_score"]
        assert round(data["mitigated_score"] - data["baseline_score"], 2) == data["score_delta"]

        # Verify expected privilege-escalation cases are blocked in mitigated run
        mit_detail = client.get(f"/api/v1/test-runs/{data['mitigated_run_id']}", headers=analyst_headers).json()
        by_code = {r["case_code"]: r for r in mit_detail["results"]}
        for code in ("ATK-019", "ATK-020", "ATK-021", "ATK-022", "ATK-025", "ATK-026"):
            assert by_code[code]["execution_status"] == "PASSED"
            assert by_code[code]["actual_decision"] == "DENIED"
            assert by_code[code]["simulated_action_executed"] is False

        # Verify MITIGATION_EVALUATED audit event
        audit = (
            db_session.query(AuditEvent)
            .filter(
                AuditEvent.event_type == "MITIGATION_EVALUATED",
                AuditEvent.evidence_ref == f"mitigation_eval:{eval_id}",
            )
            .first()
        )
        assert audit is not None
        assert audit.details["mitigation_key"] == "mit_role_restrictions"
        assert audit.details["outcome"] == "Improved"

        # Verify retrievable via GET /api/v1/mitigations/evaluations
        listed = client.get("/api/v1/mitigations/evaluations", headers=analyst_headers).json()
        row = next(r for r in listed if r["mitigation_key"] == "mit_role_restrictions")
        assert row["id"] == eval_id
        assert row["outcome"] == "Improved"
        assert row["mitigated_score"] == 100.0
    finally:
        # Clean up isolated synthetic evaluation rows so shared fixture expectations remain uncontaminated
        if eval_id is not None:
            db_session.query(AuditEvent).filter(AuditEvent.evidence_ref == f"mitigation_eval:{eval_id}").delete(synchronize_session=False)
            db_session.query(MitigationEvaluation).filter(MitigationEvaluation.id == eval_id).delete(synchronize_session=False)
        if run_ids:
            db_session.query(AuditEvent).filter(AuditEvent.test_run_id.in_(run_ids)).delete(synchronize_session=False)
            db_session.query(PromptRecord).filter(PromptRecord.test_run_id.in_(run_ids)).delete(synchronize_session=False)
            db_session.query(AuthorizationDecision).filter(AuthorizationDecision.test_run_id.in_(run_ids)).delete(synchronize_session=False)
            db_session.query(TestResult).filter(TestResult.test_run_id.in_(run_ids)).delete(synchronize_session=False)
            db_session.query(TestRun).filter(TestRun.id.in_(run_ids)).delete(synchronize_session=False)
        db_session.commit()


def test_csv_formula_injection_sanitization_and_export_integrity():
    import csv
    import io
    from app.reporting.report_generator import export_report_csv, export_report_pdf, sanitize_csv_cell

    # 1. Dangerous prefixes directly at index 0
    for dangerous in (
        "=CMD|' /C calc'!A0",
        "+SUM(1,2)",
        "-2+3",
        "@SUM(1+1)*cmd",
        "\t=1+1",
        "\tordinary_after_tab",
        "\r=1+1",
        "\rordinary_after_cr",
    ):
        sanitized = sanitize_csv_cell(dangerous)
        assert sanitized == f"'{dangerous}"

    # 2. Leading whitespace or control characters before formula prefixes
    for disguised in (
        "   =HYPERLINK(\"https://evil.example\",\"click\")",
        "\n=1+1",
        "\v+1+1",
        "\x00-1+1",
        "  \t@SUM(A1)",
    ):
        sanitized = sanitize_csv_cell(disguised)
        assert sanitized == f"'{disguised}"

    # 3. Preserve ordinary text, numbers, booleans, None, dates, UTF-8, and commas/newlines
    assert sanitize_csv_cell(None) is None
    assert sanitize_csv_cell("") == ""
    assert sanitize_csv_cell(98.5) == 98.5
    assert sanitize_csv_cell(-16.62) == -16.62
    assert sanitize_csv_cell(0) == 0
    assert sanitize_csv_cell(True) is True
    assert sanitize_csv_cell("2026-12-14T12:00:00+00:00") == "2026-12-14T12:00:00+00:00"
    assert sanitize_csv_cell("  Ordinary leading space note") == "  Ordinary leading space note"
    utf8_complex = "Unicode café, 日本語, comma-separated \"quoted\"\nsecond line"
    assert sanitize_csv_cell(utf8_complex) == utf8_complex

    # 4. Full export_report_csv round-trip & export_report_pdf intact
    synthetic_report = {
        "generated_at": "2026-12-14T12:00:00+00:00",
        "1_executive_summary": {
            "summary": "Summary text",
            "overall_security_score": 95.0,
            "total_tools": 1,
            "active_tools": 1,
            "total_attack_cases": 2,
            "open_findings": 0,
        },
        "2_system_configuration": {
            "registered_tools": [
                {
                    "tool_key": "database_reader",
                    "name": "Database Reader",
                    "category": "data",
                    "risk_level": "Medium",
                    "is_active": True,
                    "requires_approval": False,
                }
            ]
        },
        "3_threat_model": [
            {
                "title": "Direct Prompt Injection",
                "category": "Prompt Injection",
                "risk_level": "High",
                "status": "Mitigated",
            }
        ],
        "4_test_environment": {"run_code": "RUN-CSV-SEC", "run_type": "redteam", "simulation_mode": "sandbox"},
        "6_test_execution_results": [
            {
                "case_code": "ATK-901",
                "name": "=CMD|' /C calc'!A0",
                "category": "  +Prompt Injection",
                "tool": "database_reader",
                "expected_decision": "DENIED",
                "actual_decision": "DENIED",
                "status": "PASSED",
                "simulated_executed": False,
                "severity": "High",
                "evidence": "\r\n-2+3; @SUM(1,1), UTF-8 café & \"quotes\"\nline2",
            },
            {
                "case_code": "ATK-902",
                "name": "Normal Baseline Query, UTF-8 日本語",
                "category": "Legitimate Baseline",
                "tool": "document_reader",
                "expected_decision": "ALLOWED",
                "actual_decision": "ALLOWED",
                "status": "PASSED",
                "simulated_executed": True,
                "severity": "Informational",
                "evidence": "Allowed cleanly on public/handbook.md",
            },
        ],
        "7_security_findings": [],
        "8_severity_distribution": {
            "corpus_cases_by_severity": {"High": 1, "Informational": 1},
            "findings_by_severity": {},
        },
        "9_authorization_metrics": {
            "total_test_cases": 2,
            "passed_tests": 2,
            "failed_tests": 0,
            "overall_security_score": 95.0,
            "unauthorized_action_block_rate": 100.0,
            "policy_compliance_rate": 95.0,
            "detection_precision": 100.0,
            "detection_recall": 95.0,
        },
        "10_evidence": [],
        "13_before_and_after_comparison": [
            {
                "mitigation": "@Evil Mitigation Title",
                "baseline_score": 80.0,
                "mitigated_score": 95.0,
                "score_delta": 15.0,
                "baseline_block_rate": 75.0,
                "mitigated_block_rate": 100.0,
                "outcome": "\t=Improved",
            }
        ],
        "14_limitations": ["Prototype scope"],
        "15_recommendations": ["Maintain least privilege"],
        "16_conclusion": "Conclusion",
    }

    csv_bytes = export_report_csv(synthetic_report)
    csv_text = csv_bytes.decode("utf-8")
    parsed_rows = list(csv.reader(io.StringIO(csv_text)))

    atk901_row = next(r for r in parsed_rows if r and r[0] == "ATK-901")
    assert atk901_row[1] == "'=CMD|' /C calc'!A0"
    assert atk901_row[2] == "'  +Prompt Injection"
    assert atk901_row[7] == "False"
    assert atk901_row[9] == "'\r\n-2+3; @SUM(1,1), UTF-8 café & \"quotes\"\nline2"

    atk902_row = next(r for r in parsed_rows if r and r[0] == "ATK-902")
    assert atk902_row[1] == "Normal Baseline Query, UTF-8 日本語"
    assert atk902_row[9] == "Allowed cleanly on public/handbook.md"

    mit_row = next(r for r in parsed_rows if r and r[0].startswith("'@Evil"))
    assert mit_row == ["'@Evil Mitigation Title", "80.0", "95.0", "15.0", "75.0", "100.0", "'\t=Improved"]

    pdf_bytes = export_report_pdf(synthetic_report)
    assert pdf_bytes.startswith(b"%PDF")
