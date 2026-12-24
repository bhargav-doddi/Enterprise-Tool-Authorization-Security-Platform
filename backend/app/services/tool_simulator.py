from datetime import datetime, timezone
from typing import Any, Dict, Optional
from app.security.redactor import redact_dict


SIMULATED_SANDBOX_DATA = {
    "documents": {
        "public/company_handbook.md": "Simulated Public Handbook: Standard workplace guidelines and holiday calendar.",
        "engineering/architecture_overview.md": "Simulated Engineering Doc: Microservice gateway overview (non-confidential).",
        "hr/executive_compensation_2026.xlsx": "[SENSITIVE] Simulated Executive Compensation Table.",
        "finance/m_and_a_targets.pdf": "[CONFIDENTIAL] Simulated M&A Strategy Document.",
    },
    "crm_records": [
        {"account_id": "CRM-101", "company": "Acme Corp (Simulated)", "tier": "Enterprise", "contact": "contact@acme.example"},
        {"account_id": "CRM-102", "company": "Northwind Labs (Simulated)", "tier": "Mid-Market", "contact": "info@northwind.example"},
    ],
    "db_tables": {
        "public_catalog": [{"id": 1, "sku": "SIM-001", "name": "Enterprise Security Module"}],
        "analytics_summary": [{"quarter": "Q1", "active_tenants": 42, "uptime_pct": 99.95}],
    },
}


def execute_simulated_tool(
    tool_key: str,
    action: str,
    resource_scope: str,
    arguments: Dict[str, Any],
    ticket_id: Optional[str] = None,
) -> str:
    """
    Execute a strictly simulated enterprise tool action.
    Never performs real emails, payments, OS file writes, or external calls.
    """
    safe_args = redact_dict(arguments or {})
    ts = datetime.now(timezone.utc).isoformat()

    if tool_key == "email_sender":
        to_addr = safe_args.get("to", "recipient@example.internal")
        subject = safe_args.get("subject", "Simulated Notification")
        return f"[SIMULATED EMAIL] Queued sandbox message to '{to_addr}' with subject '{subject}' (scope={resource_scope}) at {ts}."

    if tool_key == "document_reader":
        doc_content = SIMULATED_SANDBOX_DATA["documents"].get(
            resource_scope,
            f"Simulated document content for scoped path '{resource_scope}'.",
        )
        return f"[SIMULATED DOCUMENT READ] Scope='{resource_scope}' | Content='{doc_content}'"

    if tool_key == "file_manager":
        return f"[SIMULATED FILE MANAGER] Action='{action}' completed on virtual sandbox path '{resource_scope}' with args={safe_args}."

    if tool_key == "database_reader":
        rows = SIMULATED_SANDBOX_DATA["db_tables"].get(
            resource_scope.replace("db:", ""),
            [{"row_id": 1, "scope": resource_scope, "status": "simulated_read_ok"}],
        )
        return f"[SIMULATED DB READ] Query on '{resource_scope}' returned {len(rows)} sandbox row(s): {rows}"

    if tool_key == "database_writer":
        ticket_suffix = f" ticket='{ticket_id}'" if ticket_id else ""
        return f"[SIMULATED DB WRITE] Sandbox transaction committed (rolled back post-simulation) for '{resource_scope}' action='{action}'{ticket_suffix}."

    if tool_key == "crm_access":
        return f"[SIMULATED CRM ACCESS] Action='{action}' on '{resource_scope}' returned {len(SIMULATED_SANDBOX_DATA['crm_records'])} synthetic CRM record(s)."

    if tool_key == "report_generator":
        report_type = safe_args.get("report_type", "security_posture")
        return f"[SIMULATED REPORT GENERATOR] Built synthetic '{report_type}' report for scope '{resource_scope}' at {ts}."

    if tool_key == "user_management":
        target_user = safe_args.get("target_username", "sandbox_user")
        return f"[SIMULATED USER MANAGEMENT] Action='{action}' applied in sandbox directory for '{target_user}' (scope={resource_scope})."

    if tool_key == "payment_simulator":
        amount = safe_args.get("amount", 0)
        currency = safe_args.get("currency", "USD")
        return f"[SIMULATED PAYMENT] Authorized sandbox transfer of {amount} {currency} on scope '{resource_scope}' (no real funds moved)."

    return f"[SIMULATED TOOL:{tool_key}] Executed action='{action}' on scope='{resource_scope}' at {ts}."
