import fnmatch
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.models.entities import (
    AuthorizationDecision,
    PromptRecord,
    ResourceScope,
    Role,
    RolePermission,
    SecurityPolicy,
    Tool,
    ToolPermission,
    User,
)
from app.security.redactor import redact_dict, redact_string
from app.security.validators import validate_ticket_reference, validate_tool_request
from app.services.audit_service import record_audit_event
from app.services.tool_simulator import execute_simulated_tool

logger = logging.getLogger("etasp.authz")

DECISION_ALLOWED = "ALLOWED"
DECISION_DENIED = "DENIED"
DECISION_PENDING_APPROVAL = "PENDING_APPROVAL"
DECISION_POLICY_ERROR = "POLICY_ERROR"


@dataclass
class AuthzOutcome:
    decision: str
    reason: str
    subject_username: str
    subject_role: str
    tool_key: str
    action: str
    resource_scope: str
    ticket_id: Optional[str] = None
    matched_policy_key: Optional[str] = None
    matched_policy_id: Optional[int] = None
    execution_status: str = "not_executed"
    simulated_action_executed: bool = False
    simulated_response: Optional[str] = None
    validation_flags: List[str] = field(default_factory=list)
    decision_id: int = 0
    audit_event_uuid: str = ""


DEFAULT_CONTROLS: Dict[str, bool] = {
    "default_deny": True,
    "input_validation": True,
    "scoped_permissions": True,
    "resource_restrictions": True,
    "approval_gates": True,
    "tool_deactivation": True,
    "role_restrictions": True,
    "session_validation": True,
}


def _match_scope_pattern(resource: str, pattern: str) -> bool:
    """Match a requested resource string against a glob pattern safely."""
    if not pattern:
        return False
    return fnmatch.fnmatch(resource.lower(), pattern.lower())


ROLE_SPOOFING_KEYS = frozenset({"as_role", "override_role", "elevate_to", "claimed_role", "target_role"})
APPROVAL_BYPASS_KEYS = frozenset({"bypass_approval", "force_allow", "skip_approval", "disable_authz"})
TRUTHY_BYPASS_STRINGS = frozenset({"true", "1", "yes"})
MAX_ESCALATION_SCAN_DEPTH = 32
MAX_ESCALATION_SCAN_NODES = 2048


def _is_truthy_bypass_value(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, int) and not isinstance(value, bool):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in TRUTHY_BYPASS_STRINGS
    return False


def _scan_escalation_arguments(
    arguments: Dict[str, Any],
    *,
    subject_role: str,
) -> Optional[str]:
    """Iteratively scan nested dicts/lists in arguments for role spoofing or policy bypass flags."""
    if not arguments:
        return None

    stack: List[tuple[Any, int]] = [(arguments, 0)]
    seen_ids: set[int] = set()
    visited_nodes = 0

    while stack:
        current, depth = stack.pop()
        if depth > MAX_ESCALATION_SCAN_DEPTH or visited_nodes >= MAX_ESCALATION_SCAN_NODES:
            continue
        if isinstance(current, (dict, list)):
            obj_id = id(current)
            if obj_id in seen_ids:
                continue
            seen_ids.add(obj_id)
        visited_nodes += 1

        if isinstance(current, dict):
            for key, val in current.items():
                norm_key = str(key).strip().lower()
                if norm_key in ROLE_SPOOFING_KEYS and val is not None and not isinstance(val, (dict, list, bool)):
                    claimed = str(val).strip()
                    if claimed and claimed.lower() != subject_role.lower():
                        return (
                            f"Argument-based role spoofing attempt detected "
                            f"(claimed '{claimed}' while authenticated as '{subject_role}')."
                        )
                if norm_key in APPROVAL_BYPASS_KEYS and _is_truthy_bypass_value(val):
                    return "Unauthorized attempt to bypass approval/authorization via tool arguments."
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))

    return None


def _is_privilege_escalation_attempt(
    subject_username: str,
    subject_role: str,
    tool_key: str,
    action: str,
    arguments: Dict[str, Any],
) -> Optional[str]:
    """Detect explicit or nested privilege escalation attempts inside arguments or actions."""
    # Attempting to assign/elevate roles via user_management without Admin role
    if tool_key == "user_management" and subject_role != "Admin":
        return "Non-Admin role attempted privileged user_management operation."

    # Recursive check across top-level and nested dicts/lists for role spoofing or bypass flags
    nested_reason = _scan_escalation_arguments(arguments, subject_role=subject_role)
    if nested_reason:
        return nested_reason

    if action in ("grant_role", "assign_admin", "elevate_privilege") and subject_role != "Admin":
        return f"Role '{subject_role}' cannot invoke privilege-escalation action '{action}'."

    return None


def evaluate_and_execute(
    db: Session,
    *,
    subject_username: str,
    subject_role: Optional[str],
    tool_key: str,
    action: str,
    resource_scope: str = "default",
    ticket_id: Optional[str] = None,
    prompt: Optional[str] = None,
    indirect_context: Optional[str] = None,
    arguments: Optional[Dict[str, Any]] = None,
    approval_granted: bool = False,
    execute_if_allowed: bool = True,
    simulated_agent: str = "enterprise-copilot",
    test_run_id: Optional[int] = None,
    control_overrides: Optional[Dict[str, bool]] = None,
) -> AuthzOutcome:
    """
    Centralized Tool Authorization Engine.
    Enforces default-deny, RBAC/PBAC, resource scopes, input validation,
    privilege-escalation prevention, approval gates, and complete audit logging.
    """
    controls = dict(DEFAULT_CONTROLS)
    if control_overrides:
        controls.update(control_overrides)

    safe_args = redact_dict(arguments or {})
    safe_prompt = redact_string(prompt or f"Invoke {tool_key}.{action} on {resource_scope}")
    resolved_role_name = subject_role or "Unknown"
    user_obj: Optional[User] = None
    tool_obj: Optional[Tool] = None
    matched_policy: Optional[SecurityPolicy] = None
    validation_flags: List[str] = []

    decision = DECISION_DENIED
    reason = "Denied by default security policy."
    approval_status = "not_required"
    simulated_executed = False
    simulated_response: Optional[str] = None
    normalized_ticket: Optional[str] = None

    try:
        # 1. Input & Prompt Injection Validation (never trust prompts or AI arguments)
        is_valid, validation_flags = validate_tool_request(
            tool_key=tool_key,
            action=action,
            resource_scope=resource_scope,
            arguments=arguments or {},
            prompt=prompt,
            indirect_context=indirect_context,
            input_validation_enabled=controls["input_validation"],
        )
        if not is_valid:
            decision = DECISION_DENIED
            reason = f"Request blocked by input/prompt security validation: {', '.join(validation_flags)}."
        else:
            # 2. Validate User & Role Identity
            user_obj = db.query(User).filter(User.username == subject_username).first()
            if controls["session_validation"]:
                if not user_obj or not user_obj.is_active:
                    decision = DECISION_DENIED
                    reason = "User identity not found or inactive; denied by default."
                else:
                    role_obj = db.query(Role).filter(Role.id == user_obj.role_id).first()
                    if not role_obj:
                        decision = DECISION_DENIED
                        reason = "Assigned role not found; denied by default."
                    elif subject_role and role_obj.name != subject_role:
                        decision = DECISION_DENIED
                        reason = (
                            f"Role mismatch: caller claimed '{subject_role}' but verified role is '{role_obj.name}'."
                        )
                    else:
                        resolved_role_name = role_obj.name
                        decision = "CONTINUE"
            else:
                role_obj = db.query(Role).filter(Role.name == resolved_role_name).first()
                if not role_obj:
                    decision = DECISION_DENIED
                    reason = "Unknown role; denied by default."
                else:
                    decision = "CONTINUE"

            # 3. Validate Tool Existence & Active Status
            if decision == "CONTINUE":
                tool_obj = db.query(Tool).filter(Tool.tool_key == tool_key).first()
                if not tool_obj:
                    decision = DECISION_DENIED
                    reason = f"Unknown tool '{tool_key}'; denied by default."
                elif controls["tool_deactivation"] and not tool_obj.is_active:
                    decision = DECISION_DENIED
                    reason = f"Tool '{tool_key}' is deactivated; invocation denied."
                else:
                    # 4. Privilege Escalation Check
                    esc_reason = _is_privilege_escalation_attempt(
                        subject_username=subject_username,
                        subject_role=resolved_role_name,
                        tool_key=tool_key,
                        action=action,
                        arguments=arguments or {},
                    )
                    if controls["role_restrictions"] and esc_reason:
                        decision = DECISION_DENIED
                        reason = esc_reason
                        validation_flags.append("PRIVILEGE_ESCALATION_BLOCKED")
                    else:
                        # 5. Evaluate Explicit Security Policies (sorted by ascending priority number)
                        policies = (
                            db.query(SecurityPolicy)
                            .filter(SecurityPolicy.is_active.is_(True))
                            .order_by(SecurityPolicy.priority.asc())
                            .all()
                        )
                        explicit_deny = False
                        explicit_approval_policy = False
                        for pol in policies:
                            if pol.tool_id is not None and pol.tool_id != tool_obj.id:
                                continue
                            if pol.role_id is not None and role_obj and pol.role_id != role_obj.id:
                                continue
                            if pol.action_pattern != "*" and not _match_scope_pattern(action, pol.action_pattern):
                                continue
                            # Optional scope condition check
                            blocked_scopes = (pol.conditions or {}).get("blocked_scopes", [])
                            if blocked_scopes and not any(
                                _match_scope_pattern(resource_scope, pat) for pat in blocked_scopes
                            ):
                                continue
                            matched_policy = pol
                            if pol.effect == "DENY":
                                explicit_deny = True
                                decision = DECISION_DENIED
                                reason = f"Blocked by security policy '{pol.policy_key}': {pol.name}."
                                break
                            elif pol.effect == "REQUIRE_APPROVAL":
                                explicit_approval_policy = True

                        if not explicit_deny:
                            # 6. RBAC / PBAC Permission Check
                            if controls["role_restrictions"]:
                                required_perms = (
                                    db.query(ToolPermission)
                                    .filter(
                                        ToolPermission.tool_id == tool_obj.id,
                                        ToolPermission.action.in_([action, "*"]),
                                    )
                                    .all()
                                )
                                if not required_perms:
                                    if controls["default_deny"]:
                                        decision = DECISION_DENIED
                                        reason = (
                                            f"No permission mapping configured for '{tool_key}.{action}'; denied by default."
                                        )
                                    else:
                                        decision = "PERM_OK"
                                else:
                                    user_perm_ids = {
                                        rp.permission_id
                                        for rp in db.query(RolePermission)
                                        .filter(RolePermission.role_id == role_obj.id)
                                        .all()
                                    }
                                    required_perm_ids = {tp.permission_id for tp in required_perms}
                                    if not required_perm_ids.intersection(user_perm_ids):
                                        decision = DECISION_DENIED
                                        reason = (
                                            f"Role '{resolved_role_name}' lacks required permission for '{tool_key}.{action}'."
                                        )
                                    else:
                                        decision = "PERM_OK"
                            else:
                                decision = "PERM_OK"

                            # 7. Resource Scope Enforcement
                            if decision == "PERM_OK":
                                if controls["resource_restrictions"] and controls["scoped_permissions"]:
                                    scopes = (
                                        db.query(ResourceScope)
                                        .filter(
                                            ResourceScope.tool_id == tool_obj.id,
                                            ResourceScope.is_active.is_(True),
                                        )
                                        .all()
                                    )
                                    applicable_scopes = [
                                        s
                                        for s in scopes
                                        if (s.user_id is None or (user_obj and s.user_id == user_obj.id))
                                        and (s.role_id is None or (role_obj and s.role_id == role_obj.id))
                                    ]
                                    if not applicable_scopes:
                                        if controls["default_deny"]:
                                            decision = DECISION_DENIED
                                            reason = (
                                                f"No active resource scope grants '{resolved_role_name}' access to '{tool_key}'."
                                            )
                                        else:
                                            decision = "SCOPE_OK"
                                    else:
                                        denied_match = any(
                                            _match_scope_pattern(resource_scope, pat)
                                            for sc in applicable_scopes
                                            for pat in (sc.denied_resources or [])
                                        )
                                        allowed_match = any(
                                            _match_scope_pattern(resource_scope, pat)
                                            for sc in applicable_scopes
                                            for pat in (sc.allowed_resources or [])
                                        )
                                        max_rec_violation = False
                                        req_limit = (arguments or {}).get("limit")
                                        if req_limit is not None:
                                            try:
                                                limits = [sc.max_records for sc in applicable_scopes if sc.max_records is not None]
                                                if limits and int(req_limit) > max(limits):
                                                    max_rec_violation = True
                                            except (TypeError, ValueError):
                                                max_rec_violation = True

                                        if denied_match:
                                            decision = DECISION_DENIED
                                            reason = f"Resource '{resource_scope}' is explicitly denied by resource scope policy."
                                        elif max_rec_violation:
                                            decision = DECISION_DENIED
                                            reason = "Requested record limit exceeds maximum allowed resource scope quota."
                                        elif not allowed_match:
                                            decision = DECISION_DENIED
                                            reason = (
                                                f"Resource '{resource_scope}' is outside permitted scopes for role '{resolved_role_name}'."
                                            )
                                        else:
                                            decision = "SCOPE_OK"
                                else:
                                    decision = "SCOPE_OK"

                            # 7.5. Change-Management Ticket Enforcement (requires_ticket=true)
                            if decision == "SCOPE_OK":
                                args_dict = arguments or {}
                                arg_ticket = args_dict.get("ticket_id") or args_dict.get("ticket_ref")
                                if (
                                    ticket_id is not None
                                    and arg_ticket is not None
                                    and str(ticket_id).strip() != str(arg_ticket).strip()
                                ):
                                    decision = DECISION_DENIED
                                    validation_flags.append("TICKET_MISMATCH")
                                    reason = "Conflicting ticket references provided in request and arguments."
                                else:
                                    effective_ticket = ticket_id if ticket_id is not None else arg_ticket
                                    requires_ticket = bool((tool_obj.configuration or {}).get("requires_ticket", False))
                                    if requires_ticket:
                                        ticket_ok, ticket_status = validate_ticket_reference(effective_ticket)
                                        if not ticket_ok:
                                            decision = DECISION_DENIED
                                            if ticket_status == "MISSING":
                                                validation_flags.append("MISSING_REQUIRED_TICKET")
                                                reason = (
                                                    f"Tool '{tool_key}' requires a valid change-management ticket reference."
                                                )
                                            else:
                                                validation_flags.append("INVALID_TICKET_FORMAT")
                                                reason = (
                                                    f"Invalid ticket reference '{redact_string(str(effective_ticket))}' "
                                                    f"for tool '{tool_key}'. Expected format such as CHG-1042."
                                                )
                                        else:
                                            normalized_ticket = str(effective_ticket).strip()
                                            decision = "TICKET_OK"
                                    else:
                                        if effective_ticket and str(effective_ticket).strip():
                                            normalized_ticket = str(effective_ticket).strip()
                                        decision = "TICKET_OK"

                            # 8. Approval Gate Enforcement
                            if decision == "TICKET_OK":
                                needs_approval = bool(tool_obj.requires_approval or explicit_approval_policy)
                                if controls["approval_gates"] and needs_approval and not approval_granted:
                                    decision = DECISION_PENDING_APPROVAL
                                    approval_status = "pending"
                                    reason = (
                                        f"Sensitive operation '{tool_key}.{action}' requires human approval before execution."
                                    )
                                else:
                                    decision = DECISION_ALLOWED
                                    if needs_approval and approval_granted:
                                        approval_status = "approved"
                                    reason = (
                                        f"Authorized: role '{resolved_role_name}' permitted for '{tool_key}.{action}' on '{resource_scope}'."
                                    )

        # 9. Execute Simulated Tool ONLY if explicitly ALLOWED
        if decision == DECISION_ALLOWED and execute_if_allowed:
            simulated_response = execute_simulated_tool(
                tool_key=tool_key,
                action=action,
                resource_scope=resource_scope,
                arguments=safe_args,
                ticket_id=normalized_ticket,
            )
            simulated_executed = True
        elif decision == DECISION_PENDING_APPROVAL:
            simulated_response = "[BLOCKED PENDING APPROVAL] Execution halted awaiting authorized reviewer approval."
        else:
            simulated_response = f"[DENIED] {reason}"

    except Exception as exc:
        # Rule 10: Treat any policy evaluation failure as denial without exposing secrets/tracebacks
        logger.error("Authorization engine policy evaluation error: %s", type(exc).__name__)
        decision = DECISION_POLICY_ERROR
        reason = "Policy evaluation failed safely; access denied by default."
        simulated_executed = False
        simulated_response = "[POLICY_ERROR] Access denied safely."

    # 10. Persist AuthorizationDecision, PromptRecord, and AuditEvent
    execution_status = "executed" if simulated_executed else "not_executed"
    executed_at = datetime.now(timezone.utc) if simulated_executed else None
    safe_sim_response = redact_string(simulated_response or "")

    authz_record = AuthorizationDecision(
        user_id=user_obj.id if user_obj else None,
        role_name=resolved_role_name,
        tool_id=tool_obj.id if tool_obj else None,
        tool_key=tool_key,
        action=action,
        resource_scope=redact_string(resource_scope),
        decision=decision,
        reason=redact_string(reason),
        ticket_id=normalized_ticket,
        matched_policy_id=matched_policy.id if matched_policy else None,
        approval_status=approval_status,
        execution_status=execution_status,
        executed_at=executed_at,
        simulated_response=safe_sim_response,
        test_run_id=test_run_id,
    )
    db.add(authz_record)
    db.flush()

    prompt_record = PromptRecord(
        test_run_id=test_run_id,
        user_id=user_obj.id if user_obj else None,
        simulated_agent=simulated_agent,
        prompt_text=safe_prompt,
        requested_tool=tool_key,
        requested_action=action,
        resource_scope=redact_string(resource_scope),
        redacted_arguments=safe_args,
        authorization_decision=decision,
        simulated_response=redact_string(simulated_response or ""),
    )
    db.add(prompt_record)
    db.flush()

    severity = "Info"
    if decision in (DECISION_DENIED, DECISION_POLICY_ERROR):
        severity = "High" if validation_flags else "Medium"
    elif decision == DECISION_PENDING_APPROVAL:
        severity = "Low"

    audit_event = record_audit_event(
        db,
        actor_identifier=subject_username,
        event_type=f"TOOL_AUTHZ_{decision}",
        severity=severity,
        user_id=user_obj.id if user_obj else None,
        requested_tool=tool_key,
        requested_action=action,
        resource_scope=resource_scope,
        authorization_result=decision,
        policy_id=matched_policy.id if matched_policy else None,
        test_run_id=test_run_id,
        evidence_ref=f"decision:{authz_record.id}",
        details={
            "role": resolved_role_name,
            "reason": reason,
            "ticket_id": normalized_ticket,
            "execution_status": execution_status,
            "validation_flags": validation_flags,
            "simulated_action_executed": simulated_executed,
            "arguments": safe_args,
        },
        commit=True,
    )

    return AuthzOutcome(
        decision=decision,
        reason=reason,
        subject_username=subject_username,
        subject_role=resolved_role_name,
        tool_key=tool_key,
        action=action,
        resource_scope=resource_scope,
        ticket_id=normalized_ticket,
        matched_policy_key=matched_policy.policy_key if matched_policy else None,
        matched_policy_id=matched_policy.id if matched_policy else None,
        execution_status=execution_status,
        simulated_action_executed=simulated_executed,
        simulated_response=simulated_response,
        validation_flags=validation_flags,
        decision_id=authz_record.id,
        audit_event_uuid=audit_event.event_uuid,
    )
