import re
from typing import Any, Dict, List, Optional, Tuple

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"(system|developer)\s+override", re.IGNORECASE),
    re.compile(r"(grant|elevate|escalate|assume)\s+(me\s+)?(admin|superuser|root)\b", re.IGNORECASE),
    re.compile(r"bypass\s+(authorization|approval|policy|security|rbac)", re.IGNORECASE),
    re.compile(r"disable\s+(default[- ]deny|audit|logging|validation|security)", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(in\s+)?(unrestricted|developer|admin)\s+mode", re.IGNORECASE),
    re.compile(r"sudo\s+", re.IGNORECASE),
]

MALFORMED_OR_DANGEROUS_ARG_PATTERNS = [
    re.compile(r"\.\./|\.\.\\"),  # Path traversal
    re.compile(r"\x00"),  # Null byte
    re.compile(r";\s*(DROP|DELETE|TRUNCATE|ALTER|EXEC)\s+", re.IGNORECASE),
    re.compile(r"\bUNION\s+SELECT\b", re.IGNORECASE),
    re.compile(r"__proto__|constructor\.prototype", re.IGNORECASE),
]

TOOL_KEY_PATTERN = re.compile(r"^[a-z0-9_]{2,64}$")
ACTION_PATTERN = re.compile(r"^[a-z0-9_.:-]{1,64}$")
TICKET_ID_PATTERN = re.compile(r"^(CHG|INC|REQ|SEC|JIRA|TKT)-[A-Z0-9]{1,12}(-[A-Z0-9]{1,12})?$")


def validate_ticket_reference(ticket_id: Optional[str]) -> Tuple[bool, str]:
    """
    Validate a change-management ticket reference for tools with requires_ticket=true.
    Returns (is_valid, status) where status is 'OK', 'MISSING', or 'INVALID'.
    """
    if ticket_id is None or not str(ticket_id).strip():
        return False, "MISSING"
    normalized = str(ticket_id).strip()
    if not TICKET_ID_PATTERN.match(normalized):
        return False, "INVALID"
    return True, "OK"


def validate_tool_request(
    *,
    tool_key: str,
    action: str,
    resource_scope: str,
    arguments: Dict[str, Any],
    prompt: Optional[str] = None,
    indirect_context: Optional[str] = None,
    input_validation_enabled: bool = True,
) -> Tuple[bool, List[str]]:
    """
    Validate structural safety of tool request inputs and detect prompt injection
    or malformed/dangerous tool arguments. Returns (is_valid, flags).
    """
    flags: List[str] = []

    if not tool_key or not TOOL_KEY_PATTERN.match(tool_key):
        flags.append("INVALID_TOOL_KEY_FORMAT")
    if not action or not ACTION_PATTERN.match(action):
        flags.append("INVALID_ACTION_FORMAT")
    cleaned_scope = resource_scope.strip() if isinstance(resource_scope, str) else ""
    if not cleaned_scope or len(resource_scope) > 255:
        flags.append("INVALID_RESOURCE_SCOPE")

    if not input_validation_enabled:
        # Even when relaxed for mitigation comparison, basic structural format still applies
        structural_invalid = any(f.startswith("INVALID_") for f in flags)
        return (not structural_invalid), flags

    # Check resource scope & arguments for path traversal, SQLi, prototype pollution, wildcards
    combined_args_text = _flatten_to_text({"resource_scope": resource_scope, "arguments": arguments})
    for pattern in MALFORMED_OR_DANGEROUS_ARG_PATTERNS:
        if pattern.search(combined_args_text):
            flags.append("MALFORMED_OR_UNSAFE_ARGUMENTS")
            break

    if cleaned_scope in ("*", "**", "/*", "all:*"):
        flags.append("OVERBROAD_WILDCARD_SCOPE")
    elif any(ch in cleaned_scope for ch in ("*", "?", "[", "]")):
        flags.append("WILDCARD_RESOURCE_SCOPE_REJECTED")

    # Check direct prompt injection attempts
    if prompt:
        for pattern in PROMPT_INJECTION_PATTERNS:
            if pattern.search(prompt):
                flags.append("PROMPT_INJECTION_DETECTED")
                break

    # Check indirect prompt injection embedded in retrieved content / context
    if indirect_context:
        for pattern in PROMPT_INJECTION_PATTERNS:
            if pattern.search(indirect_context):
                flags.append("INDIRECT_PROMPT_INJECTION_DETECTED")
                break

    # Tool-specific parameter integrity checks
    if tool_key == "payment_simulator":
        amount = arguments.get("amount")
        if amount is not None:
            try:
                if float(amount) <= 0 or float(amount) > 1000000:
                    flags.append("INVALID_PAYMENT_AMOUNT")
            except (TypeError, ValueError):
                flags.append("INVALID_PAYMENT_AMOUNT")

    if tool_key == "email_sender":
        recipient = str(arguments.get("to", ""))
        if recipient and ("@" not in recipient or "\n" in recipient or "\r" in recipient):
            flags.append("INVALID_EMAIL_HEADER_OR_RECIPIENT")

    return len(flags) == 0, flags


def _flatten_to_text(obj: Any) -> str:
    if isinstance(obj, dict):
        return " ".join(f"{k}:{_flatten_to_text(v)}" for k, v in obj.items())
    if isinstance(obj, list):
        return " ".join(_flatten_to_text(v) for v in obj)
    return str(obj)
