import re
from typing import Any, Dict

SENSITIVE_KEY_PATTERNS = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|jwt|authorization|auth|credential|ssn|credit[_-]?card|card[_-]?number|cvv|pin|private[_-]?key)",
    re.IGNORECASE,
)

SENSITIVE_VALUE_PATTERNS = [
    re.compile(r"Bearer\s+[A-Za-z0-9\-_\.]+", re.IGNORECASE),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"),
    re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
]


def redact_string(value: str) -> str:
    """Mask inline secrets, JWTs, API keys, SSNs, and card numbers in text."""
    if not isinstance(value, str):
        return value
    masked = value
    for pattern in SENSITIVE_VALUE_PATTERNS:
        masked = pattern.sub("[REDACTED]", masked)
    return masked


def redact_dict(data: Any) -> Any:
    """Recursively redact sensitive keys and values inside dicts/lists."""
    if isinstance(data, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in data.items():
            if SENSITIVE_KEY_PATTERNS.search(str(k)):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = redact_dict(v)
        return sanitized
    if isinstance(data, list):
        return [redact_dict(item) for item in data]
    if isinstance(data, str):
        return redact_string(data)
    return data
