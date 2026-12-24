from datetime import datetime, timedelta, timezone
import hashlib
import re
import secrets
from typing import Any, Dict, Optional, Tuple
import uuid
import bcrypt
import jwt
from jwt.exceptions import InvalidTokenError

from app.core.config import settings


def validate_password_strength(password: str) -> str:
    """Enforce enterprise password complexity requirements without returning input values in errors."""
    if not password or len(password) < 8 or len(password) > 128:
        raise ValueError("Password must be between 8 and 128 characters long.")
    if any(ch.isspace() for ch in password):
        raise ValueError("Password must not contain whitespace characters.")
    if not re.search(r"[A-Z]", password):
        raise ValueError("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise ValueError("Password must include at least one lowercase letter.")
    if not re.search(r"[0-9]", password):
        raise ValueError("Password must include at least one digit.")
    if not re.search(r"[^A-Za-z0-9]", password):
        raise ValueError("Password must include at least one special character.")
    return password


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt with per-user salt."""
    if not plain_password or len(plain_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    if not plain_password or not hashed_password:
        return False
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except Exception:
        return False


def generate_action_token() -> Tuple[str, str]:
    """Generate a cryptographically random URL-safe token and its SHA-256 hex digest."""
    raw_token = secrets.token_urlsafe(32)
    return raw_token, hash_action_token(raw_token)


def hash_action_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of a raw verification/invite/reset/refresh token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_refresh_token() -> Tuple[str, str, str]:
    """Generate a cryptographically secure refresh token, its SHA-256 hash, and unique JTI."""
    raw_token = secrets.token_urlsafe(48)
    return raw_token, hash_action_token(raw_token), str(uuid.uuid4())


def create_access_token(
    subject: str,
    role: str,
    user_id: int,
    token_version: int = 0,
    jti: Optional[str] = None,
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Create a short-lived signed JWT access token with unique jti and user token_version."""
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    payload: Dict[str, Any] = {
        "sub": subject,
        "uid": user_id,
        "role": role,
        "jti": jti or str(uuid.uuid4()),
        "tver": int(token_version),
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "type": "access",
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    """Decode and validate a JWT access token; returns None on any validation failure."""
    if not token:
        return None
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            options={"require": ["exp", "iat", "sub", "uid", "role", "jti", "tver", "type"]},
        )
        if payload.get("type") != "access":
            return None
        tver = payload.get("tver")
        if type(tver) is not int or not payload.get("jti"):
            return None
        return payload
    except InvalidTokenError:
        return None
