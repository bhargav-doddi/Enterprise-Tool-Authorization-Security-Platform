from datetime import datetime, timedelta, timezone
import logging
import re
from typing import Optional

from sqlalchemy import func, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, settings as default_settings
from app.core.security import generate_action_token
from app.models.entities import AuthActionToken, Role, User
from app.services.audit_service import record_audit_event
from app.services.email_service import EmailDeliveryError, EmailService

logger = logging.getLogger("etasp.bootstrap")

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,64}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class BootstrapError(Exception):
    """Base error for production Admin bootstrap."""


class BootstrapAlreadyCompletedError(BootstrapError):
    """Raised when an Admin user already exists (one-time guard)."""


class BootstrapValidationError(BootstrapError):
    """Raised when bootstrap inputs or prerequisites are invalid."""


class BootstrapDeliveryError(BootstrapError):
    """Raised when invitation email dispatch fails and transaction rolls back."""


def build_admin_role_query(db: Session, *, dialect_name: Optional[str] = None):
    """Build the Admin Role lookup query, applying FOR UPDATE row locking on PostgreSQL."""
    effective_dialect = (
        dialect_name if dialect_name is not None else (db.bind.dialect.name if db.bind else "")
    )
    role_q = db.query(Role).filter(Role.name == "Admin")
    if effective_dialect == "postgresql":
        role_q = role_q.with_for_update()
    return role_q


def bootstrap_initial_admin(
    db: Session,
    *,
    username: str,
    email: str,
    full_name: str = "",
    cfg: Optional[Settings] = None,
    email_svc: Optional[EmailService] = None,
) -> User:
    """
    Atomically create the initial production Administrator account in 'invited'
    state (passwordless) and dispatch a single-use invitation email.

    Security invariants:
    - Invitation-only: never sets or accepts passwords.
    - One-time guard: fails if any Admin user already exists, preventing repeated bootstrap.
    - Serialized: uses SQLite BEGIN IMMEDIATE or PostgreSQL row-level locking on Role('Admin').
    - Audited: logs ADMIN_BOOTSTRAP_CREATED, ADMIN_BOOTSTRAP_BLOCKED, or ADMIN_BOOTSTRAP_FAILED
      without exposing raw invitation tokens or secrets.
    """
    active_cfg = cfg or default_settings
    if not active_cfg.is_production:
        raise BootstrapValidationError(
            "Production Admin bootstrap requires APP_ENV=production."
        )
    if email_svc is None and (active_cfg.EMAIL_BACKEND or "").strip().lower() != "smtp":
        raise BootstrapValidationError(
            "Production Admin bootstrap requires EMAIL_BACKEND=smtp."
        )

    clean_username = (username or "").strip()
    normalized_email = (email or "").strip().lower()
    clean_full_name = (full_name or "").strip()[:128]

    if not USERNAME_RE.match(clean_username):
        raise BootstrapValidationError(
            "Username must be 3-64 characters containing only letters, digits, '.', '_', or '-'."
        )
    if not EMAIL_RE.match(normalized_email) or len(normalized_email) > 255:
        raise BootstrapValidationError("A valid company email address is required.")

    allowed_domains = active_cfg.allowed_email_domains_list
    if not allowed_domains:
        raise BootstrapValidationError(
            "ALLOWED_EMAIL_DOMAINS must be explicitly configured with permitted company email domain(s) before bootstrapping."
        )
    domain = normalized_email.rsplit("@", 1)[-1]
    if domain not in allowed_domains:
        raise BootstrapValidationError(
            "Bootstrap Admin email must belong to an approved ALLOWED_EMAIL_DOMAINS domain."
        )

    dialect_name = db.bind.dialect.name if db.bind else ""
    mailer = email_svc or EmailService.from_settings(active_cfg)

    try:
        if dialect_name == "sqlite" and not db.in_transaction():
            db.execute(text("BEGIN IMMEDIATE"))

        admin_role = build_admin_role_query(db, dialect_name=dialect_name).first()

        if not admin_role:
            db.rollback()
            raise BootstrapValidationError(
                "System roles are not initialized. Run migrations and seed.py before bootstrapping."
            )

        existing_admin = (
            db.query(User)
            .filter(User.role_id == admin_role.id)
            .order_by(User.id.asc())
            .first()
        )
        if existing_admin is not None:
            record_audit_event(
                db,
                actor_identifier="system:bootstrap",
                event_type="ADMIN_BOOTSTRAP_BLOCKED",
                severity="High",
                authorization_result="DENIED",
                details={
                    "reason": "admin_already_exists",
                    "existing_admin_id": existing_admin.id,
                    "attempted_username": clean_username,
                },
                commit=True,
            )
            raise BootstrapAlreadyCompletedError(
                "Initial Admin bootstrap has already been completed; subsequent Admins must be invited by an active Admin."
            )

        conflict = (
            db.query(User)
            .filter(
                (User.username == clean_username)
                | (func.lower(User.email) == normalized_email)
            )
            .first()
        )
        if conflict is not None:
            record_audit_event(
                db,
                actor_identifier="system:bootstrap",
                event_type="ADMIN_BOOTSTRAP_DENIED",
                severity="High",
                authorization_result="DENIED",
                details={
                    "reason": "username_or_email_conflict",
                    "attempted_username": clean_username,
                },
                commit=True,
            )
            raise BootstrapValidationError("Username or email is already registered.")

        now = datetime.now(timezone.utc)
        user = User(
            username=clean_username,
            email=normalized_email,
            full_name=clean_full_name,
            hashed_password=None,
            role_id=admin_role.id,
            is_active=False,
            account_status="invited",
            email_verified=False,
        )
        db.add(user)
        db.flush()

        raw_token, token_hash = generate_action_token()
        db.add(
            AuthActionToken(
                user_id=user.id,
                token_hash=token_hash,
                token_type="invite",
                expires_at=now + timedelta(hours=active_cfg.INVITE_TOKEN_EXPIRE_HOURS),
                created_by=None,
            )
        )
        db.flush()

        try:
            mailer.send_invitation_email(
                to_email=user.email,
                username=user.username,
                role_name="Admin",
                token=raw_token,
                invited_by="system-bootstrap",
            )
        except EmailDeliveryError as exc:
            db.rollback()
            record_audit_event(
                db,
                actor_identifier="system:bootstrap",
                event_type="ADMIN_BOOTSTRAP_FAILED",
                severity="High",
                authorization_result="DENIED",
                details={
                    "reason": "email_delivery_error",
                    "error_type": type(exc).__name__,
                },
                commit=True,
            )
            raise BootstrapDeliveryError(
                "Unable to dispatch Admin bootstrap invitation email; changes rolled back safely."
            ) from None

        record_audit_event(
            db,
            actor_identifier="system:bootstrap",
            event_type="ADMIN_BOOTSTRAP_CREATED",
            severity="High",
            user_id=user.id,
            authorization_result="ALLOWED",
            details={
                "target_user_id": user.id,
                "target_username": user.username,
                "role": "Admin",
                "account_status": user.account_status,
                "email_domain": domain,
                "email_backend": mailer.backend,
            },
            commit=False,
        )
        db.commit()
        db.refresh(user)
        logger.info(
            "Initial Admin bootstrap invitation issued for user_id=%d username=%s domain=%s.",
            user.id,
            user.username,
            domain,
        )
        return user
    except BootstrapError:
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error("Bootstrap database error (%s).", type(exc).__name__)
        raise BootstrapError("Bootstrap failed safely due to a database error.") from None
