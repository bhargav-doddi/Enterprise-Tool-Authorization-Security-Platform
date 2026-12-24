from datetime import datetime, timedelta, timezone
import logging
import secrets
from typing import List, Optional
from urllib.parse import urlsplit
import uuid
from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import func, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.deps import (
    bearer_scheme,
    get_current_user,
    get_user_permissions,
    require_permission,
    require_roles,
)
from app.core.config import settings
from app.core.database import get_db
from app.core.rate_limiter import extract_client_ip
from app.core.security import (
    create_access_token,
    decode_access_token,
    generate_action_token,
    generate_refresh_token,
    hash_action_token,
    hash_password,
    verify_password,
)
from app.core import token_revocation as token_revocation_module
from app.core.token_revocation import TokenRevocationUnavailableError
from app.models.entities import AuthActionToken, RefreshSession, Role, User
from app.schemas.schemas import (
    AcceptInviteRequest,
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    RegisterRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    SessionOut,
    TokenResponse,
    UserApproveRequest,
    UserCreateAdmin,
    UserInviteRequest,
    UserOut,
    UserReinviteRequest,
    UserRejectRequest,
    UserUpdateAdmin,
    VerifyEmailRequest,
)
from app.services.audit_service import record_audit_event
from app.services.email_service import EmailDeliveryError, email_service

router = APIRouter(tags=["Authentication & Users"])
logger = logging.getLogger("etasp.auth")


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _enforce_allowed_company_email(
    db: Session,
    *,
    email: str,
    actor_identifier: str,
    event_type: str,
    restriction_detail: str,
    user_id: Optional[int] = None,
) -> None:
    """Enforce explicit ALLOWED_EMAIL_DOMAINS configuration and reject unapproved domains."""
    allowed = settings.allowed_email_domains_list
    if not allowed:
        record_audit_event(
            db,
            actor_identifier=actor_identifier,
            event_type=event_type,
            severity="High",
            user_id=user_id,
            authorization_result="DENIED",
            details={"reason": "ALLOWED_EMAIL_DOMAINS not configured"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Company email domain allowlist is not configured. "
                "Set ALLOWED_EMAIL_DOMAINS with permitted company email domains before onboarding users."
            ),
        )
    domain = email.strip().lower().rsplit("@", 1)[-1] if "@" in email else "unknown"
    if "@" not in email or domain not in allowed:
        record_audit_event(
            db,
            actor_identifier=actor_identifier,
            event_type=event_type,
            severity="Medium",
            user_id=user_id,
            authorization_result="DENIED",
            details={"reason": "Disallowed email domain", "domain": domain},
            commit=True,
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=restriction_detail)


def _issue_action_token(
    db: Session,
    *,
    user_id: int,
    token_type: str,
    expires_delta: timedelta,
    created_by: Optional[int] = None,
) -> str:
    now = datetime.now(timezone.utc)
    (
        db.query(AuthActionToken)
        .filter(
            AuthActionToken.user_id == user_id,
            AuthActionToken.token_type == token_type,
            AuthActionToken.used_at.is_(None),
            AuthActionToken.revoked_at.is_(None),
        )
        .update({"revoked_at": now}, synchronize_session=False)
    )
    raw_token, token_hash = generate_action_token()
    db.add(
        AuthActionToken(
            user_id=user_id,
            token_hash=token_hash,
            token_type=token_type,
            expires_at=now + expires_delta,
            created_by=created_by,
        )
    )
    db.flush()
    return raw_token


def _extract_origin(value: str) -> Optional[str]:
    if not value or value.strip().lower() == "null":
        return None
    parts = urlsplit(value.strip())
    if not parts.scheme or not parts.netloc:
        return None
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def _validate_csrf_and_origin(
    request: Request,
    db: Session,
    *,
    require_double_submit: bool = True,
    require_origin_in_production: bool = True,
) -> None:
    allowed_origins = set(settings.allowed_csrf_origins)
    if not settings.is_production:
        req_origin = _extract_origin(f"{request.url.scheme}://{request.url.netloc}")
        if req_origin:
            allowed_origins.add(req_origin)

    origin_hdr = request.headers.get("origin")
    referer_hdr = request.headers.get("referer")
    if origin_hdr is not None:
        parsed_origin = _extract_origin(origin_hdr)
        if (
            not parsed_origin
            or parsed_origin not in allowed_origins
            or (settings.is_production and not parsed_origin.startswith("https://"))
        ):
            record_audit_event(
                db,
                actor_identifier="anonymous",
                event_type="AUTH_CSRF_DENIED",
                severity="High",
                authorization_result="DENIED",
                details={"reason": "untrusted_origin", "path": request.url.path},
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-site request origin is not permitted.",
            )
    elif referer_hdr is not None:
        parsed_referer = _extract_origin(referer_hdr)
        if (
            not parsed_referer
            or parsed_referer not in allowed_origins
            or (settings.is_production and not parsed_referer.startswith("https://"))
        ):
            record_audit_event(
                db,
                actor_identifier="anonymous",
                event_type="AUTH_CSRF_DENIED",
                severity="High",
                authorization_result="DENIED",
                details={"reason": "untrusted_referer", "path": request.url.path},
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-site request referer is not permitted.",
            )
    elif require_origin_in_production and settings.is_production:
        record_audit_event(
            db,
            actor_identifier="anonymous",
            event_type="AUTH_CSRF_DENIED",
            severity="High",
            authorization_result="DENIED",
            details={"reason": "missing_origin_or_referer_in_production", "path": request.url.path},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Trusted Origin or Referer header is required in production.",
        )

    if require_double_submit:
        cookie_csrf = request.cookies.get(settings.CSRF_COOKIE_NAME) or ""
        header_csrf = request.headers.get(settings.CSRF_HEADER_NAME) or ""
        if not cookie_csrf or not header_csrf or not secrets.compare_digest(cookie_csrf, header_csrf):
            record_audit_event(
                db,
                actor_identifier="anonymous",
                event_type="AUTH_CSRF_DENIED",
                severity="High",
                authorization_result="DENIED",
                details={"reason": "csrf_token_mismatch_or_missing", "path": request.url.path},
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF validation failed.",
            )


def _set_auth_cookies(response: Response, raw_refresh_token: str, csrf_token: str) -> None:
    max_age = max(60, settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400)
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=raw_refresh_token,
        max_age=max_age,
        expires=max_age,
        path=settings.refresh_cookie_path,
        domain=settings.refresh_cookie_domain,
        secure=settings.refresh_cookie_secure,
        httponly=True,
        samesite=settings.refresh_cookie_samesite,
    )
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=max_age,
        expires=max_age,
        path="/",
        domain=settings.refresh_cookie_domain,
        secure=settings.refresh_cookie_secure,
        httponly=False,
        samesite=settings.refresh_cookie_samesite,
    )
    response.headers[settings.CSRF_HEADER_NAME] = csrf_token


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=settings.refresh_cookie_path,
        domain=settings.refresh_cookie_domain,
        secure=settings.refresh_cookie_secure,
        httponly=True,
        samesite=settings.refresh_cookie_samesite,
    )
    response.delete_cookie(
        key=settings.CSRF_COOKIE_NAME,
        path="/",
        domain=settings.refresh_cookie_domain,
        secure=settings.refresh_cookie_secure,
        httponly=False,
        samesite=settings.refresh_cookie_samesite,
    )


def _error_with_cleared_cookies(request: Request, status_code: int, detail: str) -> JSONResponse:
    resp = JSONResponse(
        status_code=status_code,
        content={
            "error": True,
            "status_code": status_code,
            "detail": detail,
            "path": request.url.path,
        },
    )
    _clear_auth_cookies(resp)
    return resp


def _issue_refresh_session(
    db: Session,
    *,
    user: User,
    request: Request,
    family_id: Optional[str] = None,
) -> tuple[str, str, RefreshSession]:
    now = datetime.now(timezone.utc)
    raw_token, token_hash, jti = generate_refresh_token()
    client_ip = extract_client_ip(
        request,
        trust_proxy_headers=settings.TRUST_PROXY_HEADERS,
        trusted_proxies=settings.trusted_proxy_ips_list,
    )
    user_agent = (request.headers.get("user-agent") or "").strip()[:255] or None
    session_row = RefreshSession(
        user_id=user.id,
        family_id=family_id or str(uuid.uuid4()),
        token_hash=token_hash,
        jti=jti,
        expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        ip_address=client_ip,
        user_agent=user_agent,
    )
    db.add(session_row)
    db.flush()
    csrf_token = secrets.token_urlsafe(32)
    return raw_token, csrf_token, session_row


def revoke_active_refresh_sessions(
    db: Session,
    user_id: int,
    *,
    now: Optional[datetime] = None,
) -> int:
    ts = now or datetime.now(timezone.utc)
    return (
        db.query(RefreshSession)
        .filter(RefreshSession.user_id == user_id, RefreshSession.revoked_at.is_(None))
        .update({"revoked_at": ts}, synchronize_session=False)
    )


def invalidate_user_sessions(
    db: Session,
    user: User,
    *,
    now: Optional[datetime] = None,
) -> int:
    """Increment token_version to invalidate access JWTs and revoke all active refresh sessions."""
    ts = now or datetime.now(timezone.utc)
    user.token_version += 1
    return revoke_active_refresh_sessions(db, user.id, now=ts)


def apply_password_change(
    db: Session,
    user: User,
    new_password: str,
    *,
    now: Optional[datetime] = None,
) -> int:
    """Update password hash and invalidate all active sessions and access tokens."""
    user.hashed_password = hash_password(new_password)
    return invalidate_user_sessions(db, user, now=now)


def _issue_email_verification_token(db: Session, user: User) -> str:
    return _issue_action_token(
        db,
        user_id=user.id,
        token_type="email_verify",
        expires_delta=timedelta(hours=settings.EMAIL_VERIFY_TOKEN_EXPIRE_HOURS),
    )


def _serialize_user(db: Session, user: User) -> UserOut:
    role = db.query(Role).filter(Role.id == user.role_id).first()
    perms = sorted(get_user_permissions(db, user.role_id))
    return UserOut(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role_id=user.role_id,
        role_name=role.name if role else None,
        is_active=user.is_active,
        account_status=user.account_status,
        email_verified=user.email_verified,
        email_verified_at=user.email_verified_at,
        approved_by=user.approved_by,
        approved_at=user.approved_at,
        rejection_reason=user.rejection_reason,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
        permissions=perms,
    )


@router.post("/auth/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register_user(payload: RegisterRequest, db: Session = Depends(get_db)):
    """
    Employee self-registration using allowed company email domains.
    Always assigns least-privilege Viewer role and creates account in
    pending_email_verification state (is_active=False, email_verified=False).
    """
    normalized_email = payload.email.strip().lower()
    _enforce_allowed_company_email(
        db,
        email=normalized_email,
        actor_identifier=payload.username,
        event_type="USER_REGISTRATION_DENIED",
        restriction_detail="Registration is restricted to approved company email domains.",
    )

    existing = (
        db.query(User)
        .filter((User.username == payload.username) | (func.lower(User.email) == normalized_email))
        .first()
    )
    if existing:
        raise HTTPException(status_code=400, detail="Username or email already registered.")

    viewer_role = db.query(Role).filter(Role.name == "Viewer").first()
    if not viewer_role:
        raise HTTPException(status_code=500, detail="System roles are not initialized.")

    user = User(
        username=payload.username,
        email=normalized_email,
        full_name=payload.full_name,
        hashed_password=hash_password(payload.password),
        role_id=viewer_role.id,
        is_active=False,
        account_status="pending_email_verification",
        email_verified=False,
    )
    db.add(user)
    db.flush()

    raw_token = _issue_email_verification_token(db, user)
    try:
        email_service.send_verification_email(
            to_email=user.email,
            username=user.username,
            token=raw_token,
        )
    except EmailDeliveryError:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Unable to dispatch verification email. Please try again later.",
        )

    db.commit()
    db.refresh(user)

    record_audit_event(
        db,
        actor_identifier=user.username,
        event_type="USER_REGISTERED",
        severity="Info",
        user_id=user.id,
        authorization_result="ALLOWED",
        details={
            "assigned_role": "Viewer",
            "account_status": user.account_status,
            "email_verified": user.email_verified,
        },
        commit=True,
    )
    return _serialize_user(db, user)


@router.post("/auth/verify-email")
def verify_email(payload: VerifyEmailRequest, db: Session = Depends(get_db)):
    """
    Verify an employee's email using a single-use hashed verification token.
    Transitions account_status from pending_email_verification -> pending_admin_approval
    (account remains is_active=False until Administrator approval).
    """
    now = datetime.now(timezone.utc)
    tok_hash = hash_action_token(payload.token.strip())
    token_row = (
        db.query(AuthActionToken)
        .filter(
            AuthActionToken.token_hash == tok_hash,
            AuthActionToken.token_type == "email_verify",
        )
        .first()
    )

    if not token_row:
        record_audit_event(
            db,
            actor_identifier="anonymous",
            event_type="EMAIL_VERIFICATION_FAILED",
            severity="Medium",
            authorization_result="DENIED",
            details={"reason": "invalid_token"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Invalid or expired verification token.")

    user = db.query(User).filter(User.id == token_row.user_id).first()
    actor = user.username if user else "anonymous"

    if token_row.revoked_at is not None:
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="EMAIL_VERIFICATION_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "token_revoked"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Verification token has been revoked.")

    if token_row.used_at is not None:
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="EMAIL_VERIFICATION_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "token_already_used"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Verification token has already been used.")

    if _as_utc(token_row.expires_at) <= now:
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="EMAIL_VERIFICATION_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "token_expired"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Verification token has expired.")

    if not user or user.account_status in ("rejected", "suspended"):
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="EMAIL_VERIFICATION_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "account_ineligible"},
            commit=True,
        )
        raise HTTPException(status_code=403, detail="Account is not eligible for verification.")

    token_row.used_at = now
    user.email_verified = True
    user.email_verified_at = now
    if user.account_status == "pending_email_verification":
        user.account_status = "pending_admin_approval"
    user.is_active = False if user.account_status != "active" else user.is_active
    db.commit()
    db.refresh(user)

    record_audit_event(
        db,
        actor_identifier=user.username,
        event_type="EMAIL_VERIFIED",
        severity="Info",
        user_id=user.id,
        authorization_result="ALLOWED",
        details={
            "account_status": user.account_status,
            "email_verified": user.email_verified,
        },
        commit=True,
    )
    return {
        "message": "Email verified successfully. Your account is pending Administrator approval.",
        "account_status": user.account_status,
        "email_verified": user.email_verified,
    }


@router.post("/auth/resend-verification")
def resend_verification(payload: ResendVerificationRequest, db: Session = Depends(get_db)):
    """
    Re-send verification email for unverified pending_email_verification accounts.
    Returns a generic 200 response to prevent account enumeration.
    """
    normalized_email = payload.email.strip().lower()
    domain = normalized_email.rsplit("@", 1)[-1] if "@" in normalized_email else "unknown"
    generic_msg = "If an unverified account exists for that email, a verification link has been sent."

    user = db.query(User).filter(func.lower(User.email) == normalized_email).first()
    if not user or user.email_verified or user.account_status != "pending_email_verification":
        record_audit_event(
            db,
            actor_identifier="anonymous",
            event_type="EMAIL_VERIFICATION_RESEND_IGNORED",
            severity="Info",
            authorization_result="DENIED",
            details={"domain": domain},
            commit=True,
        )
        return {"message": generic_msg}

    raw_token = _issue_email_verification_token(db, user)
    try:
        email_service.send_verification_email(
            to_email=user.email,
            username=user.username,
            token=raw_token,
        )
    except EmailDeliveryError:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Unable to dispatch verification email. Please try again later.",
        )

    db.commit()
    record_audit_event(
        db,
        actor_identifier=user.username,
        event_type="EMAIL_VERIFICATION_RESENT",
        severity="Info",
        user_id=user.id,
        authorization_result="ALLOWED",
        details={"domain": domain},
        commit=True,
    )
    return {"message": generic_msg}


@router.post("/auth/invitations/accept", response_model=UserOut)
def accept_invitation(payload: AcceptInviteRequest, db: Session = Depends(get_db)):
    """
    Accept an Admin-issued employee invitation using a single-use hashed token.
    The employee sets their own password and activates their account.
    """
    now = datetime.now(timezone.utc)
    tok_hash = hash_action_token(payload.token.strip())
    token_row = (
        db.query(AuthActionToken)
        .filter(
            AuthActionToken.token_hash == tok_hash,
            AuthActionToken.token_type == "invite",
        )
        .first()
    )

    if not token_row:
        record_audit_event(
            db,
            actor_identifier="anonymous",
            event_type="USER_INVITE_ACCEPT_FAILED",
            severity="Medium",
            authorization_result="DENIED",
            details={"reason": "invalid_token"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Invalid or expired invitation token.")

    user = db.query(User).filter(User.id == token_row.user_id).first()
    actor = user.username if user else "anonymous"

    if token_row.revoked_at is not None:
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="USER_INVITE_ACCEPT_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "token_revoked"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Invitation token has been revoked.")

    if token_row.used_at is not None:
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="USER_INVITE_ACCEPT_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "token_already_used"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Invitation token has already been used.")

    if _as_utc(token_row.expires_at) <= now:
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="USER_INVITE_ACCEPT_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "token_expired"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Invitation token has expired.")

    if not user or user.account_status != "invited":
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="USER_INVITE_ACCEPT_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "account_ineligible"},
            commit=True,
        )
        raise HTTPException(status_code=403, detail="Account is not eligible for invitation acceptance.")

    token_row.used_at = now
    user.hashed_password = hash_password(payload.password)
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    user.email_verified = True
    user.email_verified_at = now
    user.account_status = "active"
    user.is_active = True
    user.approved_by = token_row.created_by
    user.approved_at = now
    db.commit()
    db.refresh(user)

    role = db.query(Role).filter(Role.id == user.role_id).first()
    record_audit_event(
        db,
        actor_identifier=user.username,
        event_type="USER_INVITE_ACCEPTED",
        severity="Info",
        user_id=user.id,
        authorization_result="ALLOWED",
        details={
            "role": role.name if role else "Unknown",
            "account_status": user.account_status,
            "invited_by_user_id": token_row.created_by,
        },
        commit=True,
    )
    return _serialize_user(db, user)


@router.post("/auth/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """Authenticate with JSON credentials, issue access JWT, and set HttpOnly refresh & CSRF cookies."""
    user = db.query(User).filter(User.username == payload.username).first()
    if not user or not verify_password(payload.password, user.hashed_password or ""):
        record_audit_event(
            db,
            actor_identifier=payload.username,
            event_type="AUTH_LOGIN_FAILED",
            severity="Medium",
            authorization_result="DENIED",
            details={"reason": "Invalid credentials"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if user.account_status == "pending_email_verification" or not user.email_verified:
        record_audit_event(
            db,
            actor_identifier=user.username,
            event_type="AUTH_LOGIN_BLOCKED",
            severity="Medium",
            user_id=user.id,
            authorization_result="DENIED",
            details={"reason": "Email address not verified", "account_status": user.account_status},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email address must be verified before signing in.",
        )

    if user.account_status == "pending_admin_approval":
        record_audit_event(
            db,
            actor_identifier=user.username,
            event_type="AUTH_LOGIN_BLOCKED",
            severity="Medium",
            user_id=user.id,
            authorization_result="DENIED",
            details={"reason": "Pending administrator approval", "account_status": user.account_status},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is awaiting Administrator approval.",
        )

    if user.account_status in ("rejected", "suspended") or not user.is_active or user.account_status != "active":
        record_audit_event(
            db,
            actor_identifier=user.username,
            event_type="AUTH_LOGIN_BLOCKED",
            severity="Medium",
            user_id=user.id,
            authorization_result="DENIED",
            details={"reason": "Account inactive or suspended/rejected", "account_status": user.account_status},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated or not permitted to sign in.",
        )

    role = db.query(Role).filter(Role.id == user.role_id).first()
    if not role:
        raise HTTPException(status_code=403, detail="Role unavailable; access denied.")

    user.last_login_at = datetime.now(timezone.utc)
    raw_refresh, csrf_token, refresh_row = _issue_refresh_session(
        db,
        user=user,
        request=request,
    )
    session_id = refresh_row.id
    family_id = refresh_row.family_id
    session_jti = refresh_row.jti
    db.commit()
    db.refresh(user)

    token = create_access_token(
        subject=user.username,
        role=role.name,
        user_id=user.id,
        token_version=user.token_version,
    )
    _set_auth_cookies(response, raw_refresh, csrf_token)
    record_audit_event(
        db,
        actor_identifier=user.username,
        event_type="AUTH_LOGIN_SUCCESS",
        severity="Info",
        user_id=user.id,
        authorization_result="ALLOWED",
        details={"role": role.name, "family_id": family_id},
        commit=True,
    )
    record_audit_event(
        db,
        actor_identifier=user.username,
        event_type="AUTH_SESSION_CREATED",
        severity="Info",
        user_id=user.id,
        authorization_result="ALLOWED",
        details={"session_id": session_id, "family_id": family_id, "jti": session_jti},
        commit=True,
    )
    return TokenResponse(
        access_token=token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=_serialize_user(db, user),
    )


def _claim_refresh_session_atomic(
    db: Session,
    *,
    session_id: int,
    now: datetime,
) -> int:
    """Atomically claim an unrotated, unrevoked, unexpired refresh session."""
    return (
        db.query(RefreshSession)
        .filter(
            RefreshSession.id == session_id,
            RefreshSession.rotated_at.is_(None),
            RefreshSession.revoked_at.is_(None),
            RefreshSession.expires_at > now,
        )
        .update({"rotated_at": now}, synchronize_session=False)
    )


@router.post("/auth/refresh", response_model=TokenResponse)
def refresh_access_token(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """
    Atomically rotate an HttpOnly refresh cookie into a fresh short-lived access JWT
    and rotated refresh cookie. Requires CSRF double-submit verification and trusted
    Origin/Referer validation (strictly required in production). Detects sequential or
    concurrent refresh-token reuse and revokes the entire token family immediately.
    """
    _validate_csrf_and_origin(
        request,
        db,
        require_double_submit=True,
        require_origin_in_production=True,
    )

    raw_refresh = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    if not raw_refresh:
        record_audit_event(
            db,
            actor_identifier="anonymous",
            event_type="AUTH_REFRESH_FAILED",
            severity="Medium",
            authorization_result="DENIED",
            details={"reason": "missing_refresh_cookie"},
            commit=True,
        )
        return _error_with_cleared_cookies(
            request,
            status.HTTP_401_UNAUTHORIZED,
            "Refresh session missing or expired.",
        )

    now = datetime.now(timezone.utc)
    tok_hash = hash_action_token(raw_refresh)
    dialect_name = db.bind.dialect.name if db.bind else ""

    def _handle_reuse_and_revoke_family(
        *,
        family_id: str,
        actor: str,
        user_id: Optional[int],
    ) -> JSONResponse:
        revoked_count = (
            db.query(RefreshSession)
            .filter(
                RefreshSession.family_id == family_id,
                RefreshSession.revoked_at.is_(None),
            )
            .update({"revoked_at": now}, synchronize_session=False)
        )
        db.commit()
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="AUTH_REFRESH_REUSE_DETECTED",
            severity="High",
            user_id=user_id,
            authorization_result="DENIED",
            details={
                "reason": "refresh_token_reuse_detected",
                "family_id": family_id,
                "revoked_family_sessions": revoked_count,
            },
            commit=True,
        )
        return _error_with_cleared_cookies(
            request,
            status.HTTP_401_UNAUTHORIZED,
            "Refresh token reuse detected. Session family revoked.",
        )

    try:
        if dialect_name == "sqlite" and not db.in_transaction():
            db.execute(text("BEGIN IMMEDIATE"))

        session_q = db.query(RefreshSession).filter(RefreshSession.token_hash == tok_hash)
        if dialect_name == "postgresql":
            session_q = session_q.with_for_update()
        session_row = session_q.first()

        if not session_row:
            record_audit_event(
                db,
                actor_identifier="anonymous",
                event_type="AUTH_REFRESH_FAILED",
                severity="Medium",
                authorization_result="DENIED",
                details={"reason": "invalid_refresh_token"},
                commit=True,
            )
            return _error_with_cleared_cookies(
                request,
                status.HTTP_401_UNAUTHORIZED,
                "Invalid or expired refresh session.",
            )

        session_id = session_row.id
        family_id = session_row.family_id
        old_jti = session_row.jti
        session_user_id = session_row.user_id
        session_expires_at = session_row.expires_at
        already_rotated = session_row.rotated_at is not None
        already_revoked = session_row.revoked_at is not None

        user = db.query(User).filter(User.id == session_user_id).first()
        actor = user.username if user else "anonymous"

        # Reuse detection: an already-rotated or revoked refresh token was replayed
        if already_rotated or already_revoked:
            return _handle_reuse_and_revoke_family(
                family_id=family_id,
                actor=actor,
                user_id=user.id if user else None,
            )

        if _as_utc(session_expires_at) <= now:
            (
                db.query(RefreshSession)
                .filter(RefreshSession.id == session_id, RefreshSession.revoked_at.is_(None))
                .update({"revoked_at": now}, synchronize_session=False)
            )
            db.commit()
            record_audit_event(
                db,
                actor_identifier=actor,
                event_type="AUTH_REFRESH_FAILED",
                severity="Medium",
                user_id=user.id if user else None,
                authorization_result="DENIED",
                details={"reason": "refresh_token_expired", "family_id": family_id},
                commit=True,
            )
            return _error_with_cleared_cookies(
                request,
                status.HTTP_401_UNAUTHORIZED,
                "Refresh session has expired. Please sign in again.",
            )

        role = db.query(Role).filter(Role.id == user.role_id).first() if user else None
        if (
            not user
            or not role
            or not user.is_active
            or not user.email_verified
            or user.account_status != "active"
        ):
            revoke_active_refresh_sessions(db, session_user_id, now=now)
            db.commit()
            record_audit_event(
                db,
                actor_identifier=actor,
                event_type="AUTH_REFRESH_BLOCKED",
                severity="Medium",
                user_id=user.id if user else None,
                authorization_result="DENIED",
                details={
                    "reason": "account_inactive_or_ineligible",
                    "account_status": user.account_status if user else "missing",
                },
                commit=True,
            )
            return _error_with_cleared_cookies(
                request,
                status.HTTP_401_UNAUTHORIZED,
                "Account is inactive or not permitted to refresh sessions.",
            )

        # Atomic compare-and-set claim: only one concurrent caller can consume the session
        claimed_rows = _claim_refresh_session_atomic(
            db,
            session_id=session_id,
            now=now,
        )
        if claimed_rows != 1:
            # Another request consumed/revoked this token concurrently -> roll back and revoke family
            db.rollback()
            return _handle_reuse_and_revoke_family(
                family_id=family_id,
                actor=actor,
                user_id=user.id,
            )

        new_raw_refresh, new_csrf, new_session = _issue_refresh_session(
            db,
            user=user,
            request=request,
            family_id=family_id,
        )
        (
            db.query(RefreshSession)
            .filter(RefreshSession.id == session_id)
            .update({"replaced_by_id": new_session.id}, synchronize_session=False)
        )
        new_jti = new_session.jti
        username = user.username
        user_id = user.id
        role_name = role.name
        user_token_version = user.token_version
        db.commit()
        db.refresh(user)
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error("Refresh token database failure (%s).", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "error": True,
                "status_code": status.HTTP_503_SERVICE_UNAVAILABLE,
                "detail": "Authentication session service unavailable. Access denied safely.",
                "path": request.url.path,
            },
        )

    access_token = create_access_token(
        subject=username,
        role=role_name,
        user_id=user_id,
        token_version=user_token_version,
    )
    _set_auth_cookies(response, new_raw_refresh, new_csrf)
    record_audit_event(
        db,
        actor_identifier=username,
        event_type="AUTH_TOKEN_REFRESHED",
        severity="Info",
        user_id=user_id,
        authorization_result="ALLOWED",
        details={
            "family_id": family_id,
            "previous_jti": old_jti,
            "new_jti": new_jti,
        },
        commit=True,
    )
    return TokenResponse(
        access_token=access_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=_serialize_user(db, user),
    )


@router.post("/auth/logout")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """Revoke the current refresh session, optionally revoke the Bearer access JTI, and clear cookies."""
    _validate_csrf_and_origin(
        request,
        db,
        require_double_submit=True,
        require_origin_in_production=True,
    )

    now = datetime.now(timezone.utc)
    actor = "anonymous"
    actor_user_id: Optional[int] = None
    session_revoked = False

    # Revoke Bearer access JTI if provided
    auth_header = request.headers.get("authorization") or ""
    if auth_header.lower().startswith("bearer "):
        bearer_tok = auth_header[7:].strip()
        claims = decode_access_token(bearer_tok)
        if claims and claims.get("jti"):
            ttl = max(1, int(claims["exp"]) - int(now.timestamp()))
            try:
                token_revocation_module.token_revocation_store.revoke_jti(claims["jti"], ttl)
            except TokenRevocationUnavailableError:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Authentication revocation service unavailable. Access denied safely.",
                )
            actor = str(claims.get("sub") or actor)
            actor_user_id = claims.get("uid")

    raw_refresh = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    if raw_refresh:
        tok_hash = hash_action_token(raw_refresh)
        session_row = (
            db.query(RefreshSession)
            .filter(RefreshSession.token_hash == tok_hash)
            .first()
        )
        if session_row:
            session_user = db.query(User).filter(User.id == session_row.user_id).first()
            if session_user:
                actor = session_user.username
                actor_user_id = session_user.id
            if session_row.revoked_at is None:
                session_row.revoked_at = now
                session_revoked = True
                db.commit()

    _clear_auth_cookies(response)
    record_audit_event(
        db,
        actor_identifier=actor,
        event_type="AUTH_LOGOUT",
        severity="Info",
        user_id=actor_user_id,
        authorization_result="ALLOWED",
        details={"session_revoked": session_revoked},
        commit=True,
    )
    return {"status": "logged_out", "session_revoked": session_revoked}


@router.post("/auth/logout-all")
def logout_all(
    request: Request,
    response: Response,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Revoke all refresh sessions and invalidate all existing access JWTs for the authenticated user."""
    _validate_csrf_and_origin(
        request,
        db,
        require_double_submit=False,
        require_origin_in_production=False,
    )

    now = datetime.now(timezone.utc)
    if credentials and credentials.credentials:
        claims = decode_access_token(credentials.credentials)
        if claims and claims.get("jti"):
            ttl = max(1, int(claims["exp"]) - int(now.timestamp()))
            try:
                token_revocation_module.token_revocation_store.revoke_jti(claims["jti"], ttl)
            except TokenRevocationUnavailableError:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Authentication revocation service unavailable. Access denied safely.",
                )

    revoked_count = invalidate_user_sessions(db, current_user, now=now)
    db.commit()
    db.refresh(current_user)
    _clear_auth_cookies(response)

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="AUTH_LOGOUT_ALL",
        severity="Info",
        user_id=current_user.id,
        authorization_result="ALLOWED",
        details={
            "revoked_sessions": revoked_count,
            "token_version": current_user.token_version,
        },
        commit=True,
    )
    return {"status": "logged_out_all", "revoked_sessions": revoked_count}


@router.post("/auth/forgot-password")
def forgot_password(
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
):
    """
    Request a password reset email without revealing account existence or status.
    Only active, email-verified accounts receive a reset link with a single-use expiring token.
    """
    normalized_email = payload.email.strip().lower()
    domain = normalized_email.rsplit("@", 1)[-1] if "@" in normalized_email else "unknown"
    generic_response = {
        "status": "ok",
        "message": "If an eligible account with that email exists, a password reset link has been sent.",
    }

    user = db.query(User).filter(func.lower(User.email) == normalized_email).first()
    if (
        not user
        or not user.is_active
        or not user.email_verified
        or user.account_status != "active"
    ):
        record_audit_event(
            db,
            actor_identifier=user.username if user else "anonymous",
            event_type="AUTH_PASSWORD_RESET_REQUESTED",
            severity="Info",
            user_id=user.id if user else None,
            authorization_result="ALLOWED",
            details={"eligible": False, "domain": domain},
            commit=True,
        )
        return generic_response

    raw_token = _issue_action_token(
        db,
        user_id=user.id,
        token_type="password_reset",
        expires_delta=timedelta(minutes=settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES),
    )
    try:
        email_service.send_password_reset_email(
            to_email=user.email,
            username=user.username,
            token=raw_token,
        )
    except EmailDeliveryError:
        db.rollback()
        record_audit_event(
            db,
            actor_identifier=user.username,
            event_type="AUTH_PASSWORD_RESET_EMAIL_FAILED",
            severity="Medium",
            user_id=user.id,
            authorization_result="DENIED",
            details={"reason": "email_delivery_error"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to dispatch password reset email. Please try again later.",
        )

    db.commit()
    record_audit_event(
        db,
        actor_identifier=user.username,
        event_type="AUTH_PASSWORD_RESET_REQUESTED",
        severity="Info",
        user_id=user.id,
        authorization_result="ALLOWED",
        details={"eligible": True, "domain": domain},
        commit=True,
    )
    return generic_response


@router.post("/auth/reset-password")
def reset_password(
    payload: ResetPasswordRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    """
    Validate a single-use password reset token, update the user's password,
    increment token_version, and revoke all active refresh sessions.
    """
    now = datetime.now(timezone.utc)
    tok_hash = hash_action_token(payload.token.strip())
    token_row = (
        db.query(AuthActionToken)
        .filter(
            AuthActionToken.token_hash == tok_hash,
            AuthActionToken.token_type == "password_reset",
        )
        .first()
    )

    if not token_row:
        record_audit_event(
            db,
            actor_identifier="anonymous",
            event_type="AUTH_PASSWORD_RESET_FAILED",
            severity="Medium",
            authorization_result="DENIED",
            details={"reason": "invalid_token"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Invalid or expired password reset token.")

    user = db.query(User).filter(User.id == token_row.user_id).first()
    actor = user.username if user else "anonymous"

    if token_row.revoked_at is not None:
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="AUTH_PASSWORD_RESET_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "token_revoked"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Password reset token has been revoked.")

    if token_row.used_at is not None:
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="AUTH_PASSWORD_RESET_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "token_already_used"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Password reset token has already been used.")

    if _as_utc(token_row.expires_at) <= now:
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="AUTH_PASSWORD_RESET_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "token_expired"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Password reset token has expired.")

    if not user or not user.is_active or not user.email_verified or user.account_status != "active":
        record_audit_event(
            db,
            actor_identifier=actor,
            event_type="AUTH_PASSWORD_RESET_FAILED",
            severity="Medium",
            user_id=user.id if user else None,
            authorization_result="DENIED",
            details={"reason": "account_ineligible"},
            commit=True,
        )
        raise HTTPException(status_code=403, detail="Account is not eligible for password reset.")

    token_row.used_at = now
    (
        db.query(AuthActionToken)
        .filter(
            AuthActionToken.user_id == user.id,
            AuthActionToken.token_type == "password_reset",
            AuthActionToken.id != token_row.id,
            AuthActionToken.used_at.is_(None),
            AuthActionToken.revoked_at.is_(None),
        )
        .update({"revoked_at": now}, synchronize_session=False)
    )
    revoked_sessions = apply_password_change(db, user, payload.new_password, now=now)
    db.commit()
    db.refresh(user)
    _clear_auth_cookies(response)

    record_audit_event(
        db,
        actor_identifier=user.username,
        event_type="AUTH_PASSWORD_RESET_SUCCESS",
        severity="Info",
        user_id=user.id,
        authorization_result="ALLOWED",
        details={
            "revoked_sessions": revoked_sessions,
            "token_version": user.token_version,
        },
        commit=True,
    )
    return {
        "status": "password_reset",
        "revoked_sessions": revoked_sessions,
        "reauthentication_required": True,
    }


@router.post("/auth/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Allow an authenticated active user to change their password after verifying
    the current password. Revokes all active sessions and invalidates all prior access JWTs,
    requiring a fresh login.
    """
    _validate_csrf_and_origin(
        request,
        db,
        require_double_submit=False,
        require_origin_in_production=False,
    )

    if not verify_password(payload.current_password, current_user.hashed_password or ""):
        record_audit_event(
            db,
            actor_identifier=current_user.username,
            event_type="AUTH_PASSWORD_CHANGE_FAILED",
            severity="Medium",
            user_id=current_user.id,
            authorization_result="DENIED",
            details={"reason": "incorrect_current_password"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Current password is incorrect.")

    if verify_password(payload.new_password, current_user.hashed_password or ""):
        record_audit_event(
            db,
            actor_identifier=current_user.username,
            event_type="AUTH_PASSWORD_CHANGE_FAILED",
            severity="Low",
            user_id=current_user.id,
            authorization_result="DENIED",
            details={"reason": "password_unchanged"},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="New password must differ from the current password.")

    now = datetime.now(timezone.utc)
    if credentials and credentials.credentials:
        claims = decode_access_token(credentials.credentials)
        if claims and claims.get("jti"):
            ttl = max(1, int(claims["exp"]) - int(now.timestamp()))
            try:
                token_revocation_module.token_revocation_store.revoke_jti(claims["jti"], ttl)
            except TokenRevocationUnavailableError:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Authentication revocation service unavailable. Access denied safely.",
                )

    (
        db.query(AuthActionToken)
        .filter(
            AuthActionToken.user_id == current_user.id,
            AuthActionToken.token_type == "password_reset",
            AuthActionToken.used_at.is_(None),
            AuthActionToken.revoked_at.is_(None),
        )
        .update({"revoked_at": now}, synchronize_session=False)
    )
    revoked_sessions = apply_password_change(db, current_user, payload.new_password, now=now)
    db.commit()
    db.refresh(current_user)
    _clear_auth_cookies(response)

    notification_sent = False
    if current_user.email:
        try:
            email_service.send_password_changed_email(
                to_email=current_user.email,
                username=current_user.username,
                changed_at=now,
            )
            notification_sent = True
        except EmailDeliveryError as exc:
            logger.warning(
                "Password change notification delivery failed for user_id=%s (%s).",
                current_user.id,
                type(exc).__name__,
            )
            record_audit_event(
                db,
                actor_identifier=current_user.username,
                event_type="AUTH_PASSWORD_CHANGE_NOTIFICATION_FAILED",
                severity="Medium",
                user_id=current_user.id,
                authorization_result="ALLOWED",
                details={"reason": type(exc).__name__},
                commit=True,
            )

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="AUTH_PASSWORD_CHANGED",
        severity="Info",
        user_id=current_user.id,
        authorization_result="ALLOWED",
        details={
            "revoked_sessions": revoked_sessions,
            "token_version": current_user.token_version,
            "reauthentication_required": True,
            "notification_sent": notification_sent,
        },
        commit=True,
    )
    return {
        "status": "password_changed",
        "revoked_sessions": revoked_sessions,
        "reauthentication_required": True,
        "notification_sent": notification_sent,
    }


@router.get("/auth/sessions", response_model=List[SessionOut])
def list_active_sessions(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List the authenticated user's active, unrevoked refresh sessions without exposing tokens or hashes."""
    now = datetime.now(timezone.utc)
    raw_refresh = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    current_hash = hash_action_token(raw_refresh) if raw_refresh else None

    rows = (
        db.query(RefreshSession)
        .filter(
            RefreshSession.user_id == current_user.id,
            RefreshSession.revoked_at.is_(None),
            RefreshSession.rotated_at.is_(None),
            RefreshSession.expires_at > now,
        )
        .order_by(RefreshSession.created_at.desc(), RefreshSession.id.desc())
        .all()
    )
    return [
        SessionOut(
            id=row.id,
            family_id=row.family_id,
            jti=row.jti,
            ip_address=row.ip_address,
            user_agent=row.user_agent,
            created_at=row.created_at,
            expires_at=row.expires_at,
            is_current=bool(current_hash and row.token_hash == current_hash),
        )
        for row in rows
    ]


def _revoke_user_session(
    *,
    session_id: int,
    request: Request,
    response: Response,
    current_user: User,
    db: Session,
):
    _validate_csrf_and_origin(
        request,
        db,
        require_double_submit=False,
        require_origin_in_production=False,
    )
    session_row = db.query(RefreshSession).filter(RefreshSession.id == session_id).first()
    if not session_row:
        raise HTTPException(status_code=404, detail="Session not found.")

    if session_row.user_id != current_user.id:
        record_audit_event(
            db,
            actor_identifier=current_user.username,
            event_type="AUTH_SESSION_REVOCATION_DENIED",
            severity="High",
            user_id=current_user.id,
            authorization_result="DENIED",
            details={
                "reason": "cross_user_session_access_denied",
                "target_session_id": session_id,
            },
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: cannot revoke another user's session.",
        )

    now = datetime.now(timezone.utc)
    raw_refresh = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    current_hash = hash_action_token(raw_refresh) if raw_refresh else None
    is_current = bool(current_hash and session_row.token_hash == current_hash)

    already_revoked = session_row.revoked_at is not None
    if not already_revoked:
        session_row.revoked_at = now
        db.commit()

    if is_current:
        _clear_auth_cookies(response)

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="AUTH_SESSION_REVOKED",
        severity="Info",
        user_id=current_user.id,
        authorization_result="ALLOWED",
        details={
            "session_id": session_id,
            "family_id": session_row.family_id,
            "jti": session_row.jti,
            "is_current": is_current,
            "already_revoked": already_revoked,
        },
        commit=True,
    )
    return {
        "status": "revoked",
        "session_id": session_id,
        "already_revoked": already_revoked,
        "cookies_cleared": is_current,
    }


@router.delete("/auth/sessions/{session_id}")
def revoke_session_delete(
    session_id: int,
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Revoke a specific refresh session owned by the authenticated user."""
    return _revoke_user_session(
        session_id=session_id,
        request=request,
        response=response,
        current_user=current_user,
        db=db,
    )


@router.post("/auth/sessions/{session_id}/revoke")
def revoke_session_post(
    session_id: int,
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Revoke a specific refresh session owned by the authenticated user."""
    return _revoke_user_session(
        session_id=session_id,
        request=request,
        response=response,
        current_user=current_user,
        db=db,
    )


@router.get("/auth/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _serialize_user(db, current_user)


@router.get("/users", response_model=List[UserOut])
def list_users(
    current_user: User = Depends(require_roles(["Admin", "Security Analyst"])),
    db: Session = Depends(get_db),
):
    users = db.query(User).order_by(User.id.asc()).all()
    return [_serialize_user(db, u) for u in users]


def _revoke_unused_action_tokens(db: Session, user_id: int, *, now: Optional[datetime] = None) -> None:
    ts = now or datetime.now(timezone.utc)
    (
        db.query(AuthActionToken)
        .filter(
            AuthActionToken.user_id == user_id,
            AuthActionToken.used_at.is_(None),
            AuthActionToken.revoked_at.is_(None),
        )
        .update({"revoked_at": ts}, synchronize_session=False)
    )


def _dispatch_invitation_for_user(
    db: Session,
    *,
    user: User,
    role_name: str,
    acting_admin: User,
    event_type: str,
    audit_details: dict,
) -> UserOut:
    """Issue a single-use invite token, dispatch email via EmailService, and commit atomically."""
    raw_token = _issue_action_token(
        db,
        user_id=user.id,
        token_type="invite",
        expires_delta=timedelta(hours=settings.INVITE_TOKEN_EXPIRE_HOURS),
        created_by=acting_admin.id,
    )
    try:
        email_service.send_invitation_email(
            to_email=user.email,
            username=user.username,
            role_name=role_name,
            token=raw_token,
            invited_by=acting_admin.username,
        )
    except EmailDeliveryError:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Unable to dispatch invitation email. Please try again later.",
        )

    db.commit()
    db.refresh(user)
    record_audit_event(
        db,
        actor_identifier=acting_admin.username,
        event_type=event_type,
        severity="Info",
        user_id=acting_admin.id,
        authorization_result="ALLOWED",
        details=audit_details,
        commit=True,
    )
    return _serialize_user(db, user)


@router.post("/users/invite", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def invite_user_admin(
    payload: UserInviteRequest,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    """
    Admin-only secure employee invitation. Creates an inactive invited account with
    no password and dispatches a single-use expiring invitation link.
    """
    normalized_email = payload.email.strip().lower()
    _enforce_allowed_company_email(
        db,
        email=normalized_email,
        actor_identifier=current_user.username,
        event_type="USER_INVITE_DENIED",
        restriction_detail="Invitations are restricted to approved company email domains.",
        user_id=current_user.id,
    )

    existing = (
        db.query(User)
        .filter((User.username == payload.username) | (func.lower(User.email) == normalized_email))
        .first()
    )
    if existing:
        if existing.account_status == "rejected":
            raise HTTPException(
                status_code=400,
                detail="An existing rejected account uses this username or email. Use the Re-invite action on that user record.",
            )
        raise HTTPException(status_code=400, detail="Username or email already exists.")

    role = db.query(Role).filter(Role.name == payload.role_name).first()
    if not role:
        raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role_name}'.")

    user = User(
        username=payload.username,
        email=normalized_email,
        full_name=payload.full_name.strip(),
        hashed_password=None,
        role_id=role.id,
        is_active=False,
        account_status="invited",
        email_verified=False,
    )
    db.add(user)
    db.flush()

    return _dispatch_invitation_for_user(
        db,
        user=user,
        role_name=role.name,
        acting_admin=current_user,
        event_type="USER_INVITED",
        audit_details={
            "target_user_id": user.id,
            "target_username": user.username,
            "role": role.name,
            "account_status": user.account_status,
        },
    )


@router.post("/users/{user_id}/resend-invite", response_model=UserOut)
def resend_invite_admin(
    user_id: int,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    """Revoke prior unused invitation tokens and dispatch a fresh invitation link."""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if user.account_status != "invited":
        raise HTTPException(status_code=400, detail="Only accounts in 'invited' status can use resend-invite.")

    role = db.query(Role).filter(Role.id == user.role_id).first()
    role_name = role.name if role else "Viewer"

    return _dispatch_invitation_for_user(
        db,
        user=user,
        role_name=role_name,
        acting_admin=current_user,
        event_type="USER_INVITE_RESENT",
        audit_details={"target_user_id": user.id, "target_username": user.username, "role": role_name},
    )


@router.post("/users/{user_id}/reinvite", response_model=UserOut)
def reinvite_rejected_user_admin(
    user_id: int,
    payload: Optional[UserReinviteRequest] = Body(default=None),
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    """
    Admin-only secure re-invitation for rejected employee accounts.
    Reuses the existing user record, optionally updates username/full_name/role,
    revokes prior unused tokens, resets status to 'invited', and emails a new token.
    """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Administrator cannot re-invite their own account.")
    if user.account_status != "rejected":
        raise HTTPException(
            status_code=400,
            detail="Only accounts in 'rejected' status can be re-invited via this action.",
        )

    _enforce_allowed_company_email(
        db,
        email=user.email,
        actor_identifier=current_user.username,
        event_type="USER_REINVITE_DENIED",
        restriction_detail="Invitations are restricted to approved company email domains.",
        user_id=current_user.id,
    )

    previous_username = user.username
    previous_role_obj = db.query(Role).filter(Role.id == user.role_id).first()
    previous_role = previous_role_obj.name if previous_role_obj else "Viewer"
    previous_rejection_reason = user.rejection_reason

    if payload and payload.username is not None:
        cleaned_username = payload.username.strip()
        if cleaned_username != user.username:
            conflict = (
                db.query(User)
                .filter(User.username == cleaned_username, User.id != user.id)
                .first()
            )
            if conflict:
                raise HTTPException(status_code=400, detail="Username is already used by another account.")
            user.username = cleaned_username

    if payload and payload.full_name is not None:
        user.full_name = payload.full_name.strip()

    target_role_name = previous_role
    if payload and payload.role_name is not None:
        new_role = db.query(Role).filter(Role.name == payload.role_name).first()
        if not new_role:
            raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role_name}'.")
        user.role_id = new_role.id
        target_role_name = new_role.name

    now = datetime.now(timezone.utc)
    user.account_status = "invited"
    user.is_active = False
    user.email_verified = False
    user.email_verified_at = None
    user.hashed_password = None
    user.approved_by = None
    user.approved_at = None
    user.rejection_reason = None
    invalidate_user_sessions(db, user, now=now)
    _revoke_unused_action_tokens(db, user.id, now=now)
    db.flush()

    return _dispatch_invitation_for_user(
        db,
        user=user,
        role_name=target_role_name,
        acting_admin=current_user,
        event_type="USER_REINVITED",
        audit_details={
            "target_user_id": user.id,
            "target_username": user.username,
            "previous_username": previous_username,
            "role": target_role_name,
            "previous_role": previous_role,
            "previous_status": "rejected",
            "previous_rejection_reason": previous_rejection_reason,
            "account_status": user.account_status,
        },
    )


@router.post("/users/{user_id}/approve", response_model=UserOut)
def approve_user_admin(
    user_id: int,
    payload: Optional[UserApproveRequest] = Body(default=None),
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    """Approve an email-verified self-registered employee account."""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    if user.id == current_user.id:
        record_audit_event(
            db,
            actor_identifier=current_user.username,
            event_type="USER_APPROVAL_DENIED",
            severity="Medium",
            user_id=current_user.id,
            authorization_result="DENIED",
            details={"reason": "Self-approval prevented", "target_user_id": user.id},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Administrator cannot approve their own account.")

    if user.account_status != "pending_admin_approval" or not user.email_verified:
        record_audit_event(
            db,
            actor_identifier=current_user.username,
            event_type="USER_APPROVAL_DENIED",
            severity="Medium",
            user_id=current_user.id,
            authorization_result="DENIED",
            details={
                "reason": "Account not pending admin approval",
                "target_user_id": user.id,
                "account_status": user.account_status,
                "email_verified": user.email_verified,
            },
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Account is not awaiting Administrator approval.")

    if payload and payload.role_name is not None:
        role = db.query(Role).filter(Role.name == payload.role_name).first()
        if not role:
            raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role_name}'.")
        user.role_id = role.id
    else:
        role = db.query(Role).filter(Role.id == user.role_id).first()

    now = datetime.now(timezone.utc)
    user.account_status = "active"
    user.is_active = True
    user.approved_by = current_user.id
    user.approved_at = now
    user.rejection_reason = None
    db.commit()
    db.refresh(user)

    try:
        email_service.send_account_status_email(
            to_email=user.email,
            username=user.username,
            status_label="Active",
        )
    except EmailDeliveryError:
        pass

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="USER_APPROVED",
        severity="Info",
        user_id=current_user.id,
        authorization_result="ALLOWED",
        details={
            "reviewer_id": current_user.id,
            "reviewer_username": current_user.username,
            "target_user_id": user.id,
            "target_username": user.username,
            "assigned_role": role.name if role else "Viewer",
            "approved_at": now.isoformat(),
        },
        commit=True,
    )
    return _serialize_user(db, user)


@router.post("/users/{user_id}/reject", response_model=UserOut)
def reject_user_admin(
    user_id: int,
    payload: UserRejectRequest,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    """Reject a pending employee account with mandatory reason and revoke unused tokens."""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    if user.id == current_user.id:
        record_audit_event(
            db,
            actor_identifier=current_user.username,
            event_type="USER_REJECTION_DENIED",
            severity="Medium",
            user_id=current_user.id,
            authorization_result="DENIED",
            details={"reason": "Self-rejection prevented", "target_user_id": user.id},
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Administrator cannot reject their own account.")

    if user.account_status not in ("pending_admin_approval", "pending_email_verification", "invited"):
        record_audit_event(
            db,
            actor_identifier=current_user.username,
            event_type="USER_REJECTION_DENIED",
            severity="Medium",
            user_id=current_user.id,
            authorization_result="DENIED",
            details={
                "reason": "Account not pending approval",
                "target_user_id": user.id,
                "account_status": user.account_status,
            },
            commit=True,
        )
        raise HTTPException(status_code=400, detail="Only pending or invited accounts can be rejected.")

    now = datetime.now(timezone.utc)
    user.account_status = "rejected"
    user.is_active = False
    user.approved_by = current_user.id
    user.approved_at = now
    user.rejection_reason = payload.reason
    invalidate_user_sessions(db, user, now=now)
    _revoke_unused_action_tokens(db, user.id, now=now)
    db.commit()
    db.refresh(user)

    try:
        email_service.send_account_status_email(
            to_email=user.email,
            username=user.username,
            status_label="Rejected",
            reason=payload.reason,
        )
    except EmailDeliveryError:
        pass

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="USER_REJECTED",
        severity="Medium",
        user_id=current_user.id,
        authorization_result="ALLOWED",
        details={
            "reviewer_id": current_user.id,
            "reviewer_username": current_user.username,
            "target_user_id": user.id,
            "target_username": user.username,
            "rejection_reason": payload.reason,
            "rejected_at": now.isoformat(),
        },
        commit=True,
    )
    return _serialize_user(db, user)


@router.post("/users", response_model=UserOut, status_code=status.HTTP_403_FORBIDDEN)
def create_user_admin(
    payload: UserCreateAdmin,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    """Legacy direct password-based user creation is permanently disabled; use /api/v1/users/invite."""
    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="USER_DIRECT_CREATE_BLOCKED",
        severity="High",
        user_id=current_user.id,
        authorization_result="DENIED",
        details={"reason": "Direct password-based user creation is disabled; use /api/v1/users/invite"},
        commit=True,
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Direct password-based user creation is disabled. Use /api/v1/users/invite.",
    )


def _count_other_active_admins(db: Session, exclude_user_id: int) -> int:
    return (
        db.query(User)
        .join(Role, User.role_id == Role.id)
        .filter(
            Role.name == "Admin",
            User.is_active.is_(True),
            User.id != exclude_user_id,
        )
        .count()
    )


def _set_user_active_status(
    db: Session,
    *,
    target_user: User,
    active: bool,
    acting_admin: User,
) -> UserOut:
    target_role = db.query(Role).filter(Role.id == target_user.role_id).first()
    target_role_name = target_role.name if target_role else "Unknown"

    if not active:
        if target_user.id == acting_admin.id:
            record_audit_event(
                db,
                actor_identifier=acting_admin.username,
                event_type="USER_DEACTIVATION_DENIED",
                severity="Medium",
                user_id=acting_admin.id,
                authorization_result="DENIED",
                details={
                    "reason": "Self-deactivation prevented",
                    "acting_admin": acting_admin.username,
                    "target_user_id": target_user.id,
                    "target_username": target_user.username,
                },
                commit=True,
            )
            raise HTTPException(
                status_code=400,
                detail="Admin cannot deactivate their own active session account.",
            )
        if target_role_name == "Admin" and _count_other_active_admins(db, target_user.id) == 0:
            record_audit_event(
                db,
                actor_identifier=acting_admin.username,
                event_type="USER_DEACTIVATION_DENIED",
                severity="High",
                user_id=acting_admin.id,
                authorization_result="DENIED",
                details={
                    "reason": "Last active Admin protection",
                    "acting_admin": acting_admin.username,
                    "target_user_id": target_user.id,
                    "target_username": target_user.username,
                },
                commit=True,
            )
            raise HTTPException(
                status_code=400,
                detail="Cannot deactivate the last active Administrator account.",
            )

    if active and target_user.account_status in (
        "invited",
        "pending_email_verification",
        "pending_admin_approval",
        "rejected",
    ):
        raise HTTPException(
            status_code=400,
            detail="Account must complete invitation/verification and approval before activation.",
        )

    previous_status = target_user.is_active
    target_user.is_active = active
    if active:
        target_user.account_status = "active"
    else:
        if target_user.account_status == "active":
            target_user.account_status = "suspended"
        invalidate_user_sessions(db, target_user)
    db.commit()
    db.refresh(target_user)

    record_audit_event(
        db,
        actor_identifier=acting_admin.username,
        event_type="USER_ACTIVATED" if active else "USER_DEACTIVATED",
        severity="Info" if active else "Medium",
        user_id=acting_admin.id,
        authorization_result="ALLOWED",
        details={
            "acting_admin": acting_admin.username,
            "acting_admin_id": acting_admin.id,
            "target_user_id": target_user.id,
            "target_username": target_user.username,
            "previous_status": previous_status,
            "new_status": active,
        },
        commit=True,
    )
    return _serialize_user(db, target_user)


@router.put("/users/{user_id}", response_model=UserOut)
def update_user_admin(
    user_id: int,
    payload: UserUpdateAdmin,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    current_role = db.query(Role).filter(Role.id == user.role_id).first()
    current_role_name = current_role.name if current_role else "Unknown"

    role_changed = False
    if payload.role_name is not None:
        role = db.query(Role).filter(Role.name == payload.role_name).first()
        if not role:
            raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role_name}'.")
        if current_role_name == "Admin" and payload.role_name != "Admin":
            if user.id == current_user.id:
                raise HTTPException(
                    status_code=400,
                    detail="Admin cannot remove their own Administrator role.",
                )
            if _count_other_active_admins(db, user.id) == 0:
                raise HTTPException(
                    status_code=400,
                    detail="Cannot demote the last active Administrator account.",
                )
        if role.id != user.role_id:
            user.role_id = role.id
            role_changed = True

    if payload.full_name is not None:
        user.full_name = payload.full_name

    if role_changed:
        invalidate_user_sessions(db, user)

    if payload.is_active is not None and payload.is_active != user.is_active:
        db.commit()
        return _set_user_active_status(
            db,
            target_user=user,
            active=payload.is_active,
            acting_admin=current_user,
        )

    db.commit()
    db.refresh(user)

    record_audit_event(
        db,
        actor_identifier=current_user.username,
        event_type="USER_UPDATED_BY_ADMIN",
        severity="Info",
        user_id=current_user.id,
        authorization_result="ALLOWED",
        details={
            "acting_admin": current_user.username,
            "target_user_id": user.id,
            "target_username": user.username,
        },
        commit=True,
    )
    return _serialize_user(db, user)


@router.post("/users/{user_id}/activate", response_model=UserOut)
def activate_user_admin(
    user_id: int,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    return _set_user_active_status(
        db,
        target_user=user,
        active=True,
        acting_admin=current_user,
    )


@router.post("/users/{user_id}/deactivate", response_model=UserOut)
def deactivate_user_post_admin(
    user_id: int,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    return _set_user_active_status(
        db,
        target_user=user,
        active=False,
        acting_admin=current_user,
    )


@router.delete("/users/{user_id}")
def deactivate_user_admin(
    user_id: int,
    current_user: User = Depends(require_roles(["Admin"])),
    _perm_guard: User = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    _set_user_active_status(
        db,
        target_user=user,
        active=False,
        acting_admin=current_user,
    )
    return {"status": "deactivated", "user_id": user_id, "is_active": False}
