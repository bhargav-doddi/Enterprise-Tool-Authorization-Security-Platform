from typing import Callable, List, Optional, Set
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import decode_access_token
from app.core import token_revocation as token_revocation_module
from app.core.token_revocation import TokenRevocationUnavailableError
from app.models.entities import Permission, Role, RolePermission, User
from app.services.audit_service import record_audit_event

bearer_scheme = HTTPBearer(
    scheme_name="BearerAuth",
    bearerFormat="JWT",
    description=(
        "JWT Bearer authentication. Obtain an access_token from POST /api/v1/auth/login "
        "and paste the token value below (Swagger adds the 'Bearer ' prefix automatically)."
    ),
    auto_error=False,
)


def get_user_permissions(db: Session, role_id: int) -> Set[str]:
    rows = (
        db.query(Permission.code)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .filter(RolePermission.role_id == role_id)
        .all()
    )
    return {row[0] for row in rows}


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    payload = decode_access_token(credentials.credentials)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    jti = payload.get("jti")
    try:
        if token_revocation_module.token_revocation_store.is_revoked(jti):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Access token has been revoked.",
                headers={"WWW-Authenticate": "Bearer"},
            )
    except TokenRevocationUnavailableError:
        try:
            record_audit_event(
                db,
                actor_identifier=str(payload.get("sub") or "unknown"),
                event_type="AUTH_REVOCATION_BACKEND_UNAVAILABLE",
                severity="High",
                authorization_result="DENIED",
                details={"reason": "revocation_backend_unavailable", "fail_closed": True},
                commit=True,
            )
        except Exception:
            pass
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication revocation service unavailable. Access denied safely.",
        )

    user_id = payload.get("uid")
    username = payload.get("sub")
    user = db.query(User).filter(User.id == user_id, User.username == username).first()
    if not user or not user.is_active or not user.email_verified or user.account_status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not active or unavailable.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if payload.get("tver") != user.token_version:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been invalidated. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    role = db.query(Role).filter(Role.id == user.role_id).first()
    if not role:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unknown role; access denied by default.",
        )
    if payload.get("role") != role.name:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Role privileges changed. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_roles(allowed_roles: List[str]) -> Callable:
    def dependency(
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        role = db.query(Role).filter(Role.id == current_user.role_id).first()
        if not role or role.name not in allowed_roles:
            record_audit_event(
                db,
                actor_identifier=current_user.username,
                event_type="API_RBAC_DENIED",
                severity="Medium",
                user_id=current_user.id,
                authorization_result="DENIED",
                details={"required_roles": allowed_roles, "actual_role": role.name if role else "unknown"},
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role privileges for this operation.",
            )
        return current_user

    return dependency


def require_permission(permission_code: str) -> Callable:
    def dependency(
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        perms = get_user_permissions(db, current_user.role_id)
        if permission_code not in perms:
            record_audit_event(
                db,
                actor_identifier=current_user.username,
                event_type="API_PERMISSION_DENIED",
                severity="Medium",
                user_id=current_user.id,
                authorization_result="DENIED",
                details={"required_permission": permission_code},
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission '{permission_code}'.",
            )
        return current_user

    return dependency
