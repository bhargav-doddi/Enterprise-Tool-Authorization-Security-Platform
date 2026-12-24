from datetime import datetime, timedelta, timezone
import hashlib
import uuid
from sqlalchemy import inspect

from app.core.database import engine
from app.models.entities import AuthActionToken, RefreshSession, Role, User


def test_phase3_schema_tables_and_user_lifecycle_columns_exist():
    insp = inspect(engine)
    tables = set(insp.get_table_names())
    assert "users" in tables
    assert "auth_action_tokens" in tables
    assert "refresh_sessions" in tables

    user_cols = {c["name"]: c for c in insp.get_columns("users")}
    for expected in (
        "account_status",
        "email_verified",
        "email_verified_at",
        "approved_by",
        "approved_at",
        "rejection_reason",
        "token_version",
        "last_login_at",
    ):
        assert expected in user_cols
    assert user_cols["hashed_password"]["nullable"] is True


def test_phase3_models_user_tokens_and_refresh_sessions_persistence(db_session):
    viewer_role = db_session.query(Role).filter(Role.name == "Viewer").first()
    admin_user = db_session.query(User).filter(User.username == "admin").first()
    assert viewer_role is not None
    assert admin_user is not None
    assert admin_user.account_status == "active"
    assert admin_user.email_verified is True

    # Invited user can be persisted with hashed_password=None
    invited = User(
        username="invited_model_test",
        email="invited_model_test@company.com",
        full_name="Invited Test",
        hashed_password=None,
        role_id=viewer_role.id,
        is_active=False,
        account_status="invited",
        email_verified=False,
    )
    db_session.add(invited)
    db_session.flush()

    now = datetime.now(timezone.utc)
    tok = AuthActionToken(
        user_id=invited.id,
        token_hash=hashlib.sha256(b"sample-invite-token").hexdigest(),
        token_type="invite",
        expires_at=now + timedelta(hours=48),
        created_by=admin_user.id,
    )
    sess = RefreshSession(
        user_id=invited.id,
        family_id=str(uuid.uuid4()),
        token_hash=hashlib.sha256(b"sample-refresh-token").hexdigest(),
        jti=str(uuid.uuid4()),
        expires_at=now + timedelta(days=7),
        ip_address="127.0.0.1",
        user_agent="pytest",
    )
    db_session.add_all([tok, sess])
    db_session.commit()

    try:
        loaded_tok = db_session.query(AuthActionToken).filter(AuthActionToken.id == tok.id).first()
        loaded_sess = db_session.query(RefreshSession).filter(RefreshSession.id == sess.id).first()
        assert loaded_tok is not None
        assert loaded_tok.token_type == "invite"
        assert loaded_tok.user.username == "invited_model_test"
        assert loaded_sess is not None
        assert loaded_sess.user_id == invited.id
        assert invited.token_version == 0
    finally:
        db_session.delete(sess)
        db_session.delete(tok)
        db_session.delete(invited)
        db_session.commit()
