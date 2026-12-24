import os
import sys
from pathlib import Path

# Ensure backend package is importable
ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Use isolated test SQLite database so tests never corrupt dev DB
TEST_DB_PATH = ROOT_DIR / "test_etasp_suite.db"
if TEST_DB_PATH.exists():
    TEST_DB_PATH.unlink()

os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["SECRET_KEY"] = "test-suite-ephemeral-secret-key-at-least-32-bytes"
os.environ["ACCESS_TOKEN_EXPIRE_MINUTES"] = "15"
os.environ["RATE_LIMIT_BACKEND"] = "memory"
os.environ["RATE_LIMIT_REQUESTS"] = "5000"
os.environ["RATE_LIMIT_AUTH_REQUESTS"] = "5000"
os.environ["SEED_DEMO_USERS"] = "false"
os.environ["EMAIL_BACKEND"] = "memory"
os.environ["SMTP_HOST"] = ""
os.environ["SMTP_USERNAME"] = ""
os.environ["SMTP_PASSWORD"] = ""
os.environ["SMTP_FROM_EMAIL"] = "no-reply@company.com"
os.environ["ALLOWED_EMAIL_DOMAINS"] = "company.com"

import pytest
from fastapi.testclient import TestClient

from app.core.database import Base, SessionLocal, engine
from app.core.middleware import rate_limiter
from app.core.security import hash_password
from app.core.token_revocation import token_revocation_store
from app.main import app
from app.models.entities import Role, User, utcnow
import seed


ISOLATED_TEST_USERS = [
    ("admin", "admin@company.com", "Platform Administrator", "AdminPass!2026", "Admin"),
    ("analyst", "analyst@company.com", "Lead Security Analyst", "AnalystPass!2026", "Security Analyst"),
    ("redteam", "redteam@company.com", "Red Team Engineer", "RedTeamPass!2026", "Red Team Tester"),
    ("viewer", "viewer@company.com", "Audit Viewer", "ViewerPass!2026", "Viewer"),
]


def create_isolated_test_user(
    db,
    *,
    username: str,
    email: str,
    full_name: str,
    password: str,
    role_name: str = "Viewer",
    is_active: bool = True,
    account_status: str = "active",
    email_verified: bool = True,
) -> User:
    role = db.query(Role).filter(Role.name == role_name).first()
    assert role is not None, f"Role '{role_name}' missing in isolated test DB."
    user = User(
        username=username,
        email=email.strip().lower(),
        full_name=full_name,
        hashed_password=hash_password(password),
        role_id=role.id,
        is_active=is_active,
        account_status=account_status,
        email_verified=email_verified,
        email_verified_at=utcnow() if email_verified else None,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _seed_isolated_test_users() -> None:
    db = SessionLocal()
    try:
        assert db.query(User).count() == 0, "Normal seed.seed_all() must not create login accounts."
        for uname, email, fname, pwd, r_name in ISOLATED_TEST_USERS:
            create_isolated_test_user(
                db,
                username=uname,
                email=email,
                full_name=fname,
                password=pwd,
                role_name=r_name,
            )
    finally:
        db.close()


@pytest.fixture(scope="session", autouse=True)
def setup_test_database():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    seed.seed_all()
    _seed_isolated_test_users()
    yield
    engine.dispose()
    if TEST_DB_PATH.exists():
        try:
            TEST_DB_PATH.unlink()
        except OSError:
            pass


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    rate_limiter.reset()
    token_revocation_store.reset()


@pytest.fixture()
def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c


def get_auth_headers(client: TestClient, username: str, password: str) -> dict:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
