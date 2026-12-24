import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional, Set
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect, text
from sqlalchemy.exc import SQLAlchemyError

from app.api import auth, logs, metrics, mitigations, policies, redteam, reports, settings as settings_api, threat_models, tools
from app.core.config import Settings, settings
from app.core.database import Base, engine
from app.core.exceptions import register_exception_handlers
from app.core import middleware as core_middleware

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("etasp.app")

BACKEND_DIR = Path(__file__).resolve().parents[2]
ALEMBIC_INI_PATH = BACKEND_DIR / "alembic.ini"
ALEMBIC_SCRIPT_DIR = BACKEND_DIR / "alembic"


def get_expected_alembic_heads() -> Set[str]:
    """Return authoritative Alembic head revision(s) defined in backend/alembic."""
    if ALEMBIC_INI_PATH.is_file() and ALEMBIC_SCRIPT_DIR.is_dir():
        alembic_cfg = AlembicConfig(str(ALEMBIC_INI_PATH))
        alembic_cfg.set_main_option("path_separator", "os")
        alembic_cfg.set_main_option("script_location", str(ALEMBIC_SCRIPT_DIR))
        script = ScriptDirectory.from_config(alembic_cfg)
        return set(script.get_heads())
    return {"3fd28e17b657"}


def verify_production_schema(bind_engine) -> None:
    """
    Verify in strictly read-only mode that the production database has already been
    migrated to the current Alembic head and contains all required ORM tables.
    Never creates, modifies, or repairs database schema automatically.
    """
    expected_heads = get_expected_alembic_heads()
    try:
        inspector = inspect(bind_engine)
        existing_tables = set(inspector.get_table_names())
    except SQLAlchemyError as exc:
        logger.error("Production database schema inspection failed (%s).", type(exc).__name__)
        raise RuntimeError(
            "Unable to inspect production database schema. Ensure the database is reachable "
            "and run 'alembic upgrade head' before starting the application."
        ) from None

    if "alembic_version" not in existing_tables:
        logger.error("Production database missing alembic_version tracking table.")
        raise RuntimeError(
            "Production database schema is not migrated (automatic table creation is disabled in production). "
            "Run 'alembic upgrade head' before starting the application."
        )

    try:
        with bind_engine.connect() as conn:
            applied_revisions = {
                row[0]
                for row in conn.execute(text("SELECT version_num FROM alembic_version")).fetchall()
                if row and row[0]
            }
    except SQLAlchemyError as exc:
        logger.error("Failed reading production Alembic revision (%s).", type(exc).__name__)
        raise RuntimeError(
            "Unable to verify production Alembic migration revision. Run 'alembic upgrade head' before starting."
        ) from None

    if not applied_revisions or not expected_heads.issubset(applied_revisions):
        logger.error(
            "Production database revision mismatch (applied=%s, expected=%s).",
            sorted(applied_revisions),
            sorted(expected_heads),
        )
        raise RuntimeError(
            f"Production database revision {sorted(applied_revisions) or ['none']} does not match "
            f"Alembic head {sorted(expected_heads)}. Run 'alembic upgrade head' before starting the application."
        )

    required_tables = set(Base.metadata.tables.keys())
    missing_tables = sorted(required_tables - existing_tables)
    if missing_tables:
        logger.error("Production database missing %d required ORM table(s).", len(missing_tables))
        raise RuntimeError(
            f"Production database is missing {len(missing_tables)} required table(s) "
            "(automatic table creation is disabled in production). Run 'alembic upgrade head' before starting."
        )


def create_app(cfg: Optional[Settings] = None) -> FastAPI:
    """Construct the FastAPI application using the active Settings profile."""
    active_settings = cfg if cfg is not None else settings

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        runtime_settings = cfg if cfg is not None else settings
        runtime_settings.validate_production_security()
        if runtime_settings.is_production:
            verify_production_schema(engine)
        else:
            # Development & testing standalone startup creates local tables automatically
            Base.metadata.create_all(bind=engine)
        yield

    docs_enabled = not active_settings.is_production

    application = FastAPI(
        title=active_settings.APP_NAME,
        version=active_settings.APP_VERSION,
        description=(
            "Academic production-oriented security platform for evaluating enterprise AI agent "
            "tool authorization, RBAC/PBAC, scoped access, red-team testing, and mitigation scoring.\n\n"
            "**Swagger Authorization:** Call `POST /api/v1/auth/login` with JSON credentials, copy the "
            "`access_token` from the response, click **Authorize**, and paste the JWT token."
        ),
        swagger_ui_parameters={"persistAuthorization": True},
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )

    # Add SecurityAndLoggingMiddleware first so CORSMiddleware wraps the outermost layer
    # and injects CORS headers onto all responses, including early 429 and 503 returns.
    application.add_middleware(core_middleware.SecurityAndLoggingMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=active_settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", active_settings.CSRF_HEADER_NAME],
        expose_headers=[active_settings.CSRF_HEADER_NAME],
    )
    register_exception_handlers(application)

    @application.get("/health", tags=["Health"])
    @application.get(f"{active_settings.API_V1_PREFIX}/health", tags=["Health"])
    def health_check():
        return {
            "status": "healthy",
            "service": active_settings.APP_NAME,
            "version": active_settings.APP_VERSION,
            "rate_limiter": core_middleware.rate_limiter.health_status(),
        }

    prefix = active_settings.API_V1_PREFIX
    application.include_router(auth.router, prefix=prefix)
    application.include_router(tools.router, prefix=prefix)
    application.include_router(policies.router, prefix=prefix)
    application.include_router(threat_models.router, prefix=prefix)
    application.include_router(redteam.router, prefix=prefix)
    application.include_router(logs.router, prefix=prefix)
    application.include_router(metrics.router, prefix=prefix)
    application.include_router(mitigations.router, prefix=prefix)
    application.include_router(reports.router, prefix=prefix)
    application.include_router(settings_api.router, prefix=prefix)

    return application


app = create_app()
