import logging
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.security.redactor import redact_string

logger = logging.getLogger("etasp.exceptions")


def register_exception_handlers(app: FastAPI) -> None:
    """Register centralized exception handlers that never leak stack traces or secrets."""

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        safe_detail = redact_string(str(exc.detail)) if exc.detail else "Request denied or failed."
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": True,
                "status_code": exc.status_code,
                "detail": safe_detail,
                "path": request.url.path,
            },
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        errors = []
        for err in exc.errors():
            errors.append(
                {
                    "loc": [str(part) for part in err.get("loc", [])],
                    "msg": redact_string(str(err.get("msg", "Invalid input"))),
                    "type": err.get("type", "validation_error"),
                }
            )
        return JSONResponse(
            status_code=422,
            content={
                "error": True,
                "status_code": 422,
                "detail": "Input validation failed.",
                "errors": errors,
                "path": request.url.path,
            },
        )

    @app.exception_handler(SQLAlchemyError)
    async def sqlalchemy_exception_handler(request: Request, exc: SQLAlchemyError):
        logger.error("Database error on %s: %s", request.url.path, type(exc).__name__)
        return JSONResponse(
            status_code=503,
            content={
                "error": True,
                "status_code": 503,
                "detail": "Database operation failed safely. Access denied by default.",
                "path": request.url.path,
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.error("Unhandled error on %s: %s", request.url.path, type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={
                "error": True,
                "status_code": 500,
                "detail": "Internal server error. Operation failed safely.",
                "path": request.url.path,
            },
        )
