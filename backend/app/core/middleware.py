import logging
import time
from typing import Any, Dict, Optional
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.rate_limiter import (
    DistributedRateLimiter,
    InMemoryRateLimiter,
    RateLimitResult,
    RedisRateLimiter,
    extract_client_ip,
)
from app.services.audit_service import record_audit_event

logger = logging.getLogger("etasp.api")


def build_rate_limiter_from_settings() -> DistributedRateLimiter:
    return DistributedRateLimiter(
        backend=settings.RATE_LIMIT_BACKEND,
        redis_url=settings.REDIS_URL,
        max_requests=settings.RATE_LIMIT_REQUESTS,
        window_seconds=settings.RATE_LIMIT_WINDOW_SECONDS,
        auth_max_requests=settings.RATE_LIMIT_AUTH_REQUESTS,
        auth_window_seconds=settings.RATE_LIMIT_AUTH_WINDOW_SECONDS,
        fail_closed=settings.RATE_LIMIT_FAIL_CLOSED,
        app_env=settings.APP_ENV,
        trust_proxy_headers=settings.TRUST_PROXY_HEADERS,
        trusted_proxies=settings.trusted_proxy_ips_list,
    )


rate_limiter = build_rate_limiter_from_settings()


def _apply_security_headers(response: Any) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"


def _record_rate_limit_audit(
    *,
    client_ip: str,
    event_type: str,
    severity: str,
    details: Dict[str, Any],
) -> None:
    db = SessionLocal()
    try:
        record_audit_event(
            db,
            actor_identifier=f"ip:{client_ip}",
            event_type=event_type,
            severity=severity,
            authorization_result="DENIED",
            details=details,
            commit=True,
        )
    except Exception as exc:
        logger.warning("Failed to persist %s audit event (%s).", event_type, type(exc).__name__)
    finally:
        db.close()


class SecurityAndLoggingMiddleware(BaseHTTPMiddleware):
    """Adds security headers, enforces distributed/local rate limits, and logs API requests."""

    def __init__(self, app: Any, limiter: Optional[DistributedRateLimiter] = None):
        super().__init__(app)
        self._limiter = limiter

    @property
    def active_limiter(self) -> DistributedRateLimiter:
        return self._limiter if self._limiter is not None else rate_limiter

    async def dispatch(self, request: Request, call_next):
        start = time.perf_counter()
        limiter = self.active_limiter
        client_ip = extract_client_ip(
            request,
            trust_proxy_headers=limiter.trust_proxy_headers,
            trusted_proxies=limiter.trusted_proxies,
        )

        rl_result: Optional[RateLimitResult] = None
        # Exempt health checks from rate-limiting so orchestration probes never fail
        if request.url.path not in ("/health", "/api/v1/health"):
            rl_result, scope, window_sec = limiter.check_request(request.url.path, client_ip)
            if rl_result.unavailable:
                resp = JSONResponse(
                    status_code=503,
                    content={
                        "error": True,
                        "status_code": 503,
                        "detail": "Rate limiting service unavailable. Access denied safely.",
                        "path": request.url.path,
                    },
                )
                _apply_security_headers(resp)
                resp.headers["Retry-After"] = str(rl_result.retry_after)
                _record_rate_limit_audit(
                    client_ip=client_ip,
                    event_type="RATE_LIMIT_BACKEND_UNAVAILABLE",
                    severity="High",
                    details={
                        "scope": scope,
                        "path": request.url.path,
                        "method": request.method,
                        "backend": rl_result.backend,
                        "fail_closed": True,
                    },
                )
                logger.error(
                    "%s %s -> 503 (rate limiter backend unavailable)",
                    request.method,
                    request.url.path,
                )
                return resp

            if not rl_result.allowed:
                resp = JSONResponse(
                    status_code=429,
                    content={
                        "error": True,
                        "status_code": 429,
                        "detail": "Rate limit exceeded. Please retry later.",
                        "path": request.url.path,
                    },
                )
                _apply_security_headers(resp)
                resp.headers["Retry-After"] = str(rl_result.retry_after)
                resp.headers["X-RateLimit-Limit"] = str(rl_result.limit)
                resp.headers["X-RateLimit-Remaining"] = "0"
                _record_rate_limit_audit(
                    client_ip=client_ip,
                    event_type="RATE_LIMIT_EXCEEDED",
                    severity="Medium",
                    details={
                        "scope": scope,
                        "path": request.url.path,
                        "method": request.method,
                        "limit": rl_result.limit,
                        "window_seconds": window_sec,
                        "retry_after": rl_result.retry_after,
                        "backend": rl_result.backend,
                    },
                )
                logger.warning(
                    "%s %s -> 429 (scope=%s limit=%d)",
                    request.method,
                    request.url.path,
                    scope,
                    rl_result.limit,
                )
                return resp

        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        _apply_security_headers(response)
        if rl_result is not None:
            response.headers["X-RateLimit-Limit"] = str(rl_result.limit)
            response.headers["X-RateLimit-Remaining"] = str(rl_result.remaining)

        logger.info(
            "%s %s -> %d (%.2fms)",
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
        )
        return response


__all__ = [
    "DistributedRateLimiter",
    "InMemoryRateLimiter",
    "RedisRateLimiter",
    "SecurityAndLoggingMiddleware",
    "build_rate_limiter_from_settings",
    "rate_limiter",
]
