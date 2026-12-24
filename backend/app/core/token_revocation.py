import logging
import threading
import time
from typing import Any, Dict, Optional

import redis
from redis.exceptions import RedisError

from app.core.config import settings

logger = logging.getLogger("etasp.revocation")


class TokenRevocationUnavailableError(RuntimeError):
    """Raised when the Redis revocation store is unavailable and fail-closed applies."""


class TokenRevocationStore:
    """
    Environment-aware JWT JTI revocation store.
    - Uses Redis (with TTL matching remaining JWT lifetime) when backend='redis' or in production.
    - Fails closed in production if Redis is unconfigured or unreachable.
    - Uses an in-memory TTL map in local non-production development when backend='memory'.
    """

    def __init__(
        self,
        *,
        backend: str = "memory",
        redis_url: str = "",
        fail_closed: bool = True,
        app_env: str = "development",
        redis_client: Any = None,
        key_prefix: str = "etasp:revoked:jti",
    ):
        self.app_env = (app_env or "development").strip().lower()
        requested_backend = (backend or "memory").strip().lower()
        self.backend = "redis" if self.app_env == "production" else requested_backend
        self.fail_closed = True if self.app_env == "production" else bool(fail_closed)
        self.redis_url = redis_url or ""
        self.key_prefix = key_prefix
        self._memory: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._redis: Any = redis_client

        if self.backend == "redis" and self._redis is None and self.redis_url:
            try:
                self._redis = redis.Redis.from_url(
                    self.redis_url,
                    socket_connect_timeout=1.5,
                    socket_timeout=1.5,
                    decode_responses=False,
                )
            except Exception as exc:
                logger.error("Failed to initialize Redis revocation client (%s).", type(exc).__name__)
                self._redis = None

    def _redis_key(self, jti: str) -> str:
        return f"{self.key_prefix}:{jti}"

    def _cleanup_memory_locked(self, now: float) -> None:
        expired = [k for k, exp_ts in self._memory.items() if exp_ts <= now]
        for k in expired:
            del self._memory[k]

    def _revoke_memory(self, jti: str, ttl_seconds: int) -> None:
        now = time.time()
        with self._lock:
            if len(self._memory) > 1024:
                self._cleanup_memory_locked(now)
            self._memory[jti] = now + max(1, int(ttl_seconds))

    def _is_revoked_memory(self, jti: str) -> bool:
        now = time.time()
        with self._lock:
            exp_ts = self._memory.get(jti)
            if exp_ts is None:
                return False
            if exp_ts <= now:
                del self._memory[jti]
                return False
            return True

    def revoke_jti(self, jti: str, ttl_seconds: int) -> None:
        if not jti:
            return
        ttl = max(1, int(ttl_seconds))
        if self.backend != "redis":
            self._revoke_memory(jti, ttl)
            return

        if self._redis is None:
            logger.error("Redis revocation backend unavailable (unconfigured client).")
            if self.fail_closed or self.app_env == "production":
                raise TokenRevocationUnavailableError("Token revocation service unavailable.")
            self._revoke_memory(jti, ttl)
            return

        try:
            self._redis.setex(self._redis_key(jti), ttl, b"1")
        except (RedisError, OSError) as exc:
            logger.error("Redis revoke_jti failed (%s).", type(exc).__name__)
            if self.fail_closed or self.app_env == "production":
                raise TokenRevocationUnavailableError("Token revocation service unavailable.") from exc
            self._revoke_memory(jti, ttl)

    def is_revoked(self, jti: str) -> bool:
        if not jti:
            return True
        if self.backend != "redis":
            return self._is_revoked_memory(jti)

        if self._redis is None:
            logger.error("Redis revocation backend unavailable (unconfigured client).")
            if self.fail_closed or self.app_env == "production":
                raise TokenRevocationUnavailableError("Token revocation service unavailable.")
            return self._is_revoked_memory(jti)

        try:
            return bool(self._redis.exists(self._redis_key(jti)))
        except (RedisError, OSError) as exc:
            logger.error("Redis is_revoked check failed (%s).", type(exc).__name__)
            if self.fail_closed or self.app_env == "production":
                raise TokenRevocationUnavailableError("Token revocation service unavailable.") from exc
            return self._is_revoked_memory(jti)

    def reset(self) -> None:
        with self._lock:
            self._memory.clear()


def build_token_revocation_store_from_settings() -> TokenRevocationStore:
    return TokenRevocationStore(
        backend=settings.RATE_LIMIT_BACKEND,
        redis_url=settings.REDIS_URL,
        fail_closed=settings.RATE_LIMIT_FAIL_CLOSED,
        app_env=settings.APP_ENV,
    )


token_revocation_store = build_token_revocation_store_from_settings()
