import ipaddress
import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, Iterable, Optional, Tuple

import redis
from redis.exceptions import RedisError

logger = logging.getLogger("etasp.ratelimit")

# Atomic sliding-window rate-limit check in Redis using server TIME and sorted sets.
# KEYS[1] = sorted-set key
# ARGV[1] = window_ms (int)
# ARGV[2] = max_requests (int)
# ARGV[3] = unique member id
# Returns {allowed (1|0), remaining, retry_after_seconds}
SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local window_ms = tonumber(ARGV[1])
local max_requests = tonumber(ARGV[2])
local member = ARGV[3]

local t = redis.call('TIME')
local now_ms = (tonumber(t[1]) * 1000) + math.floor(tonumber(t[2]) / 1000)
local cutoff = now_ms - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local current = redis.call('ZCARD', key)

if current >= max_requests then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_ms = window_ms
    if oldest[2] ~= nil then
        retry_ms = math.max(1, (tonumber(oldest[2]) + window_ms) - now_ms)
    end
    redis.call('PEXPIRE', key, window_ms)
    return {0, 0, math.ceil(retry_ms / 1000)}
end

redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
local remaining = math.max(0, max_requests - current - 1)
return {1, remaining, 0}
"""


@dataclass
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int
    backend: str
    unavailable: bool = False


def _is_valid_ip(candidate: str) -> bool:
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _is_trusted_proxy(ip_str: str, trusted_proxies: Iterable[str]) -> bool:
    proxies = [p.strip() for p in trusted_proxies if p and p.strip()]
    if not proxies:
        return False
    if "*" in proxies:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return ip_str in proxies

    for entry in proxies:
        try:
            if "/" in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif addr == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def extract_client_ip(
    request: Any,
    *,
    trust_proxy_headers: bool = False,
    trusted_proxies: Optional[Iterable[str]] = None,
) -> str:
    """
    Extract client IP safely.
    - When trust_proxy_headers is False, proxy headers are ignored to prevent spoofing.
    - When True, forwarded headers are honored ONLY if the direct peer is a trusted proxy,
      walking X-Forwarded-For right-to-left past trusted proxy hops.
    """
    peer_ip = request.client.host if getattr(request, "client", None) and request.client.host else "unknown"
    if not trust_proxy_headers:
        return peer_ip

    proxies = list(trusted_proxies or [])
    if not _is_trusted_proxy(peer_ip, proxies):
        return peer_ip

    headers = getattr(request, "headers", {}) or {}
    xff = headers.get("x-forwarded-for") or headers.get("X-Forwarded-For")
    if xff:
        hops = [h.strip() for h in str(xff).split(",") if h.strip()]
        valid_hops = [h for h in hops if _is_valid_ip(h)]
        for hop in reversed(valid_hops):
            if not _is_trusted_proxy(hop, proxies):
                return hop
        if valid_hops:
            return valid_hops[0]

    x_real = headers.get("x-real-ip") or headers.get("X-Real-IP")
    if x_real and _is_valid_ip(str(x_real).strip()):
        return str(x_real).strip()

    return peer_ip


class InMemoryRateLimiter:
    """Thread-safe sliding-window in-memory rate limiter with automatic stale bucket cleanup."""

    def __init__(
        self,
        max_requests: int,
        window_seconds: int,
        *,
        time_fn: Callable[[], float] = time.monotonic,
        cleanup_interval: int = 100,
    ):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._time_fn = time_fn
        self._cleanup_interval = max(1, cleanup_interval)
        self._ops = 0
        self._lock = threading.Lock()
        self.buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._bucket_windows: Dict[str, int] = {}

    def check(
        self,
        client_key: str,
        *,
        max_requests: Optional[int] = None,
        window_seconds: Optional[int] = None,
    ) -> RateLimitResult:
        limit = max_requests if max_requests is not None else self.max_requests
        window = window_seconds if window_seconds is not None else self.window_seconds
        now = self._time_fn()
        cutoff = now - window

        with self._lock:
            self._ops += 1
            bucket = self.buckets[client_key]
            self._bucket_windows[client_key] = window
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(1, int((bucket[0] + window - now) + 0.9999)) if bucket else window
                self._maybe_cleanup_locked(now)
                return RateLimitResult(
                    allowed=False,
                    limit=limit,
                    remaining=0,
                    retry_after=retry_after,
                    backend="memory",
                )

            bucket.append(now)
            remaining = max(0, limit - len(bucket))
            self._maybe_cleanup_locked(now)
            return RateLimitResult(
                allowed=True,
                limit=limit,
                remaining=remaining,
                retry_after=0,
                backend="memory",
            )

    def _maybe_cleanup_locked(self, now: float) -> None:
        if self._ops % self._cleanup_interval != 0 and len(self.buckets) <= 1024:
            return
        self.cleanup_stale_locked(now)

    def cleanup_stale_locked(self, now: Optional[float] = None) -> int:
        ref = self._time_fn() if now is None else now
        removed = 0
        for key in list(self.buckets.keys()):
            win = self._bucket_windows.get(key, self.window_seconds)
            cutoff = ref - win
            bucket = self.buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                del self.buckets[key]
                self._bucket_windows.pop(key, None)
                removed += 1
        return removed

    def is_allowed(
        self,
        client_key: str,
        *,
        max_requests: Optional[int] = None,
        window_seconds: Optional[int] = None,
    ) -> bool:
        return self.check(
            client_key,
            max_requests=max_requests,
            window_seconds=window_seconds,
        ).allowed

    def reset(self) -> None:
        with self._lock:
            self.buckets.clear()
            self._bucket_windows.clear()
            self._ops = 0


class RedisRateLimiter:
    """Distributed atomic sliding-window rate limiter backed by Redis Lua scripting."""

    def __init__(
        self,
        redis_client: Any,
        max_requests: int,
        window_seconds: int,
        *,
        key_prefix: str = "etasp:rl",
    ):
        self.client = redis_client
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.key_prefix = key_prefix.rstrip(":")
        self._script = self.client.register_script(SLIDING_WINDOW_LUA)

    def check(
        self,
        client_key: str,
        *,
        max_requests: Optional[int] = None,
        window_seconds: Optional[int] = None,
    ) -> RateLimitResult:
        limit = max_requests if max_requests is not None else self.max_requests
        window = window_seconds if window_seconds is not None else self.window_seconds
        window_ms = max(1000, int(window * 1000))
        redis_key = f"{self.key_prefix}:{client_key}"
        member = uuid.uuid4().hex

        raw = self._script(keys=[redis_key], args=[window_ms, limit, member])
        allowed = bool(int(raw[0]))
        remaining = int(raw[1])
        retry_after = int(raw[2])
        return RateLimitResult(
            allowed=allowed,
            limit=limit,
            remaining=remaining,
            retry_after=retry_after,
            backend="redis",
        )

    def is_allowed(
        self,
        client_key: str,
        *,
        max_requests: Optional[int] = None,
        window_seconds: Optional[int] = None,
    ) -> bool:
        return self.check(
            client_key,
            max_requests=max_requests,
            window_seconds=window_seconds,
        ).allowed

    def reset(self) -> None:
        keys = list(self.client.scan_iter(match=f"{self.key_prefix}:*"))
        if keys:
            self.client.delete(*keys)

    def ping(self) -> bool:
        return bool(self.client.ping())


class DistributedRateLimiter:
    """
    Environment-aware rate limiter supporting Redis (distributed atomic Lua) and local memory,
    with separate general API vs. authentication limits and strict fail-closed protection.
    """

    AUTH_PATHS = (
        "/api/v1/auth/login",
        "/api/v1/auth/register",
        "/api/v1/auth/verify-email",
        "/api/v1/auth/resend-verification",
        "/api/v1/auth/invitations/accept",
        "/api/v1/auth/refresh",
        "/api/v1/auth/logout",
        "/api/v1/auth/logout-all",
        "/api/v1/auth/forgot-password",
        "/api/v1/auth/reset-password",
        "/api/v1/auth/change-password",
        "/api/v1/auth/sessions",
    )

    def __init__(
        self,
        *,
        backend: str = "memory",
        redis_url: str = "",
        max_requests: int = 240,
        window_seconds: int = 60,
        auth_max_requests: int = 20,
        auth_window_seconds: int = 60,
        fail_closed: bool = True,
        app_env: str = "development",
        trust_proxy_headers: bool = False,
        trusted_proxies: Optional[Iterable[str]] = None,
        redis_client: Any = None,
        key_prefix: str = "etasp:rl",
    ):
        self.backend = (backend or "memory").strip().lower()
        self.redis_url = redis_url or ""
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.auth_max_requests = auth_max_requests
        self.auth_window_seconds = auth_window_seconds
        self.app_env = (app_env or "development").strip().lower()
        # Never allow silent fallback in production
        self.fail_closed = True if self.app_env == "production" else bool(fail_closed)
        self.trust_proxy_headers = bool(trust_proxy_headers)
        self.trusted_proxies = list(trusted_proxies or ["127.0.0.1", "::1"])
        self.key_prefix = key_prefix

        self.memory_limiter = InMemoryRateLimiter(max_requests=max_requests, window_seconds=window_seconds)
        self.redis_limiter: Optional[RedisRateLimiter] = None

        if self.backend == "redis":
            client = redis_client
            if client is None and self.redis_url:
                try:
                    client = redis.Redis.from_url(
                        self.redis_url,
                        socket_connect_timeout=1.5,
                        socket_timeout=1.5,
                        decode_responses=False,
                    )
                except Exception as exc:
                    logger.error("Failed to initialize Redis client (%s).", type(exc).__name__)
                    client = None
            if client is not None:
                self.redis_limiter = RedisRateLimiter(
                    client,
                    max_requests=max_requests,
                    window_seconds=window_seconds,
                    key_prefix=key_prefix,
                )

    def _scope_for_path(self, path: str) -> Tuple[str, int, int]:
        if (
            path in self.AUTH_PATHS
            or path.startswith("/api/v1/auth/sessions/")
            or (
                path.startswith("/api/v1/users/")
                and (path.endswith("/resend-invite") or path.endswith("/reinvite"))
            )
        ):
            return "auth", self.auth_max_requests, self.auth_window_seconds
        return "api", self.max_requests, self.window_seconds

    def check_request(self, path: str, client_ip: str) -> Tuple[RateLimitResult, str, int]:
        scope, limit, window = self._scope_for_path(path)
        bucket_key = f"{scope}:{client_ip}"
        result = self.check(bucket_key, max_requests=limit, window_seconds=window)
        return result, scope, window

    def check(
        self,
        client_key: str,
        *,
        max_requests: Optional[int] = None,
        window_seconds: Optional[int] = None,
    ) -> RateLimitResult:
        limit = max_requests if max_requests is not None else self.max_requests
        window = window_seconds if window_seconds is not None else self.window_seconds

        if self.backend != "redis":
            return self.memory_limiter.check(client_key, max_requests=limit, window_seconds=window)

        if self.redis_limiter is None:
            logger.error("Redis rate limiter backend selected but Redis client is unconfigured.")
            if self.fail_closed or self.app_env == "production":
                return RateLimitResult(
                    allowed=False,
                    limit=limit,
                    remaining=0,
                    retry_after=window,
                    backend="redis",
                    unavailable=True,
                )
            return self.memory_limiter.check(client_key, max_requests=limit, window_seconds=window)

        try:
            return self.redis_limiter.check(client_key, max_requests=limit, window_seconds=window)
        except (RedisError, OSError) as exc:
            logger.error("Redis rate-limit operation failed (%s).", type(exc).__name__)
            if self.fail_closed or self.app_env == "production":
                return RateLimitResult(
                    allowed=False,
                    limit=limit,
                    remaining=0,
                    retry_after=window,
                    backend="redis",
                    unavailable=True,
                )
            logger.warning("Rate limiter failing open to in-memory fallback in non-production environment.")
            return self.memory_limiter.check(client_key, max_requests=limit, window_seconds=window)

    def is_allowed(
        self,
        client_key: str,
        *,
        max_requests: Optional[int] = None,
        window_seconds: Optional[int] = None,
    ) -> bool:
        result = self.check(client_key, max_requests=max_requests, window_seconds=window_seconds)
        return result.allowed and not result.unavailable

    def reset(self) -> None:
        self.memory_limiter.reset()
        if self.redis_limiter is not None:
            try:
                self.redis_limiter.reset()
            except (RedisError, OSError):
                pass

    def health_status(self) -> Dict[str, Any]:
        if self.backend != "redis":
            return {"backend": "memory", "status": "ok", "fail_closed": self.fail_closed}
        if self.redis_limiter is None:
            return {"backend": "redis", "status": "unavailable", "fail_closed": self.fail_closed}
        try:
            ok = self.redis_limiter.ping()
            return {"backend": "redis", "status": "ok" if ok else "unavailable", "fail_closed": self.fail_closed}
        except (RedisError, OSError):
            return {"backend": "redis", "status": "unavailable", "fail_closed": self.fail_closed}
