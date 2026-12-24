import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core import middleware as mw_module
from app.core.config import Settings
from app.core.rate_limiter import (
    SLIDING_WINDOW_LUA,
    DistributedRateLimiter,
    InMemoryRateLimiter,
    RedisRateLimiter,
    extract_client_ip,
)
from app.main import app
from app.models.entities import AuditEvent
from test_cases.conftest import get_auth_headers


class FakeLuaRedis:
    """
    Thread-safe in-memory Redis test double implementing the exact sorted-set Lua
    sliding-window semantics, PEXPIRE TTLs, ping, scan_iter, and failure injection.
    """

    def __init__(self, clock_fn=None):
        self._clock_fn = clock_fn or time.time
        self._lock = threading.Lock()
        self._zsets = {}
        self._ttls_ms = {}
        self.fail_on_eval = False
        self.fail_on_ping = False
        self.last_pexpire_ms = {}

    def register_script(self, script_text: str):
        assert "ZREMRANGEBYSCORE" in script_text
        assert "PEXPIRE" in script_text

        def _runner(keys, args):
            return self._eval_sliding_window(keys[0], int(args[0]), int(args[1]), str(args[2]))

        return _runner

    def _purge_expired_key(self, key: str, now_ms: int) -> None:
        exp_at = self._ttls_ms.get(key)
        if exp_at is not None and now_ms >= exp_at:
            self._zsets.pop(key, None)
            self._ttls_ms.pop(key, None)

    def _eval_sliding_window(self, key: str, window_ms: int, max_requests: int, member: str):
        with self._lock:
            if self.fail_on_eval:
                raise RedisConnectionError("Simulated Redis connection outage")
            now_ms = int(self._clock_fn() * 1000)
            self._purge_expired_key(key, now_ms)
            zset = self._zsets.setdefault(key, {})
            cutoff = now_ms - window_ms
            for m, score in list(zset.items()):
                if score <= cutoff:
                    del zset[m]

            current = len(zset)
            if current >= max_requests:
                oldest_score = min(zset.values()) if zset else now_ms
                retry_ms = max(1, (oldest_score + window_ms) - now_ms)
                self._ttls_ms[key] = now_ms + window_ms
                self.last_pexpire_ms[key] = window_ms
                retry_sec = (retry_ms + 999) // 1000
                return [0, 0, retry_sec]

            zset[member] = now_ms
            self._ttls_ms[key] = now_ms + window_ms
            self.last_pexpire_ms[key] = window_ms
            remaining = max(0, max_requests - current - 1)
            return [1, remaining, 0]

    def ping(self):
        if self.fail_on_ping or self.fail_on_eval:
            raise RedisConnectionError("Simulated Redis ping failure")
        return True

    def scan_iter(self, match: str = "*"):
        prefix = match.rstrip("*")
        with self._lock:
            return [k for k in list(self._zsets.keys()) if k.startswith(prefix)]

    def delete(self, *keys):
        with self._lock:
            for k in keys:
                self._zsets.pop(k, None)
                self._ttls_ms.pop(k, None)


def test_in_memory_limiter_expiry_and_stale_bucket_cleanup():
    now = [1000.0]
    limiter = InMemoryRateLimiter(
        max_requests=2,
        window_seconds=10,
        time_fn=lambda: now[0],
        cleanup_interval=1,
    )

    assert limiter.check("ip:1.1.1.1").allowed is True
    assert limiter.check("ip:1.1.1.1").allowed is True
    blocked = limiter.check("ip:1.1.1.1")
    assert blocked.allowed is False
    assert blocked.remaining == 0
    assert blocked.retry_after >= 1

    # Advance clock past 10s window -> allowed again and stale other keys cleaned up
    limiter.check("ip:2.2.2.2")
    assert "ip:2.2.2.2" in limiter.buckets
    now[0] += 11.0
    assert limiter.check("ip:1.1.1.1").allowed is True
    assert "ip:2.2.2.2" not in limiter.buckets


def test_redis_lua_limiter_expiry_ttl_and_multi_worker_concurrency():
    now = [1_700_000_000.0]
    fake_redis = FakeLuaRedis(clock_fn=lambda: now[0])

    # Two independent worker limiter instances sharing one Redis backend
    worker1 = DistributedRateLimiter(
        backend="redis",
        max_requests=10,
        window_seconds=30,
        auth_max_requests=4,
        auth_window_seconds=30,
        fail_closed=True,
        redis_client=fake_redis,
    )
    worker2 = DistributedRateLimiter(
        backend="redis",
        max_requests=10,
        window_seconds=30,
        auth_max_requests=4,
        auth_window_seconds=30,
        fail_closed=True,
        redis_client=fake_redis,
    )

    # 20 concurrent requests across worker1 and worker2 -> strictly 10 allowed, 10 denied
    def hit(idx: int):
        lim = worker1 if idx % 2 == 0 else worker2
        return lim.check_request("/api/v1/tools", "10.0.0.5")[0].allowed

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(hit, range(20)))

    assert outcomes.count(True) == 10
    assert outcomes.count(False) == 10
    assert fake_redis.last_pexpire_ms["etasp:rl:api:10.0.0.5"] == 30000

    # Advancing past TTL expires the Redis key and restores full quota
    now[0] += 31.0
    res, _, _ = worker1.check_request("/api/v1/tools", "10.0.0.5")
    assert res.allowed is True
    assert res.remaining == 9


def test_trusted_proxy_ip_extraction_prevents_spoofing():
    req_from_untrusted = SimpleNamespace(
        client=SimpleNamespace(host="203.0.113.9"),
        headers={"X-Forwarded-For": "198.51.100.1", "X-Real-IP": "198.51.100.2"},
    )
    # Disabled by default -> always uses peer IP
    assert extract_client_ip(req_from_untrusted, trust_proxy_headers=False, trusted_proxies=["127.0.0.1"]) == "203.0.113.9"
    # Enabled, but peer is NOT a trusted proxy -> ignores spoofed XFF
    assert extract_client_ip(req_from_untrusted, trust_proxy_headers=True, trusted_proxies=["127.0.0.1"]) == "203.0.113.9"

    # Trusted proxy peer -> walks XFF right-to-left skipping trusted proxy hops
    req_from_proxy = SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        headers={"X-Forwarded-For": "198.51.100.42, 10.0.0.8"},
    )
    assert (
        extract_client_ip(
            req_from_proxy,
            trust_proxy_headers=True,
            trusted_proxies=["127.0.0.1", "10.0.0.0/8"],
        )
        == "198.51.100.42"
    )


def test_middleware_auth_vs_api_limits_health_exemption_and_audit_logs(client, db_session):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    fake_redis = FakeLuaRedis()
    test_limiter = DistributedRateLimiter(
        backend="redis",
        max_requests=3,
        window_seconds=60,
        auth_max_requests=2,
        auth_window_seconds=60,
        fail_closed=True,
        redis_client=fake_redis,
    )

    with patch.object(mw_module, "rate_limiter", test_limiter):
        # 1. Separate auth limit: 2 allowed on /auth/login, 3rd returns 429 with security headers
        for _ in range(2):
            r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
            assert r.status_code == 401
            assert r.headers.get("X-RateLimit-Limit") == "2"

        blocked_auth = client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
        assert blocked_auth.status_code == 429
        assert blocked_auth.headers.get("Retry-After") is not None
        assert blocked_auth.headers.get("X-RateLimit-Remaining") == "0"
        assert blocked_auth.headers.get("X-Content-Type-Options") == "nosniff"
        assert blocked_auth.headers.get("X-Frame-Options") == "DENY"
        assert blocked_auth.headers.get("Cache-Control") == "no-store"

        # 2. General API bucket is separate from auth bucket (still has 3 requests)
        for _ in range(3):
            ok_api = client.get("/api/v1/settings", headers=admin_headers)
            assert ok_api.status_code == 200
        blocked_api = client.get("/api/v1/settings", headers=admin_headers)
        assert blocked_api.status_code == 429

        # 3. Health endpoints remain exempt even when both buckets are exhausted
        assert client.get("/health").status_code == 200
        assert client.get("/api/v1/health").status_code == 200

    # 4. Verify RATE_LIMIT_EXCEEDED audit events were persisted cleanly
    rl_audits = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.event_type == "RATE_LIMIT_EXCEEDED")
        .order_by(AuditEvent.id.desc())
        .all()
    )
    assert len(rl_audits) >= 2
    scopes = {ev.details.get("scope") for ev in rl_audits}
    assert "auth" in scopes
    assert "api" in scopes
    assert all(ev.authorization_result == "DENIED" for ev in rl_audits)


def test_redis_fail_closed_503_and_recovery_without_silent_fallback(client, db_session):
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")
    fake_redis = FakeLuaRedis()
    prod_limiter = DistributedRateLimiter(
        backend="redis",
        max_requests=5,
        window_seconds=60,
        auth_max_requests=5,
        auth_window_seconds=60,
        fail_closed=False,  # Even if False, production MUST enforce fail-closed!
        app_env="production",
        redis_client=fake_redis,
    )

    with patch.object(mw_module, "rate_limiter", prod_limiter):
        # Healthy Redis -> allowed
        assert client.get("/api/v1/settings", headers=admin_headers).status_code == 200

        # Simulate Redis outage -> MUST fail closed with 503 (never fallback to memory)
        fake_redis.fail_on_eval = True
        failed = client.get("/api/v1/settings", headers=admin_headers)
        assert failed.status_code == 503
        assert failed.headers.get("X-Content-Type-Options") == "nosniff"
        assert failed.headers.get("X-Frame-Options") == "DENY"
        assert "unavailable" in failed.json()["detail"].lower()

        # Health endpoint stays reachable and reports rate_limiter status=unavailable without secrets
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["rate_limiter"]["status"] == "unavailable"

        # Redis recovers -> protected API resumes 200 immediately
        fake_redis.fail_on_eval = False
        recovered = client.get("/api/v1/settings", headers=admin_headers)
        assert recovered.status_code == 200
        assert client.get("/health").json()["rate_limiter"]["status"] == "ok"

    unavail_events = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.event_type == "RATE_LIMIT_BACKEND_UNAVAILABLE")
        .all()
    )
    assert len(unavail_events) >= 1
    assert unavail_events[-1].details.get("fail_closed") is True


def test_sanitized_redis_target_never_exposes_credentials():
    s = Settings(REDIS_URL="redis://default:super_secret_pw@redis.internal:6379/0")
    target = s.sanitized_redis_target
    assert "super_secret_pw" not in target
    assert "default" not in target
    assert target == "redis://redis.internal:6379/0"
    assert "KEYS[1]" in SLIDING_WINDOW_LUA


def test_cors_middleware_is_outermost_and_applies_to_429_503_and_preflight(client, db_session):
    # 1. Verify runtime middleware chain places CORSMiddleware outside SecurityAndLoggingMiddleware
    chain = []
    cur = app.build_middleware_stack()
    while cur is not None:
        chain.append(type(cur).__name__)
        cur = getattr(cur, "app", None)
    assert "CORSMiddleware" in chain
    assert "SecurityAndLoggingMiddleware" in chain
    assert chain.index("CORSMiddleware") < chain.index("SecurityAndLoggingMiddleware"), (
        f"Expected CORSMiddleware outermost over SecurityAndLoggingMiddleware, got {chain}"
    )

    allowed_origin = "http://localhost:5173"
    disallowed_origin = "https://evil.example"
    admin_headers = get_auth_headers(client, "admin", "AdminPass!2026")

    # 2. Verify preflight OPTIONS behavior for allowed vs disallowed origins
    ok_preflight = client.options(
        "/api/v1/settings",
        headers={
            "Origin": allowed_origin,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization, X-CSRF-Token",
        },
    )
    assert ok_preflight.status_code == 200
    assert ok_preflight.headers.get("access-control-allow-origin") == allowed_origin
    assert ok_preflight.headers.get("access-control-allow-credentials") == "true"
    assert "Authorization" in (ok_preflight.headers.get("access-control-allow-headers") or "")
    assert "X-CSRF-Token" in (ok_preflight.headers.get("access-control-allow-headers") or "")

    bad_preflight = client.options(
        "/api/v1/settings",
        headers={
            "Origin": disallowed_origin,
            "Access-Control-Request-Method": "GET",
        },
    )
    assert bad_preflight.status_code == 400
    assert bad_preflight.headers.get("access-control-allow-origin") is None

    fake_redis = FakeLuaRedis()
    limiter = DistributedRateLimiter(
        backend="redis",
        max_requests=1,
        window_seconds=60,
        auth_max_requests=1,
        auth_window_seconds=60,
        fail_closed=False,  # Production MUST still enforce fail-closed=True
        app_env="production",
        redis_client=fake_redis,
    )

    with patch.object(mw_module, "rate_limiter", limiter):
        # 3. Normal allowed-origin response carries CORS + security headers
        ok_resp = client.get(
            "/api/v1/settings",
            headers={**admin_headers, "Origin": allowed_origin},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.headers.get("access-control-allow-origin") == allowed_origin
        assert ok_resp.headers.get("access-control-allow-credentials") == "true"
        assert ok_resp.headers.get("access-control-expose-headers") == "X-CSRF-Token"
        assert ok_resp.headers.get("x-content-type-options") == "nosniff"
        assert ok_resp.headers.get("x-frame-options") == "DENY"

        # 4. Early HTTP 429 from SecurityAndLoggingMiddleware MUST include CORS + Retry-After + security headers
        rl_resp = client.get(
            "/api/v1/settings",
            headers={**admin_headers, "Origin": allowed_origin},
        )
        assert rl_resp.status_code == 429
        assert rl_resp.headers.get("access-control-allow-origin") == allowed_origin
        assert rl_resp.headers.get("access-control-allow-credentials") == "true"
        assert rl_resp.headers.get("access-control-expose-headers") == "X-CSRF-Token"
        assert rl_resp.headers.get("retry-after") is not None
        assert int(rl_resp.headers.get("retry-after")) >= 1
        assert rl_resp.headers.get("x-ratelimit-remaining") == "0"
        assert rl_resp.headers.get("x-content-type-options") == "nosniff"
        assert rl_resp.headers.get("x-frame-options") == "DENY"
        assert rl_resp.headers.get("cache-control") == "no-store"

        # Disallowed origin on 429 MUST NOT receive Access-Control-Allow-Origin, but still gets 429 + Retry-After
        bad_rl_resp = client.get(
            "/api/v1/settings",
            headers={**admin_headers, "Origin": disallowed_origin},
        )
        assert bad_rl_resp.status_code == 429
        assert bad_rl_resp.headers.get("access-control-allow-origin") is None
        assert bad_rl_resp.headers.get("retry-after") is not None

        # 5. Early HTTP 503 fail-closed response MUST include CORS + Retry-After + security headers
        fake_redis.fail_on_eval = True
        unavail_resp = client.get(
            "/api/v1/settings",
            headers={**admin_headers, "Origin": allowed_origin},
        )
        assert unavail_resp.status_code == 503
        assert unavail_resp.headers.get("access-control-allow-origin") == allowed_origin
        assert unavail_resp.headers.get("access-control-allow-credentials") == "true"
        assert unavail_resp.headers.get("access-control-expose-headers") == "X-CSRF-Token"
        assert unavail_resp.headers.get("retry-after") is not None
        assert int(unavail_resp.headers.get("retry-after")) >= 1
        assert unavail_resp.headers.get("x-content-type-options") == "nosniff"
        assert unavail_resp.headers.get("x-frame-options") == "DENY"
        assert unavail_resp.headers.get("cache-control") == "no-store"

        # Disallowed origin on 503 MUST NOT receive Access-Control-Allow-Origin, and remains fail-closed 503
        bad_unavail_resp = client.get(
            "/api/v1/settings",
            headers={**admin_headers, "Origin": disallowed_origin},
        )
        assert bad_unavail_resp.status_code == 503
        assert bad_unavail_resp.headers.get("access-control-allow-origin") is None
        assert bad_unavail_resp.headers.get("retry-after") is not None
