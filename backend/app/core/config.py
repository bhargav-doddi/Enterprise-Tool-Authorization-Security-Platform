import math
import os
import re
import secrets
from functools import lru_cache
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlsplit
from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parents[2]
MIN_PROD_SECRET_BYTES = 32
_DEV_FALLBACK_SECRET_CACHE: Optional[str] = None
_SENDER_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

_KNOWN_WEAK_OR_PLACEHOLDER_SECRETS = frozenset(
    {
        "etasp-local-docker-dev-secret-replace-in-prod-32chars",
        "change_me_generate_strong_random_secret_at_least_32_chars",
        "change-me",
        "changeme",
        "change_me",
        "dev-secret",
        "dev-secret-key",
        "default-secret",
        "insecure-secret",
        "placeholder",
        "replace-me",
        "secret",
        "secret-key",
        "your-secret-key",
        "test-secret",
        "password",
    }
)

_PLACEHOLDER_MARKERS = (
    "change_me",
    "change-me",
    "changeme",
    "replace-in-prod",
    "replace_in_prod",
    "replace-me",
    "replace_me",
    "placeholder",
    "local-docker-dev-secret",
    "dev-secret",
    "your-secret",
    "your_secret",
    "example-secret",
    "insecure-secret",
)


def _default_dev_secret() -> str:
    # Generate an ephemeral random secret per process for development/test only.
    # Never hardcode a fixed production secret in source code and never apply in production.
    global _DEV_FALLBACK_SECRET_CACHE
    runtime_override = (os.environ.get("ETASP_RUNTIME_SECRET") or "").strip()
    if runtime_override:
        return runtime_override
    if _DEV_FALLBACK_SECRET_CACHE is None:
        _DEV_FALLBACK_SECRET_CACHE = secrets.token_urlsafe(48)
    return _DEV_FALLBACK_SECRET_CACHE


class Settings(BaseSettings):
    APP_NAME: str = "Enterprise Tool Authorization Security Platform"
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = "development"
    DEBUG: bool = False
    API_V1_PREFIX: str = "/api/v1"

    SECRET_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    REFRESH_COOKIE_NAME: str = "etasp_refresh_token"
    REFRESH_COOKIE_PATH: str = "/api/v1/auth"
    REFRESH_COOKIE_DOMAIN: str = ""
    REFRESH_COOKIE_SECURE: bool = False
    REFRESH_COOKIE_SAMESITE: Optional[str] = None
    CSRF_COOKIE_NAME: str = "etasp_csrf_token"
    CSRF_HEADER_NAME: str = "X-CSRF-Token"

    ALLOWED_EMAIL_DOMAINS: str = ""
    EMAIL_VERIFY_TOKEN_EXPIRE_HOURS: int = 24
    INVITE_TOKEN_EXPIRE_HOURS: int = 48
    PASSWORD_RESET_TOKEN_EXPIRE_MINUTES: int = 30
    FRONTEND_BASE_URL: str = "http://localhost:5173"
    SEED_DEMO_USERS: bool = False

    EMAIL_BACKEND: str = "memory"
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_EMAIL: str = "no-reply@etasp.local"
    SMTP_FROM_NAME: str = "ETASP Security Platform"
    SMTP_USE_TLS: bool = True
    SMTP_USE_SSL: bool = False
    SMTP_TIMEOUT_SECONDS: int = 10

    DATABASE_URL: str = f"sqlite:///{(BACKEND_DIR / 'etasp_dev.db').as_posix()}"

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"

    RATE_LIMIT_BACKEND: str = "memory"
    REDIS_URL: str = ""
    RATE_LIMIT_REQUESTS: int = 240
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    RATE_LIMIT_AUTH_REQUESTS: int = 20
    RATE_LIMIT_AUTH_WINDOW_SECONDS: int = 60
    RATE_LIMIT_FAIL_CLOSED: bool = True
    TRUST_PROXY_HEADERS: bool = False
    TRUSTED_PROXY_IPS: str = "127.0.0.1,::1"

    REPORTS_DIR: str = "../security_reports"
    ATTACK_CORPUS_DIR: str = "../attack_corpus"

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("CORS_ORIGINS")
    @classmethod
    def reject_wildcard_cors_origins(cls, value: str) -> str:
        origins = [o.strip() for o in (value or "").split(",") if o.strip()]
        for origin in origins:
            if "*" in origin:
                raise ValueError("Wildcard '*' CORS origins are forbidden when credentials are enabled.")
        return value

    @staticmethod
    def _validate_prod_origin(raw_url: str, *, field_name: str, allow_path: bool = False) -> str:
        candidate = (raw_url or "").strip()
        if not candidate:
            raise ValueError(f"{field_name} must be explicitly configured in production.")
        if "*" in candidate:
            raise ValueError(f"{field_name} must not contain wildcard '*' in production.")
        parts = urlsplit(candidate)
        if parts.scheme.lower() != "https" or not parts.netloc or not parts.hostname:
            raise ValueError(f"{field_name} must be a valid HTTPS origin in production (got '{candidate}').")
        if parts.username or parts.password:
            raise ValueError(f"{field_name} must not embed credentials.")
        host = parts.hostname.lower()
        if host in ("localhost", "127.0.0.1", "0.0.0.0", "::1") or host.endswith(".localhost"):
            raise ValueError(f"{field_name} cannot target localhost or loopback addresses in production.")
        if not allow_path and (parts.path not in ("", "/") or parts.query or parts.fragment):
            raise ValueError(f"{field_name} origin must not include a path, query, or fragment (got '{candidate}').")
        return f"https://{parts.netloc.lower()}"

    @model_validator(mode="after")
    def _resolve_secret_key(self) -> "Settings":
        raw = (self.SECRET_KEY or "").strip()
        if self.is_production:
            # Never populate or fall back to the development secret in production.
            self.SECRET_KEY = raw
            return self
        self.SECRET_KEY = raw if raw else _default_dev_secret()
        return self

    @staticmethod
    def _shannon_entropy_bits(value: str) -> float:
        length = len(value)
        if length == 0:
            return 0.0
        counts: dict[str, int] = {}
        for ch in value:
            counts[ch] = counts.get(ch, 0) + 1
        entropy_per_char = -sum((c / length) * math.log2(c / length) for c in counts.values())
        return entropy_per_char * length

    def _validate_prod_secret_key(self) -> None:
        secret = (self.SECRET_KEY or "").strip()
        if not secret:
            raise ValueError("SECRET_KEY must be explicitly configured in production.")

        runtime_dev_secret = (os.environ.get("ETASP_RUNTIME_SECRET") or "").strip()
        if (_DEV_FALLBACK_SECRET_CACHE is not None and secret == _DEV_FALLBACK_SECRET_CACHE) or (
            runtime_dev_secret and secret == runtime_dev_secret
        ):
            raise ValueError("SECRET_KEY cannot use the development fallback secret in production.")

        lowered = secret.lower()
        if lowered in _KNOWN_WEAK_OR_PLACEHOLDER_SECRETS or any(
            marker in lowered for marker in _PLACEHOLDER_MARKERS
        ):
            raise ValueError("SECRET_KEY cannot use a placeholder or known weak secret in production.")

        if len(secret) < MIN_PROD_SECRET_BYTES or len(secret.encode("utf-8")) < MIN_PROD_SECRET_BYTES:
            raise ValueError(
                f"SECRET_KEY must be at least {MIN_PROD_SECRET_BYTES} characters in production."
            )

        max_period = min(16, len(secret) // 2)
        for period in range(1, max_period + 1):
            unit = secret[:period]
            if (unit * (len(secret) // period + 1))[: len(secret)] == secret:
                raise ValueError("SECRET_KEY does not meet minimum cryptographic strength requirements.")

        if len(set(secret)) < 10 or self._shannon_entropy_bits(secret) < 96.0:
            raise ValueError("SECRET_KEY does not meet minimum cryptographic strength requirements.")

    def _validate_smtp_and_email_config(self) -> None:
        email_backend = (self.EMAIL_BACKEND or "").strip().lower()
        if email_backend == "smtp" and self.SMTP_USE_TLS and self.SMTP_USE_SSL:
            raise ValueError("SMTP_USE_TLS and SMTP_USE_SSL cannot both be enabled simultaneously.")

        if not self.is_production:
            return

        if email_backend != "smtp":
            raise ValueError("EMAIL_BACKEND must be set to 'smtp' in production.")
        if not (self.SMTP_HOST or "").strip():
            raise ValueError("SMTP_HOST must be configured when EMAIL_BACKEND=smtp in production.")
        if not (self.SMTP_USERNAME or "").strip() or not (self.SMTP_PASSWORD or "").strip():
            raise ValueError("SMTP_USERNAME and SMTP_PASSWORD must be configured when EMAIL_BACKEND=smtp in production.")
        if not self.SMTP_USE_TLS and not self.SMTP_USE_SSL:
            raise ValueError("Either SMTP_USE_TLS or SMTP_USE_SSL must be enabled for SMTP in production.")

        sender = (self.SMTP_FROM_EMAIL or "").strip()
        if not sender or not _SENDER_EMAIL_RE.match(sender) or sender.lower().endswith(".local"):
            raise ValueError("SMTP_FROM_EMAIL must be a valid non-.local email address in production.")

        if not self.allowed_email_domains_list:
            raise ValueError("ALLOWED_EMAIL_DOMAINS must explicitly list at least one permitted domain in production.")

    def validate_production_security(self) -> None:
        """Validate strict SECRET_KEY, HTTPS non-localhost origins, cookies, SMTP, and email domains for startup."""
        # Always reject wildcards and ambiguous TLS+SSL SMTP combinations even outside production
        self.reject_wildcard_cors_origins(self.CORS_ORIGINS)
        if (self.EMAIL_BACKEND or "").strip().lower() == "smtp" and self.SMTP_USE_TLS and self.SMTP_USE_SSL:
            raise ValueError("SMTP_USE_TLS and SMTP_USE_SSL cannot both be enabled simultaneously.")
        if not self.is_production:
            return

        self._validate_prod_secret_key()
        self._validate_prod_origin(self.FRONTEND_BASE_URL, field_name="FRONTEND_BASE_URL", allow_path=True)
        raw_cors = [o.strip() for o in (self.CORS_ORIGINS or "").split(",") if o.strip()]
        if not raw_cors:
            raise ValueError("CORS_ORIGINS must explicitly list at least one HTTPS origin in production.")
        for origin in raw_cors:
            self._validate_prod_origin(origin, field_name="CORS_ORIGINS", allow_path=False)

        if self.refresh_cookie_samesite == "none" and not self.refresh_cookie_secure:
            raise ValueError("SameSite=None cookies require Secure=True in production.")

        self._validate_smtp_and_email_config()

    @property
    def is_production(self) -> bool:
        return self.APP_ENV.strip().lower() == "production"

    @property
    def demo_accounts_enabled(self) -> bool:
        """Demo login accounts are permanently disabled in real-user-only mode."""
        return False

    @property
    def allowed_email_domains_list(self) -> List[str]:
        return [d.strip().lower().lstrip("@") for d in self.ALLOWED_EMAIL_DOMAINS.split(",") if d.strip()]

    @property
    def refresh_cookie_secure(self) -> bool:
        if self.is_production or self.refresh_cookie_samesite == "none":
            return True
        return bool(self.REFRESH_COOKIE_SECURE)

    @property
    def refresh_cookie_samesite(self) -> str:
        raw = (self.REFRESH_COOKIE_SAMESITE or "").strip().lower()
        if raw in ("lax", "strict", "none"):
            return raw
        return "none" if self.is_production else "lax"

    @property
    def refresh_cookie_path(self) -> str:
        path = (self.REFRESH_COOKIE_PATH or "").strip()
        return path if path.startswith("/") else "/api/v1/auth"

    @property
    def refresh_cookie_domain(self) -> str | None:
        domain = (self.REFRESH_COOKIE_DOMAIN or "").strip()
        return domain or None

    @property
    def allowed_csrf_origins(self) -> List[str]:
        origins: List[str] = []
        candidates = list(self.cors_origins_list)
        if self.FRONTEND_BASE_URL:
            candidates.append(self.FRONTEND_BASE_URL)
        for item in candidates:
            if self.is_production:
                try:
                    origin = self._validate_prod_origin(item, field_name="ORIGIN", allow_path=True)
                except ValueError:
                    continue
            else:
                parts = urlsplit(item.strip())
                if not (parts.scheme and parts.netloc):
                    continue
                origin = f"{parts.scheme.lower()}://{parts.netloc.lower()}"
            if origin not in origins:
                origins.append(origin)
        return origins

    @property
    def sanitized_smtp_target(self) -> str:
        if not self.SMTP_HOST:
            return "unconfigured"
        return f"{self.SMTP_HOST}:{self.SMTP_PORT}"

    @property
    def cors_origins_list(self) -> List[str]:
        raw = [o.strip() for o in (self.CORS_ORIGINS or "").split(",") if o.strip() and "*" not in o]
        if not self.is_production:
            return raw
        valid: List[str] = []
        for item in raw:
            try:
                valid.append(self._validate_prod_origin(item, field_name="CORS_ORIGINS", allow_path=False))
            except ValueError:
                continue
        return valid

    @property
    def trusted_proxy_ips_list(self) -> List[str]:
        return [ip.strip() for ip in self.TRUSTED_PROXY_IPS.split(",") if ip.strip()]

    @property
    def sanitized_redis_target(self) -> str:
        if not self.REDIS_URL:
            return "unconfigured"
        try:
            parts = urlsplit(self.REDIS_URL)
            host = parts.hostname or "unknown"
            port = f":{parts.port}" if parts.port else ""
            db_path = parts.path or ""
            return f"{parts.scheme or 'redis'}://{host}{port}{db_path}"
        except Exception:
            return "configured"


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
