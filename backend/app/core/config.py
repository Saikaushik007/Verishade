"""Centralized, typed runtime configuration for VeriShade AI (Phases 1–6)."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_ENV_CACHE_PREFIXES = (
    "VERISHADE_",
    "MONGODB_",
    "DATABASE_",
    "REDIS_",
    "GOOGLE_",
    "CORS_",
    "PROJECT_",
    "API_",
)
_PLACEHOLDER_SECRETS = {
    "",
    "changeme",
    "change-me",
    "replace-with-32-byte-secret",
    "dev-only-insecure-secret-do-not-use-in-prod",
    "secret",
    "password",
}


class ConfigurationError(ValueError):
    """Raised when runtime configuration is invalid or unsafe for the selected environment."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Core application
    PROJECT_NAME: str = "VeriShade AI"
    VERSION: str = "0.6.0"
    API_V1_STR: str = "/api/v1"
    VERISHADE_ENV: Literal["development", "testing", "production"] = "development"
    CORS_ORIGINS: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "http://localhost:3000",
            "http://localhost:5173",
            "http://localhost:5174",
            "http://localhost:5179",
        ]
    )
    VERISHADE_PUBLIC_BASE_URL: str = "http://localhost:5173"

    # Persistence & caching
    MONGODB_URL: str = "mongodb://localhost:27017"
    DATABASE_NAME: str = "verishade"
    MONGODB_CONNECT_TIMEOUT_MS: int = Field(default=3000, ge=250, le=60000)
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_CONNECT_TIMEOUT_SECONDS: float = Field(default=2.0, ge=0.2, le=30.0)

    # Phase 2 — Upload & image forensics
    VERISHADE_MAX_UPLOAD_BYTES: int = Field(default=25 * 1024 * 1024, ge=1024, le=100 * 1024 * 1024)
    VERISHADE_MAX_IMAGE_PIXELS: int = Field(default=20_000_000, ge=10_000, le=100_000_000)
    VERISHADE_AI_MODEL_ID: str = ""

    # Phase 3 — Offline C2PA Content Credentials verification
    VERISHADE_C2PA_TRUST_ANCHORS_FILE: str = ""
    VERISHADE_C2PA_TIMEOUT_SECONDS: float = Field(default=12.0, gt=0.0, le=120.0)
    VERISHADE_C2PA_MAX_CONCURRENCY: int = Field(default=2, ge=1, le=16)

    # Phase 4 — Consent-gated external web image discovery
    VERISHADE_WEB_DISCOVERY_ENABLED: bool = False
    VERISHADE_WEB_DISCOVERY_PROVIDER: str = "google_vision"
    VERISHADE_WEB_DISCOVERY_TIMEOUT_SECONDS: float = Field(default=20.0, gt=0.0, le=120.0)
    VERISHADE_WEB_DISCOVERY_MAX_CONCURRENCY: int = Field(default=2, ge=1, le=16)
    VERISHADE_CONSENT_POLICY_VERSION: str = "2026-12-v1"
    GOOGLE_CLOUD_PROJECT: str = ""
    GOOGLE_APPLICATION_CREDENTIALS: str = ""

    # Phase 5 — Authentication, session security, rate limits & discovery quotas
    VERISHADE_SECRET_KEY: SecretStr = Field(default=SecretStr(""))
    VERISHADE_SESSION_COOKIE_NAME: str = "verishade_session"
    VERISHADE_CSRF_COOKIE_NAME: str = "verishade_csrf"
    VERISHADE_SESSION_TTL_MINUTES: int = Field(default=720, ge=5, le=43200)
    VERISHADE_SESSION_IDLE_TTL_MINUTES: int = Field(default=30, ge=2, le=1440)
    VERISHADE_COOKIE_SECURE: bool | None = None
    VERISHADE_COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
    VERISHADE_AUTH_RATE_LIMIT_PER_MINUTE: int = Field(default=10, ge=1, le=300)
    VERISHADE_REGISTRATION_RATE_LIMIT_PER_HOUR: int = Field(default=5, ge=1, le=200)
    VERISHADE_SCAN_RATE_LIMIT_PER_MINUTE: int = Field(default=20, ge=1, le=600)
    VERISHADE_DISCOVERY_DAILY_QUOTA_PER_USER: int = Field(default=10, ge=1, le=10000)
    VERISHADE_DISCOVERY_DAILY_GLOBAL_QUOTA: int = Field(default=100, ge=1, le=1000000)
    VERISHADE_INITIAL_ADMIN_EMAIL: str = ""

    # Phase 5 — Argon2id password hashing & verification concurrency bounds
    VERISHADE_ARGON2_MEMORY_KIB: int = Field(default=47104, ge=19456, le=262144)
    VERISHADE_ARGON2_TIME_COST: int = Field(default=2, ge=1, le=10)
    VERISHADE_ARGON2_PARALLELISM: int = Field(default=1, ge=1, le=8)
    VERISHADE_PASSWORD_VERIFY_CONCURRENCY: int = Field(default=4, ge=1, le=32)

    # Phase 5 — Trusted email delivery for password recovery (unavailable unless configured)
    VERISHADE_SMTP_HOST: str = ""
    VERISHADE_SMTP_PORT: int = Field(default=587, ge=1, le=65535)
    VERISHADE_SMTP_USERNAME: str = ""
    VERISHADE_SMTP_PASSWORD: SecretStr = Field(default=SecretStr(""))
    VERISHADE_SMTP_FROM_EMAIL: str = ""
    VERISHADE_SMTP_USE_TLS: bool = True
    VERISHADE_PASSWORD_RESET_TTL_MINUTES: int = Field(default=30, ge=5, le=1440)

    # Phase 6 (Stage 6.1) — Structured observability, trusted proxies & HTTP security headers
    VERISHADE_LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    VERISHADE_LOG_FORMAT: Literal["json", "text"] = "json"
    VERISHADE_TRUSTED_PROXIES: Annotated[list[str], NoDecode] = Field(default_factory=list)
    VERISHADE_CSP_POLICY: str = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    VERISHADE_HSTS_MAX_AGE_SECONDS: int = Field(default=31536000, ge=0, le=63072000)

    # Phase 6 (Stage 6.2) — Pluggable Evidence Artifact Vault (local & optional S3/MinIO)
    VERISHADE_VAULT_BACKEND: Literal["local", "s3"] = "local"
    VERISHADE_VAULT_LOCAL_DIR: str = "./data/evidence_vault"
    VERISHADE_RETAIN_ORIGINALS: bool = False
    VERISHADE_S3_ENDPOINT_URL: str = ""
    VERISHADE_S3_BUCKET: str = ""
    VERISHADE_S3_REGION: str = "us-east-1"
    VERISHADE_S3_ACCESS_KEY_ID: SecretStr = Field(default=SecretStr(""))
    VERISHADE_S3_SECRET_ACCESS_KEY: SecretStr = Field(default=SecretStr(""))
    VERISHADE_S3_KEY_PREFIX: str = "verishade-vault"
    VERISHADE_S3_PATH_STYLE: bool = True
    VERISHADE_S3_TIMEOUT_SECONDS: float = Field(default=15.0, gt=0.0, le=120.0)
    VERISHADE_S3_VERIFY_TLS: bool = True

    # Phase 6 (Stage 6.3B) — HMAC-signed cursor pagination
    VERISHADE_CURSOR_TTL_SECONDS: int = Field(default=3600, ge=60, le=86400)

    # Phase 6 (Stage 6.3C) — Durable background forensic jobs & worker controls
    VERISHADE_JOB_MAX_ATTEMPTS: int = Field(default=3, ge=1, le=10)
    VERISHADE_JOB_LEASE_SECONDS: int = Field(default=60, ge=15, le=600)
    VERISHADE_JOB_RETRY_BASE_SECONDS: int = Field(default=5, ge=1, le=300)
    VERISHADE_JOB_RETRY_MAX_SECONDS: int = Field(default=120, ge=5, le=3600)
    VERISHADE_JOB_RETENTION_DAYS: int = Field(default=30, ge=1, le=365)
    VERISHADE_MAX_ACTIVE_JOBS_PER_USER: int = Field(default=10, ge=1, le=200)
    VERISHADE_WORKER_CONCURRENCY: int = Field(default=2, ge=1, le=16)
    VERISHADE_WORKER_POLL_INTERVAL_SECONDS: float = Field(default=3.0, gt=0.2, le=60.0)
    VERISHADE_WORKER_HEARTBEAT_SECONDS: float = Field(default=20.0, gt=1.0, le=300.0)
    VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS: int = Field(default=60, ge=10, le=600)
    VERISHADE_WORKER_SHUTDOWN_GRACE_SECONDS: float = Field(default=30.0, ge=1.0, le=300.0)
    VERISHADE_STAGING_ORPHAN_MAX_AGE_HOURS: int = Field(default=24, ge=1, le=720)

    # Phase 7 — Experimental multi-signal image forensic analyzer feature flags (0.0 score impact)
    VERISHADE_ANALYZER_NOISE_RESIDUAL_ENABLED: bool = True
    VERISHADE_ANALYZER_JPEG_GHOST_ENABLED: bool = True
    VERISHADE_ANALYZER_COPY_MOVE_ENABLED: bool = False

    # Phase 9 (Stage 9.6) — Opt-in Level 2 Ed25519 detached signing for Portable Evidence Packages
    VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM: SecretStr = Field(default=SecretStr(""))
    VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE: str = ""
    VERISHADE_PACKAGE_SIGNING_KEY_ID: str = ""

    @field_validator("VERISHADE_ENV", "VERISHADE_LOG_FORMAT", "VERISHADE_VAULT_BACKEND", mode="before")
    @classmethod
    def _normalize_env(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("VERISHADE_LOG_LEVEL", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("CORS_ORIGINS", "VERISHADE_TRUSTED_PROXIES", mode="before")
    @classmethod
    def _parse_cors_origins(cls, value: object) -> list[str]:
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return []
            if raw.startswith("["):
                import json

                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    return [str(item).strip() for item in parsed if str(item).strip()]
            return [item.strip() for item in raw.split(",") if item.strip()]
        return []

    @property
    def is_production(self) -> bool:
        return self.VERISHADE_ENV == "production"

    @property
    def is_testing(self) -> bool:
        return self.VERISHADE_ENV == "testing"

    @property
    def is_development(self) -> bool:
        return self.VERISHADE_ENV == "development"

    @property
    def cookie_secure_effective(self) -> bool:
        if self.VERISHADE_COOKIE_SECURE is not None:
            return self.VERISHADE_COOKIE_SECURE
        return self.is_production

    @property
    def password_recovery_enabled(self) -> bool:
        return bool(self.VERISHADE_SMTP_HOST.strip() and self.VERISHADE_SMTP_FROM_EMAIL.strip())

    def trusted_proxy_networks(
        self,
    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        """Parse and validate configured reverse-proxy CIDRs/IPs, rejecting wildcard /0 ranges."""
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw_entry in self.VERISHADE_TRUSTED_PROXIES:
            candidate = raw_entry.strip()
            if not candidate:
                continue
            try:
                net = ipaddress.ip_network(candidate, strict=False)
            except ValueError as exc:
                raise ConfigurationError(
                    f"Configuration error: Invalid CIDR or IP in VERISHADE_TRUSTED_PROXIES ({candidate!r})."
                ) from exc
            if net.prefixlen == 0:
                raise ConfigurationError(
                    "Configuration error: Wildcard 0.0.0.0/0 and ::/0 ranges are forbidden in VERISHADE_TRUSTED_PROXIES."
                )
            networks.append(net)
        return tuple(networks)

    def validate_runtime_settings(self) -> None:
        """Validate security-critical configuration without exposing secret values."""
        anchors = self.VERISHADE_C2PA_TRUST_ANCHORS_FILE.strip()
        if anchors and not Path(anchors).is_file():
            raise ConfigurationError(
                "Configuration error: VERISHADE_C2PA_TRUST_ANCHORS_FILE does not point to a readable PEM file."
            )

        self.trusted_proxy_networks()

        csp = self.VERISHADE_CSP_POLICY.strip()
        if not csp or "\r" in csp or "\n" in csp:
            raise ConfigurationError(
                "Configuration error: VERISHADE_CSP_POLICY must be a non-empty single-line policy string."
            )

        if self.VERISHADE_VAULT_BACKEND == "local":
            if not self.VERISHADE_VAULT_LOCAL_DIR.strip():
                raise ConfigurationError(
                    "Configuration error: VERISHADE_VAULT_LOCAL_DIR must be configured when VERISHADE_VAULT_BACKEND=local."
                )
        elif self.VERISHADE_VAULT_BACKEND == "s3":
            endpoint = self.VERISHADE_S3_ENDPOINT_URL.strip()
            parsed_endpoint = urlparse(endpoint)
            if parsed_endpoint.scheme not in {"http", "https"} or not parsed_endpoint.netloc:
                raise ConfigurationError(
                    "Configuration error: VERISHADE_S3_ENDPOINT_URL must be a valid http:// or https:// URL when VERISHADE_VAULT_BACKEND=s3."
                )
            if not self.VERISHADE_S3_BUCKET.strip():
                raise ConfigurationError(
                    "Configuration error: VERISHADE_S3_BUCKET is required when VERISHADE_VAULT_BACKEND=s3."
                )
            if not self.VERISHADE_S3_ACCESS_KEY_ID.get_secret_value().strip() or not self.VERISHADE_S3_SECRET_ACCESS_KEY.get_secret_value().strip():
                raise ConfigurationError(
                    "Configuration error: VERISHADE_S3_ACCESS_KEY_ID and VERISHADE_S3_SECRET_ACCESS_KEY are required when VERISHADE_VAULT_BACKEND=s3."
                )
            if ".." in self.VERISHADE_S3_KEY_PREFIX:
                raise ConfigurationError(
                    "Configuration error: VERISHADE_S3_KEY_PREFIX cannot contain '..'."
                )

        smtp_host = self.VERISHADE_SMTP_HOST.strip()
        smtp_from = self.VERISHADE_SMTP_FROM_EMAIL.strip()
        if bool(smtp_host) != bool(smtp_from):
            raise ConfigurationError(
                "Configuration error: Both VERISHADE_SMTP_HOST and VERISHADE_SMTP_FROM_EMAIL must be set together to enable password recovery."
            )

        if "*" in self.CORS_ORIGINS:
            raise ConfigurationError(
                "Configuration error: Wildcard '*' in CORS_ORIGINS is forbidden when credentialed sessions are enabled."
            )

        if self.VERISHADE_COOKIE_SAMESITE == "none" and not self.cookie_secure_effective:
            raise ConfigurationError(
                "Configuration error: VERISHADE_COOKIE_SAMESITE='none' requires VERISHADE_COOKIE_SECURE=true."
            )

        # Stage 6.3C.4 cross-field worker & retry operational invariants
        if self.VERISHADE_JOB_RETRY_MAX_SECONDS < self.VERISHADE_JOB_RETRY_BASE_SECONDS:
            raise ConfigurationError(
                "Configuration error: VERISHADE_JOB_RETRY_MAX_SECONDS must be greater than or equal to VERISHADE_JOB_RETRY_BASE_SECONDS."
            )
        if self.VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS <= self.VERISHADE_WORKER_HEARTBEAT_SECONDS:
            raise ConfigurationError(
                "Configuration error: VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS must be strictly greater than VERISHADE_WORKER_HEARTBEAT_SECONDS."
            )

        if self.is_production:
            secret = self.VERISHADE_SECRET_KEY.get_secret_value().strip()
            if len(secret) < 32 or secret.lower() in _PLACEHOLDER_SECRETS:
                raise ConfigurationError(
                    "Configuration error: VERISHADE_SECRET_KEY must be configured with at least 32 non-placeholder characters when VERISHADE_ENV=production."
                )
            if not self.CORS_ORIGINS:
                raise ConfigurationError(
                    "Configuration error: CORS_ORIGINS must specify explicit origins (not '*') when VERISHADE_ENV=production."
                )
            if not self.cookie_secure_effective:
                raise ConfigurationError(
                    "Configuration error: VERISHADE_COOKIE_SECURE cannot be false when VERISHADE_ENV=production."
                )
            if self.VERISHADE_VAULT_BACKEND == "s3" and not self.VERISHADE_S3_VERIFY_TLS:
                raise ConfigurationError(
                    "Configuration error: VERISHADE_S3_VERIFY_TLS must be true when VERISHADE_ENV=production and VERISHADE_VAULT_BACKEND=s3."
                )


_cached_snapshot: tuple[tuple[str, str], ...] | None = None
_cached_settings: Settings | None = None


def get_settings() -> Settings:
    """Return cached typed settings, refreshing automatically if relevant env vars change."""
    global _cached_snapshot, _cached_settings
    snapshot = tuple(
        sorted(
            (key, value)
            for key, value in os.environ.items()
            if key.startswith(_ENV_CACHE_PREFIXES)
        )
    )
    if _cached_settings is None or snapshot != _cached_snapshot:
        _cached_settings = Settings()
        _cached_snapshot = snapshot
    return _cached_settings


settings = get_settings()
