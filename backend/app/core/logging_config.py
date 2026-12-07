"""Structured JSON logging, request-ID correlation, and sensitive-data redaction (Stage 6.1)."""

from __future__ import annotations

from contextvars import ContextVar, Token
from datetime import datetime, timezone
import json
import logging
import re
import sys
from typing import Any, TextIO
import uuid

from app.core.config import get_settings

_REQUEST_ID_CTX: ContextVar[str | None] = ContextVar("verishade_request_id", default=None)
_JOB_ID_CTX: ContextVar[str | None] = ContextVar("verishade_job_id", default=None)

# Strict safe ASCII pattern for incoming X-Request-ID headers (blocks CRLF/log injection & oversized headers).
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

_SENSITIVE_KEY_MARKERS = (
    "password",
    "secret",
    "token",
    "cookie",
    "csrf",
    "authorization",
    "api_key",
    "apikey",
    "x-api-key",
    "credential",
    "private_key",
)

# Keys whose names include safe words or telemetry labels that must not be false-positively masked.
_SAFE_EXACT_KEYS = frozenset(
    {
        "token_count",
        "csrf_enabled",
    }
)

# String-level scrubbing patterns so credentials/cookies/media never leak in free-form log messages.
_DATA_URI_RE = re.compile(
    r"(?i)data:[a-z0-9.+-]+/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=\s]+"
)
_CREDENTIAL_URI_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@'\"]*:[^/\s@'\"]*)@"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(authorization\s*[:=]\s*(?:bearer|basic|digest)?\s*|bearer\s+)([^\s,;'\"}]+)"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?i)\b(set-cookie|cookie)\s*:\s*([^\r\n]+)"
)
_JSON_SECRET_KV_RE = re.compile(
    r'(?i)"([^"]*(?:password|secret|token|cookie|csrf|api_key|apikey|x-api-key|authorization|credential|private_key)[^"]*)"\s*:\s*"[^"]*"'
)
_INLINE_SECRET_KV_RE = re.compile(
    r"(?i)\b(verishade_session|verishade_csrf|csrf_token|session_token|reset_token|api_key|apikey|x-api-key|x-csrf-token|password|current_password|new_password|secret|client_secret|smtp_password)\s*([=:])\s*([^\s,&;'\"\}]+)"
)
_ARGON2_HASH_RE = re.compile(r"\$argon2[a-z0-9]*\$[^\s'\"]+")

_STRUCTURED_EXTRA_FIELDS = (
    "event",
    "method",
    "path",
    "route_group",
    "status_code",
    "duration_ms",
    "client_ip",
    "actor_id",
    "investigation_id",
    "job_id",
    "action",
    "outcome",
    "error_type",
    "details",
)


def sanitize_request_id(header_value: str | None) -> str:
    """Validate incoming X-Request-ID or generate a fresh hex UUID when absent/unsafe."""
    if isinstance(header_value, str):
        candidate = header_value.strip()
        if candidate and _SAFE_REQUEST_ID_RE.fullmatch(candidate):
            return candidate
    return uuid.uuid4().hex


def get_request_id() -> str | None:
    """Return the active correlated request_id for the current async/thread context."""
    return _REQUEST_ID_CTX.get()


def set_request_id(request_id: str | None) -> Token[str | None]:
    """Bind request_id into the active contextvar and return its reset token."""
    return _REQUEST_ID_CTX.set(request_id)


def reset_request_id(token: Token[str | None]) -> None:
    """Restore previous request_id contextvar state."""
    _REQUEST_ID_CTX.reset(token)


def get_job_id() -> str | None:
    """Return the active correlated job_id for the current worker/request context."""
    return _JOB_ID_CTX.get()


def set_job_id(job_id: str | None) -> Token[str | None]:
    """Bind job_id into the active contextvar and return its reset token."""
    return _JOB_ID_CTX.set(job_id)


def reset_job_id(token: Token[str | None]) -> None:
    """Restore previous job_id contextvar state."""
    _JOB_ID_CTX.reset(token)


def is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in _SAFE_EXACT_KEYS:
        return False
    return any(marker in lowered for marker in _SENSITIVE_KEY_MARKERS)


def redact_log_string(text: str, *, max_length: int = 2000) -> str:
    """Scrub credentials, session/CSRF tokens, API keys, URIs, and base64 media from text."""
    if not text:
        return text
    scrubbed = _DATA_URI_RE.sub("[REDACTED_DATA_URI]", text)
    scrubbed = _CREDENTIAL_URI_RE.sub(r"\1[REDACTED]@", scrubbed)
    scrubbed = _JSON_SECRET_KV_RE.sub(r'"\1":"[REDACTED]"', scrubbed)
    scrubbed = _COOKIE_HEADER_RE.sub(r"\1: [REDACTED]", scrubbed)
    scrubbed = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _INLINE_SECRET_KV_RE.sub(r"\1\2[REDACTED]", scrubbed)
    scrubbed = _ARGON2_HASH_RE.sub("[REDACTED_HASH]", scrubbed)
    if len(scrubbed) > max_length:
        return f"{scrubbed[:max_length]}...[truncated]"
    return scrubbed


def redact_sensitive_data(value: Any, *, depth: int = 0) -> Any:
    """Recursively scrub sensitive keys, secret patterns, and raw binary media payloads."""
    if depth > 6:
        return "[omitted]"
    if value is None or isinstance(value, (int, float, bool)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "[REDACTED_BYTES]"
    if isinstance(value, str):
        return redact_log_string(value)
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in list(value.items())[:60]:
            key_str = str(k)[:120]
            if is_sensitive_key(key_str):
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = redact_sensitive_data(v, depth=depth + 1)
        return cleaned
    if isinstance(value, (list, tuple, set)):
        return [redact_sensitive_data(item, depth=depth + 1) for item in list(value)[:60]]
    return redact_log_string(str(value), max_length=400)


class RequestCorrelationFilter(logging.Filter):
    """Attach active request_id and job_id to every LogRecord across middleware, routes, workers, and services."""

    def filter(self, record: logging.LogRecord) -> bool:
        existing = getattr(record, "request_id", None)
        if not existing:
            record.request_id = get_request_id()
        existing_job = getattr(record, "job_id", None)
        if not existing_job:
            active_job = get_job_id()
            if active_job:
                record.job_id = active_job
        return True


class StructuredJsonFormatter(logging.Formatter):
    """Render LogRecords as single-line, secret-scrubbed JSON objects with request correlation."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        req_id = getattr(record, "request_id", None) or get_request_id()
        raw_message = record.getMessage()

        payload: dict[str, Any] = {
            "timestamp": ts,
            "level": record.levelname,
            "logger": record.name,
            "message": redact_log_string(raw_message),
            "request_id": req_id,
        }

        for field_name in _STRUCTURED_EXTRA_FIELDS:
            if hasattr(record, field_name):
                field_val = getattr(record, field_name)
                if field_val is not None:
                    if is_sensitive_key(field_name):
                        payload[field_name] = "[REDACTED]"
                    else:
                        payload[field_name] = redact_sensitive_data(field_val)

        if record.exc_info and record.exc_info[0] is not None:
            payload.setdefault("error_type", record.exc_info[0].__name__)
            if record.exc_info[1] is not None:
                payload["error_summary"] = redact_log_string(str(record.exc_info[1]), max_length=300)

        return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


class RedactingTextFormatter(logging.Formatter):
    """Human-readable development formatter that still enforces request_id correlation and redaction."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        req_id = getattr(record, "request_id", None) or get_request_id() or "-"
        msg = redact_log_string(record.getMessage())
        line = f"{ts} {record.levelname:<8} [{req_id}] {record.name}: {msg}"
        if record.exc_info and record.exc_info[0] is not None:
            err_type = record.exc_info[0].__name__
            err_summary = redact_log_string(str(record.exc_info[1] or ""), max_length=300)
            line = f"{line} (error_type={err_type} summary={err_summary})"
        return line


def build_log_handler(
    *,
    stream: TextIO | None = None,
    log_format: str | None = None,
) -> logging.StreamHandler[Any]:
    """Create a configured StreamHandler with request correlation and sensitive-data redaction."""
    cfg = get_settings()
    fmt = (log_format or cfg.VERISHADE_LOG_FORMAT).lower()
    handler = logging.StreamHandler(stream or sys.stdout)
    handler.addFilter(RequestCorrelationFilter())
    if fmt == "text":
        handler.setFormatter(RedactingTextFormatter())
    else:
        handler.setFormatter(StructuredJsonFormatter())
    return handler


def configure_logging(*, force: bool = False) -> None:
    """Configure structured application logging for the VeriShade `app` logger hierarchy."""
    cfg = get_settings()
    level = getattr(logging, cfg.VERISHADE_LOG_LEVEL, logging.INFO)
    app_logger = logging.getLogger("app")
    app_logger.setLevel(level)

    existing_tagged = [
        h for h in app_logger.handlers if getattr(h, "_verishade_structured", False)
    ]
    if existing_tagged and not force:
        # Refresh formatter/level if env settings changed across test cases.
        want_json = cfg.VERISHADE_LOG_FORMAT == "json"
        for handler in existing_tagged:
            handler.setLevel(level)
            is_json = isinstance(handler.formatter, StructuredJsonFormatter)
            if want_json and not is_json:
                handler.setFormatter(StructuredJsonFormatter())
            elif not want_json and is_json:
                handler.setFormatter(RedactingTextFormatter())
        return

    for handler in existing_tagged:
        app_logger.removeHandler(handler)

    handler = build_log_handler()
    handler.setLevel(level)
    setattr(handler, "_verishade_structured", True)
    app_logger.addHandler(handler)
    app_logger.propagate = False
