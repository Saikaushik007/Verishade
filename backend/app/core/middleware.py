"""Pure-ASGI observability, X-Request-ID correlation, and HTTP security middleware (Stage 6.1)."""

from __future__ import annotations

import logging
import time
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.config import get_settings
from app.core.logging_config import (
    redact_log_string,
    reset_request_id,
    sanitize_request_id,
    set_request_id,
)
from app.core.security import client_ip, request_is_https, trusted_origins
from app.services.telemetry import classify_route_group, operational_metrics

logger = logging.getLogger(__name__)

_LIVENESS_PATHS = frozenset({"/health/live", "/api/v1/health/live"})


def _apply_security_headers(
    headers: MutableHeaders,
    *,
    request: Request,
    request_id: str,
) -> None:
    cfg = get_settings()
    headers["X-Request-ID"] = request_id
    headers["Content-Security-Policy"] = cfg.VERISHADE_CSP_POLICY.strip()
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    headers["Cross-Origin-Opener-Policy"] = "same-origin"

    if cfg.VERISHADE_HSTS_MAX_AGE_SECONDS > 0 and (
        cfg.is_production or request_is_https(request)
    ):
        headers["Strict-Transport-Security"] = (
            f"max-age={cfg.VERISHADE_HSTS_MAX_AGE_SECONDS}; includeSubDomains"
        )

    path = request.url.path.lower()
    if (path.startswith("/api/v1/auth") or path.startswith("/api/v1/admin")) and (
        "cache-control" not in headers
    ):
        headers["Cache-Control"] = "no-store"


def _apply_fallback_cors_headers(headers: MutableHeaders, request: Request) -> None:
    """Ensure sanitized 500 error responses remain readable by trusted browser origins."""
    origin = request.headers.get("origin")
    if not origin:
        return
    normalized = origin.strip().rstrip("/").lower()
    if normalized in trusted_origins():
        headers["Access-Control-Allow-Origin"] = origin.strip()
        headers["Access-Control-Allow-Credentials"] = "true"
        headers["Access-Control-Expose-Headers"] = "X-Request-ID"
        headers["Vary"] = "Origin"


class ObservabilityAndSecurityMiddleware:
    """Outermost pure-ASGI middleware enforcing request IDs, security headers, metrics, and 500 sanitization."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        start_perf = time.perf_counter()
        request = Request(scope)
        request_id = sanitize_request_id(request.headers.get("x-request-id"))
        scope.setdefault("state", {})["request_id"] = request_id
        ctx_token = set_request_id(request_id)

        operational_metrics.inc_in_flight()
        response_started = False
        status_code = 500
        unhandled_exception = False

        async def send_wrapper(message: Message) -> None:
            nonlocal response_started, status_code
            if message["type"] == "http.response.start":
                response_started = True
                status_code = int(message.get("status", 200))
                headers = MutableHeaders(scope=message)
                _apply_security_headers(headers, request=request, request_id=request_id)
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception as exc:
            unhandled_exception = True
            status_code = 500
            duration_err_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            logger.error(
                "Unhandled server exception (%s)",
                type(exc).__name__,
                extra={
                    "event": "http.unhandled_exception",
                    "method": request.method,
                    "path": request.url.path,
                    "route_group": classify_route_group(request.url.path),
                    "status_code": 500,
                    "duration_ms": duration_err_ms,
                    "client_ip": client_ip(request),
                    "error_type": type(exc).__name__,
                    "details": {
                        "summary": redact_log_string(str(exc), max_length=240),
                    },
                },
            )
            if not response_started:
                fallback = JSONResponse(
                    status_code=500,
                    content={
                        "detail": "An internal server error occurred.",
                        "request_id": request_id,
                    },
                )
                fallback_headers = MutableHeaders(raw=fallback.raw_headers)
                _apply_fallback_cors_headers(fallback_headers, request)
                await fallback(scope, receive, send_wrapper)
        finally:
            duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            operational_metrics.dec_in_flight()
            group = operational_metrics.record_request(
                method=request.method,
                path=request.url.path,
                status_code=status_code,
                duration_ms=duration_ms,
                unhandled_exception=unhandled_exception,
            )

            log_extra: dict[str, Any] = {
                "event": "http.request",
                "method": request.method,
                "path": request.url.path,
                "route_group": group,
                "status_code": status_code,
                "duration_ms": duration_ms,
                "client_ip": client_ip(request),
            }
            if request.url.path in _LIVENESS_PATHS and status_code < 400:
                logger.debug("Liveness probe handled", extra=log_extra)
            elif status_code >= 500:
                if not unhandled_exception:
                    logger.error("HTTP request failed with server status", extra=log_extra)
            elif status_code >= 400:
                logger.warning("HTTP request rejected with client status", extra=log_extra)
            else:
                logger.info("HTTP request completed", extra=log_extra)

            reset_request_id(ctx_token)
