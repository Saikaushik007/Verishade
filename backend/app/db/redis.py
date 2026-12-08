"""Async Redis connection manager for rate limiting, quotas, and readiness probes."""

from __future__ import annotations

import logging
from typing import Any

import redis.asyncio as redis

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class RedisClient:
    client: Any = None

    async def connect(self, *, socket_timeout_override: float | None = None) -> bool:
        cfg = get_settings()
        connect_timeout = cfg.REDIS_CONNECT_TIMEOUT_SECONDS
        socket_timeout = (
            float(socket_timeout_override)
            if socket_timeout_override is not None
            else connect_timeout
        )
        self.client = redis.from_url(
            cfg.REDIS_URL,
            encoding="utf-8",
            decode_responses=True,
            protocol=2,
            socket_connect_timeout=connect_timeout,
            socket_timeout=socket_timeout,
        )
        reachable = await self.ping()
        if reachable:
            logger.info("Redis connectivity verified.")
        else:
            logger.warning(
                "Redis is not reachable at startup; production rate-limiting and paid-discovery quotas require Redis."
            )
        return reachable

    async def ping(self) -> bool:
        if self.client is None:
            return False
        if getattr(self.client, "_unavailable", False):
            return False
        ping_fn = getattr(self.client, "ping", None)
        if not callable(ping_fn):
            return False
        try:
            return bool(await ping_fn())
        except Exception:
            return False

    async def close(self) -> None:
        if self.client is not None:
            close_fn = getattr(self.client, "aclose", None) or getattr(self.client, "close", None)
            if callable(close_fn):
                await close_fn()
            self.client = None


redis_client = RedisClient()
