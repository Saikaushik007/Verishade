"""Atomic Redis Lua rate limiting and paid external-discovery quota enforcement."""

from __future__ import annotations

import logging
import time
from threading import Lock
from typing import Any

from fastapi import HTTPException

from app.core.config import get_settings
from app.core.security import utc_now
from app.db.redis import redis_client

logger = logging.getLogger(__name__)

# Atomic single-key check-and-increment with TTL guarantee (Redis 7+ compatible).
SINGLE_WINDOW_LUA = """
local current = tonumber(redis.call('GET', KEYS[1]) or '0')
local limit = tonumber(ARGV[1])
local ttl = tonumber(ARGV[2])
if current >= limit then
    local rem = redis.call('TTL', KEYS[1])
    if rem < 0 then rem = ttl end
    return {0, current, rem}
end
local updated = redis.call('INCR', KEYS[1])
if updated == 1 or redis.call('TTL', KEYS[1]) < 0 then
    redis.call('EXPIRE', KEYS[1], ttl)
end
return {1, updated, redis.call('TTL', KEYS[1])}
"""

# Atomic dual-key check-and-increment for per-user + global project discovery quotas.
DUAL_DISCOVERY_QUOTA_LUA = """
local user_count = tonumber(redis.call('GET', KEYS[1]) or '0')
local global_count = tonumber(redis.call('GET', KEYS[2]) or '0')
local user_limit = tonumber(ARGV[1])
local global_limit = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
if global_count >= global_limit then
    local rem = redis.call('TTL', KEYS[2])
    if rem < 0 then rem = ttl end
    return {0, 'global_quota_exceeded', user_count, global_count, rem}
end
if user_count >= user_limit then
    local rem = redis.call('TTL', KEYS[1])
    if rem < 0 then rem = ttl end
    return {0, 'user_quota_exceeded', user_count, global_count, rem}
end
local new_user = redis.call('INCR', KEYS[1])
if new_user == 1 or redis.call('TTL', KEYS[1]) < 0 then
    redis.call('EXPIRE', KEYS[1], ttl)
end
local new_global = redis.call('INCR', KEYS[2])
if new_global == 1 or redis.call('TTL', KEYS[2]) < 0 then
    redis.call('EXPIRE', KEYS[2], ttl)
end
return {1, 'allowed', new_user, new_global, redis.call('TTL', KEYS[1])}
"""


class _DevMemoryQuotaStore:
    """Development/testing-only fallback when Redis is absent outside production."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._counters: dict[str, tuple[int, float]] = {}

    def clear(self) -> None:
        with self._lock:
            self._counters.clear()

    def _read_unlocked(self, key: str, now: float) -> tuple[int, float]:
        existing = self._counters.get(key)
        if existing is None or existing[1] <= now:
            return 0, 0.0
        return existing

    def check_and_increment(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int, int]:
        now = time.monotonic()
        with self._lock:
            count, exp = self._read_unlocked(key, now)
            if count >= limit:
                return False, count, max(1, int(exp - now))
            new_exp = exp if count > 0 else now + window_seconds
            new_count = count + 1
            self._counters[key] = (new_count, new_exp)
            return True, new_count, max(1, int(new_exp - now))

    def check_and_increment_dual(
        self,
        user_key: str,
        global_key: str,
        user_limit: int,
        global_limit: int,
        window_seconds: int,
    ) -> tuple[bool, str, int, int, int]:
        now = time.monotonic()
        with self._lock:
            u_count, u_exp = self._read_unlocked(user_key, now)
            g_count, g_exp = self._read_unlocked(global_key, now)
            if g_count >= global_limit:
                return False, "global_quota_exceeded", u_count, g_count, max(1, int(g_exp - now))
            if u_count >= user_limit:
                return False, "user_quota_exceeded", u_count, g_count, max(1, int(u_exp - now))
            next_u_exp = u_exp if u_count > 0 else now + window_seconds
            next_g_exp = g_exp if g_count > 0 else now + window_seconds
            self._counters[user_key] = (u_count + 1, next_u_exp)
            self._counters[global_key] = (g_count + 1, next_g_exp)
            return True, "allowed", u_count + 1, g_count + 1, max(1, int(next_u_exp - now))


dev_memory_quota_store = _DevMemoryQuotaStore()


async def _redis_eval_available() -> bool:
    if not await redis_client.ping():
        return False
    return callable(getattr(redis_client.client, "eval", None))


async def discovery_quota_available() -> tuple[bool, str | None]:
    """Return whether paid-discovery quota enforcement is operational."""
    cfg = get_settings()
    if await _redis_eval_available():
        return True, None
    if cfg.is_production:
        return (
            False,
            "Paid external discovery is disabled because Redis quota enforcement is unavailable.",
        )
    return True, None


async def enforce_rate_limit(
    *,
    scope: str,
    subject: str,
    limit: int,
    window_seconds: int,
    detail: str = "Rate limit exceeded. Please wait before retrying.",
) -> dict[str, Any]:
    """Enforce per-window rate limit via Redis Lua in production (dev-only memory fallback)."""
    cfg = get_settings()
    redis_key = f"verishade:rl:{scope}:{subject}"

    if await _redis_eval_available():
        try:
            raw = await redis_client.client.eval(
                SINGLE_WINDOW_LUA,
                1,
                redis_key,
                int(limit),
                int(window_seconds),
            )
            allowed = bool(int(raw[0]))
            current = int(raw[1])
            retry_after = max(1, int(raw[2]))
            backend = "redis_lua"
        except Exception as exc:
            logger.error("Redis Lua rate-limit execution failed (%s)", type(exc).__name__)
            if cfg.is_production:
                raise HTTPException(
                    status_code=503,
                    detail="Rate-limiting service is temporarily unavailable.",
                ) from exc
            allowed, current, retry_after = dev_memory_quota_store.check_and_increment(
                redis_key, limit, window_seconds
            )
            backend = "dev_memory"
    else:
        if cfg.is_production:
            raise HTTPException(
                status_code=503,
                detail="Rate-limiting service is unavailable in production.",
            )
        allowed, current, retry_after = dev_memory_quota_store.check_and_increment(
            redis_key, limit, window_seconds
        )
        backend = "dev_memory"

    if not allowed:
        logger.warning(
            "Request rate limit exceeded",
            extra={
                "event": "service.rate_limit_exceeded",
                "action": scope,
                "outcome": "denied",
            },
        )
        raise HTTPException(
            status_code=429,
            detail=detail,
            headers={"Retry-After": str(retry_after)},
        )
    return {"count": current, "limit": limit, "backend": backend}


async def consume_paid_discovery_quota(user_id: str) -> dict[str, Any]:
    """Atomically enforce both per-user and global daily quotas before any billable search."""
    cfg = get_settings()
    day_bucket = utc_now().strftime("%Y-%m-%d")
    user_key = f"verishade:quota:discovery:user:{user_id}:{day_bucket}"
    global_key = f"verishade:quota:discovery:global:{day_bucket}"
    user_limit = cfg.VERISHADE_DISCOVERY_DAILY_QUOTA_PER_USER
    global_limit = cfg.VERISHADE_DISCOVERY_DAILY_GLOBAL_QUOTA
    ttl_seconds = 86400

    if await _redis_eval_available():
        try:
            raw = await redis_client.client.eval(
                DUAL_DISCOVERY_QUOTA_LUA,
                2,
                user_key,
                global_key,
                int(user_limit),
                int(global_limit),
                ttl_seconds,
            )
            allowed = bool(int(raw[0]))
            reason = raw[1].decode("utf-8") if isinstance(raw[1], bytes) else str(raw[1])
            user_used = int(raw[2])
            global_used = int(raw[3])
            retry_after = max(1, int(raw[4]))
            backend = "redis_lua"
        except Exception as exc:
            logger.error("Redis Lua discovery quota check failed (%s)", type(exc).__name__)
            raise HTTPException(
                status_code=503,
                detail="External discovery is temporarily disabled because quota enforcement failed.",
            ) from exc
    else:
        if cfg.is_production:
            raise HTTPException(
                status_code=503,
                detail="External discovery is disabled because Redis quota enforcement is unavailable.",
            )
        allowed, reason, user_used, global_used, retry_after = dev_memory_quota_store.check_and_increment_dual(
            user_key,
            global_key,
            user_limit,
            global_limit,
            ttl_seconds,
        )
        backend = "dev_memory"

    if not allowed:
        logger.warning(
            "Paid discovery daily quota exceeded",
            extra={
                "event": "service.discovery_quota_exceeded",
                "action": reason,
                "actor_id": user_id,
                "outcome": "denied",
            },
        )
        msg = (
            "The project-wide daily external discovery quota has been reached."
            if reason == "global_quota_exceeded"
            else f"Your daily external discovery limit ({user_limit} billable searches) has been reached."
        )
        raise HTTPException(
            status_code=429,
            detail=msg,
            headers={"Retry-After": str(retry_after)},
        )

    return {
        "user_used": user_used,
        "user_limit": user_limit,
        "global_used": global_used,
        "global_limit": global_limit,
        "backend": backend,
    }
