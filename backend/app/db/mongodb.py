"""Async MongoDB connection manager with active readiness checks and fail-closed helpers."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import HTTPException
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo.errors import PyMongoError

from app.core.config import get_settings

logger = logging.getLogger(__name__)

DB_UNAVAILABLE_DETAIL = (
    "Investigation database is unavailable. Evidence records cannot be read or persisted right now."
)


class MongoDB:
    client: AsyncIOMotorClient | None = None
    db: Any = None

    async def connect(self, *, ensure_indexes: bool = True) -> bool:
        cfg = get_settings()
        timeout_ms = cfg.MONGODB_CONNECT_TIMEOUT_MS
        self.client = AsyncIOMotorClient(
            cfg.MONGODB_URL,
            serverSelectionTimeoutMS=timeout_ms,
            connectTimeoutMS=timeout_ms,
            socketTimeoutMS=max(timeout_ms, 5000),
            tz_aware=True,
        )
        self.db = self.client[cfg.DATABASE_NAME]
        reachable = await self.ping()
        if reachable:
            if ensure_indexes:
                from app.db.indexes import ensure_security_indexes

                indexes_ok = await ensure_security_indexes(self.db)
                if not indexes_ok:
                    logger.error(
                        "MongoDB security index initialization failed (database=%s); readiness remains unavailable.",
                        cfg.DATABASE_NAME,
                    )
                    return False
                logger.info("MongoDB readiness verified (database=%s)", cfg.DATABASE_NAME)
        else:
            logger.warning(
                "MongoDB is not reachable at startup (database=%s); readiness probes and persistence routes will return 503 until MongoDB connects.",
                cfg.DATABASE_NAME,
            )
        return reachable

    async def ping(self) -> bool:
        if self.db is None:
            return False
        if getattr(self.db, "_unavailable", False):
            return False
        command_fn = getattr(self.db, "command", None)
        if callable(command_fn):
            try:
                response = await command_fn("ping")
                if isinstance(response, dict):
                    return bool(response.get("ok", 0))
                return True
            except Exception as exc:
                logger.warning("MongoDB ping check failed (%s)", type(exc).__name__)
                return False
        return True

    async def require_db(self) -> Any:
        """Return an active database handle or raise HTTP 503 so callers never degrade silently."""
        if not await self.ping():
            raise HTTPException(status_code=503, detail=DB_UNAVAILABLE_DETAIL)
        return self.db

    async def close(self) -> None:
        if self.client is not None:
            self.client.close()
            self.client = None
        self.db = None


def raise_db_unavailable(exc: Exception) -> None:
    """Translate low-level database driver errors into sanitized 503 responses."""
    logger.error("MongoDB persistence operation failed (%s)", type(exc).__name__)
    raise HTTPException(status_code=503, detail=DB_UNAVAILABLE_DETAIL) from exc


DB_EXCEPTIONS = (PyMongoError, OSError, ConnectionError, TimeoutError)

mongodb = MongoDB()
