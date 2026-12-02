"""Idempotent MongoDB security, session, ownership, and TTL cleanup index definitions."""

from __future__ import annotations

import logging
from typing import Any

from pymongo import ASCENDING, DESCENDING

logger = logging.getLogger(__name__)


async def ensure_security_indexes(db: Any) -> bool:
    """Create required Phase 5 indexes when connected to a real MongoDB database."""
    if db is None:
        return False
    users = getattr(db, "users", None)
    if users is None or not callable(getattr(users, "create_index", None)):
        return False

    try:
        await db.users.create_index([("email_normalized", ASCENDING)], unique=True, name="uq_users_email_normalized")

        await db.sessions.create_index([("token_hash", ASCENDING)], unique=True, name="uq_sessions_token_hash")
        await db.sessions.create_index(
            [("user_id", ASCENDING), ("revoked_at", ASCENDING)],
            name="ix_sessions_user_revoked",
        )
        await db.sessions.create_index(
            [("expires_at", ASCENDING)],
            expireAfterSeconds=0,
            name="ttl_sessions_expires_at",
        )

        await db.password_reset_tokens.create_index(
            [("token_hash", ASCENDING)],
            unique=True,
            name="uq_password_reset_token_hash",
        )
        await db.password_reset_tokens.create_index(
            [("expires_at", ASCENDING)],
            expireAfterSeconds=0,
            name="ttl_password_reset_expires_at",
        )

        await db.analyses.create_index(
            [("owner_id", ASCENDING), ("upload_timestamp", DESCENDING)],
            name="ix_analyses_owner_uploaded",
        )
        await db.analyses.create_index(
            [("owner_id", ASCENDING), ("case_id", ASCENDING)],
            name="ix_analyses_owner_case",
        )

        await db.cases.create_index(
            [("owner_id", ASCENDING), ("updated_at", DESCENDING)],
            name="ix_cases_owner_updated",
        )

        await db.audit_logs.create_index(
            [("timestamp", DESCENDING)],
            name="ix_audit_logs_timestamp",
        )
        await db.audit_logs.create_index(
            [("actor_id", ASCENDING), ("timestamp", DESCENDING)],
            name="ix_audit_logs_actor_timestamp",
        )
        logger.info("MongoDB Phase 5 security indexes verified.")
        return True
    except Exception as exc:
        logger.warning("Could not ensure MongoDB indexes at startup (%s).", type(exc).__name__)
        return False
