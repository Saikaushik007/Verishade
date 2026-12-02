"""Structured, secret-safe audit logging service for VeriShade Phase 5."""

from __future__ import annotations

import logging
import uuid
from typing import Any, Literal

from fastapi import HTTPException, Request

from app.core.security import client_ip, client_user_agent, utc_now
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.models.security import UserPublic

logger = logging.getLogger(__name__)

_REDACTED_KEY_PARTS = (
    "password",
    "secret",
    "token",
    "cookie",
    "credential",
    "authorization",
    "private_key",
    "csrf",
)


def _sanitize_details(value: Any, depth: int = 0) -> Any:
    if depth > 5:
        return "[omitted]"
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in list(value.items())[:50]:
            key_str = str(k)[:100]
            if any(marker in key_str.lower() for marker in _REDACTED_KEY_PARTS):
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = _sanitize_details(v, depth + 1)
        return cleaned
    if isinstance(value, list):
        return [_sanitize_details(item, depth + 1) for item in value[:50]]
    if isinstance(value, str):
        return value[:1000]
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return str(value)[:300]


async def record_audit_event(
    *,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    actor: UserPublic | None = None,
    actor_email_override: str | None = None,
    target_user_id: str | None = None,
    outcome: Literal["success", "denied", "failure"] = "success",
    reason: str | None = None,
    request: Request | None = None,
    details: dict[str, Any] | None = None,
    require_acknowledged: bool = False,
) -> str | None:
    """Persist an audit log record; fails closed when require_acknowledged=True."""
    db = await mongodb.require_db() if require_acknowledged else mongodb.db
    audit_collection = getattr(db, "audit_logs", None) if db is not None else None
    if audit_collection is None:
        if require_acknowledged:
            raise HTTPException(
                status_code=503,
                detail="Audit logging store is unavailable; privileged operation aborted.",
            )
        return None

    audit_id = str(uuid.uuid4())
    cleaned_reason = " ".join(reason.strip().split())[:500] if isinstance(reason, str) and reason.strip() else None
    entry = {
        "_id": audit_id,
        "timestamp": utc_now(),
        "actor_id": actor.id if actor else None,
        "actor_email": actor.email if actor else (actor_email_override[:254] if actor_email_override else None),
        "actor_role": actor.role if actor else None,
        "action": str(action)[:120],
        "resource_type": str(resource_type)[:80],
        "resource_id": str(resource_id)[:120] if resource_id else None,
        "target_user_id": str(target_user_id)[:120] if target_user_id else None,
        "outcome": outcome,
        "reason": cleaned_reason,
        "ip_address": client_ip(request) if request is not None else None,
        "user_agent": client_user_agent(request) if request is not None else None,
        "details": _sanitize_details(details or {}),
    }
    try:
        res = await audit_collection.insert_one(entry)
    except DB_EXCEPTIONS as exc:
        if require_acknowledged:
            raise_db_unavailable(exc)
        logger.warning("Audit event write failed (%s)", type(exc).__name__)
        return None

    if require_acknowledged and res is not None and getattr(res, "acknowledged", True) is False:
        raise HTTPException(
            status_code=503,
            detail="Audit log entry was not acknowledged; privileged operation aborted.",
        )
    return audit_id
