"""Structured, secret-safe audit logging service for VeriShade Phase 5."""

from __future__ import annotations

import logging
import uuid
from typing import Any, Literal

from fastapi import HTTPException, Request
from pymongo.errors import DuplicateKeyError

from app.core.logging_config import get_request_id, redact_sensitive_data
from app.core.security import client_ip, client_user_agent, utc_now
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.models.security import UserPublic

logger = logging.getLogger(__name__)


def _sanitize_details(value: Any, depth: int = 0) -> Any:
    return redact_sensitive_data(value, depth=depth)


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
    dedupe_key: str | None = None,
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
    req_id = (
        getattr(getattr(request, "state", None), "request_id", None)
        if request is not None
        else None
    ) or get_request_id()
    cleaned_reason = " ".join(reason.strip().split())[:500] if isinstance(reason, str) and reason.strip() else None
    entry = {
        "_id": audit_id,
        "timestamp": utc_now(),
        "request_id": str(req_id)[:128] if req_id else None,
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
    if isinstance(dedupe_key, str) and dedupe_key.strip():
        entry["dedupe_key"] = dedupe_key.strip()[:160]
    try:
        res = await audit_collection.insert_one(entry)
    except DuplicateKeyError:
        logger.info(
            "Audit event deduplicated by dedupe_key",
            extra={
                "event": "service.audit_deduplicated",
                "action": entry["action"],
                "outcome": outcome,
                "actor_id": entry["actor_id"],
            },
        )
        return None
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
    logger.info(
        "Audit event persisted",
        extra={
            "event": "service.audit_recorded",
            "action": entry["action"],
            "outcome": outcome,
            "actor_id": entry["actor_id"],
        },
    )
    return audit_id
