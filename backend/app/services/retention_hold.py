"""Case retention hold enforcement and anti-bypass deletion guards (Stage 6.2)."""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException, Request

from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.models.security import UserPublic
from app.services.audit_logger import record_audit_event


def case_has_active_hold(case_doc: dict[str, Any] | None) -> bool:
    """Return True when a case document carries an active retention hold."""
    if not isinstance(case_doc, dict):
        return False
    hold = case_doc.get("retention_hold")
    return isinstance(hold, dict) and bool(hold.get("active"))


async def ensure_case_not_under_hold(
    case_doc: dict[str, Any],
    *,
    action: str,
    actor: UserPublic,
    request: Request,
) -> None:
    """Block deletion or unlinking of a case (or its evidence) while a retention hold is active."""
    if not case_has_active_hold(case_doc):
        return

    case_id = str(case_doc.get("_id") or "")
    await record_audit_event(
        action=f"retention_hold.blocked.{action}",
        resource_type="case",
        resource_id=case_id,
        actor=actor,
        outcome="denied",
        request=request,
        details={"hold_active": True},
        require_acknowledged=True,
    )
    raise HTTPException(
        status_code=409,
        detail=(
            "Operation blocked: this case is under an active retention hold. "
            "Release the retention hold before deleting or detaching protected evidence."
        ),
    )


async def ensure_investigation_not_under_hold(
    db: Any,
    doc: dict[str, Any],
    *,
    action: str,
    actor: UserPublic,
    request: Request,
) -> None:
    """Block deletion, discovery removal, or case reassignment of evidence under an active hold."""
    case_id = doc.get("case_id")
    if not case_id or getattr(db, "cases", None) is None:
        return

    try:
        case_doc = await db.cases.find_one({"_id": case_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not case_has_active_hold(case_doc):
        return

    investigation_id = str(doc.get("_id") or "")
    await record_audit_event(
        action=f"retention_hold.blocked.{action}",
        resource_type="investigation",
        resource_id=investigation_id,
        actor=actor,
        outcome="denied",
        request=request,
        details={"case_id": str(case_id), "hold_active": True},
        require_acknowledged=True,
    )
    raise HTTPException(
        status_code=409,
        detail=(
            "Operation blocked: this evidence belongs to a case under an active retention hold "
            "and cannot be deleted or moved until the hold is released."
        ),
    )
