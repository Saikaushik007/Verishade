"""Ownership enforcement, legacy record quarantine, and audited elevated admin access."""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException, Request

from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.models.security import UserPublic
from app.services.audit_logger import record_audit_event


def _validated_elevated_reason(request: Request) -> str | None:
    raw = request.headers.get("x-audit-reason")
    if not raw:
        return None
    cleaned = " ".join(raw.strip().split())
    if len(cleaned) < 12 or len(cleaned) > 500 or any(ord(ch) < 32 for ch in cleaned):
        return None
    return cleaned


async def fetch_authorized_investigation(
    investigation_id: str,
    *,
    user: UserPublic,
    request: Request,
    action: str,
    allow_elevated_admin: bool = True,
) -> dict[str, Any]:
    """Load an investigation only if owned by caller or via audited, reason-gated elevated admin oversight."""
    db = await mongodb.require_db()
    try:
        doc = await db.analyses.find_one({"_id": investigation_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not doc:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    owner_id = doc.get("owner_id")
    if owner_id and owner_id == user.id:
        return doc

    # Non-owners (including ordinary admins without explicit elevated_evidence_access) cannot access
    # another user's private evidence or unowned legacy records.
    if allow_elevated_admin and user.role == "admin" and user.elevated_evidence_access:
        reason = _validated_elevated_reason(request)
        if not reason:
            await record_audit_event(
                action=f"admin.elevated_access_denied.{action}",
                resource_type="investigation",
                resource_id=investigation_id,
                actor=user,
                target_user_id=str(owner_id) if owner_id else "quarantined_legacy",
                outcome="denied",
                request=request,
                details={"missing_or_short_reason": True},
                require_acknowledged=True,
            )
            raise HTTPException(
                status_code=403,
                detail="Elevated evidence access requires a valid X-Audit-Reason header (12–500 characters).",
            )
        await record_audit_event(
            action=f"admin.elevated_access.{action}",
            resource_type="investigation",
            resource_id=investigation_id,
            actor=user,
            target_user_id=str(owner_id) if owner_id else "quarantined_legacy",
            reason=reason,
            request=request,
            details={"quarantined_legacy": owner_id is None},
            require_acknowledged=True,
        )
        return doc

    await record_audit_event(
        action=f"investigation.access_denied.{action}",
        resource_type="investigation",
        resource_id=investigation_id,
        actor=user,
        target_user_id=str(owner_id) if owner_id else "quarantined_legacy",
        outcome="denied",
        request=request,
    )
    # Return 404 so non-owners cannot enumerate whether an arbitrary investigation UUID exists.
    raise HTTPException(status_code=404, detail="Investigation not found.")
