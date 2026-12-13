"""Ownership enforcement, case-scoped collaborator read access, legacy quarantine, and audited elevated admin access."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request

from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.models.case import CaseAccessRole
from app.models.security import UserPublic
from app.services.audit_logger import record_audit_event
from app.services.evidence_graph import validate_case_id


@dataclass(frozen=True)
class AuthorizedInvestigationContext:
    doc: dict[str, Any]
    access_role: CaseAccessRole | str
    case_id: str | None
    owner_id: str | None
    via_collaborator: bool = False


def _validated_elevated_reason(request: Request) -> str | None:
    raw = request.headers.get("x-audit-reason")
    if not raw:
        return None
    cleaned = " ".join(raw.strip().split())
    if len(cleaned) < 12 or len(cleaned) > 500 or any(ord(ch) < 32 for ch in cleaned):
        return None
    return cleaned


async def fetch_authorized_investigation_with_context(
    investigation_id: str,
    *,
    user: UserPublic,
    request: Request,
    action: str,
    allow_elevated_admin: bool = True,
    allow_case_collaborator: bool = False,
    expected_case_id: str | None = None,
) -> AuthorizedInvestigationContext:
    """Load an investigation for its owner, an authorized case collaborator (read-only), or an elevated admin.

    Security invariants:
      - Collaborator access requires BOTH:
        1. The investigation has an authoritative persisted `owner_id` and `case_id` matching an existing case.
        2. The requesting user has an active `case_collaborators` record for that exact `(case_id, owner_id)`.
      - If `expected_case_id` is supplied, the investigation's persisted `case_id` must match it exactly.
      - Standalone scans (missing `case_id`), legacy unowned scans, revoked collaborators, and cross-case
        requests always fail closed with `404 Investigation not found.` (zero existence leakage).
    """
    clean_expected_case_id: str | None = None
    if expected_case_id is not None and expected_case_id.strip():
        clean_expected_case_id = validate_case_id(expected_case_id)

    db = await mongodb.require_db()
    try:
        doc = await db.analyses.find_one({"_id": investigation_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not doc:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    owner_id = doc.get("owner_id")
    raw_case_id = doc.get("case_id")
    doc_case_id = raw_case_id.strip() if isinstance(raw_case_id, str) and raw_case_id.strip() else None

    if owner_id and owner_id == user.id:
        if clean_expected_case_id is not None and doc_case_id != clean_expected_case_id:
            await record_audit_event(
                action=f"investigation.access_denied.{action}",
                resource_type="investigation",
                resource_id=investigation_id,
                actor=user,
                target_user_id=str(owner_id),
                outcome="denied",
                request=request,
                details={"reason": "case_membership_mismatch", "expected_case_id": clean_expected_case_id},
            )
            raise HTTPException(status_code=404, detail="Investigation not found.")
        return AuthorizedInvestigationContext(
            doc=doc,
            access_role="case_owner",
            case_id=doc_case_id,
            owner_id=str(owner_id),
            via_collaborator=False,
        )

    # Stage 10.4: Read-only case-scoped collaborator access (never granted on standalone or unowned scans)
    if allow_case_collaborator and owner_id and doc_case_id:
        if clean_expected_case_id is None or clean_expected_case_id == doc_case_id:
            collab_col = getattr(db, "case_collaborators", None)
            if collab_col is not None:
                try:
                    case_doc = await db.cases.find_one(
                        {"_id": doc_case_id, "owner_id": owner_id},
                        {"_id": 1, "owner_id": 1},
                    )
                    collab_doc = (
                        await collab_col.find_one(
                            {
                                "case_id": doc_case_id,
                                "owner_id": owner_id,
                                "user_id": user.id,
                                "status": "active",
                            }
                        )
                        if case_doc is not None
                        else None
                    )
                except DB_EXCEPTIONS as exc:
                    raise_db_unavailable(exc)

                if collab_doc and collab_doc.get("role") in {"case_viewer", "case_investigator"}:
                    return AuthorizedInvestigationContext(
                        doc=doc,
                        access_role=collab_doc["role"],
                        case_id=doc_case_id,
                        owner_id=str(owner_id),
                        via_collaborator=True,
                    )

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
        return AuthorizedInvestigationContext(
            doc=doc,
            access_role="elevated_admin",
            case_id=doc_case_id,
            owner_id=str(owner_id) if owner_id else None,
            via_collaborator=False,
        )

    await record_audit_event(
        action=f"investigation.access_denied.{action}",
        resource_type="investigation",
        resource_id=investigation_id,
        actor=user,
        target_user_id=str(owner_id) if owner_id else "quarantined_legacy",
        outcome="denied",
        request=request,
        details={"expected_case_id": clean_expected_case_id} if clean_expected_case_id else {},
    )
    # Return 404 so non-owners/revoked collaborators cannot enumerate whether an investigation UUID exists.
    raise HTTPException(status_code=404, detail="Investigation not found.")


async def fetch_authorized_investigation(
    investigation_id: str,
    *,
    user: UserPublic,
    request: Request,
    action: str,
    allow_elevated_admin: bool = True,
    allow_case_collaborator: bool = False,
    expected_case_id: str | None = None,
) -> dict[str, Any]:
    """Load an investigation only if owned by caller, authorized case collaborator (when opted in), or elevated admin."""
    ctx = await fetch_authorized_investigation_with_context(
        investigation_id,
        user=user,
        request=request,
        action=action,
        allow_elevated_admin=allow_elevated_admin,
        allow_case_collaborator=allow_case_collaborator,
        expected_case_id=expected_case_id,
    )
    return ctx.doc
