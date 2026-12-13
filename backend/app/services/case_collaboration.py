"""Stage 10.2 Multi-Investigator Case Collaboration & Authorization Service.

Security & architectural invariants:
  - Case ownership (`owner_id`) remains the primary administrative authority.
  - Collaborators are explicitly authorized registered accounts (`case_viewer` or
    `case_investigator`) stored in the `case_collaborators` collection with a unique
    `(case_id, user_id)` key.
  - Non-owners without an active collaborator grant receive `404 Case not found.` on
    every case endpoint so unauthorized users cannot enumerate case existence.
  - Authorized collaborators attempting an action above their role receive `403` and
    an audited `case.permission_denied` event.
  - Revocation takes effect immediately on the next request because authorization
    checks live persisted collaborator state rather than cached session claims.
  - All writes are single-document atomic operations (MongoDB standalone compatible)
    with fail-closed mandatory audit persistence (`require_acknowledged=True`) and
    compensating rollback on audit failure.
  - Collaboration metadata never modifies evidence hashes, trust scores, or verdicts.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import logging
import re
from typing import Any
import uuid

from fastapi import HTTPException, Request
from pymongo.errors import DuplicateKeyError

from app.core.security import normalize_email, utc_now
from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.models.case import CaseAccessRole, CaseCollaboratorRole
from app.models.review import (
    CaseCollaboratorGrantRequest,
    CaseCollaboratorItem,
    CaseCollaboratorsResponse,
    CaseCollaboratorUpdateRequest,
)
from app.models.security import UserPublic
from app.services.audit_logger import record_audit_event
from app.services.evidence_graph import ACTIVE_GRAPH_CASE_STATUSES, validate_case_id

logger = logging.getLogger(__name__)

MAX_COLLABORATORS_PER_CASE = 50
_USER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,127}$")

_ROLE_RANK: dict[CaseAccessRole, int] = {
    "case_viewer": 1,
    "case_investigator": 2,
    "case_owner": 3,
}


@dataclass(frozen=True)
class CaseAccessContext:
    case_id: str
    case_doc: dict[str, Any]
    owner_id: str
    role: CaseAccessRole

    @property
    def is_owner(self) -> bool:
        return self.role == "case_owner"

    @property
    def can_write_review(self) -> bool:
        return self.role in {"case_owner", "case_investigator"}

    @property
    def can_manage_collaborators(self) -> bool:
        return self.role == "case_owner"

    @property
    def can_assign_tasks(self) -> bool:
        return self.role == "case_owner"


def _validate_user_id(user_id: str) -> str:
    if not isinstance(user_id, str):
        raise HTTPException(status_code=422, detail="Invalid user identifier.")
    cleaned = user_id.strip()
    if cleaned != user_id or not _USER_ID_RE.match(cleaned):
        raise HTTPException(status_code=422, detail="Invalid user identifier.")
    return cleaned


def _ensure_active_case(case_doc: dict[str, Any], *, operation: str) -> None:
    if case_doc.get("status") not in ACTIVE_GRAPH_CASE_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot {operation} on an archived case. Reopen the case first.",
        )


async def authorize_case_access(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
    required_role: CaseAccessRole = "case_viewer",
    action: str = "read",
) -> CaseAccessContext:
    """Enforce server-side case isolation and collaborator RBAC without leaking case existence."""
    clean_case_id = validate_case_id(case_id)
    try:
        case_doc = await db.cases.find_one({"_id": clean_case_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not case_doc:
        raise HTTPException(status_code=404, detail="Case not found.")

    owner_id = str(case_doc.get("owner_id") or "")
    resolved_role: CaseAccessRole | None = None

    if owner_id and owner_id == user.id:
        resolved_role = "case_owner"
    else:
        collab_col = getattr(db, "case_collaborators", None)
        if collab_col is not None:
            try:
                collab_doc = await collab_col.find_one(
                    {
                        "case_id": clean_case_id,
                        "user_id": user.id,
                        "status": "active",
                    }
                )
            except DB_EXCEPTIONS as exc:
                raise_db_unavailable(exc)
            if collab_doc and collab_doc.get("role") in {"case_viewer", "case_investigator"}:
                resolved_role = collab_doc["role"]

    if resolved_role is None:
        await record_audit_event(
            action="case.access_denied",
            resource_type="case",
            resource_id=clean_case_id,
            actor=user,
            target_user_id=owner_id,
            outcome="denied",
            request=request,
            details={"attempted_action": action},
        )
        # Return 404 so unauthorized or revoked users cannot distinguish non-existent vs forbidden cases.
        raise HTTPException(status_code=404, detail="Case not found.")

    if _ROLE_RANK[resolved_role] < _ROLE_RANK[required_role]:
        await record_audit_event(
            action="case.permission_denied",
            resource_type="case",
            resource_id=clean_case_id,
            actor=user,
            target_user_id=owner_id,
            outcome="denied",
            request=request,
            details={
                "attempted_action": action,
                "actual_role": resolved_role,
                "required_role": required_role,
            },
        )
        role_msg = (
            "Only the case owner can perform this administrative action."
            if required_role == "case_owner"
            else "Case investigator or owner permission is required for this action."
        )
        raise HTTPException(status_code=403, detail=role_msg)

    return CaseAccessContext(
        case_id=clean_case_id,
        case_doc=case_doc,
        owner_id=owner_id,
        role=resolved_role,
    )


async def list_shared_case_roles_for_user(db: Any, user_id: str) -> dict[str, CaseCollaboratorRole]:
    """Return a bounded map of {case_id: role} for active cases shared with user_id."""
    collab_col = getattr(db, "case_collaborators", None)
    if collab_col is None:
        return {}
    try:
        cursor = collab_col.find(
            {"user_id": user_id, "status": "active"},
            {"case_id": 1, "role": 1},
        ).limit(500)
        docs = await cursor.to_list(length=500)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    out: dict[str, CaseCollaboratorRole] = {}
    for doc in docs:
        cid = doc.get("case_id")
        role = doc.get("role")
        if isinstance(cid, str) and role in {"case_viewer", "case_investigator"}:
            out[cid] = role
    return out


async def count_active_collaborators_by_case_ids(
    db: Any,
    case_ids: list[str],
) -> dict[str, int]:
    """Count active collaborators per case in a single aggregation."""
    collab_col = getattr(db, "case_collaborators", None)
    if collab_col is None or not case_ids:
        return {}
    pipeline = [
        {"$match": {"case_id": {"$in": case_ids}, "status": "active"}},
        {"$group": {"_id": "$case_id", "count": {"$sum": 1}}},
    ]
    rows = await collab_col.aggregate(pipeline).to_list(length=len(case_ids))
    return {str(row["_id"]): int(row.get("count", 0)) for row in rows if row.get("_id") is not None}


async def lookup_user_identity(db: Any, user_id: str) -> tuple[str | None, str | None]:
    """Return (email, full_name) for a user_id if present in db.users."""
    users_col = getattr(db, "users", None)
    if users_col is None or not user_id:
        return None, None
    try:
        user_doc = await users_col.find_one({"_id": user_id}, {"email": 1, "full_name": 1})
    except DB_EXCEPTIONS:
        return None, None
    if not user_doc:
        return None, None
    return user_doc.get("email"), user_doc.get("full_name")


async def get_active_collaborators_for_case(
    db: Any,
    case_id: str,
    owner_id: str,
) -> list[CaseCollaboratorItem]:
    """Return active collaborators for a case sorted deterministically by granted_at ascending."""
    collab_col = getattr(db, "case_collaborators", None)
    if collab_col is None:
        return []
    try:
        cursor = (
            collab_col.find({"owner_id": owner_id, "case_id": case_id, "status": "active"})
            .sort([("granted_at", 1), ("_id", 1)])
            .limit(MAX_COLLABORATORS_PER_CASE)
        )
        docs = await cursor.to_list(length=MAX_COLLABORATORS_PER_CASE)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    return [CaseCollaboratorItem(**doc) for doc in docs]


async def is_authorized_case_member(
    db: Any,
    *,
    case_id: str,
    owner_id: str,
    target_user_id: str,
) -> tuple[bool, str | None, str | None]:
    """Check whether target_user_id is the case owner or an active collaborator.

    Returns (is_authorized, email, full_name).
    """
    if target_user_id == owner_id:
        email, full_name = await lookup_user_identity(db, owner_id)
        return True, email, full_name

    collab_col = getattr(db, "case_collaborators", None)
    if collab_col is None:
        return False, None, None
    try:
        collab_doc = await collab_col.find_one(
            {
                "case_id": case_id,
                "owner_id": owner_id,
                "user_id": target_user_id,
                "status": "active",
            }
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not collab_doc:
        return False, None, None
    return True, collab_doc.get("user_email"), collab_doc.get("user_full_name")


async def list_case_collaborators(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
) -> CaseCollaboratorsResponse:
    """List case owner and active collaborators for any authorized case member."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_viewer",
        action="list_collaborators",
    )
    owner_email, owner_full_name = await lookup_user_identity(db, access.owner_id)
    if not owner_email and access.is_owner:
        owner_email = user.email
        owner_full_name = user.full_name
    collaborators = await get_active_collaborators_for_case(db, access.case_id, access.owner_id)
    return CaseCollaboratorsResponse(
        case_id=access.case_id,
        owner_id=access.owner_id,
        owner_email=owner_email,
        owner_full_name=owner_full_name,
        access_role=access.role,
        can_manage_collaborators=access.can_manage_collaborators,
        collaborators=collaborators,
    )


async def grant_case_collaborator(
    db: Any,
    case_id: str,
    payload: CaseCollaboratorGrantRequest,
    *,
    user: UserPublic,
    request: Request,
) -> CaseCollaboratorItem:
    """Authorize an existing active registered user as a collaborator on an owned active case."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_owner",
        action="grant_collaborator",
    )
    _ensure_active_case(access.case_doc, operation="authorize collaborators")

    email_norm = normalize_email(payload.email)
    try:
        target_user = await db.users.find_one({"email_normalized": email_norm})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not target_user or not target_user.get("is_active", True):
        raise HTTPException(
            status_code=404,
            detail="No active registered VeriShade account matches that email address.",
        )

    target_user_id = str(target_user["_id"])
    if target_user_id == access.owner_id:
        raise HTTPException(
            status_code=422,
            detail="The case owner already holds full ownership permissions on this case.",
        )

    collab_col = getattr(db, "case_collaborators", None)
    if collab_col is None:
        raise HTTPException(status_code=503, detail="Case collaboration storage is unavailable.")

    query = {"case_id": access.case_id, "user_id": target_user_id}
    try:
        existing = await collab_col.find_one(query)
        active_count = await collab_col.count_documents(
            {"owner_id": access.owner_id, "case_id": access.case_id, "status": "active"}
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    already_active = bool(existing and existing.get("status") == "active")
    if not already_active and active_count >= MAX_COLLABORATORS_PER_CASE:
        raise HTTPException(
            status_code=400,
            detail=f"A case can have at most {MAX_COLLABORATORS_PER_CASE} active collaborators.",
        )

    now = utc_now()
    prev_snapshot = copy.deepcopy(existing) if existing is not None else None
    update_doc: dict[str, Any] = {
        "case_id": access.case_id,
        "owner_id": access.owner_id,
        "user_id": target_user_id,
        "user_email": str(target_user.get("email") or email_norm),
        "user_full_name": target_user.get("full_name"),
        "role": payload.role,
        "status": "active",
        "granted_by_id": user.id,
        "granted_by_email": user.email,
        "granted_at": existing["granted_at"] if already_active and existing.get("granted_at") else now,
        "updated_at": now,
        "revoked_at": None,
        "revoked_by_id": None,
        "revoked_by_email": None,
    }
    upsert_ops = {
        "$set": update_doc,
        "$setOnInsert": {
            "_id": str(uuid.uuid4()),
        },
    }

    was_inserted = False
    try:
        try:
            res = await collab_col.update_one(query, upsert_ops, upsert=True)
            was_inserted = getattr(res, "upserted_id", None) is not None
        except DuplicateKeyError:
            prev_snapshot = copy.deepcopy(await collab_col.find_one(query))
            await collab_col.update_one(query, {"$set": update_doc}, upsert=False)
            was_inserted = False
        saved_doc = await collab_col.find_one(query)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not saved_doc:
        raise HTTPException(status_code=503, detail="Collaborator authorization could not be confirmed.")

    try:
        await record_audit_event(
            action="case.collaborator_grant",
            resource_type="case",
            resource_id=access.case_id,
            actor=user,
            target_user_id=target_user_id,
            request=request,
            details={
                "collaborator_email": update_doc["user_email"],
                "role": payload.role,
                "reauthorized": bool(prev_snapshot and prev_snapshot.get("status") == "revoked"),
            },
            require_acknowledged=True,
        )
    except Exception:
        guarded_query = {**query, "updated_at": now}
        try:
            if was_inserted and prev_snapshot is None:
                await collab_col.delete_one(guarded_query)
            elif prev_snapshot is not None:
                restore = {k: v for k, v in prev_snapshot.items() if k != "_id"}
                await collab_col.update_one(guarded_query, {"$set": restore})
        except Exception as rb_exc:
            logger.error(
                "Failed compensating rollback for collaborator grant (case_id=%s, user_id=%s, error=%s)",
                access.case_id,
                target_user_id,
                type(rb_exc).__name__,
            )
        raise

    return CaseCollaboratorItem(**saved_doc)


async def update_case_collaborator_role(
    db: Any,
    case_id: str,
    target_user_id: str,
    payload: CaseCollaboratorUpdateRequest,
    *,
    user: UserPublic,
    request: Request,
) -> CaseCollaboratorItem:
    """Update an active collaborator's role on an owned active case with fail-closed audit."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_owner",
        action="update_collaborator_role",
    )
    _ensure_active_case(access.case_doc, operation="update collaborator permissions")
    clean_target_id = _validate_user_id(target_user_id)

    collab_col = getattr(db, "case_collaborators", None)
    if collab_col is None:
        raise HTTPException(status_code=503, detail="Case collaboration storage is unavailable.")

    query = {
        "case_id": access.case_id,
        "owner_id": access.owner_id,
        "user_id": clean_target_id,
        "status": "active",
    }
    try:
        existing = await collab_col.find_one(query)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not existing:
        raise HTTPException(status_code=404, detail="Active collaborator not found on this case.")

    if existing.get("role") == payload.role:
        return CaseCollaboratorItem(**existing)

    now = utc_now()
    prev_role = existing.get("role")
    prev_updated_at = existing.get("updated_at")
    try:
        res = await collab_col.update_one(
            query,
            {"$set": {"role": payload.role, "updated_at": now}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if res is not None and getattr(res, "matched_count", 1) == 0:
        raise HTTPException(status_code=404, detail="Active collaborator not found on this case.")

    try:
        await record_audit_event(
            action="case.collaborator_role_update",
            resource_type="case",
            resource_id=access.case_id,
            actor=user,
            target_user_id=clean_target_id,
            request=request,
            details={
                "collaborator_email": existing.get("user_email"),
                "from_role": prev_role,
                "to_role": payload.role,
            },
            require_acknowledged=True,
        )
    except Exception:
        try:
            await collab_col.update_one(
                {**query, "updated_at": now},
                {"$set": {"role": prev_role, "updated_at": prev_updated_at}},
            )
        except Exception as rb_exc:
            logger.error(
                "Failed compensating rollback for collaborator role update (case_id=%s, user_id=%s, error=%s)",
                access.case_id,
                clean_target_id,
                type(rb_exc).__name__,
            )
        raise

    return CaseCollaboratorItem(**{**existing, "role": payload.role, "updated_at": now})


async def revoke_case_collaborator(
    db: Any,
    case_id: str,
    target_user_id: str,
    *,
    user: UserPublic,
    request: Request,
) -> dict[str, Any]:
    """Revoke a collaborator's access immediately and unassign their open tasks on this case."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_owner",
        action="revoke_collaborator",
    )
    _ensure_active_case(access.case_doc, operation="revoke collaborator access")
    clean_target_id = _validate_user_id(target_user_id)

    collab_col = getattr(db, "case_collaborators", None)
    if collab_col is None:
        raise HTTPException(status_code=503, detail="Case collaboration storage is unavailable.")

    query = {
        "case_id": access.case_id,
        "owner_id": access.owner_id,
        "user_id": clean_target_id,
        "status": "active",
    }
    try:
        existing = await collab_col.find_one(query)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not existing:
        raise HTTPException(status_code=404, detail="Active collaborator not found on this case.")

    now = utc_now()
    prev_snapshot = copy.deepcopy(existing)
    try:
        res = await collab_col.update_one(
            query,
            {
                "$set": {
                    "status": "revoked",
                    "updated_at": now,
                    "revoked_at": now,
                    "revoked_by_id": user.id,
                    "revoked_by_email": user.email,
                }
            },
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if res is not None and getattr(res, "matched_count", 1) == 0:
        raise HTTPException(status_code=404, detail="Active collaborator not found on this case.")

    try:
        await record_audit_event(
            action="case.collaborator_revoke",
            resource_type="case",
            resource_id=access.case_id,
            actor=user,
            target_user_id=clean_target_id,
            request=request,
            details={
                "collaborator_email": existing.get("user_email"),
                "previous_role": existing.get("role"),
            },
            require_acknowledged=True,
        )
    except Exception:
        try:
            restore = {k: v for k, v in prev_snapshot.items() if k != "_id"}
            await collab_col.update_one(
                {"case_id": access.case_id, "user_id": clean_target_id, "updated_at": now},
                {"$set": restore},
            )
        except Exception as rb_exc:
            logger.error(
                "Failed compensating rollback for collaborator revoke (case_id=%s, user_id=%s, error=%s)",
                access.case_id,
                clean_target_id,
                type(rb_exc).__name__,
            )
        raise

    # Best-effort cleanup of any tasks currently assigned to the revoked collaborator so
    # revoked users never remain active assignees on open or persisted review tasks.
    tasks_col = getattr(db, "case_review_tasks", None)
    unassigned_count = 0
    if tasks_col is not None and callable(getattr(tasks_col, "update_many", None)):
        try:
            unassign_res = await tasks_col.update_many(
                {
                    "owner_id": access.owner_id,
                    "case_id": access.case_id,
                    "assigned_to_id": clean_target_id,
                },
                {
                    "$set": {
                        "assigned_to_id": None,
                        "assigned_to_email": None,
                        "assigned_to_name": None,
                        "assigned_by_id": None,
                        "assigned_by_email": None,
                        "assigned_at": None,
                        "assignment_status": "unassigned",
                        "updated_at": now,
                    }
                },
            )
            unassigned_count = int(getattr(unassign_res, "modified_count", 0) or 0)
        except Exception as exc:
            logger.warning(
                "Could not clear task assignments for revoked collaborator (case_id=%s, user_id=%s, error=%s)",
                access.case_id,
                clean_target_id,
                type(exc).__name__,
            )

    return {
        "status": "revoked",
        "case_id": access.case_id,
        "user_id": clean_target_id,
        "unassigned_tasks": unassigned_count,
    }
