"""Case management endpoints for organizing digital evidence investigations."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Request, Response, UploadFile, status
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from app.core.security import utc_now
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.models.batch import BatchStatusResponse
from app.models.comparison import PairwiseComparisonRequest, PairwiseComparisonResponse
from app.models.graph import CaseEvidenceGraphResponse
from app.models.intelligence import (
    CaseRelationshipInsightsResponse,
    RelationshipCategory,
    RelationshipRecomputeResponse,
)
from app.models.timeline import CaseTimelineResponse, TimestampAuthority
from app.models.case import (
    CaseCreateRequest,
    CaseDetail,
    CaseReviewState,
    CaseSummary,
    CaseUpdateRequest,
    RetentionHoldRequest,
)
from app.models.review import (
    CaseCollaboratorGrantRequest,
    CaseCollaboratorItem,
    CaseCollaboratorsResponse,
    CaseCollaboratorUpdateRequest,
    CaseNoteCreateRequest,
    CaseNoteItem,
    CaseNoteUpdateRequest,
    CaseReviewTransitionRequest,
    CaseReviewWorkspaceResponse,
    NoteCategory,
    ReviewTaskAssignRequest,
    ReviewTaskAssignmentResponse,
    ReviewTaskDecisionRequest,
)
from app.models.security import UserPublic
from app.routers.auth import get_current_user
from app.services.audit_logger import record_audit_event
from app.services.batch_service import list_case_batches
from app.services.case_collaboration import (
    authorize_case_access,
    count_active_collaborators_by_case_ids,
    grant_case_collaborator,
    list_case_collaborators,
    list_shared_case_roles_for_user,
    revoke_case_collaborator,
    update_case_collaborator_role,
)
from app.services.case_report import build_case_dossier_pdf
from app.services.case_review import (
    assign_case_review_task,
    create_case_note,
    delete_case_note,
    get_case_review_workspace,
    list_case_notes,
    transition_case_review_status,
    update_case_note,
    update_case_review_task,
)
from app.services.case_timeline import build_case_timeline
from app.services.evidence_comparison import compare_case_evidence_pair
from app.services.evidence_graph import build_case_evidence_graph
from app.services.investigation_intelligence import (
    get_case_relationship_insights,
    trigger_case_relationship_recompute,
)
from app.services.relationship_lifecycle import (
    invalidate_case_relationships_for_evidence_added,
    invalidate_case_relationships_for_evidence_removed,
)
from app.services.evidence_package import cleanup_temp_file, export_case_evidence_package
from app.services.pagination import (
    apply_keyset_filter,
    build_descending_keyset_clause,
    compute_filter_fingerprint,
    decode_cursor,
    encode_cursor,
    format_sort_spec,
    set_next_cursor_header,
)
from app.services.retention_hold import (
    case_has_active_hold,
    ensure_case_not_under_hold,
    ensure_investigation_not_under_hold,
)

router = APIRouter()

_SCAN_SUMMARY_PROJECTION = {
    "metadata.forensics.visualizations": 0,
    "provenance.assertions": 0,
    "provenance.validation_entries": 0,
    "discovery.sources": 0,
    "discovery.matches": 0,
    "discovery.timeline": 0,
    "discovery.context_analysis": 0,
    "discovery.cross_source_correlation": 0,
}


def _clean_title(raw_title: str) -> str:
    title = " ".join((raw_title or "").strip().split())
    if len(title) < 2 or len(title) > 160 or any(ord(ch) < 32 for ch in title):
        raise HTTPException(
            status_code=422,
            detail="Case title must be between 2 and 160 printable characters.",
        )
    return title


def _clean_description(raw_desc: str | None) -> str | None:
    if raw_desc is None:
        return None
    cleaned = raw_desc.strip()[:2000]
    return cleaned or None


def make_case_action(actor: UserPublic, action: str, detail: str) -> dict[str, Any]:
    return {
        "timestamp": utc_now(),
        "actor_id": actor.id,
        "actor_email": actor.email,
        "action": action,
        "detail": detail[:500],
    }


async def _get_owned_case(case_id: str, user: UserPublic, request: Request) -> dict[str, Any]:
    db = await mongodb.require_db()
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_owner",
        action="owner_admin",
    )
    return access.case_doc


async def _count_investigations_by_case_ids(
    db: Any,
    owner_by_case: dict[str, str],
) -> dict[str, int]:
    """Count owner-scoped investigations per case across owned and shared cases."""
    if not owner_by_case:
        return {}
    by_owner: dict[str, list[str]] = {}
    for cid, oid in owner_by_case.items():
        by_owner.setdefault(oid, []).append(cid)
    counts: dict[str, int] = {}
    for oid, cids in by_owner.items():
        pipeline = [
            {"$match": {"owner_id": oid, "case_id": {"$in": cids}}},
            {"$group": {"_id": "$case_id", "count": {"$sum": 1}}},
        ]
        rows = await db.analyses.aggregate(pipeline).to_list(length=len(cids))
        for row in rows:
            if row.get("_id") is not None:
                counts[str(row["_id"])] = int(row.get("count", 0))
    return counts


@router.post("", response_model=CaseDetail, status_code=status.HTTP_201_CREATED)
async def create_case(
    payload: CaseCreateRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    title = _clean_title(payload.title)
    description = _clean_description(payload.description)
    now = utc_now()
    case_id = str(uuid.uuid4())
    initial_action = make_case_action(user, "case_created", f"Created case '{title}'.")

    case_doc = {
        "_id": case_id,
        "owner_id": user.id,
        "title": title,
        "description": description,
        "status": "open",
        "review_status": "not_started",
        "review_state": {
            "status": "not_started",
            "version": 0,
            "updated_at": now,
            "updated_by_id": user.id,
            "updated_by_email": user.email,
            "summary": None,
        },
        "history": [initial_action],
        "created_at": now,
        "updated_at": now,
    }
    db = await mongodb.require_db()
    try:
        res = await db.cases.insert_one(case_doc)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if res is not None and getattr(res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Case record could not be durably persisted.")

    await record_audit_event(
        action="case.create",
        resource_type="case",
        resource_id=case_id,
        actor=user,
        request=request,
        details={"title": title},
    )
    return CaseDetail(**case_doc, investigation_count=0, investigations=[])


@router.get("", response_model=list[CaseSummary])
async def list_cases(
    response: Response,
    include_archived: bool = False,
    limit: int = 100,
    cursor: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    db = await mongodb.require_db()
    limit = max(1, min(limit, 200))
    shared_roles = await list_shared_case_roles_for_user(db, user.id)
    shared_case_ids = sorted(shared_roles.keys())

    if shared_case_ids:
        base_query: dict[str, Any] = {
            "$or": [
                {"owner_id": user.id},
                {"_id": {"$in": shared_case_ids}},
            ]
        }
    else:
        base_query = {"owner_id": user.id}
    if not include_archived:
        base_query["status"] = {"$ne": "archived"}

    sort_fields = [("updated_at", -1), ("_id", -1)]
    sort_spec = format_sort_spec(sort_fields)
    flt = compute_filter_fingerprint({"include_archived": bool(include_archived)})

    query = base_query
    if cursor is not None:
        decoded = decode_cursor(
            cursor,
            user_id=user.id,
            endpoint="cases",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
        )
        query = apply_keyset_filter(
            base_query,
            build_descending_keyset_clause("updated_at", decoded),
        )

    try:
        db_cursor = db.cases.find(query, {"history": 0}).sort(sort_fields).limit(limit + 1)
        docs = await db_cursor.to_list(length=limit + 1)
        has_more = len(docs) > limit
        page_docs = docs[:limit]
        owner_by_case = {str(doc["_id"]): str(doc.get("owner_id") or "") for doc in page_docs}
        case_ids = list(owner_by_case.keys())
        counts_by_case = await _count_investigations_by_case_ids(db, owner_by_case)
        collab_counts = await count_active_collaborators_by_case_ids(db, case_ids)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if has_more and page_docs:
        last_doc = page_docs[-1]
        next_cursor = encode_cursor(
            user_id=user.id,
            endpoint="cases",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
            timestamp=last_doc["updated_at"],
            record_id=str(last_doc["_id"]),
        )
        set_next_cursor_header(response, next_cursor)

    return [
        CaseSummary(
            **doc,
            access_role=(
                "case_owner"
                if doc.get("owner_id") == user.id
                else shared_roles.get(str(doc["_id"]), "case_viewer")
            ),
            collaborator_count=collab_counts.get(str(doc["_id"]), 0),
            investigation_count=counts_by_case.get(str(doc["_id"]), 0),
        )
        for doc in page_docs
    ]


@router.get("/{case_id}", response_model=CaseDetail)
async def get_case(
    case_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    db = await mongodb.require_db()
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_viewer",
        action="get_case",
    )
    case_doc = access.case_doc
    try:
        cursor = (
            db.analyses.find(
                {"owner_id": access.owner_id, "case_id": access.case_id},
                _SCAN_SUMMARY_PROJECTION,
            )
            .sort([("upload_timestamp", -1), ("_id", -1)])
            .limit(200)
        )
        investigations = await cursor.to_list(length=200)
        collab_counts = await count_active_collaborators_by_case_ids(db, [access.case_id])
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    return CaseDetail(
        **case_doc,
        access_role=access.role,
        collaborator_count=collab_counts.get(access.case_id, 0),
        investigation_count=len(investigations),
        investigations=investigations,
    )


@router.patch("/{case_id}", response_model=CaseDetail)
async def update_case(
    case_id: str,
    payload: CaseUpdateRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    case_doc = await _get_owned_case(case_id, user, request)
    updates: dict[str, Any] = {}
    changes: list[str] = []

    if payload.title is not None:
        cleaned_title = _clean_title(payload.title)
        if cleaned_title != case_doc.get("title"):
            updates["title"] = cleaned_title
            changes.append(f"renamed case to '{cleaned_title}'")
    if payload.description is not None:
        cleaned_desc = _clean_description(payload.description)
        if cleaned_desc != case_doc.get("description"):
            updates["description"] = cleaned_desc
            changes.append("updated case description")
    if payload.status is not None and payload.status != case_doc.get("status"):
        updates["status"] = payload.status
        changes.append(f"changed status to '{payload.status}'")

    if not updates:
        return await get_case(case_id, request, user)

    now = utc_now()
    history = list(case_doc.get("history") or [])
    history.append(make_case_action(user, "case_updated", "; ".join(changes).capitalize() + "."))
    updates["history"] = history[-200:]
    updates["updated_at"] = now

    db = await mongodb.require_db()
    try:
        await db.cases.update_one({"_id": case_id, "owner_id": user.id}, {"$set": updates})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    audit_action = "case.archive" if payload.status == "archived" else "case.update"
    await record_audit_event(
        action=audit_action,
        resource_type="case",
        resource_id=case_id,
        actor=user,
        request=request,
        details={"changes": changes, "status": updates.get("status", case_doc.get("status"))},
    )
    return await get_case(case_id, request, user)


@router.post("/{case_id}/investigations/{investigation_id}", response_model=CaseDetail)
async def attach_investigation_to_case(
    case_id: str,
    investigation_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    case_doc = await _get_owned_case(case_id, user, request)
    if case_doc.get("status") == "archived":
        raise HTTPException(
            status_code=400,
            detail="Reopen an archived case before attaching new investigations.",
        )

    db = await mongodb.require_db()
    try:
        scan_doc = await db.analyses.find_one({"_id": investigation_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not scan_doc or scan_doc.get("owner_id") != user.id:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    previous_case_id = scan_doc.get("case_id")
    if previous_case_id and previous_case_id != case_id:
        await ensure_investigation_not_under_hold(
            db,
            scan_doc,
            action="reassign_investigation",
            actor=user,
            request=request,
        )

    now = utc_now()
    history = list(case_doc.get("history") or [])
    history.append(
        make_case_action(
            user,
            "investigation_attached",
            f"Attached investigation '{scan_doc.get('filename', investigation_id)}' ({investigation_id}).",
        )
    )
    try:
        await db.analyses.update_one(
            {"_id": investigation_id, "owner_id": user.id},
            {"$set": {"case_id": case_id}},
        )
        await db.cases.update_one(
            {"_id": case_id, "owner_id": user.id},
            {"$set": {"history": history[-200:], "updated_at": now}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    await invalidate_case_relationships_for_evidence_added(
        db, user.id, case_id, investigation_id, reason="evidence_attached"
    )
    if previous_case_id and previous_case_id != case_id:
        await invalidate_case_relationships_for_evidence_removed(
            db, user.id, str(previous_case_id), investigation_id, reason="evidence_reassigned"
        )

    await record_audit_event(
        action="case.attach_investigation",
        resource_type="case",
        resource_id=case_id,
        actor=user,
        request=request,
        details={"investigation_id": investigation_id},
    )
    return await get_case(case_id, request, user)


@router.delete("/{case_id}/investigations/{investigation_id}", response_model=CaseDetail)
async def detach_investigation_from_case(
    case_id: str,
    investigation_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    case_doc = await _get_owned_case(case_id, user, request)
    await ensure_case_not_under_hold(
        case_doc,
        action="detach_investigation",
        actor=user,
        request=request,
    )
    db = await mongodb.require_db()
    try:
        scan_doc = await db.analyses.find_one({"_id": investigation_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not scan_doc or scan_doc.get("owner_id") != user.id or scan_doc.get("case_id") != case_id:
        raise HTTPException(status_code=404, detail="Investigation is not linked to this case.")

    now = utc_now()
    history = list(case_doc.get("history") or [])
    history.append(
        make_case_action(
            user,
            "investigation_detached",
            f"Removed investigation '{scan_doc.get('filename', investigation_id)}' ({investigation_id}) from case.",
        )
    )
    try:
        await db.analyses.update_one(
            {"_id": investigation_id, "owner_id": user.id},
            {"$set": {"case_id": None}},
        )
        await db.cases.update_one(
            {"_id": case_id, "owner_id": user.id},
            {"$set": {"history": history[-200:], "updated_at": now}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    await invalidate_case_relationships_for_evidence_removed(
        db, user.id, case_id, investigation_id, reason="evidence_detached"
    )

    await record_audit_event(
        action="case.detach_investigation",
        resource_type="case",
        resource_id=case_id,
        actor=user,
        request=request,
        details={"investigation_id": investigation_id},
    )
    return await get_case(case_id, request, user)


@router.post("/{case_id}/retention-hold", response_model=CaseDetail)
async def apply_case_retention_hold(
    case_id: str,
    payload: RetentionHoldRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Apply an audited retention hold to prevent deletion or unlinking of case evidence."""
    db = await mongodb.require_db()
    try:
        case_doc = await db.cases.find_one({"_id": case_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not case_doc:
        raise HTTPException(status_code=404, detail="Case not found.")

    is_owner = case_doc.get("owner_id") == user.id
    is_elevated_admin = user.role == "admin" and user.elevated_evidence_access
    if not is_owner and not is_elevated_admin:
        await record_audit_event(
            action="case.access_denied",
            resource_type="case",
            resource_id=case_id,
            actor=user,
            target_user_id=str(case_doc.get("owner_id") or ""),
            outcome="denied",
            request=request,
        )
        raise HTTPException(status_code=404, detail="Case not found.")

    if user.role not in {"analyst", "admin"}:
        await record_audit_event(
            action="case.retention_hold_apply_denied",
            resource_type="case",
            resource_id=case_id,
            actor=user,
            outcome="denied",
            request=request,
            details={"reason": "insufficient_role"},
            require_acknowledged=True,
        )
        raise HTTPException(
            status_code=403,
            detail="Only authorized analysts or administrators can apply retention holds.",
        )

    if case_has_active_hold(case_doc):
        raise HTTPException(status_code=409, detail="Case already has an active retention hold.")

    cleaned_reason = " ".join(payload.reason.strip().split())[:500]
    if len(cleaned_reason) < 12:
        raise HTTPException(status_code=422, detail="Retention hold reason must be at least 12 characters.")

    now = utc_now()
    hold_doc = {
        "active": True,
        "reason": cleaned_reason,
        "placed_by_id": user.id,
        "placed_by_email": user.email,
        "placed_by_role": user.role,
        "placed_at": now,
        "released_by_id": None,
        "released_by_email": None,
        "released_at": None,
        "release_reason": None,
    }
    history = list(case_doc.get("history") or [])
    history.append(
        make_case_action(
            user,
            "retention_hold_applied",
            f"Applied retention hold: {cleaned_reason}",
        )
    )

    try:
        res = await db.cases.update_one(
            {"_id": case_id},
            {"$set": {"retention_hold": hold_doc, "history": history[-200:], "updated_at": now}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if res is not None and getattr(res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Retention hold update was not acknowledged.")

    await record_audit_event(
        action="case.retention_hold_apply",
        resource_type="case",
        resource_id=case_id,
        actor=user,
        target_user_id=str(case_doc.get("owner_id") or ""),
        reason=cleaned_reason,
        request=request,
        details={"elevated_override": not is_owner},
        require_acknowledged=True,
    )

    updated = {**case_doc, "retention_hold": hold_doc, "history": history[-200:], "updated_at": now}
    try:
        cursor = (
            db.analyses.find(
                {"owner_id": case_doc.get("owner_id"), "case_id": case_id},
                _SCAN_SUMMARY_PROJECTION,
            )
            .sort([("upload_timestamp", -1), ("_id", -1)])
            .limit(200)
        )
        investigations = await cursor.to_list(length=200)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    return CaseDetail(**updated, investigation_count=len(investigations), investigations=investigations)


@router.post("/{case_id}/retention-hold/release", response_model=CaseDetail)
async def release_case_retention_hold(
    case_id: str,
    payload: RetentionHoldRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Release an active case retention hold according to RBAC and record a mandatory audit trail."""
    db = await mongodb.require_db()
    try:
        case_doc = await db.cases.find_one({"_id": case_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not case_doc:
        raise HTTPException(status_code=404, detail="Case not found.")

    is_owner = case_doc.get("owner_id") == user.id
    is_elevated_admin = user.role == "admin" and user.elevated_evidence_access
    if not is_owner and not is_elevated_admin:
        await record_audit_event(
            action="case.access_denied",
            resource_type="case",
            resource_id=case_id,
            actor=user,
            target_user_id=str(case_doc.get("owner_id") or ""),
            outcome="denied",
            request=request,
        )
        raise HTTPException(status_code=404, detail="Case not found.")

    if user.role not in {"analyst", "admin"}:
        await record_audit_event(
            action="case.retention_hold_release_denied",
            resource_type="case",
            resource_id=case_id,
            actor=user,
            outcome="denied",
            request=request,
            details={"reason": "insufficient_role"},
            require_acknowledged=True,
        )
        raise HTTPException(
            status_code=403,
            detail="Regular users cannot release retention holds.",
        )

    if not case_has_active_hold(case_doc):
        raise HTTPException(status_code=409, detail="Case does not have an active retention hold.")

    existing_hold = dict(case_doc.get("retention_hold") or {})
    if existing_hold.get("placed_by_role") == "admin" and user.role != "admin":
        await record_audit_event(
            action="case.retention_hold_release_denied",
            resource_type="case",
            resource_id=case_id,
            actor=user,
            outcome="denied",
            request=request,
            details={"reason": "admin_hold_requires_admin_release"},
            require_acknowledged=True,
        )
        raise HTTPException(
            status_code=403,
            detail="A retention hold placed by an administrator can only be released by an administrator.",
        )

    cleaned_reason = " ".join(payload.reason.strip().split())[:500]
    if len(cleaned_reason) < 12:
        raise HTTPException(status_code=422, detail="Release reason must be at least 12 characters.")

    now = utc_now()
    released_hold = {
        **existing_hold,
        "active": False,
        "released_by_id": user.id,
        "released_by_email": user.email,
        "released_at": now,
        "release_reason": cleaned_reason,
    }
    history = list(case_doc.get("history") or [])
    history.append(
        make_case_action(
            user,
            "retention_hold_released",
            f"Released retention hold: {cleaned_reason}",
        )
    )

    try:
        res = await db.cases.update_one(
            {"_id": case_id},
            {"$set": {"retention_hold": released_hold, "history": history[-200:], "updated_at": now}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if res is not None and getattr(res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Retention hold release was not acknowledged.")

    await record_audit_event(
        action="case.retention_hold_release",
        resource_type="case",
        resource_id=case_id,
        actor=user,
        target_user_id=str(case_doc.get("owner_id") or ""),
        reason=cleaned_reason,
        request=request,
        details={"elevated_override": not is_owner},
        require_acknowledged=True,
    )

    updated = {**case_doc, "retention_hold": released_hold, "history": history[-200:], "updated_at": now}
    try:
        cursor = (
            db.analyses.find(
                {"owner_id": case_doc.get("owner_id"), "case_id": case_id},
                _SCAN_SUMMARY_PROJECTION,
            )
            .sort([("upload_timestamp", -1), ("_id", -1)])
            .limit(200)
        )
        investigations = await cursor.to_list(length=200)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    return CaseDetail(**updated, investigation_count=len(investigations), investigations=investigations)


@router.delete("/{case_id}")
async def delete_case(
    case_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    case_doc = await _get_owned_case(case_id, user, request)
    await ensure_case_not_under_hold(
        case_doc,
        action="delete_case",
        actor=user,
        request=request,
    )
    db = await mongodb.require_db()
    try:
        # Unlink associated investigations and batches rather than silently deleting evidence records.
        await db.analyses.update_many(
            {"owner_id": user.id, "case_id": case_id},
            {"$set": {"case_id": None}},
        )
        if getattr(db, "case_batches", None) is not None:
            await db.case_batches.update_many(
                {"owner_id": user.id, "case_id": case_id},
                {"$set": {"case_id": None}},
            )
        for aux_name in ("case_notes", "case_review_tasks", "case_collaborators"):
            aux_col = getattr(db, aux_name, None)
            if aux_col is not None and callable(getattr(aux_col, "delete_many", None)):
                await aux_col.delete_many({"owner_id": user.id, "case_id": case_id})
        del_res = await db.cases.delete_one({"_id": case_id, "owner_id": user.id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if del_res is not None and getattr(del_res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Case deletion was not acknowledged.")

    await record_audit_event(
        action="case.delete",
        resource_type="case",
        resource_id=case_id,
        actor=user,
        request=request,
        details={"title": case_doc.get("title")},
        require_acknowledged=True,
    )
    return {"id": case_id, "state": "deleted"}


@router.get("/{case_id}/batches", response_model=list[BatchStatusResponse])
async def get_case_batches(
    case_id: str,
    request: Request,
    limit: int = 20,
    user: UserPublic = Depends(get_current_user),
):
    """List bounded, deterministically ordered investigation batches attached to an owned case."""
    db = await mongodb.require_db()
    return await list_case_batches(db, case_id, user=user, request=request, limit=limit)


@router.get("/{case_id}/graph", response_model=CaseEvidenceGraphResponse)
async def get_case_evidence_graph(
    case_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Derive an explainable, bounded, case-scoped Evidence Graph for an active case on demand."""
    db = await mongodb.require_db()
    return await build_case_evidence_graph(db, case_id, user=user, request=request)


@router.get("/{case_id}/intelligence/relationships", response_model=CaseRelationshipInsightsResponse)
async def get_case_intelligence_relationships(
    case_id: str,
    request: Request,
    category: RelationshipCategory | None = None,
    temporal_window_seconds: int = 3600,
    limit: int = 50,
    offset: int = 0,
    user: UserPublic = Depends(get_current_user),
):
    """Return bounded, paginated, explainable evidence relationship insights for an active authorized case."""
    db = await mongodb.require_db()
    return await get_case_relationship_insights(
        db,
        case_id,
        user=user,
        request=request,
        category=category,
        temporal_window_seconds=temporal_window_seconds,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/{case_id}/intelligence/relationships/recompute",
    response_model=RelationshipRecomputeResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def recompute_case_intelligence_relationships(
    case_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Schedule a deduplicated background recomputation of persisted relationship intelligence (owner/investigator)."""
    db = await mongodb.require_db()
    return await trigger_case_relationship_recompute(
        db,
        case_id,
        user=user,
        request=request,
    )


@router.get("/{case_id}/timeline", response_model=CaseTimelineResponse)
async def get_case_timeline(
    case_id: str,
    request: Request,
    authority: TimestampAuthority | None = None,
    user: UserPublic = Depends(get_current_user),
):
    """Derive an explainable, bounded, owner-scoped Forensic Timeline for an active case on demand."""
    db = await mongodb.require_db()
    return await build_case_timeline(db, case_id, user=user, request=request, authority=authority)


@router.post("/{case_id}/compare", response_model=PairwiseComparisonResponse)
async def compare_case_evidence(
    case_id: str,
    payload: PairwiseComparisonRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Compare two evidence items attached to an active owned case on demand."""
    db = await mongodb.require_db()
    return await compare_case_evidence_pair(db, case_id, payload, user=user, request=request)


@router.post("/{case_id}/verify-package")
async def verify_case_package(
    case_id: str,
    request: Request,
    file: UploadFile = File(...),
    user: UserPublic = Depends(get_current_user),
):
    """Verify an uploaded portable evidence package ZIP against its manifest."""
    import hashlib
    import io
    import json
    import zipfile

    await _get_owned_case(case_id, user, request)
    raw_bytes = await file.read(50 * 1024 * 1024 + 1)
    if len(raw_bytes) > 50 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Uploaded evidence package exceeds 50 MB limit.")

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise HTTPException(status_code=400, detail="Uploaded file is not a valid ZIP archive.") from exc

    with zf:
        names = zf.namelist()
        for name in names:
            if name.startswith("/") or name.startswith("\\") or ".." in name.split("/") or ".." in name.split("\\"):
                raise HTTPException(status_code=400, detail="Unsafe path detected in archive.")

        if "manifest.json" not in names:
            raise HTTPException(status_code=400, detail="Package is missing manifest.json.")

        try:
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Malformed manifest.json.") from exc

        artifacts = manifest.get("artifacts") if isinstance(manifest.get("artifacts"), list) else []
        results = []
        mismatches = 0
        missing = 0
        for item in artifacts:
            path = item.get("package_path") or item.get("path") or ""
            expected_sha = item.get("sha256")
            if not path or path not in names:
                missing += 1
                results.append({"path": path, "status": "missing", "match": False})
                continue
            computed = hashlib.sha256(zf.read(path)).hexdigest()
            match = bool(expected_sha and computed == expected_sha)
            if not match:
                mismatches += 1
            results.append({"path": path, "status": "verified" if match else "mismatch", "match": match})

        has_signature = "signature.json" in names
        status = "verified" if (mismatches == 0 and missing == 0) else "failed"

    await record_audit_event(
        action="case.verify_package",
        resource_type="case",
        resource_id=case_id,
        actor=user,
        request=request,
        details={"status": status, "artifact_count": len(results), "mismatches": mismatches, "missing": missing},
    )

    return {
        "case_id": case_id,
        "status": status,
        "integrity_level": "level_2_ed25519" if has_signature else "level_1_sha256",
        "signed": has_signature,
        "artifact_count": len(results),
        "mismatches": mismatches,
        "missing": missing,
        "artifacts": results,
        "epistemic_note": "Package verification establishes byte identity against the manifest, not image authenticity.",
    }


@router.post("/{case_id}/export-package")
async def export_case_package(
    case_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Export an active, owned case and its vault-verified evidence as a portable Level 1 or Level 2 ZIP package."""
    db = await mongodb.require_db()
    exported = await export_case_evidence_package(db, case_id, user=user, request=request)
    headers = {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "X-VeriShade-Package-Id": exported.package_id,
        "X-VeriShade-Manifest-SHA256": exported.manifest_sha256,
        "X-VeriShade-Integrity-Level": exported.integrity_level,
    }
    if exported.signing_key_sha256:
        headers["X-VeriShade-Signing-Key-SHA256"] = exported.signing_key_sha256
    return FileResponse(
        path=exported.temp_path,
        media_type="application/zip",
        filename=exported.download_filename,
        headers=headers,
        background=BackgroundTask(cleanup_temp_file, exported.temp_path),
    )


@router.get("/{case_id}/report")
async def download_case_dossier_report(
    case_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Generate and download a bounded Case-Level Forensic Dossier PDF for an active owned case."""
    db = await mongodb.require_db()
    dossier = await build_case_dossier_pdf(db, case_id, user=user, request=request)
    return Response(
        content=dossier.pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{dossier.filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-VeriShade-Report-SHA256": dossier.report_sha256,
        },
    )


@router.get("/{case_id}/review", response_model=CaseReviewWorkspaceResponse)
async def get_case_review(
    case_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Return bounded investigative review progress, derived tasks, and recent notes for an owned case."""
    db = await mongodb.require_db()
    return await get_case_review_workspace(db, case_id, user=user, request=request)


@router.patch("/{case_id}/review", response_model=CaseReviewState)
async def patch_case_review_status(
    case_id: str,
    payload: CaseReviewTransitionRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Transition an active owned case's investigative review status with optimistic concurrency."""
    db = await mongodb.require_db()
    return await transition_case_review_status(db, case_id, payload, user=user, request=request)


@router.get("/{case_id}/notes", response_model=list[CaseNoteItem])
async def get_case_notes(
    case_id: str,
    response: Response,
    request: Request,
    limit: int = 25,
    cursor: str | None = None,
    investigation_id: str | None = None,
    category: NoteCategory | None = None,
    user: UserPublic = Depends(get_current_user),
):
    """List bounded, keyset-paginated investigator notes for an owned case."""
    db = await mongodb.require_db()
    items, next_cursor = await list_case_notes(
        db,
        case_id,
        user=user,
        request=request,
        limit=limit,
        cursor=cursor,
        investigation_id=investigation_id,
        category=category,
    )
    if next_cursor:
        set_next_cursor_header(response, next_cursor)
    return items


@router.post("/{case_id}/notes", response_model=CaseNoteItem, status_code=status.HTTP_201_CREATED)
async def post_case_note(
    case_id: str,
    payload: CaseNoteCreateRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Record a structured investigator note attached to an active owned case."""
    db = await mongodb.require_db()
    return await create_case_note(db, case_id, payload, user=user, request=request)


@router.patch("/{case_id}/notes/{note_id}", response_model=CaseNoteItem)
async def patch_case_note(
    case_id: str,
    note_id: str,
    payload: CaseNoteUpdateRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Update an investigator note's content or category on an active owned case."""
    db = await mongodb.require_db()
    return await update_case_note(db, case_id, note_id, payload, user=user, request=request)


@router.delete("/{case_id}/notes/{note_id}")
async def remove_case_note(
    case_id: str,
    note_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Delete an investigator note unless the case is archived or under an active retention hold."""
    db = await mongodb.require_db()
    return await delete_case_note(db, case_id, note_id, user=user, request=request)


@router.get("/{case_id}/collaborators", response_model=CaseCollaboratorsResponse)
async def get_case_collaborators(
    case_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """List case owner and active collaborators for any authorized member of the case."""
    db = await mongodb.require_db()
    return await list_case_collaborators(db, case_id, user=user, request=request)


@router.post("/{case_id}/collaborators", response_model=CaseCollaboratorItem, status_code=status.HTTP_201_CREATED)
async def add_case_collaborator(
    case_id: str,
    payload: CaseCollaboratorGrantRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Authorize an existing active registered user as a case collaborator (owner-only)."""
    db = await mongodb.require_db()
    return await grant_case_collaborator(db, case_id, payload, user=user, request=request)


@router.patch("/{case_id}/collaborators/{target_user_id}", response_model=CaseCollaboratorItem)
async def patch_case_collaborator(
    case_id: str,
    target_user_id: str,
    payload: CaseCollaboratorUpdateRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Update an active collaborator's case role (owner-only)."""
    db = await mongodb.require_db()
    return await update_case_collaborator_role(db, case_id, target_user_id, payload, user=user, request=request)


@router.delete("/{case_id}/collaborators/{target_user_id}")
async def remove_case_collaborator(
    case_id: str,
    target_user_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Revoke a collaborator's access immediately and unassign their tasks on this case (owner-only)."""
    db = await mongodb.require_db()
    return await revoke_case_collaborator(db, case_id, target_user_id, user=user, request=request)


@router.patch("/{case_id}/review/tasks/{task_key:path}/assignment", response_model=ReviewTaskAssignmentResponse)
async def patch_case_review_task_assignment(
    case_id: str,
    task_key: str,
    payload: ReviewTaskAssignRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Assign, reassign, or unassign a derived review task to an authorized case member (owner-only)."""
    db = await mongodb.require_db()
    return await assign_case_review_task(db, case_id, task_key, payload, user=user, request=request)


@router.post("/{case_id}/review/tasks/{task_key:path}")
async def decide_case_review_task(
    case_id: str,
    task_key: str,
    payload: ReviewTaskDecisionRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Record an investigator decision (completed, dismissed, or reopened) for a derived review task."""
    db = await mongodb.require_db()
    return await update_case_review_task(db, case_id, task_key, payload, user=user, request=request)
