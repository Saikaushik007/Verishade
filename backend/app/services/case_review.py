"""Stage 10.0 Investigator Workflow, Case Review Lifecycle, Notes & Derived Tasks Service.

Design & security invariants:
  - Administrative case lifecycle (`open`, `in_review`, `closed`, `archived`) remains
    distinct from investigative review progress (`not_started`, `in_progress`,
    `awaiting_review`, `reviewed`, `completed`).
  - Legacy case documents lacking `review_state` / `review_status` default safely to
    `not_started` (`version = 0`) without requiring a schema migration.
  - All mutations are single-document atomic writes (MongoDB standalone compatible),
    owner-scoped, rejected on archived cases (`400`), and fail-closed on required
    audit persistence (`require_acknowledged=True`).
  - Note deletion is blocked under active retention holds (`409`).
  - Cross-case investigation references in notes are rejected (`404`).
  - Derived review tasks come strictly from actual persisted data (`analyses`,
    Stage 8.2 Evidence Graph, Stage 8.4 Forensic Timeline, `case_notes`) and never
    modify forensic `trust_score`, verdicts, or original evidence artifacts.
"""

from __future__ import annotations

import copy
from datetime import datetime
import logging
import re
from typing import Any
import uuid

from fastapi import HTTPException, Request
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from app.core.security import utc_now
from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.models.case import CaseDetail, CaseReviewState, ReviewStatus
from app.models.review import (
    CaseNoteCreateRequest,
    CaseNoteItem,
    CaseNoteUpdateRequest,
    CaseReviewTransitionRequest,
    CaseReviewWorkspaceResponse,
    DerivedReviewTask,
    NoteCategory,
    ReviewTaskAssignRequest,
    ReviewTaskAssignmentResponse,
    ReviewTaskDecisionRequest,
    ReviewTaskSummary,
)
from app.models.security import UserPublic
from app.services.audit_logger import record_audit_event
from app.services.case_collaboration import (
    authorize_case_access,
    get_active_collaborators_for_case,
    is_authorized_case_member,
    lookup_user_identity,
)
from app.services.case_timeline import (
    MAX_TIMELINE_BATCHES,
    MAX_TIMELINE_EVENTS,
    TIMELINE_ANALYSIS_PROJECTION,
    TIMELINE_BATCH_PROJECTION,
    build_case_timeline_from_documents,
)
from app.services.evidence_graph import (
    ACTIVE_GRAPH_CASE_STATUSES,
    GRAPH_ANALYSIS_PROJECTION,
    MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES,
    build_evidence_graph_from_documents,
    validate_case_id,
)
from app.services.pagination import (
    apply_keyset_filter,
    build_descending_keyset_clause,
    compute_filter_fingerprint,
    decode_cursor,
    encode_cursor,
    format_sort_spec,
)
from app.services.retention_hold import case_has_active_hold, ensure_case_not_under_hold

logger = logging.getLogger(__name__)

MAX_REVIEW_ANALYSES = MAX_GRAPH_NODES  # 100
MAX_REVIEW_TASKS_RETURNED = 100
MAX_REVIEW_RECENT_NOTES = 20
MAX_REVIEW_NOTES_PAGE_LIMIT = 100

ALLOWED_REVIEW_TRANSITIONS: dict[ReviewStatus, list[ReviewStatus]] = {
    "not_started": ["in_progress"],
    "in_progress": ["awaiting_review", "reviewed", "not_started"],
    "awaiting_review": ["in_progress", "reviewed"],
    "reviewed": ["completed", "in_progress", "awaiting_review"],
    "completed": ["in_progress"],
}

REVIEW_ANALYSIS_PROJECTION: dict[str, int] = {
    **GRAPH_ANALYSIS_PROJECTION,
    **TIMELINE_ANALYSIS_PROJECTION,
    "correlation.concerns": 1,
    "correlation.contradictory": 1,
}

WORKFLOW_SCIENTIFIC_DISCLOSURES: tuple[str, ...] = (
    "Machine-generated forensic signals and derived review tasks are investigative aids, not human conclusions.",
    "Investigator notes are human-entered observations, not independently verified facts.",
    "Advancing or completing a case review does NOT establish media authenticity, authorship, or legal chain of custody.",
    "Missing C2PA provenance or EXIF metadata is informational context only and does NOT prove manipulation.",
    "Review progress, notes, and task decisions have zero impact on forensic trust scores or original evidence artifacts.",
)

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,127}$")
_TASK_KEY_RE = re.compile(r"^[a-z0-9_]+:[A-Za-z0-9_.:-]{1,140}$")


def normalize_review_state(case_doc: dict[str, Any]) -> CaseReviewState:
    """Safely normalize review_state for both Stage 10.0 and legacy case documents."""
    raw_state = case_doc.get("review_state")
    if isinstance(raw_state, dict):
        status = raw_state.get("status")
        if status in ALLOWED_REVIEW_TRANSITIONS:
            return CaseReviewState(
                status=status,
                version=int(raw_state.get("version") or 0),
                updated_at=raw_state.get("updated_at"),
                updated_by_id=raw_state.get("updated_by_id"),
                updated_by_email=raw_state.get("updated_by_email"),
                summary=raw_state.get("summary"),
            )
    legacy_status = case_doc.get("review_status")
    if legacy_status in ALLOWED_REVIEW_TRANSITIONS:
        return CaseReviewState(status=legacy_status, version=0)
    return CaseReviewState(status="not_started", version=0)


def _clean_text_block(raw: str, *, min_len: int, max_len: int, field_label: str) -> str:
    if not isinstance(raw, str):
        raise HTTPException(status_code=422, detail=f"{field_label} must be text.")
    cleaned = raw.strip()
    if len(cleaned) < min_len or len(cleaned) > max_len:
        raise HTTPException(
            status_code=422,
            detail=f"{field_label} must be between {min_len} and {max_len} characters.",
        )
    if any((ord(ch) < 32 and ch not in "\r\n\t") or ord(ch) == 127 for ch in cleaned):
        raise HTTPException(
            status_code=422,
            detail=f"{field_label} contains unsupported control characters.",
        )
    return cleaned


def _validate_identifier(value: str, *, label: str) -> str:
    if not isinstance(value, str):
        raise HTTPException(status_code=422, detail=f"Invalid {label}.")
    cleaned = value.strip()
    if cleaned != value or not _ID_RE.match(cleaned):
        raise HTTPException(status_code=422, detail=f"Invalid {label}.")
    return cleaned


def _validate_task_key(task_key: str) -> str:
    if not isinstance(task_key, str):
        raise HTTPException(status_code=422, detail="Invalid review task key.")
    cleaned = task_key.strip()
    if cleaned != task_key or not _TASK_KEY_RE.match(cleaned):
        raise HTTPException(status_code=422, detail="Invalid review task key.")
    return cleaned


def _ensure_active_case_for_mutation(case_doc: dict[str, Any], *, operation: str) -> None:
    if case_doc.get("status") not in ACTIVE_GRAPH_CASE_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot {operation} on an archived case. Reopen the case first.",
        )


def _derive_review_tasks(
    *,
    case_doc: dict[str, Any],
    analysis_docs: list[dict[str, Any]],
    batch_docs: list[dict[str, Any]],
    noted_investigation_ids: set[str],
    persisted_decisions: dict[str, dict[str, Any]],
    analyses_truncated: bool,
    batches_truncated: bool,
) -> tuple[list[DerivedReviewTask], str | None]:
    """Derive bounded outstanding review tasks strictly from actual persisted data."""
    raw_tasks: list[DerivedReviewTask] = []

    # 1. Per-investigation derived workflow gaps & machine-signal review items
    for doc in analysis_docs:
        inv_id = str(doc.get("_id") or "")
        fname = str(doc.get("filename") or "unknown")
        if not inv_id:
            continue

        if inv_id not in noted_investigation_ids:
            raw_tasks.append(
                DerivedReviewTask(
                    task_key=f"evidence_unreviewed:{inv_id}",
                    task_type="evidence_unreviewed",
                    priority="medium",
                    title=f"Review evidence: {fname}",
                    description="No investigator note references this attached evidence item yet.",
                    limitation="Absence of a note reflects workflow status only, not any forensic finding.",
                    source_kind="workflow_gap",
                    investigation_id=inv_id,
                    filename=fname,
                    target_tab="overview",
                )
            )

        corr = doc.get("correlation") if isinstance(doc.get("correlation"), dict) else {}
        concerns = corr.get("concerns") if isinstance(corr.get("concerns"), list) else []
        contradictory = corr.get("contradictory") if isinstance(corr.get("contradictory"), list) else []
        flagged_count = len(concerns) + len(contradictory)
        if flagged_count > 0:
            raw_tasks.append(
                DerivedReviewTask(
                    task_key=f"unresolved_concerns:{inv_id}",
                    task_type="unresolved_concerns",
                    priority="high",
                    title=f"Review {flagged_count} flagged forensic signal(s): {fname}",
                    description=(
                        f"Forensic pipeline recorded {len(concerns)} concern(s) and "
                        f"{len(contradictory)} contradictory indicator(s) requiring human evaluation."
                    ),
                    limitation="Machine-generated indicators are uncalibrated review cues, not proof of tampering.",
                    source_kind="machine_signal",
                    investigation_id=inv_id,
                    filename=fname,
                    target_tab="overview",
                )
            )

        prov = doc.get("provenance") if isinstance(doc.get("provenance"), dict) else {}
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        exif_dict = meta.get("exif") if isinstance(meta.get("exif"), dict) else {}
        forensics_exif = (
            meta.get("forensics", {}).get("exif")
            if isinstance(meta.get("forensics"), dict)
            and isinstance(meta.get("forensics", {}).get("exif"), dict)
            else {}
        )
        missing_parts: list[str] = []
        if not prov.get("manifest_found"):
            missing_parts.append("C2PA provenance manifest")
        if not exif_dict and not forensics_exif:
            missing_parts.append("EXIF metadata")
        if missing_parts:
            raw_tasks.append(
                DerivedReviewTask(
                    task_key=f"missing_context:{inv_id}",
                    task_type="missing_context",
                    priority="info",
                    title=f"Missing context ({', '.join(missing_parts)}): {fname}",
                    description=f"No {' or '.join(missing_parts)} was found on this file; document external source context if available.",
                    limitation="Missing provenance or metadata is common in benign re-saved/web images and does NOT prove manipulation.",
                    source_kind="workflow_gap",
                    investigation_id=inv_id,
                    filename=fname,
                    target_tab="overview",
                )
            )

    # 2. Case-level Evidence Graph & Forensic Timeline derived review items (only when active)
    disclosures: list[str] = []
    if analyses_truncated:
        disclosures.append(
            f"Case exceeds {MAX_REVIEW_ANALYSES} investigations; derived review tasks evaluate the newest {MAX_REVIEW_ANALYSES} items."
        )

    if analysis_docs and case_doc.get("status") in ACTIVE_GRAPH_CASE_STATUSES:
        graph = build_evidence_graph_from_documents(
            case_doc=case_doc,
            analysis_docs=analysis_docs,
            nodes_truncated=analyses_truncated,
            max_nodes=MAX_REVIEW_ANALYSES,
            max_edges=MAX_GRAPH_EDGES,
        )
        if graph.truncation.disclosure:
            disclosures.append(graph.truncation.disclosure)
        for edge in graph.edges[:20]:
            safe_edge_key = re.sub(r"[^A-Za-z0-9_.:-]+", "_", edge.id)[:120]
            raw_tasks.append(
                DerivedReviewTask(
                    task_key=f"graph_relationship_review:{safe_edge_key}",
                    task_type="graph_relationship_review",
                    priority="medium" if edge.relationship_type in {"exact_sha256", "perceptual_similarity"} else "info",
                    title=f"Inspect graph link ({edge.relationship_type})",
                    description=edge.explanation[:280],
                    limitation=edge.limitations[:240],
                    source_kind="machine_signal",
                    investigation_id=edge.source,
                    target_tab="graph",
                )
            )

        timeline = build_case_timeline_from_documents(
            case_doc=case_doc,
            analysis_docs=analysis_docs,
            batch_docs=batch_docs,
            analyses_truncated=analyses_truncated,
            batches_truncated=batches_truncated,
            max_analyses=MAX_REVIEW_ANALYSES,
            max_batches=MAX_TIMELINE_BATCHES,
            max_events=MAX_TIMELINE_EVENTS,
        )
        if timeline.truncation.disclosure:
            disclosures.append(timeline.truncation.disclosure)
        for note in timeline.chronology_notes[:15]:
            suffix = note.investigation_id or str(case_doc.get("_id") or "case")
            safe_suffix = re.sub(r"[^A-Za-z0-9_.:-]+", "_", f"{note.code}_{suffix}")[:120]
            raw_tasks.append(
                DerivedReviewTask(
                    task_key=f"chronology_review_cue:{safe_suffix}",
                    task_type="chronology_review_cue",
                    priority="high" if note.severity == "review" else "info",
                    title=f"Review chronology cue ({note.code})",
                    description=note.description[:280],
                    limitation=note.limitations[:240],
                    source_kind="machine_signal",
                    investigation_id=note.investigation_id,
                    target_tab="timeline",
                )
            )

    # Merge persisted investigator decisions (completed / dismissed / reopened)
    merged: list[DerivedReviewTask] = []
    seen_keys: set[str] = set()
    for task in raw_tasks:
        if task.task_key in seen_keys:
            continue
        seen_keys.add(task.task_key)
        decision = persisted_decisions.get(task.task_key)
        if decision is not None:
            assigned_to_id = decision.get("assigned_to_id")
            assignment_status = (
                decision.get("assignment_status")
                if decision.get("assignment_status") in {"unassigned", "assigned"}
                else ("assigned" if assigned_to_id else "unassigned")
            )
            task = task.model_copy(
                update={
                    "status": decision.get("status", "open"),
                    "resolution_note": decision.get("resolution_note"),
                    "assigned_to_id": assigned_to_id,
                    "assigned_to_email": decision.get("assigned_to_email"),
                    "assigned_to_name": decision.get("assigned_to_name"),
                    "assigned_by_id": decision.get("assigned_by_id"),
                    "assigned_by_email": decision.get("assigned_by_email"),
                    "assigned_at": decision.get("assigned_at"),
                    "assignment_status": assignment_status,
                    "completed_at": decision.get("completed_at"),
                    "completed_by_id": decision.get("completed_by_id"),
                    "completed_by_email": decision.get("completed_by_email"),
                    "updated_at": decision.get("updated_at"),
                    "updated_by_id": decision.get("updated_by_id"),
                    "updated_by_email": decision.get("updated_by_email"),
                }
            )
        merged.append(task)

    priority_rank = {"high": 0, "medium": 1, "info": 2}
    status_rank = {"open": 0, "completed": 1, "dismissed": 2}
    merged.sort(key=lambda t: (status_rank[t.status], priority_rank[t.priority], t.task_key))

    if len(merged) > MAX_REVIEW_TASKS_RETURNED:
        disclosures.append(
            f"Derived {len(merged)} review tasks; capped at top {MAX_REVIEW_TASKS_RETURNED} items."
        )
        merged = merged[:MAX_REVIEW_TASKS_RETURNED]

    return merged, (" ".join(disclosures) if disclosures else None)


async def get_case_review_workspace(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
) -> CaseReviewWorkspaceResponse:
    """Return bounded investigator review workspace state, derived tasks, collaborators, and recent notes."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_viewer",
        action="view_review_workspace",
    )
    clean_case_id = access.case_id
    case_doc = access.case_doc
    case_owner_id = access.owner_id
    owner_case_query = {"owner_id": case_owner_id, "case_id": clean_case_id}

    try:
        analyses_cursor = (
            db.analyses.find(owner_case_query, REVIEW_ANALYSIS_PROJECTION)
            .sort([("upload_timestamp", -1), ("_id", -1)])
            .limit(MAX_REVIEW_ANALYSES + 1)
        )
        raw_analyses = await analyses_cursor.to_list(length=MAX_REVIEW_ANALYSES + 1)

        batch_docs: list[dict[str, Any]] = []
        if getattr(db, "case_batches", None) is not None:
            batch_cursor = (
                db.case_batches.find(owner_case_query, TIMELINE_BATCH_PROJECTION)
                .sort([("created_at", -1), ("_id", -1)])
                .limit(MAX_TIMELINE_BATCHES + 1)
            )
            batch_docs = await batch_cursor.to_list(length=MAX_TIMELINE_BATCHES + 1)

        note_count = 0
        recent_note_docs: list[dict[str, Any]] = []
        noted_inv_ids: set[str] = set()
        if getattr(db, "case_notes", None) is not None:
            note_count = await db.case_notes.count_documents(owner_case_query)
            notes_cursor = (
                db.case_notes.find(owner_case_query)
                .sort([("created_at", -1), ("_id", -1)])
                .limit(MAX_REVIEW_RECENT_NOTES)
            )
            recent_note_docs = await notes_cursor.to_list(length=MAX_REVIEW_RECENT_NOTES)

            # Bounded lookup of referenced investigation IDs (capped at 500 recent linked notes)
            linked_cursor = (
                db.case_notes.find(
                    {**owner_case_query, "investigation_id": {"$ne": None}},
                    {"investigation_id": 1},
                )
                .sort([("created_at", -1), ("_id", -1)])
                .limit(500)
            )
            linked_docs = await linked_cursor.to_list(length=500)
            noted_inv_ids = {
                str(item["investigation_id"])
                for item in linked_docs
                if item.get("investigation_id")
            }

        persisted_decisions: dict[str, dict[str, Any]] = {}
        if getattr(db, "case_review_tasks", None) is not None:
            task_cursor = db.case_review_tasks.find(owner_case_query).limit(500)
            for tdoc in await task_cursor.to_list(length=500):
                tkey = tdoc.get("task_key")
                if isinstance(tkey, str):
                    persisted_decisions[tkey] = tdoc
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    collaborators = await get_active_collaborators_for_case(db, clean_case_id, case_owner_id)
    owner_email, _ = await lookup_user_identity(db, case_owner_id)
    if not owner_email and access.is_owner:
        owner_email = user.email

    analyses_truncated = len(raw_analyses) > MAX_REVIEW_ANALYSES
    selected_analyses = raw_analyses[:MAX_REVIEW_ANALYSES]
    filename_by_inv = {str(d["_id"]): str(d.get("filename") or "") for d in selected_analyses if d.get("_id")}

    tasks, truncation_disclosure = _derive_review_tasks(
        case_doc=case_doc,
        analysis_docs=selected_analyses,
        batch_docs=batch_docs[:MAX_TIMELINE_BATCHES],
        noted_investigation_ids=noted_inv_ids,
        persisted_decisions=persisted_decisions,
        analyses_truncated=analyses_truncated,
        batches_truncated=len(batch_docs) > MAX_TIMELINE_BATCHES,
    )

    assignee_by_inv: dict[str, tuple[str | None, str | None]] = {}
    for task in tasks:
        if task.investigation_id and task.assigned_to_id and task.investigation_id not in assignee_by_inv:
            assignee_by_inv[task.investigation_id] = (task.assigned_to_id, task.assigned_to_email)

    review_state = normalize_review_state(case_doc)
    is_archived = case_doc.get("status") not in ACTIVE_GRAPH_CASE_STATUSES
    can_write_review = access.can_write_review and not is_archived
    can_manage_collaborators = access.can_manage_collaborators and not is_archived
    can_assign_tasks = access.can_assign_tasks and not is_archived
    read_only = is_archived or not access.can_write_review
    allowed = [] if read_only else list(ALLOWED_REVIEW_TRANSITIONS[review_state.status])

    recent_notes = []
    for nd in recent_note_docs:
        inv_id_str = str(nd.get("investigation_id") or "")
        assigned_pair = assignee_by_inv.get(inv_id_str, (None, None))
        recent_notes.append(
            CaseNoteItem(
                **{
                    **nd,
                    "case_owner_id": nd.get("case_owner_id") or case_owner_id,
                    "case_owner_email": nd.get("case_owner_email") or owner_email,
                    "assigned_investigator_id": nd.get("assigned_investigator_id") or assigned_pair[0],
                    "assigned_investigator_email": nd.get("assigned_investigator_email") or assigned_pair[1],
                    "investigation_filename": filename_by_inv.get(inv_id_str)
                    or nd.get("investigation_filename"),
                }
            )
        )

    summary = ReviewTaskSummary(
        total=len(tasks),
        open=sum(1 for t in tasks if t.status == "open"),
        completed=sum(1 for t in tasks if t.status == "completed"),
        dismissed=sum(1 for t in tasks if t.status == "dismissed"),
    )

    return CaseReviewWorkspaceResponse(
        case_id=clean_case_id,
        case_title=str(case_doc.get("title") or ""),
        case_status=case_doc.get("status", "open"),
        case_owner_id=case_owner_id,
        case_owner_email=owner_email,
        access_role=access.role,
        can_write_review=can_write_review,
        can_manage_collaborators=can_manage_collaborators,
        can_assign_tasks=can_assign_tasks,
        read_only=read_only,
        retention_hold_active=case_has_active_hold(case_doc),
        review_state=review_state,
        allowed_transitions=allowed,
        trust_score_impact=0.0,
        note_count=note_count,
        recent_notes=recent_notes,
        tasks=tasks,
        task_summary=summary,
        collaborators=collaborators,
        truncation_disclosure=truncation_disclosure,
        scientific_disclosures=list(WORKFLOW_SCIENTIFIC_DISCLOSURES),
    )


async def transition_case_review_status(
    db: Any,
    case_id: str,
    payload: CaseReviewTransitionRequest,
    *,
    user: UserPublic,
    request: Request,
) -> CaseReviewState:
    """Atomically transition a case's investigative review status with optimistic concurrency and fail-closed audit."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_investigator",
        action="transition_review_status",
    )
    clean_case_id = access.case_id
    case_doc = access.case_doc
    case_owner_id = access.owner_id
    _ensure_active_case_for_mutation(case_doc, operation="update review progress")

    current_state = normalize_review_state(case_doc)
    target_status = payload.review_status

    if payload.expected_version is not None and payload.expected_version != current_state.version:
        raise HTTPException(
            status_code=409,
            detail="Case review state was modified concurrently. Refresh and retry.",
        )

    if target_status == current_state.status:
        raise HTTPException(
            status_code=422,
            detail=f"Case review status is already '{current_state.status}'.",
        )

    allowed = ALLOWED_REVIEW_TRANSITIONS[current_state.status]
    if target_status not in allowed:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Invalid review-state transition from '{current_state.status}' to '{target_status}'. "
                f"Allowed next states: {', '.join(allowed)}."
            ),
        )

    cleaned_summary = (
        _clean_text_block(payload.summary, min_len=2, max_len=500, field_label="Review transition summary")
        if payload.summary is not None and payload.summary.strip()
        else None
    )

    now = utc_now()
    next_version = current_state.version + 1
    next_state_doc: dict[str, Any] = {
        "status": target_status,
        "version": next_version,
        "updated_at": now,
        "updated_by_id": user.id,
        "updated_by_email": user.email,
        "summary": cleaned_summary,
    }

    action_entry = {
        "timestamp": now,
        "actor_id": user.id,
        "actor_email": user.email,
        "action": "review_status_changed",
        "detail": (
            f"Changed review status from '{current_state.status}' to '{target_status}'"
            + (f": {cleaned_summary}" if cleaned_summary else ".")
        )[:500],
    }
    had_review_state = "review_state" in case_doc
    had_review_status = "review_status" in case_doc
    had_history = "history" in case_doc
    had_updated_at = "updated_at" in case_doc
    prev_review_state = copy.deepcopy(case_doc.get("review_state"))
    prev_review_status = case_doc.get("review_status")
    prev_updated_at = case_doc.get("updated_at")
    history = list(case_doc.get("history") or [])
    prev_history = copy.deepcopy(history)
    history.append(action_entry)

    # Atomic optimistic-concurrency filter matching either current version or legacy missing review_state
    update_filter: dict[str, Any] = {"_id": clean_case_id, "owner_id": case_owner_id}
    if current_state.version == 0 and case_doc.get("review_state") is None:
        update_filter["review_state"] = {"$exists": False}
    else:
        update_filter["review_state.version"] = current_state.version

    try:
        res = await db.cases.update_one(
            update_filter,
            {
                "$set": {
                    "review_status": target_status,
                    "review_state": next_state_doc,
                    "history": history[-200:],
                    "updated_at": now,
                }
            },
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if res is not None and getattr(res, "matched_count", 1) == 0:
        raise HTTPException(
            status_code=409,
            detail="Case review state was modified concurrently. Refresh and retry.",
        )

    try:
        await record_audit_event(
            action="case.review_status_update",
            resource_type="case",
            resource_id=clean_case_id,
            actor=user,
            request=request,
            reason=cleaned_summary,
            details={
                "from_status": current_state.status,
                "to_status": target_status,
                "version": next_version,
            },
            require_acknowledged=True,
        )
    except Exception:
        # Compensating rollback restoring exact pre-mutation document shape (including $unset on legacy docs)
        # while guarding against overwriting any newer concurrent review transition.
        rollback_set: dict[str, Any] = {}
        rollback_unset: dict[str, str] = {}
        if had_review_state:
            rollback_set["review_state"] = prev_review_state
        else:
            rollback_unset["review_state"] = ""
        if had_review_status:
            rollback_set["review_status"] = prev_review_status
        else:
            rollback_unset["review_status"] = ""
        if had_history:
            rollback_set["history"] = prev_history[-200:]
        else:
            rollback_unset["history"] = ""
        if had_updated_at:
            rollback_set["updated_at"] = prev_updated_at
        else:
            rollback_unset["updated_at"] = ""

        rollback_ops: dict[str, Any] = {}
        if rollback_set:
            rollback_ops["$set"] = rollback_set
        if rollback_unset:
            rollback_ops["$unset"] = rollback_unset

        rollback_filter = {
            "_id": clean_case_id,
            "owner_id": case_owner_id,
            "review_state.version": next_version,
            "review_state.updated_at": now,
        }
        try:
            rb_res = await db.cases.update_one(rollback_filter, rollback_ops)
            if rb_res is not None and getattr(rb_res, "matched_count", 1) == 0:
                logger.warning(
                    "Skipped review-state audit rollback because a newer concurrent update occurred (case_id=%s, version=%d)",
                    clean_case_id,
                    next_version,
                )
        except Exception as rb_exc:
            logger.error(
                "Failed compensating rollback for case review transition (case_id=%s, version=%d, error=%s)",
                clean_case_id,
                next_version,
                type(rb_exc).__name__,
            )
        raise

    return CaseReviewState(**next_state_doc)


async def list_case_notes(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
    limit: int = 25,
    cursor: str | None = None,
    investigation_id: str | None = None,
    category: NoteCategory | None = None,
) -> tuple[list[CaseNoteItem], str | None]:
    """List case-scoped investigator notes using bounded signed keyset pagination."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_viewer",
        action="list_notes",
    )
    clean_case_id = access.case_id
    case_owner_id = access.owner_id
    bounded_limit = max(1, min(int(limit), MAX_REVIEW_NOTES_PAGE_LIMIT))

    base_query: dict[str, Any] = {"owner_id": case_owner_id, "case_id": clean_case_id}
    clean_inv_id: str | None = None
    if investigation_id is not None and investigation_id.strip():
        clean_inv_id = _validate_identifier(investigation_id, label="investigation_id")
        base_query["investigation_id"] = clean_inv_id
    if category is not None:
        base_query["category"] = category

    sort_fields = [("created_at", -1), ("_id", -1)]
    sort_spec = format_sort_spec(sort_fields)
    flt = compute_filter_fingerprint(
        {"case_id": clean_case_id, "investigation_id": clean_inv_id or "", "category": category or ""}
    )

    query = base_query
    if cursor is not None:
        decoded = decode_cursor(
            cursor,
            user_id=user.id,
            endpoint="case_notes",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
        )
        query = apply_keyset_filter(
            base_query,
            build_descending_keyset_clause("created_at", decoded),
        )

    try:
        db_cursor = db.case_notes.find(query).sort(sort_fields).limit(bounded_limit + 1)
        docs = await db_cursor.to_list(length=bounded_limit + 1)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    owner_email, _ = await lookup_user_identity(db, case_owner_id)
    if not owner_email and access.is_owner:
        owner_email = user.email

    has_more = len(docs) > bounded_limit
    page_docs = docs[:bounded_limit]
    next_cursor: str | None = None
    if has_more and page_docs:
        last_doc = page_docs[-1]
        next_cursor = encode_cursor(
            user_id=user.id,
            endpoint="case_notes",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
            timestamp=last_doc["created_at"],
            record_id=str(last_doc["_id"]),
        )

    return [
        CaseNoteItem(
            **{
                **doc,
                "case_owner_id": doc.get("case_owner_id") or case_owner_id,
                "case_owner_email": doc.get("case_owner_email") or owner_email,
            }
        )
        for doc in page_docs
    ], next_cursor


async def create_case_note(
    db: Any,
    case_id: str,
    payload: CaseNoteCreateRequest,
    *,
    user: UserPublic,
    request: Request,
) -> CaseNoteItem:
    """Create a case-isolated investigator note with author attribution and fail-closed audit logging."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_investigator",
        action="create_note",
    )
    content_str = (payload.content or "").strip()
    content_upper = content_str.upper()
    if (content_upper.startswith("[CASE_SIGNOFF:") or content_upper.startswith("[DISAGREEMENT_RESOLVED:")) and not access.is_owner:
        await record_audit_event(
            action="case.access_denied",
            resource_type="case",
            resource_id=case_id,
            actor=user,
            outcome="denied",
            request=request,
            details={"reason": "owner_only_signoff_or_resolution"},
        )
        raise HTTPException(
            status_code=403,
            detail="Only the case owner may record case sign-off or disagreement resolutions.",
        )
    clean_case_id = access.case_id
    case_doc = access.case_doc
    case_owner_id = access.owner_id
    _ensure_active_case_for_mutation(case_doc, operation="add investigator notes")

    cleaned_content = _clean_text_block(payload.content, min_len=2, max_len=2000, field_label="Note content")
    clean_inv_id: str | None = None
    inv_filename: str | None = None
    assigned_inv_id: str | None = None
    assigned_inv_email: str | None = None
    if payload.investigation_id is not None and payload.investigation_id.strip():
        clean_inv_id = _validate_identifier(payload.investigation_id, label="investigation_id")
        try:
            inv_doc = await db.analyses.find_one(
                {"_id": clean_inv_id, "owner_id": case_owner_id, "case_id": clean_case_id},
                {"_id": 1, "filename": 1},
            )
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        if not inv_doc:
            raise HTTPException(
                status_code=404,
                detail="Referenced investigation was not found in this case.",
            )
        inv_filename = str(inv_doc.get("filename") or "")
        if getattr(db, "case_review_tasks", None) is not None:
            try:
                assigned_task = await db.case_review_tasks.find_one(
                    {
                        "owner_id": case_owner_id,
                        "case_id": clean_case_id,
                        "task_key": {"$in": [f"evidence_unreviewed:{clean_inv_id}", f"unresolved_concerns:{clean_inv_id}"]},
                        "assigned_to_id": {"$ne": None},
                    }
                )
                if assigned_task:
                    assigned_inv_id = assigned_task.get("assigned_to_id")
                    assigned_inv_email = assigned_task.get("assigned_to_email")
            except DB_EXCEPTIONS:
                pass

    owner_email, _ = await lookup_user_identity(db, case_owner_id)
    if not owner_email and access.is_owner:
        owner_email = user.email

    now = utc_now()
    note_id = str(uuid.uuid4())
    note_doc: dict[str, Any] = {
        "_id": note_id,
        "case_id": clean_case_id,
        "owner_id": case_owner_id,
        "case_owner_id": case_owner_id,
        "case_owner_email": owner_email,
        "investigation_id": clean_inv_id,
        "investigation_filename": inv_filename,
        "assigned_investigator_id": assigned_inv_id,
        "assigned_investigator_email": assigned_inv_email,
        "category": payload.category,
        "content": cleaned_content,
        "author_id": user.id,
        "author_email": user.email,
        "author_full_name": user.full_name,
        "author_role": user.role,
        "author_case_role": access.role,
        "updated_by_id": user.id,
        "updated_by_email": user.email,
        "entered_by_human": True,
        "created_at": now,
        "updated_at": now,
    }

    try:
        res = await db.case_notes.insert_one(note_doc)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if res is not None and getattr(res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Investigator note could not be durably persisted.")

    try:
        await record_audit_event(
            action="case.note_create",
            resource_type="case_note",
            resource_id=note_id,
            actor=user,
            target_user_id=case_owner_id,
            request=request,
            details={
                "case_id": clean_case_id,
                "category": payload.category,
                "investigation_id": clean_inv_id,
                "author_case_role": access.role,
            },
            require_acknowledged=True,
        )
    except Exception:
        try:
            await db.case_notes.delete_one({"_id": note_id, "owner_id": case_owner_id})
        except Exception:
            pass
        raise

    return CaseNoteItem(**note_doc)


async def update_case_note(
    db: Any,
    case_id: str,
    note_id: str,
    payload: CaseNoteUpdateRequest,
    *,
    user: UserPublic,
    request: Request,
) -> CaseNoteItem:
    """Update an investigator note's content or category without altering original authorship."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_investigator",
        action="update_note",
    )
    clean_case_id = access.case_id
    case_doc = access.case_doc
    case_owner_id = access.owner_id
    _ensure_active_case_for_mutation(case_doc, operation="update investigator notes")
    clean_note_id = _validate_identifier(note_id, label="note_id")

    try:
        existing = await db.case_notes.find_one(
            {"_id": clean_note_id, "owner_id": case_owner_id, "case_id": clean_case_id}
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not existing:
        raise HTTPException(status_code=404, detail="Investigator note not found.")

    if not access.is_owner and existing.get("author_id") != user.id:
        await record_audit_event(
            action="case.permission_denied",
            resource_type="case_note",
            resource_id=clean_note_id,
            actor=user,
            target_user_id=str(existing.get("author_id") or case_owner_id),
            outcome="denied",
            request=request,
            details={"attempted_action": "update_note", "case_id": clean_case_id},
        )
        raise HTTPException(
            status_code=403,
            detail="Collaborators can only edit their own investigator notes.",
        )

    updates: dict[str, Any] = {}
    if payload.content is not None:
        updates["content"] = _clean_text_block(payload.content, min_len=2, max_len=2000, field_label="Note content")
    if payload.category is not None:
        updates["category"] = payload.category
    if not updates:
        raise HTTPException(status_code=422, detail="At least one field (content or category) must be provided.")

    now = utc_now()
    updates["updated_at"] = now
    updates["updated_by_id"] = user.id
    updates["updated_by_email"] = user.email
    try:
        await db.case_notes.update_one(
            {"_id": clean_note_id, "owner_id": case_owner_id, "case_id": clean_case_id},
            {"$set": updates},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    try:
        await record_audit_event(
            action="case.note_update",
            resource_type="case_note",
            resource_id=clean_note_id,
            actor=user,
            target_user_id=str(existing.get("author_id") or case_owner_id),
            request=request,
            details={"case_id": clean_case_id, "updated_fields": sorted(updates.keys())},
            require_acknowledged=True,
        )
    except Exception:
        try:
            await db.case_notes.update_one(
                {"_id": clean_note_id, "owner_id": case_owner_id, "case_id": clean_case_id},
                {
                    "$set": {
                        "content": existing["content"],
                        "category": existing["category"],
                        "updated_at": existing["updated_at"],
                        "updated_by_id": existing.get("updated_by_id"),
                        "updated_by_email": existing.get("updated_by_email"),
                    }
                },
            )
        except Exception:
            pass
        raise

    return CaseNoteItem(**{**existing, **updates})


async def delete_case_note(
    db: Any,
    case_id: str,
    note_id: str,
    *,
    user: UserPublic,
    request: Request,
) -> dict[str, Any]:
    """Delete an investigator note unless the case is archived or under an active retention hold."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_investigator",
        action="delete_note",
    )
    clean_case_id = access.case_id
    case_doc = access.case_doc
    case_owner_id = access.owner_id
    _ensure_active_case_for_mutation(case_doc, operation="delete investigator notes")
    await ensure_case_not_under_hold(case_doc, action="note_delete", actor=user, request=request)
    clean_note_id = _validate_identifier(note_id, label="note_id")

    try:
        existing = await db.case_notes.find_one(
            {"_id": clean_note_id, "owner_id": case_owner_id, "case_id": clean_case_id}
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not existing:
        raise HTTPException(status_code=404, detail="Investigator note not found.")

    if not access.is_owner and existing.get("author_id") != user.id:
        await record_audit_event(
            action="case.permission_denied",
            resource_type="case_note",
            resource_id=clean_note_id,
            actor=user,
            target_user_id=str(existing.get("author_id") or case_owner_id),
            outcome="denied",
            request=request,
            details={"attempted_action": "delete_note", "case_id": clean_case_id},
        )
        raise HTTPException(
            status_code=403,
            detail="Collaborators can only delete their own investigator notes.",
        )

    try:
        await db.case_notes.delete_one(
            {"_id": clean_note_id, "owner_id": case_owner_id, "case_id": clean_case_id}
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    try:
        await record_audit_event(
            action="case.note_delete",
            resource_type="case_note",
            resource_id=clean_note_id,
            actor=user,
            target_user_id=str(existing.get("author_id") or case_owner_id),
            request=request,
            details={"case_id": clean_case_id, "category": existing.get("category")},
            require_acknowledged=True,
        )
    except Exception:
        try:
            await db.case_notes.insert_one(existing)
        except Exception:
            pass
        raise

    return {"status": "deleted", "note_id": clean_note_id, "case_id": clean_case_id}


def _build_task_rollback_ops(
    pre_image: dict[str, Any],
    written_fields: set[str],
) -> dict[str, Any]:
    """Restore exact pre-image document shape, unsetting any fields newly introduced by the failed write."""
    restore_set = {k: v for k, v in pre_image.items() if k != "_id"}
    unset_keys = {k: "" for k in written_fields if k != "_id" and k not in pre_image}
    ops: dict[str, Any] = {}
    if restore_set:
        ops["$set"] = restore_set
    if unset_keys:
        ops["$unset"] = unset_keys
    return ops


async def _atomic_upsert_review_task(
    db: Any,
    *,
    query: dict[str, Any],
    update_doc: dict[str, Any],
    set_on_insert: dict[str, Any],
) -> dict[str, Any] | None:
    """Atomically upsert a review task and return its exact pre-mutation snapshot (None if newly inserted).

    Handles a concurrent first-time unique-index `DuplicateKeyError` race with a single bounded
    non-upsert `find_one_and_update(..., ReturnDocument.BEFORE)` so pre-image capture stays atomic.
    """
    upsert_ops: dict[str, Any] = {
        "$set": update_doc,
        "$inc": {"revision": 1},
        "$setOnInsert": set_on_insert,
    }
    try:
        return await db.case_review_tasks.find_one_and_update(
            query,
            upsert_ops,
            upsert=True,
            return_document=ReturnDocument.BEFORE,
        )
    except DuplicateKeyError:
        return await db.case_review_tasks.find_one_and_update(
            query,
            {"$set": update_doc, "$inc": {"revision": 1}},
            upsert=False,
            return_document=ReturnDocument.BEFORE,
        )


async def _rollback_review_task_write(
    db: Any,
    *,
    query: dict[str, Any],
    write_token: str,
    pre_image: dict[str, Any] | None,
    written_fields: set[str],
    case_id: str,
    task_key: str,
    operation: str,
) -> None:
    """Compensating rollback guarded by exact `write_token` so a newer concurrent write is never clobbered."""
    guarded_query = {**query, "write_token": write_token}
    try:
        if pre_image is None:
            rb_res = await db.case_review_tasks.delete_one(guarded_query)
            if rb_res is not None and getattr(rb_res, "deleted_count", 1) == 0:
                logger.warning(
                    "Skipped review-task insert rollback due to newer concurrent update (op=%s, case_id=%s, task_key=%s)",
                    operation,
                    case_id,
                    task_key,
                )
        else:
            rollback_ops = _build_task_rollback_ops(pre_image, written_fields)
            rb_res = await db.case_review_tasks.update_one(guarded_query, rollback_ops)
            if rb_res is not None and getattr(rb_res, "matched_count", 1) == 0:
                logger.warning(
                    "Skipped review-task update rollback due to newer concurrent update (op=%s, case_id=%s, task_key=%s)",
                    operation,
                    case_id,
                    task_key,
                )
    except Exception as rb_exc:
        logger.error(
            "Failed compensating rollback for review task (op=%s, case_id=%s, task_key=%s, error=%s)",
            operation,
            case_id,
            task_key,
            type(rb_exc).__name__,
        )


async def update_case_review_task(
    db: Any,
    case_id: str,
    task_key: str,
    payload: ReviewTaskDecisionRequest,
    *,
    user: UserPublic,
    request: Request,
) -> dict[str, Any]:
    """Record a durable investigator decision (completed/dismissed/open) for a derived review task."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_investigator",
        action="update_review_task",
    )
    clean_case_id = access.case_id
    case_doc = access.case_doc
    case_owner_id = access.owner_id
    _ensure_active_case_for_mutation(case_doc, operation="update review task decisions")
    clean_task_key = _validate_task_key(task_key)

    cleaned_note = (
        _clean_text_block(payload.resolution_note, min_len=2, max_len=500, field_label="Resolution note")
        if payload.resolution_note is not None and payload.resolution_note.strip()
        else None
    )

    now = utc_now()
    write_token = str(uuid.uuid4())
    query = {"owner_id": case_owner_id, "case_id": clean_case_id, "task_key": clean_task_key}

    if not access.is_owner:
        try:
            current_doc = await db.case_review_tasks.find_one(query)
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        if (
            current_doc is not None
            and current_doc.get("assigned_to_id")
            and current_doc.get("assigned_to_id") != user.id
        ):
            await record_audit_event(
                action="case.permission_denied",
                resource_type="case_review_task",
                resource_id=f"{clean_case_id}:{clean_task_key}"[:120],
                actor=user,
                target_user_id=str(current_doc.get("assigned_to_id")),
                outcome="denied",
                request=request,
                details={"attempted_action": "update_review_task", "case_id": clean_case_id},
            )
            raise HTTPException(
                status_code=403,
                detail="This review task is assigned to another investigator.",
            )

    update_doc: dict[str, Any] = {
        "owner_id": case_owner_id,
        "case_id": clean_case_id,
        "task_key": clean_task_key,
        "status": payload.status,
        "resolution_note": cleaned_note,
        "updated_at": now,
        "updated_by_id": user.id,
        "updated_by_email": user.email,
        "write_token": write_token,
    }
    if payload.status == "completed":
        update_doc["completed_at"] = now
        update_doc["completed_by_id"] = user.id
        update_doc["completed_by_email"] = user.email
    elif payload.status == "open":
        update_doc["completed_at"] = None
        update_doc["completed_by_id"] = None
        update_doc["completed_by_email"] = None

    set_on_insert = {
        "_id": str(uuid.uuid4()),
        "created_at": now,
        "assignment_status": "unassigned",
    }
    written_fields = set(update_doc.keys()) | {"revision"}

    try:
        pre_image = await _atomic_upsert_review_task(
            db,
            query=query,
            update_doc=update_doc,
            set_on_insert=set_on_insert,
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    # Guard against concurrent reassignment to another investigator between pre-check and atomic write.
    if (
        not access.is_owner
        and pre_image is not None
        and pre_image.get("assigned_to_id")
        and pre_image.get("assigned_to_id") != user.id
    ):
        await _rollback_review_task_write(
            db,
            query=query,
            write_token=write_token,
            pre_image=pre_image,
            written_fields=written_fields,
            case_id=clean_case_id,
            task_key=clean_task_key,
            operation="decision_reassigned_race",
        )
        raise HTTPException(
            status_code=403,
            detail="This review task is assigned to another investigator.",
        )

    try:
        await record_audit_event(
            action="case.review_task_update",
            resource_type="case_review_task",
            resource_id=f"{clean_case_id}:{clean_task_key}"[:120],
            actor=user,
            target_user_id=case_owner_id,
            request=request,
            reason=cleaned_note,
            details={
                "case_id": clean_case_id,
                "task_key": clean_task_key,
                "status": payload.status,
                "actor_case_role": access.role,
            },
            require_acknowledged=True,
        )
    except Exception:
        await _rollback_review_task_write(
            db,
            query=query,
            write_token=write_token,
            pre_image=pre_image,
            written_fields=written_fields,
            case_id=clean_case_id,
            task_key=clean_task_key,
            operation="decision_audit_failure",
        )
        raise

    return {
        "case_id": clean_case_id,
        "task_key": clean_task_key,
        "status": payload.status,
        "resolution_note": cleaned_note,
        "completed_at": update_doc["completed_at"].isoformat() if update_doc.get("completed_at") else None,
        "completed_by_email": update_doc.get("completed_by_email"),
        "updated_at": now.isoformat(),
        "updated_by_email": user.email,
    }


async def assign_case_review_task(
    db: Any,
    case_id: str,
    task_key: str,
    payload: ReviewTaskAssignRequest,
    *,
    user: UserPublic,
    request: Request,
) -> ReviewTaskAssignmentResponse:
    """Assign, reassign, or unassign a derived review task (owner-only, atomic BEFORE pre-image, write-token rollback)."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_owner",
        action="assign_review_task",
    )
    clean_case_id = access.case_id
    case_doc = access.case_doc
    case_owner_id = access.owner_id
    _ensure_active_case_for_mutation(case_doc, operation="assign review tasks")
    clean_task_key = _validate_task_key(task_key)

    clean_assignee_id: str | None = None
    assignee_email: str | None = None
    assignee_name: str | None = None

    if payload.assigned_to_id is not None and payload.assigned_to_id.strip():
        clean_assignee_id = _validate_identifier(payload.assigned_to_id, label="assigned_to_id")
        authorized, assignee_email, assignee_name = await is_authorized_case_member(
            db,
            case_id=clean_case_id,
            owner_id=case_owner_id,
            target_user_id=clean_assignee_id,
        )
        if not authorized:
            await record_audit_event(
                action="case.task_assign_denied",
                resource_type="case_review_task",
                resource_id=f"{clean_case_id}:{clean_task_key}"[:120],
                actor=user,
                target_user_id=clean_assignee_id,
                outcome="denied",
                request=request,
                details={"case_id": clean_case_id, "reason": "target_not_authorized_collaborator"},
            )
            raise HTTPException(
                status_code=403,
                detail="Task assignee must be the case owner or an active authorized collaborator.",
            )
        if not assignee_email and clean_assignee_id == user.id:
            assignee_email = user.email
            assignee_name = user.full_name

    now = utc_now()
    write_token = str(uuid.uuid4())
    query = {"owner_id": case_owner_id, "case_id": clean_case_id, "task_key": clean_task_key}
    assignment_status = "assigned" if clean_assignee_id else "unassigned"
    update_doc: dict[str, Any] = {
        "owner_id": case_owner_id,
        "case_id": clean_case_id,
        "task_key": clean_task_key,
        "assigned_to_id": clean_assignee_id,
        "assigned_to_email": assignee_email,
        "assigned_to_name": assignee_name,
        "assigned_by_id": user.id if clean_assignee_id else None,
        "assigned_by_email": user.email if clean_assignee_id else None,
        "assigned_at": now if clean_assignee_id else None,
        "assignment_status": assignment_status,
        "updated_at": now,
        "updated_by_id": user.id,
        "updated_by_email": user.email,
        "write_token": write_token,
    }
    set_on_insert = {
        "_id": str(uuid.uuid4()),
        "created_at": now,
        "status": "open",
        "resolution_note": None,
    }
    written_fields = set(update_doc.keys()) | {"revision"}

    try:
        pre_image = await _atomic_upsert_review_task(
            db,
            query=query,
            update_doc=update_doc,
            set_on_insert=set_on_insert,
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    # Concurrent revocation guard: re-verify non-owner assignee is still active after the atomic write.
    if clean_assignee_id and clean_assignee_id != case_owner_id:
        still_active, _, _ = await is_authorized_case_member(
            db,
            case_id=clean_case_id,
            owner_id=case_owner_id,
            target_user_id=clean_assignee_id,
        )
        if not still_active:
            await _rollback_review_task_write(
                db,
                query=query,
                write_token=write_token,
                pre_image=pre_image,
                written_fields=written_fields,
                case_id=clean_case_id,
                task_key=clean_task_key,
                operation="assignment_concurrent_revocation",
            )
            raise HTTPException(
                status_code=409,
                detail="Collaborator access was revoked concurrently; task assignment aborted.",
            )

    try:
        await record_audit_event(
            action="case.review_task_assign",
            resource_type="case_review_task",
            resource_id=f"{clean_case_id}:{clean_task_key}"[:120],
            actor=user,
            target_user_id=clean_assignee_id or case_owner_id,
            request=request,
            details={
                "case_id": clean_case_id,
                "task_key": clean_task_key,
                "assignment_status": assignment_status,
                "assigned_to_id": clean_assignee_id,
                "assigned_to_email": assignee_email,
            },
            require_acknowledged=True,
        )
    except Exception:
        await _rollback_review_task_write(
            db,
            query=query,
            write_token=write_token,
            pre_image=pre_image,
            written_fields=written_fields,
            case_id=clean_case_id,
            task_key=clean_task_key,
            operation="assignment_audit_failure",
        )
        raise

    return ReviewTaskAssignmentResponse(
        case_id=clean_case_id,
        task_key=clean_task_key,
        assignment_status=assignment_status,
        assigned_to_id=clean_assignee_id,
        assigned_to_email=assignee_email,
        assigned_to_name=assignee_name,
        assigned_by_id=update_doc["assigned_by_id"],
        assigned_by_email=update_doc["assigned_by_email"],
        assigned_at=update_doc["assigned_at"],
        updated_at=now,
    )
