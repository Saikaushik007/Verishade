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
    ReviewTaskDecisionRequest,
    ReviewTaskSummary,
)
from app.models.security import UserPublic
from app.services.audit_logger import record_audit_event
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


async def _fetch_owned_case(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
) -> tuple[str, dict[str, Any]]:
    clean_case_id = validate_case_id(case_id)
    try:
        case_doc = await db.cases.find_one({"_id": clean_case_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not case_doc or case_doc.get("owner_id") != user.id:
        if case_doc:
            await record_audit_event(
                action="case.access_denied",
                resource_type="case",
                resource_id=clean_case_id,
                actor=user,
                target_user_id=str(case_doc.get("owner_id") or ""),
                outcome="denied",
                request=request,
            )
        raise HTTPException(status_code=404, detail="Case not found.")
    return clean_case_id, case_doc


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
            task = task.model_copy(
                update={
                    "status": decision.get("status", "open"),
                    "resolution_note": decision.get("resolution_note"),
                    "updated_at": decision.get("updated_at"),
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
    """Return bounded investigator review workspace state, derived tasks, and recent notes."""
    clean_case_id, case_doc = await _fetch_owned_case(db, case_id, user=user, request=request)
    owner_case_query = {"owner_id": user.id, "case_id": clean_case_id}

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

    review_state = normalize_review_state(case_doc)
    is_archived = case_doc.get("status") not in ACTIVE_GRAPH_CASE_STATUSES
    allowed = [] if is_archived else list(ALLOWED_REVIEW_TRANSITIONS[review_state.status])

    recent_notes = [
        CaseNoteItem(
            **{
                **nd,
                "investigation_filename": filename_by_inv.get(str(nd.get("investigation_id") or ""))
                or nd.get("investigation_filename"),
            }
        )
        for nd in recent_note_docs
    ]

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
        read_only=is_archived,
        retention_hold_active=case_has_active_hold(case_doc),
        review_state=review_state,
        allowed_transitions=allowed,
        trust_score_impact=0.0,
        note_count=note_count,
        recent_notes=recent_notes,
        tasks=tasks,
        task_summary=summary,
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
    clean_case_id, case_doc = await _fetch_owned_case(db, case_id, user=user, request=request)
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
    update_filter: dict[str, Any] = {"_id": clean_case_id, "owner_id": user.id}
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
            "owner_id": user.id,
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
    """List owner-scoped investigator notes for a case using bounded signed keyset pagination."""
    clean_case_id, _ = await _fetch_owned_case(db, case_id, user=user, request=request)
    bounded_limit = max(1, min(int(limit), MAX_REVIEW_NOTES_PAGE_LIMIT))

    base_query: dict[str, Any] = {"owner_id": user.id, "case_id": clean_case_id}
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

    return [CaseNoteItem(**doc) for doc in page_docs], next_cursor


async def create_case_note(
    db: Any,
    case_id: str,
    payload: CaseNoteCreateRequest,
    *,
    user: UserPublic,
    request: Request,
) -> CaseNoteItem:
    """Create an owner-scoped, case-isolated investigator note with fail-closed audit logging."""
    clean_case_id, case_doc = await _fetch_owned_case(db, case_id, user=user, request=request)
    _ensure_active_case_for_mutation(case_doc, operation="add investigator notes")

    cleaned_content = _clean_text_block(payload.content, min_len=2, max_len=2000, field_label="Note content")
    clean_inv_id: str | None = None
    inv_filename: str | None = None
    if payload.investigation_id is not None and payload.investigation_id.strip():
        clean_inv_id = _validate_identifier(payload.investigation_id, label="investigation_id")
        try:
            inv_doc = await db.analyses.find_one(
                {"_id": clean_inv_id, "owner_id": user.id, "case_id": clean_case_id},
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

    now = utc_now()
    note_id = str(uuid.uuid4())
    note_doc: dict[str, Any] = {
        "_id": note_id,
        "case_id": clean_case_id,
        "owner_id": user.id,
        "investigation_id": clean_inv_id,
        "investigation_filename": inv_filename,
        "category": payload.category,
        "content": cleaned_content,
        "author_id": user.id,
        "author_email": user.email,
        "author_role": user.role,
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
            request=request,
            details={
                "case_id": clean_case_id,
                "category": payload.category,
                "investigation_id": clean_inv_id,
            },
            require_acknowledged=True,
        )
    except Exception:
        try:
            await db.case_notes.delete_one({"_id": note_id, "owner_id": user.id})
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
    """Update an investigator note's content or category with fail-closed audit logging."""
    clean_case_id, case_doc = await _fetch_owned_case(db, case_id, user=user, request=request)
    _ensure_active_case_for_mutation(case_doc, operation="update investigator notes")
    clean_note_id = _validate_identifier(note_id, label="note_id")

    try:
        existing = await db.case_notes.find_one(
            {"_id": clean_note_id, "owner_id": user.id, "case_id": clean_case_id}
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not existing:
        raise HTTPException(status_code=404, detail="Investigator note not found.")

    updates: dict[str, Any] = {}
    if payload.content is not None:
        updates["content"] = _clean_text_block(payload.content, min_len=2, max_len=2000, field_label="Note content")
    if payload.category is not None:
        updates["category"] = payload.category
    if not updates:
        raise HTTPException(status_code=422, detail="At least one field (content or category) must be provided.")

    now = utc_now()
    updates["updated_at"] = now
    try:
        await db.case_notes.update_one(
            {"_id": clean_note_id, "owner_id": user.id, "case_id": clean_case_id},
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
            request=request,
            details={"case_id": clean_case_id, "updated_fields": sorted(updates.keys())},
            require_acknowledged=True,
        )
    except Exception:
        try:
            await db.case_notes.update_one(
                {"_id": clean_note_id, "owner_id": user.id, "case_id": clean_case_id},
                {
                    "$set": {
                        "content": existing["content"],
                        "category": existing["category"],
                        "updated_at": existing["updated_at"],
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
    clean_case_id, case_doc = await _fetch_owned_case(db, case_id, user=user, request=request)
    _ensure_active_case_for_mutation(case_doc, operation="delete investigator notes")
    await ensure_case_not_under_hold(case_doc, action="note_delete", actor=user, request=request)
    clean_note_id = _validate_identifier(note_id, label="note_id")

    try:
        existing = await db.case_notes.find_one(
            {"_id": clean_note_id, "owner_id": user.id, "case_id": clean_case_id}
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not existing:
        raise HTTPException(status_code=404, detail="Investigator note not found.")

    try:
        await db.case_notes.delete_one(
            {"_id": clean_note_id, "owner_id": user.id, "case_id": clean_case_id}
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    try:
        await record_audit_event(
            action="case.note_delete",
            resource_type="case_note",
            resource_id=clean_note_id,
            actor=user,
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
    clean_case_id, case_doc = await _fetch_owned_case(db, case_id, user=user, request=request)
    _ensure_active_case_for_mutation(case_doc, operation="update review task decisions")
    clean_task_key = _validate_task_key(task_key)

    cleaned_note = (
        _clean_text_block(payload.resolution_note, min_len=2, max_len=500, field_label="Resolution note")
        if payload.resolution_note is not None and payload.resolution_note.strip()
        else None
    )

    now = utc_now()
    query = {"owner_id": user.id, "case_id": clean_case_id, "task_key": clean_task_key}
    update_doc = {
        "owner_id": user.id,
        "case_id": clean_case_id,
        "task_key": clean_task_key,
        "status": payload.status,
        "resolution_note": cleaned_note,
        "updated_at": now,
        "updated_by_id": user.id,
        "updated_by_email": user.email,
    }
    upsert_ops = {
        "$set": update_doc,
        "$setOnInsert": {
            "_id": str(uuid.uuid4()),
            "created_at": now,
        },
    }

    was_inserted = False
    existing: dict[str, Any] | None = None
    try:
        existing = await db.case_review_tasks.find_one(query)
        try:
            res = await db.case_review_tasks.update_one(query, upsert_ops, upsert=True)
            was_inserted = getattr(res, "upserted_id", None) is not None
        except DuplicateKeyError:
            # Concurrent first-time upsert lost the unique-index insert race; document now exists.
            # Re-read the winning snapshot and apply a single bounded non-upsert update.
            existing = await db.case_review_tasks.find_one(query)
            await db.case_review_tasks.update_one(query, {"$set": update_doc}, upsert=False)
            was_inserted = False
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    try:
        await record_audit_event(
            action="case.review_task_update",
            resource_type="case_review_task",
            resource_id=f"{clean_case_id}:{clean_task_key}"[:120],
            actor=user,
            request=request,
            reason=cleaned_note,
            details={
                "case_id": clean_case_id,
                "task_key": clean_task_key,
                "status": payload.status,
            },
            require_acknowledged=True,
        )
    except Exception:
        # Guard compensating rollback with our exact `updated_at` so a newer concurrent decision is never clobbered.
        guarded_query = {**query, "updated_at": now}
        try:
            if was_inserted and existing is None:
                rb_res = await db.case_review_tasks.delete_one(guarded_query)
                if rb_res is not None and getattr(rb_res, "deleted_count", 1) == 0:
                    logger.warning(
                        "Skipped review-task insert rollback due to newer concurrent update (case_id=%s, task_key=%s)",
                        clean_case_id,
                        clean_task_key,
                    )
            elif existing is not None:
                restore_fields = {k: v for k, v in existing.items() if k != "_id"}
                rb_res = await db.case_review_tasks.update_one(guarded_query, {"$set": restore_fields})
                if rb_res is not None and getattr(rb_res, "matched_count", 1) == 0:
                    logger.warning(
                        "Skipped review-task update rollback due to newer concurrent update (case_id=%s, task_key=%s)",
                        clean_case_id,
                        clean_task_key,
                    )
        except Exception as rb_exc:
            logger.error(
                "Failed compensating rollback for review task decision (case_id=%s, task_key=%s, error=%s)",
                clean_case_id,
                clean_task_key,
                type(rb_exc).__name__,
            )
        raise

    return {
        "case_id": clean_case_id,
        "task_key": clean_task_key,
        "status": payload.status,
        "resolution_note": cleaned_note,
        "updated_at": now.isoformat(),
        "updated_by_email": user.email,
    }
