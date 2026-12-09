"""Crash-safe, standalone-MongoDB-7 batch investigation orchestration service (Stage 8.1).

Reuses VeriShade's existing durable MongoDB job queue (`forensic_jobs`), two-phase
`user_job_quotas` slot reservation + permanent `_id` tombstone protocol, staging vault,
and Redis best-effort wake-up without introducing a competing queue or replica-set
multi-document transactions.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
from typing import Any, Awaitable, Callable
import uuid

from fastapi import HTTPException, Request, UploadFile
from pymongo.errors import DuplicateKeyError

from app.core.config import get_settings
from app.core.logging_config import get_request_id
from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.models.batch import (
    BatchAggregateStatus,
    BatchCancelResponse,
    BatchCounts,
    BatchCreateResponse,
    BatchItemStatus,
    BatchRejectedFile,
    BatchStatusResponse,
)
from app.models.security import UserPublic
from app.services.artifact_vault import delete_staging_ref, store_staging_artifact
from app.services.audit_logger import record_audit_event
from app.services.forensic_pipeline import sanitize_upload_filename, validate_detected_format
from app.services.job_service import (
    ACTIVE_JOB_STATUSES,
    CANCELLABLE_JOB_STATUSES,
    RESERVATION_LEASE_SECONDS,
    TERMINAL_JOB_STATUSES,
    _is_tombstone_doc,
    _notify_redis_wakeup,
    _promote_inflight_slot_to_active,
    _record_pending_staging_cleanup,
    activate_job_slot,
    cancel_owned_job,
    fence_and_begin_commit_slot,
    plant_reservation_tombstone,
    release_inflight_job_slots,
    reserve_active_job_slots,
    validate_idempotency_key,
)
from app.services.metadata import metadata_extractor
from app.services.upload_stream import stream_upload_with_hashes

logger = logging.getLogger(__name__)

MAX_BATCH_FILES = 10
BATCH_SCHEMA_VERSION = 1
BATCH_RECONCILE_THRESHOLD_SECONDS = RESERVATION_LEASE_SECONDS  # 60s
MAX_RECONCILE_BATCHES_PER_SWEEP = 50


def compute_batch_payload_digest(case_id: str | None, sorted_file_hashes: list[str]) -> str:
    """Deterministic SHA-256 digest of `(case_id, sorted accepted SHA-256 hashes)` for idempotency."""
    canonical = json.dumps(
        {"case_id": case_id, "file_hashes": list(sorted_file_hashes)},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _utc_aware(dt: datetime | None) -> datetime | None:
    if not isinstance(dt, datetime):
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _derive_batch_view(
    batch_doc: dict[str, Any],
    jobs_by_id: dict[str, dict[str, Any]],
    *,
    now: datetime,
    reconciled: bool = False,
) -> tuple[BatchAggregateStatus, BatchCounts, list[BatchItemStatus]]:
    """Derive per-item status and aggregate batch state strictly from durable `forensic_jobs`."""
    expected_items = batch_doc.get("expected_items") or []
    rejected_files = batch_doc.get("rejected_files") or []
    batch_status = str(batch_doc.get("status") or "committing")
    created_at = _utc_aware(batch_doc.get("created_at")) or now
    is_stale_committing = (
        batch_status == "committing"
        and (now - created_at).total_seconds() >= BATCH_RECONCILE_THRESHOLD_SECONDS
    )

    counts = {
        "committing": 0,
        "queued": 0,
        "processing": 0,
        "retry_wait": 0,
        "completed": 0,
        "failed": 0,
        "cancelled": 0,
        "enqueue_failed": 0,
    }
    items: list[BatchItemStatus] = []

    for meta in expected_items:
        job_id = str(meta["job_id"])
        job_doc = jobs_by_id.get(job_id)

        if job_doc is None:
            # Missing job is NEVER immediately classified as enqueue_failed while batch is fresh committing.
            if batch_status == "committing" and not is_stale_committing and not reconciled:
                item_state = "committing"
            else:
                item_state = "enqueue_failed"
            counts[item_state] += 1
            items.append(
                BatchItemStatus(
                    job_id=job_id,
                    filename=str(meta.get("filename") or "uploaded_file"),
                    content_type=meta.get("content_type"),
                    file_size_bytes=meta.get("file_size_bytes"),
                    original_sha256=meta.get("original_sha256"),
                    status=item_state,
                    stage="committing" if item_state == "committing" else "failed",
                    error_message=(
                        "Job enqueue did not complete before recovery reconciliation."
                        if item_state == "enqueue_failed"
                        else None
                    ),
                )
            )
            continue

        if _is_tombstone_doc(job_doc):
            item_state = "enqueue_failed"
            counts["enqueue_failed"] += 1
            items.append(
                BatchItemStatus(
                    job_id=job_id,
                    filename=str(meta.get("filename") or "uploaded_file"),
                    content_type=meta.get("content_type"),
                    file_size_bytes=meta.get("file_size_bytes"),
                    original_sha256=meta.get("original_sha256"),
                    status="enqueue_failed",
                    stage="failed",
                    error_message="Job slot was tombstoned during recovery before durable enqueue completed.",
                    created_at=_utc_aware(job_doc.get("created_at")),
                    updated_at=_utc_aware(job_doc.get("updated_at")),
                    completed_at=_utc_aware(job_doc.get("completed_at")),
                )
            )
            continue

        j_status = str(job_doc.get("status") or "queued")
        if j_status not in counts:
            j_status = "failed"
        counts[j_status] += 1
        items.append(
            BatchItemStatus(
                job_id=job_id,
                filename=str(job_doc.get("filename") or meta.get("filename") or "uploaded_file"),
                content_type=job_doc.get("content_type") or meta.get("content_type"),
                file_size_bytes=job_doc.get("file_size_bytes") or meta.get("file_size_bytes"),
                original_sha256=job_doc.get("original_sha256") or meta.get("original_sha256"),
                status=j_status,  # type: ignore[arg-type]
                stage=job_doc.get("stage"),
                result_investigation_id=job_doc.get("result_investigation_id"),
                error_message=job_doc.get("error_message"),
                created_at=_utc_aware(job_doc.get("created_at")),
                updated_at=_utc_aware(job_doc.get("updated_at")),
                completed_at=_utc_aware(job_doc.get("completed_at")),
            )
        )

    accepted_n = len(expected_items)
    rejected_n = len(rejected_files)
    batch_counts = BatchCounts(
        total_submitted=accepted_n + rejected_n,
        accepted=accepted_n,
        rejected=rejected_n,
        **counts,
    )

    # Derive aggregate batch status strictly from item counts
    if counts["committing"] > 0:
        agg: BatchAggregateStatus = "committing"
    elif counts["processing"] > 0 or counts["retry_wait"] > 0:
        agg = "processing"
    elif counts["queued"] > 0:
        agg = "processing" if (counts["completed"] + counts["failed"] + counts["cancelled"] + counts["enqueue_failed"]) > 0 else "queued"
    elif accepted_n > 0 and counts["completed"] == accepted_n:
        agg = "completed"
    elif accepted_n > 0 and counts["cancelled"] == accepted_n:
        agg = "cancelled"
    elif accepted_n > 0 and (counts["failed"] + counts["enqueue_failed"]) == accepted_n:
        agg = "failed"
    elif counts["completed"] > 0 or counts["cancelled"] > 0:
        agg = "partial_failure"
    else:
        agg = "failed"

    return agg, batch_counts, items


async def _cleanup_staged_items(
    db: Any,
    owner_id: str,
    staged_items: list[dict[str, Any]],
    *,
    reason: str,
) -> None:
    for item in staged_items:
        ref = item.get("staging_ref")
        if not isinstance(ref, dict):
            continue
        try:
            await delete_staging_ref(ref)
        except Exception:
            await _record_pending_staging_cleanup(
                db,
                job_id=str(item.get("job_id") or uuid.uuid4()),
                owner_id=owner_id,
                staging_ref=ref,
                reason=reason,
            )


async def reconcile_stale_committing_batches(
    db: Any,
    *,
    owner_id: str | None = None,
    batch_id: str | None = None,
    now: datetime | None = None,
    threshold_seconds: int = BATCH_RECONCILE_THRESHOLD_SECONDS,
    limit: int = MAX_RECONCILE_BATCHES_PER_SWEEP,
) -> dict[str, int]:
    """Idempotently reconcile stale `status='committing'` batches after the recovery threshold.

    Critical invariant: timeout alone is NEVER treated as proof that a job failed to insert.
    For every `expected_job_id`, this inspects `db.forensic_jobs` first:
    - Nonterminal job exists -> promote quota slot to `"active"` (never release!).
    - Terminal job exists -> safely release expired non-active slot.
    - Absent -> plant permanent `_id` tombstone BEFORE releasing expired non-active slot.
    - Unrecognized / cross-owner collision -> fail closed and keep slot.
    """
    ts = now or datetime.now(timezone.utc)
    cutoff = ts - timedelta(seconds=max(0, int(threshold_seconds)))

    query: dict[str, Any] = {
        "status": "committing",
        "created_at": {"$lte": cutoff},
    }
    if owner_id is not None:
        query["owner_id"] = owner_id
    if batch_id is not None:
        query["_id"] = batch_id

    batches_col = db.case_batches
    stale_batches = await batches_col.find(query).sort([("created_at", 1)]).limit(limit).to_list(length=limit)

    summary = {"reconciled_batches": 0, "promoted_active": 0, "tombstoned": 0, "slots_released": 0}
    for batch_doc in stale_batches:
        b_id = str(batch_doc["_id"])
        b_owner = str(batch_doc["owner_id"])
        expected_ids = [str(jid) for jid in (batch_doc.get("expected_job_ids") or [])]
        if not expected_ids:
            await batches_col.update_one(
                {"_id": b_id, "status": "committing"},
                {"$set": {"status": "reconciled", "updated_at": ts}},
            )
            summary["reconciled_batches"] += 1
            continue

        existing_docs = await db.forensic_jobs.find(
            {"_id": {"$in": expected_ids}, "owner_id": b_owner},
            {"_id": 1, "owner_id": 1, "status": 1, "record_type": 1},
        ).to_list(length=len(expected_ids))
        by_id = {str(d["_id"]): d for d in existing_docs if d.get("owner_id") == b_owner}

        all_resolved = True
        releasable_slots: list[str] = []

        for jid in expected_ids:
            doc = by_id.get(jid)
            if doc is not None:
                if doc.get("status") in ACTIVE_JOB_STATUSES:
                    await _promote_inflight_slot_to_active(db.user_job_quotas, b_owner, jid, ts)
                    summary["promoted_active"] += 1
                elif doc.get("status") in TERMINAL_JOB_STATUSES or _is_tombstone_doc(doc):
                    releasable_slots.append(jid)
                else:
                    all_resolved = False
            else:
                outcome = await plant_reservation_tombstone(db, b_owner, jid, now=ts)
                if outcome == "tombstoned":
                    summary["tombstoned"] += 1
                    releasable_slots.append(jid)
                elif outcome == "active_job":
                    await _promote_inflight_slot_to_active(db.user_job_quotas, b_owner, jid, ts)
                    summary["promoted_active"] += 1
                elif outcome == "terminal_job":
                    releasable_slots.append(jid)
                else:
                    all_resolved = False

        if releasable_slots:
            await release_inflight_job_slots(db, b_owner, releasable_slots)
            summary["slots_released"] += len(releasable_slots)

        if all_resolved:
            await batches_col.update_one(
                {"_id": b_id, "status": "committing"},
                {"$set": {"status": "reconciled", "reservation_state": "reconciled", "updated_at": ts}},
            )
            summary["reconciled_batches"] += 1

    return summary


async def _load_batch_response(
    db: Any,
    batch_doc: dict[str, Any],
    *,
    replayed: bool = False,
    reconciled: bool = False,
) -> BatchCreateResponse:
    now = datetime.now(timezone.utc)
    owner_id = str(batch_doc["owner_id"])
    expected_ids = [str(jid) for jid in (batch_doc.get("expected_job_ids") or [])]
    jobs_by_id: dict[str, dict[str, Any]] = {}
    if expected_ids:
        docs = await db.forensic_jobs.find(
            {"_id": {"$in": expected_ids}, "owner_id": owner_id},
        ).to_list(length=len(expected_ids))
        jobs_by_id = {str(d["_id"]): d for d in docs if d.get("owner_id") == owner_id}

    agg, counts, items = _derive_batch_view(batch_doc, jobs_by_id, now=now, reconciled=reconciled)
    rejected = [BatchRejectedFile(**r) for r in (batch_doc.get("rejected_files") or [])]
    return BatchCreateResponse(
        batch_id=str(batch_doc["_id"]),
        case_id=batch_doc.get("case_id"),
        status=agg,
        schema_version=int(batch_doc.get("schema_version") or BATCH_SCHEMA_VERSION),
        idempotency_key=batch_doc.get("idempotency_key"),
        replayed=replayed,
        counts=counts,
        items=items,
        rejected_files=rejected,
        created_at=_utc_aware(batch_doc.get("created_at")) or now,
        updated_at=_utc_aware(batch_doc.get("updated_at")) or now,
    )


async def enqueue_batch_jobs(
    *,
    db: Any,
    user: UserPublic,
    files: list[UploadFile],
    case_id: str | None,
    idempotency_key_raw: str | None,
    request: Request,
    # Optional test-only fault injection hook (never exposed via HTTP API)
    _fault_hook: Callable[[str, dict[str, Any]], Awaitable[None]] | None = None,
) -> tuple[BatchCreateResponse, bool]:
    """Durably enqueue a multi-file investigation batch with partial acceptance and crash safety.

    Returns `(BatchCreateResponse, created)`:
    - `created=True`: HTTP 202 Accepted (>= 1 valid file committed)
    - `created=False`: HTTP 200 OK (idempotent replay of existing batch)
    Raises 400 / 413 / 415 if 0 files pass validation; 409 on idempotency payload mismatch.
    """
    cfg = get_settings()
    if not files:
        raise HTTPException(status_code=400, detail="No files uploaded in batch.")
    if len(files) > MAX_BATCH_FILES:
        raise HTTPException(
            status_code=400,
            detail=f"Batch exceeds maximum allowed file count ({MAX_BATCH_FILES} files per batch).",
        )

    idempotency_key = validate_idempotency_key(idempotency_key_raw)
    clean_case_id = (case_id or "").strip()[:120] or None

    # 1. Verify case ownership up front (strict IDOR prevention)
    if clean_case_id:
        try:
            linked_case = await db.cases.find_one({"_id": clean_case_id})
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        if not linked_case or linked_case.get("owner_id") != user.id:
            if linked_case:
                await record_audit_event(
                    action="batch.case_access_denied",
                    resource_type="case",
                    resource_id=clean_case_id,
                    actor=user,
                    target_user_id=str(linked_case.get("owner_id") or ""),
                    outcome="denied",
                    request=request,
                )
            raise HTTPException(status_code=404, detail="Case not found.")

    # 2. Validate & stream each uploaded file independently (partial acceptance)
    validated_files: list[dict[str, Any]] = []
    rejected_files: list[dict[str, Any]] = []
    rejection_codes: list[int] = []

    for upload in files:
        raw_name = getattr(upload, "filename", None) or "uploaded_file"
        try:
            filename, suffix = sanitize_upload_filename(raw_name)
            content, hashes, file_size = await stream_upload_with_hashes(
                upload, max_bytes=cfg.VERISHADE_MAX_UPLOAD_BYTES
            )
            meta = metadata_extractor.extract(content, filename)
            detected_type = meta.get("mime_type", "application/octet-stream")
            validate_detected_format(content, suffix, detected_type)
            validated_files.append(
                {
                    "filename": filename,
                    "suffix": suffix,
                    "declared_content_type": getattr(upload, "content_type", None),
                    "content_type": detected_type,
                    "file_size_bytes": file_size,
                    "original_sha256": hashes["sha256"],
                    "original_md5": hashes["md5"],
                    "content": content,
                }
            )
        except HTTPException as exc:
            rejection_codes.append(exc.status_code)
            rejected_files.append(
                {
                    "filename": str(raw_name)[:160],
                    "status_code": exc.status_code,
                    "error": str(exc.detail)[:240],
                }
            )
        except Exception:
            rejection_codes.append(400)
            rejected_files.append(
                {
                    "filename": str(raw_name)[:160],
                    "status_code": 400,
                    "error": "File could not be safely validated.",
                }
            )

    if not validated_files:
        # Every file was rejected -> return actual validation failure status (413 / 415 / 400)
        if rejection_codes and all(code == 413 for code in rejection_codes):
            status_out = 413
        elif rejection_codes and all(code == 415 for code in rejection_codes):
            status_out = 415
        elif 413 in rejection_codes and 415 not in rejection_codes and 400 not in rejection_codes:
            status_out = 413
        elif 415 in rejection_codes and 400 not in rejection_codes:
            status_out = 415
        else:
            status_out = 400
        raise HTTPException(
            status_code=status_out,
            detail={
                "message": "All files in the batch failed validation.",
                "rejected_files": rejected_files,
            },
        )

    sorted_hashes = sorted(item["original_sha256"] for item in validated_files)
    payload_digest = compute_batch_payload_digest(clean_case_id, sorted_hashes)

    # 3. Check idempotency BEFORE reserving quota or writing staging artifacts
    if idempotency_key:
        try:
            existing_batch = await db.case_batches.find_one(
                {"owner_id": user.id, "idempotency_key": idempotency_key}
            )
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        if existing_batch is not None:
            if (
                existing_batch.get("payload_digest") == payload_digest
                and (existing_batch.get("case_id") or None) == clean_case_id
            ):
                resp = await _load_batch_response(db, existing_batch, replayed=True)
                return resp, False
            raise HTTPException(
                status_code=409,
                detail="Idempotency-Key was already used for a different case or set of files.",
            )

    # 4. Pre-generate K permanent, collision-resistant job IDs & stage files to vault
    batch_id = str(uuid.uuid4())
    slot_ids = [str(uuid.uuid4()) for _ in validated_files]
    staged_items: list[dict[str, Any]] = []

    try:
        for item, job_id in zip(validated_files, slot_ids):
            if _fault_hook:
                await _fault_hook("before_staging", {"job_id": job_id, "batch_id": batch_id})
            staging_ref = await store_staging_artifact(
                item["content"],
                content_type=item["content_type"],
            )
            staged_items.append(
                {
                    "job_id": job_id,
                    "planned_investigation_id": str(uuid.uuid4()),
                    "filename": item["filename"],
                    "suffix": item["suffix"],
                    "declared_content_type": item["declared_content_type"],
                    "content_type": item["content_type"],
                    "file_size_bytes": item["file_size_bytes"],
                    "original_sha256": item["original_sha256"],
                    "original_md5": item["original_md5"],
                    "staging_ref": staging_ref,
                }
            )
    except Exception as exc:
        await _cleanup_staged_items(db, user.id, staged_items, reason="batch_staging_error")
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(status_code=503, detail="Failed to stage batch artifacts safely.") from exc

    if _fault_hook:
        try:
            await _fault_hook("before_quota_reservation", {"batch_id": batch_id, "slot_ids": slot_ids})
        except Exception:
            await _cleanup_staged_items(db, user.id, staged_items, reason="batch_pre_quota_abort")
            raise

    # 5. Atomically reserve K slots in MongoDB `user_job_quotas` (single-doc $expr guard)
    try:
        reserved_slots = await reserve_active_job_slots(
            db,
            user.id,
            cfg.VERISHADE_MAX_ACTIVE_JOBS_PER_USER,
            slot_ids,
        )
    except Exception:
        await _cleanup_staged_items(db, user.id, staged_items, reason="batch_quota_denied")
        raise

    now = datetime.now(timezone.utc)
    expected_items_doc = [
        {
            "job_id": s["job_id"],
            "filename": s["filename"],
            "content_type": s["content_type"],
            "file_size_bytes": s["file_size_bytes"],
            "original_sha256": s["original_sha256"],
        }
        for s in staged_items
    ]
    batch_doc: dict[str, Any] = {
        "_id": batch_id,
        "schema_version": BATCH_SCHEMA_VERSION,
        "owner_id": user.id,
        "case_id": clean_case_id,
        "status": "committing",
        "reservation_state": "reserved",
        "sorted_file_hashes": sorted_hashes,
        "payload_digest": payload_digest,
        "expected_job_ids": list(reserved_slots),
        "expected_items": expected_items_doc,
        "rejected_files": rejected_files,
        "created_at": now,
        "updated_at": now,
    }
    if idempotency_key:
        batch_doc["idempotency_key"] = idempotency_key

    # 6. Insert durable `case_batches` record (handles concurrent unique idempotency race explicitly)
    try:
        if _fault_hook:
            await _fault_hook("after_quota_before_batch_insert", {"batch_id": batch_id, "slot_ids": reserved_slots})
        await db.case_batches.insert_one(batch_doc)
    except DuplicateKeyError:
        # Concurrent request won the unique `(owner_id, idempotency_key)` index race!
        # Plant tombstones for our never-used slots, release them, clean staging, and replay winner.
        tombstoned_slots: list[str] = []
        for sid in reserved_slots:
            if await plant_reservation_tombstone(db, user.id, sid, now=now) in {"tombstoned", "terminal_job"}:
                tombstoned_slots.append(sid)
        await release_inflight_job_slots(db, user.id, tombstoned_slots)
        await _cleanup_staged_items(db, user.id, staged_items, reason="batch_idempotency_race")
        winner = await db.case_batches.find_one({"owner_id": user.id, "idempotency_key": idempotency_key})
        if winner is None:
            raise HTTPException(status_code=409, detail="Concurrent batch idempotency conflict.")
        if (
            winner.get("payload_digest") == payload_digest
            and (winner.get("case_id") or None) == clean_case_id
        ):
            return await _load_batch_response(db, winner, replayed=True), False
        raise HTTPException(
            status_code=409,
            detail="Idempotency-Key was already used for a different case or set of files.",
        )
    except Exception as exc:
        # Roll back all reserved slots safely via tombstones + cleanup staging
        tombstoned_slots = []
        for sid in reserved_slots:
            try:
                if await plant_reservation_tombstone(db, user.id, sid, now=now) in {"tombstoned", "terminal_job"}:
                    tombstoned_slots.append(sid)
            except Exception:
                pass
        await release_inflight_job_slots(db, user.id, tombstoned_slots)
        await _cleanup_staged_items(db, user.id, staged_items, reason="batch_insert_error")
        if isinstance(exc, DB_EXCEPTIONS):
            raise_db_unavailable(exc)
        raise

    # 7. Insert individual durable `forensic_jobs` and promote each slot reserved -> committing -> active
    req_id = (
        getattr(getattr(request, "state", None), "request_id", None)
        if request is not None
        else None
    ) or get_request_id()
    inserted_job_ids: list[str] = []
    failed_items: list[dict[str, Any]] = []

    try:
        if _fault_hook:
            await _fault_hook("after_batch_insert_before_jobs", {"batch_id": batch_id, "slot_ids": reserved_slots})

        for idx, item in enumerate(staged_items):
            jid = item["job_id"]
            if _fault_hook:
                await _fault_hook("during_job_insert", {"batch_id": batch_id, "index": idx, "job_id": jid})

            fenced = await fence_and_begin_commit_slot(db, user.id, jid)
            if not fenced:
                failed_items.append(item)
                continue

            job_doc = {
                "_id": jid,
                "job_type": "forensic_scan",
                "owner_id": user.id,
                "case_id": clean_case_id,
                "batch_id": batch_id,
                "status": "queued",
                "stage": "queued",
                "filename": item["filename"],
                "suffix": item["suffix"],
                "declared_content_type": item["declared_content_type"],
                "content_type": item["content_type"],
                "original_sha256": item["original_sha256"],
                "original_md5": item["original_md5"],
                "original_size_bytes": item["file_size_bytes"],
                "staging_ref": item["staging_ref"],
                "attempt": 0,
                "max_attempts": cfg.VERISHADE_JOB_MAX_ATTEMPTS,
                "next_retry_at": now,
                "worker_id": None,
                "lease_token": None,
                "lease_generation": 0,
                "lease_expires_at": None,
                "planned_investigation_id": item["planned_investigation_id"],
                "result_investigation_id": None,
                "completion_checkpoints": {
                    "analysis_persisted": False,
                    "case_history_recorded": False,
                    "audit_recorded": False,
                    "staging_cleaned": False,
                },
                "error": None,
                "request_id": str(req_id)[:128] if req_id else None,
                "created_at": now,
                "started_at": None,
                "updated_at": now,
                "completed_at": None,
                "expires_at": None,
            }
            try:
                await db.forensic_jobs.insert_one(job_doc)
                inserted_job_ids.append(jid)
            except Exception:
                failed_items.append(item)
                continue

            if _fault_hook:
                await _fault_hook("before_quota_promotion", {"batch_id": batch_id, "index": idx, "job_id": jid})
            await activate_job_slot(db, user.id, jid)
            if _fault_hook:
                await _fault_hook("after_quota_promotion", {"batch_id": batch_id, "index": idx, "job_id": jid})
    except Exception:
        # Crash mid-loop: tombstone ONLY uninserted remaining slots; NEVER touch inserted/active jobs!
        remaining = [it for it in staged_items if it["job_id"] not in set(inserted_job_ids)]
        tomb_to_release: list[str] = []
        for rem in remaining:
            try:
                outcome = await plant_reservation_tombstone(db, user.id, rem["job_id"], now=now)
                if outcome in {"tombstoned", "terminal_job"}:
                    tomb_to_release.append(rem["job_id"])
                elif outcome == "active_job":
                    await activate_job_slot(db, user.id, rem["job_id"])
            except Exception:
                pass
        if tomb_to_release:
            await release_inflight_job_slots(db, user.id, tomb_to_release)
        await _cleanup_staged_items(db, user.id, remaining, reason="batch_partial_commit_abort")
        # Wake up any jobs that WERE durably inserted before the failure
        for jid in inserted_job_ids:
            await _notify_redis_wakeup(jid)
        raise

    # Handle any individually failed job inserts cleanly via tombstone + slot release
    if failed_items:
        tomb_to_release = []
        for fi in failed_items:
            outcome = await plant_reservation_tombstone(db, user.id, fi["job_id"], now=now)
            if outcome in {"tombstoned", "terminal_job"}:
                tomb_to_release.append(fi["job_id"])
            elif outcome == "active_job":
                await activate_job_slot(db, user.id, fi["job_id"])
        if tomb_to_release:
            await release_inflight_job_slots(db, user.id, tomb_to_release)
        await _cleanup_staged_items(db, user.id, failed_items, reason="batch_job_insert_failed")

    final_batch_status = "active" if not failed_items else "reconciled"
    done_ts = datetime.now(timezone.utc)
    try:
        await db.case_batches.update_one(
            {"_id": batch_id},
            {"$set": {"status": final_batch_status, "reservation_state": "active", "updated_at": done_ts}},
        )
        batch_doc["status"] = final_batch_status
        batch_doc["updated_at"] = done_ts
    except Exception as exc:
        logger.warning("Failed to finalize case_batches status (%s); reconciler will finalize", type(exc).__name__)

    for jid in inserted_job_ids:
        await _notify_redis_wakeup(jid)

    await record_audit_event(
        action="batch.create",
        resource_type="batch",
        resource_id=batch_id,
        actor=user,
        request=request,
        details={
            "case_id": clean_case_id,
            "accepted": len(inserted_job_ids),
            "rejected": len(rejected_files),
            "failed_enqueue": len(failed_items),
        },
    )

    resp = await _load_batch_response(db, batch_doc, replayed=False)
    return resp, True


async def get_owned_batch_status(
    db: Any,
    batch_id: str,
    *,
    user: UserPublic,
    request: Request,
    now: datetime | None = None,
) -> BatchStatusResponse:
    """Return owner-scoped live batch status derived directly from durable `forensic_jobs`."""
    try:
        batch_doc = await db.case_batches.find_one({"_id": batch_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not batch_doc or batch_doc.get("owner_id") != user.id:
        if batch_doc:
            await record_audit_event(
                action="batch.access_denied",
                resource_type="batch",
                resource_id=batch_id,
                actor=user,
                target_user_id=str(batch_doc.get("owner_id") or ""),
                outcome="denied",
                request=request,
            )
        raise HTTPException(status_code=404, detail="Batch not found.")

    ts = now or datetime.now(timezone.utc)
    reconciled = False
    created_at = _utc_aware(batch_doc.get("created_at")) or ts
    if (
        batch_doc.get("status") == "committing"
        and (ts - created_at).total_seconds() >= BATCH_RECONCILE_THRESHOLD_SECONDS
    ):
        rec_summary = await reconcile_stale_committing_batches(
            db, owner_id=user.id, batch_id=batch_id, now=ts
        )
        reconciled = rec_summary["reconciled_batches"] > 0
        refreshed = await db.case_batches.find_one({"_id": batch_id})
        if refreshed:
            batch_doc = refreshed

    expected_ids = [str(jid) for jid in (batch_doc.get("expected_job_ids") or [])]
    jobs_by_id: dict[str, dict[str, Any]] = {}
    if expected_ids:
        docs = await db.forensic_jobs.find(
            {"_id": {"$in": expected_ids}, "owner_id": user.id},
        ).to_list(length=len(expected_ids))
        jobs_by_id = {str(d["_id"]): d for d in docs if d.get("owner_id") == user.id}

    agg, counts, items = _derive_batch_view(batch_doc, jobs_by_id, now=ts, reconciled=reconciled)
    rejected = [BatchRejectedFile(**r) for r in (batch_doc.get("rejected_files") or [])]
    return BatchStatusResponse(
        batch_id=str(batch_doc["_id"]),
        case_id=batch_doc.get("case_id"),
        status=agg,
        schema_version=int(batch_doc.get("schema_version") or BATCH_SCHEMA_VERSION),
        idempotency_key=batch_doc.get("idempotency_key"),
        reconciled=reconciled or batch_doc.get("status") == "reconciled",
        counts=counts,
        items=items,
        rejected_files=rejected,
        created_at=_utc_aware(batch_doc.get("created_at")) or ts,
        updated_at=_utc_aware(batch_doc.get("updated_at")) or ts,
    )


async def cancel_owned_batch(
    db: Any,
    batch_id: str,
    *,
    user: UserPublic,
    request: Request,
) -> BatchCancelResponse:
    """Idempotently cancel eligible (`queued`/`retry_wait`) jobs in an owned batch.

    Never claims already-running (`processing`) jobs were cancelled.
    """
    try:
        batch_doc = await db.case_batches.find_one({"_id": batch_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not batch_doc or batch_doc.get("owner_id") != user.id:
        if batch_doc:
            await record_audit_event(
                action="batch.cancel_denied",
                resource_type="batch",
                resource_id=batch_id,
                actor=user,
                target_user_id=str(batch_doc.get("owner_id") or ""),
                outcome="denied",
                request=request,
            )
        raise HTTPException(status_code=404, detail="Batch not found.")

    expected_ids = [str(jid) for jid in (batch_doc.get("expected_job_ids") or [])]
    jobs = (
        await db.forensic_jobs.find({"_id": {"$in": expected_ids}, "owner_id": user.id}).to_list(length=len(expected_ids))
        if expected_ids
        else []
    )
    jobs_by_id = {str(d["_id"]): d for d in jobs if d.get("owner_id") == user.id}

    cancelled_count = 0
    already_running_count = 0
    already_terminal_count = 0

    for jid in expected_ids:
        doc = jobs_by_id.get(jid)
        if doc is None or _is_tombstone_doc(doc):
            already_terminal_count += 1
            continue
        st = str(doc.get("status") or "")
        if st in CANCELLABLE_JOB_STATUSES:
            try:
                await cancel_owned_job(db, jid, user=user, request=request)
                cancelled_count += 1
            except HTTPException as exc:
                if exc.status_code == 409:
                    # Raced with worker claim -> now processing or terminal
                    fresh = await db.forensic_jobs.find_one({"_id": jid, "owner_id": user.id})
                    if fresh and fresh.get("status") == "processing":
                        already_running_count += 1
                    else:
                        already_terminal_count += 1
                else:
                    raise
        elif st == "processing":
            already_running_count += 1
        else:
            already_terminal_count += 1

    await record_audit_event(
        action="batch.cancel",
        resource_type="batch",
        resource_id=batch_id,
        actor=user,
        request=request,
        details={
            "cancelled_count": cancelled_count,
            "already_running_count": already_running_count,
            "already_terminal_count": already_terminal_count,
        },
    )

    status_view = await get_owned_batch_status(db, batch_id, user=user, request=request)
    return BatchCancelResponse(
        batch_id=status_view.batch_id,
        case_id=status_view.case_id,
        status=status_view.status,
        cancelled_count=cancelled_count,
        already_running_count=already_running_count,
        already_terminal_count=already_terminal_count,
        counts=status_view.counts,
        items=status_view.items,
    )


async def list_case_batches(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
    limit: int = 20,
) -> list[BatchStatusResponse]:
    """Return bounded, deterministically ordered batches attached to an owned case."""
    bounded_limit = max(1, min(int(limit), 50))
    try:
        case_doc = await db.cases.find_one({"_id": case_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not case_doc or case_doc.get("owner_id") != user.id:
        raise HTTPException(status_code=404, detail="Case not found.")

    try:
        batches = (
            await db.case_batches.find({"owner_id": user.id, "case_id": case_id})
            .sort([("created_at", -1), ("_id", -1)])
            .limit(bounded_limit)
            .to_list(length=bounded_limit)
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    results: list[BatchStatusResponse] = []
    for b in batches:
        results.append(await get_owned_batch_status(db, str(b["_id"]), user=user, request=request))
    return results
