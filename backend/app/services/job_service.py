"""Durable MongoDB-backed forensic job service (Stage 6.3C.2).

MongoDB (`forensic_jobs`, `user_job_quotas`, `worker_heartbeats`) is the sole
authoritative source of truth. Redis is used exclusively as a best-effort
wake-up notification channel and is never required for durable enqueue.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
import re
from typing import Any
import uuid

from fastapi import HTTPException, Request, Response, UploadFile
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from app.core.config import get_settings
from app.core.logging_config import get_request_id
from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.db.redis import redis_client
from app.models.job import JobPublic, job_doc_to_public
from app.models.security import UserPublic
from app.services.artifact_vault import delete_staging_ref, store_staging_artifact
from app.services.audit_logger import record_audit_event
from app.services.forensic_pipeline import sanitize_upload_filename
from app.services.pagination import (
    apply_keyset_filter,
    build_descending_keyset_clause,
    compute_filter_fingerprint,
    decode_cursor,
    encode_cursor,
    format_sort_spec,
    set_next_cursor_header,
)
from app.services.upload_stream import stream_upload_with_hashes

logger = logging.getLogger(__name__)

REDIS_JOB_WAKEUP_QUEUE = "verishade:jobs:forensic:queue"
ACTIVE_JOB_STATUSES: tuple[str, ...] = ("queued", "processing", "retry_wait")
CANCELLABLE_JOB_STATUSES: tuple[str, ...] = ("queued", "retry_wait")
TERMINAL_JOB_STATUSES: tuple[str, ...] = ("completed", "failed", "cancelled")
ALL_JOB_STATUSES: frozenset[str] = frozenset(ACTIVE_JOB_STATUSES + TERMINAL_JOB_STATUSES)

# Explicit expiry for in-flight "reserved" and "committing" quota slots.
# Covers API crash during staging or commit without ever evicting live jobs.
RESERVATION_LEASE_SECONDS = 60

_INFLIGHT_SLOT_STATES: tuple[str, ...] = ("reserved", "committing")
RESERVATION_TOMBSTONE_STATUS = "reservation_tombstone"

_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{8,128}$")


def _is_tombstone_doc(doc: dict[str, Any] | None) -> bool:
    if not isinstance(doc, dict):
        return False
    return (
        doc.get("record_type") == RESERVATION_TOMBSTONE_STATUS
        or doc.get("status") == RESERVATION_TOMBSTONE_STATUS
    )


def validate_idempotency_key(raw: str | None) -> str | None:
    """Validate optional Idempotency-Key header format; returns normalized key or None."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if not _IDEMPOTENCY_KEY_RE.match(cleaned):
        raise HTTPException(
            status_code=400,
            detail="Invalid Idempotency-Key header. Use 8-128 characters from [A-Za-z0-9._-].",
        )
    return cleaned


def _idempotency_payload_matches(
    existing: dict[str, Any],
    *,
    original_sha256: str,
    clean_case_id: str | None,
) -> bool:
    return (
        str(existing.get("original_sha256") or "") == original_sha256
        and (existing.get("case_id") or None) == clean_case_id
    )


def _is_slot_expired(slot: dict[str, Any], now: datetime) -> bool:
    exp = slot.get("reservation_expires_at")
    if not isinstance(exp, datetime):
        return False
    exp_utc = exp.astimezone(timezone.utc) if exp.tzinfo else exp.replace(tzinfo=timezone.utc)
    return exp_utc <= now


async def _promote_inflight_slot_to_active(
    quotas: Any,
    owner_id: str,
    slot_id: str,
    now: datetime,
) -> None:
    await quotas.update_one(
        {
            "_id": owner_id,
            "slots": {
                "$elemMatch": {
                    "slot_id": slot_id,
                    "state": {"$in": list(_INFLIGHT_SLOT_STATES)},
                }
            },
        },
        {
            "$set": {
                "slots.$.state": "active",
                "slots.$.reservation_expires_at": None,
                "updated_at": now,
            }
        },
    )


async def _reconcile_expired_reservations(
    db: Any,
    owner_id: str,
    now: datetime,
) -> None:
    """Safely recover expired non-active slots using durable `_id` tombstones (R-H1a/F-H1).

    For every slot in `state in ("reserved", "committing")` whose
    `reservation_expires_at <= now`:
    - Looks up the corresponding job in `db.forensic_jobs` scoped to `owner_id`.
    - If a nonterminal job exists (`queued`, `processing`, `retry_wait`):
      atomically promotes the slot to `state="active"` and clears `reservation_expires_at`.
    - If the job is absent: BEFORE releasing the slot, atomically inserts a permanent
      terminal tombstone into `db.forensic_jobs` with `_id = slot_id` (`expires_at=None`,
      no `idempotency_key`). Because MongoDB's `ttl_jobs_terminal_expires_at` index only
      expires BSON `Date` values, permanent tombstones are never TTL-deleted, guaranteeing
      that even an arbitrarily suspended Request A hits `DuplicateKeyError` on `_id` and
      cannot insert an unreserved job.
      - If tombstone insertion hits `DuplicateKeyError`, re-reads `db.forensic_jobs`:
        if Request A won with a nonterminal job, promotes the slot to `"active"` instead
        of releasing it; if terminal/tombstone, releases the slot safely; if unreadable or
        unrecognized status, fails closed and preserves the slot.
    - If the job is already terminal or tombstoned: conditionally `$pull`s ONLY that
      exact `slot_id` matching its observed expired non-active state.
    - On any MongoDB lookup/insert/update failure, fails closed (never deletes uncertain slots).
    """
    quotas = db.user_job_quotas
    quota_doc = await quotas.find_one({"_id": owner_id})
    slots = quota_doc.get("slots") if isinstance(quota_doc, dict) else []
    expired_slots = [
        s
        for s in (slots or [])
        if isinstance(s, dict)
        and s.get("state") in _INFLIGHT_SLOT_STATES
        and isinstance(s.get("slot_id"), str)
        and _is_slot_expired(s, now)
    ]
    if not expired_slots:
        return

    expired_ids = [str(s["slot_id"]) for s in expired_slots]
    existing_jobs = await db.forensic_jobs.find(
        {"_id": {"$in": expired_ids}, "owner_id": owner_id},
        {"_id": 1, "owner_id": 1, "status": 1, "record_type": 1},
    ).to_list(length=len(expired_ids))
    jobs_by_id: dict[str, dict[str, Any]] = {
        str(doc["_id"]): doc for doc in existing_jobs if doc.get("owner_id") == owner_id
    }

    for slot in expired_slots:
        sid = str(slot["slot_id"])
        observed_state = str(slot["state"])
        job_doc = jobs_by_id.get(sid)

        if job_doc is not None:
            if job_doc.get("status") in ACTIVE_JOB_STATUSES:
                # Nonterminal job already exists: promote slot to active so quota is preserved.
                await _promote_inflight_slot_to_active(quotas, owner_id, sid, now)
                continue
            if job_doc.get("status") not in TERMINAL_JOB_STATUSES and not _is_tombstone_doc(job_doc):
                # Unrecognized job status: fail closed and preserve the slot.
                continue
        else:
            # Absent in forensic_jobs: atomically plant a permanent `_id` tombstone BEFORE
            # releasing the slot so a late-resuming Request A can never insert an unreserved job.
            tombstone_doc = {
                "_id": sid,
                "record_type": RESERVATION_TOMBSTONE_STATUS,
                "owner_id": owner_id,
                "status": RESERVATION_TOMBSTONE_STATUS,
                "stage": "cancelled",
                "staging_ref": None,
                "created_at": now,
                "updated_at": now,
                "completed_at": now,
                # Permanent tombstone: `expires_at=None` is ignored by ttl_jobs_terminal_expires_at
                # so MongoDB TTL can never delete the tombstone and reopen the stale-insert race.
                "expires_at": None,
            }
            try:
                await db.forensic_jobs.insert_one(tombstone_doc)
            except DuplicateKeyError:
                raced_doc = await db.forensic_jobs.find_one(
                    {"_id": sid, "owner_id": owner_id},
                    {"_id": 1, "owner_id": 1, "status": 1, "record_type": 1},
                )
                if raced_doc is not None and raced_doc.get("status") in ACTIVE_JOB_STATUSES:
                    # Stale request committed first; preserve its quota accounting!
                    await _promote_inflight_slot_to_active(quotas, owner_id, sid, now)
                    continue
                if raced_doc is None or (
                    raced_doc.get("status") not in TERMINAL_JOB_STATUSES
                    and not _is_tombstone_doc(raced_doc)
                ):
                    # Uncertain, cross-owner _id collision, or unrecognized status: fail closed.
                    continue
                # raced_doc is confirmed terminal or tombstone -> safe to release slot below.

        # Confirmed terminal or tombstoned in forensic_jobs: conditionally pull ONLY if
        # still in the exact expired non-active state (never overrides a concurrent renewal/promotion).
        await quotas.update_one(
            {"_id": owner_id},
            {
                "$pull": {
                    "slots": {
                        "slot_id": sid,
                        "state": observed_state,
                        "reservation_expires_at": {"$lte": now},
                    }
                },
                "$set": {"updated_at": now},
            },
        )


async def reconcile_expired_quota_reservations_sweep(
    db: Any,
    *,
    now: datetime | None = None,
    limit: int = 50,
) -> dict[str, int]:
    """Bounded periodic sweeper that reconciles expired in-flight quota slots across owners.

    Ensures that even if an API process crashes abruptly after `reserve_active_job_slots`
    and before creating a `case_batches` or `forensic_jobs` document (with zero subsequent
    user activity), expired `reserved`/`committing` slots are safely tombstoned and released.
    """
    quotas = getattr(db, "user_job_quotas", None)
    if quotas is None:
        return {"owners_checked": 0}
    ts = now or datetime.now(timezone.utc)
    docs = (
        await quotas.find(
            {"slots.state": {"$in": list(_INFLIGHT_SLOT_STATES)}},
            {"_id": 1},
        )
        .limit(max(1, int(limit)))
        .to_list(length=max(1, int(limit)))
    )
    checked = 0
    for doc in docs:
        owner_id = doc.get("_id")
        if isinstance(owner_id, str) and owner_id:
            await _reconcile_expired_reservations(db, owner_id, ts)
            checked += 1
    return {"owners_checked": checked}


async def reserve_active_job_slot(
    db: Any,
    owner_id: str,
    max_active: int,
    *,
    slot_id: str | None = None,
    reservation_lease_seconds: int = RESERVATION_LEASE_SECONDS,
) -> str:
    """Atomically reserve one uniquely identified slot in `user_job_quotas` (H1/R-H1a/C3).

    Concurrency & multi-process safety (standalone MongoDB, zero transactions):
    - Each user has a single `user_job_quotas` document storing a bounded `slots`
      array of `{slot_id, state, reserved_at, reservation_expires_at}` entries.
    - Slot states: `"reserved"` -> `"committing"` -> `"active"`.
    - Expired `"reserved"` / `"committing"` slots are NEVER pruned unconditionally:
      `_reconcile_expired_reservations()` checks `db.forensic_jobs` first, promoting
      any slot with a nonterminal job to `"active"` and pulling only slots confirmed
      absent or terminal. DB errors fail closed (503) without removing uncertain slots.
    - Slot admission uses MongoDB's single-document atomic `find_one_and_update` with
      predicate `{f"slots.{max_active - 1}": {"$exists": False}}`, serialized by
      MongoDB's document lock across all API processes so `len(slots)` can never
      exceed `max_active`.
    - If full, crash reconciliation inspects ONLY `state="active"` slots whose job
      is already terminal/absent in `forensic_jobs` and atomically `$pull`s those
      exact `slot_id`s—never touching live in-flight slots.
    """
    if max_active < 1:
        raise HTTPException(status_code=429, detail="Active background job limit is set to zero.")

    reservation_id = slot_id or str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    lease_expires_at = now + timedelta(seconds=max(1, int(reservation_lease_seconds)))
    quotas = db.user_job_quotas

    slot_filter = {
        "_id": owner_id,
        f"slots.{max_active - 1}": {"$exists": False},
        "slots.slot_id": {"$ne": reservation_id},
    }
    slot_push = {
        "$push": {
            "slots": {
                "slot_id": reservation_id,
                "state": "reserved",
                "reserved_at": now,
                "reservation_expires_at": lease_expires_at,
            }
        },
        "$set": {"updated_at": now},
    }

    try:
        try:
            await quotas.update_one(
                {"_id": owner_id},
                {"$setOnInsert": {"slots": [], "updated_at": now}},
                upsert=True,
            )
        except DuplicateKeyError:
            # Concurrent upsert race; document now exists.
            pass

        # R-H1a: Safe expired-reservation recovery (promotes live jobs, pulls only absent/terminal).
        await _reconcile_expired_reservations(db, owner_id, now)

        reserved = await quotas.find_one_and_update(
            slot_filter,
            slot_push,
            return_document=ReturnDocument.AFTER,
        )
        if reserved is not None:
            return reservation_id

        # Quota appears full: safely reconcile ONLY stale `state="active"` slots
        # whose forensic_jobs record already reached a terminal state before a crash.
        quota_doc = await quotas.find_one({"_id": owner_id})
        slots = quota_doc.get("slots") if isinstance(quota_doc, dict) else []
        active_slot_ids = [
            s["slot_id"]
            for s in (slots or [])
            if isinstance(s, dict)
            and s.get("state") == "active"
            and isinstance(s.get("slot_id"), str)
        ]
        if active_slot_ids:
            live_docs = await db.forensic_jobs.find(
                {
                    "_id": {"$in": active_slot_ids},
                    "owner_id": owner_id,
                    "status": {"$in": list(ACTIVE_JOB_STATUSES)},
                },
                {"_id": 1},
            ).to_list(length=len(active_slot_ids))
            live_ids = {str(doc["_id"]) for doc in live_docs}
            stale_active_ids = [sid for sid in active_slot_ids if sid not in live_ids]
            if stale_active_ids:
                await quotas.update_one(
                    {"_id": owner_id},
                    {
                        "$pull": {
                            "slots": {
                                "slot_id": {"$in": stale_active_ids},
                                "state": "active",
                            }
                        },
                        "$set": {"updated_at": now},
                    },
                )
                reserved = await quotas.find_one_and_update(
                    slot_filter,
                    slot_push,
                    return_document=ReturnDocument.AFTER,
                )
                if reserved is not None:
                    return reservation_id
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    raise HTTPException(
        status_code=429,
        detail=(
            f"Active background job limit reached (maximum {max_active} concurrent jobs). "
            "Wait for an existing job to finish or cancel a queued job."
        ),
    )


async def reserve_active_job_slots(
    db: Any,
    owner_id: str,
    max_active: int,
    slot_ids: list[str],
    *,
    reservation_lease_seconds: int = RESERVATION_LEASE_SECONDS,
) -> list[str]:
    """Atomically reserve `K` uniquely identified slots in `user_job_quotas` (Stage 8.1).

    Standalone MongoDB 7 safe (zero multi-document transactions):
    - Uses single-document atomic `find_one_and_update` with `$expr` capacity guard:
      `len(slots) + K <= max_active`, plus `"slots.slot_id": {"$nin": slot_ids}`.
    - All `K` slots are pushed together via `$push: {"slots": {"$each": [...]}}` in
      `"reserved"` state with a 60s `reservation_expires_at` lease.
    - Reuses `_reconcile_expired_reservations()` and stale-active reconciliation on full quota.
    """
    if not slot_ids:
        return []
    unique_ids = list(dict.fromkeys(slot_ids))
    k = len(unique_ids)
    if k != len(slot_ids):
        raise ValueError("slot_ids must be unique")
    if max_active < k:
        raise HTTPException(
            status_code=429,
            detail=(
                f"Batch requires {k} active job slots, exceeding maximum {max_active} concurrent jobs."
            ),
        )

    now = datetime.now(timezone.utc)
    lease_expires_at = now + timedelta(seconds=max(1, int(reservation_lease_seconds)))
    quotas = db.user_job_quotas

    slot_filter: dict[str, Any] = {
        "_id": owner_id,
        "$expr": {
            "$lte": [
                {"$add": [{"$size": {"$ifNull": ["$slots", []]}}, k]},
                max_active,
            ]
        },
        "slots.slot_id": {"$nin": unique_ids},
    }
    slot_entries = [
        {
            "slot_id": sid,
            "state": "reserved",
            "reserved_at": now,
            "reservation_expires_at": lease_expires_at,
        }
        for sid in unique_ids
    ]
    slot_push = {
        "$push": {"slots": {"$each": slot_entries}},
        "$set": {"updated_at": now},
    }

    try:
        try:
            await quotas.update_one(
                {"_id": owner_id},
                {"$setOnInsert": {"slots": [], "updated_at": now}},
                upsert=True,
            )
        except DuplicateKeyError:
            pass

        await _reconcile_expired_reservations(db, owner_id, now)

        reserved = await quotas.find_one_and_update(
            slot_filter,
            slot_push,
            return_document=ReturnDocument.AFTER,
        )
        if reserved is not None:
            return unique_ids

        # Quota appears full: safely reconcile ONLY stale `state="active"` slots.
        quota_doc = await quotas.find_one({"_id": owner_id})
        slots = quota_doc.get("slots") if isinstance(quota_doc, dict) else []
        active_slot_ids = [
            s["slot_id"]
            for s in (slots or [])
            if isinstance(s, dict)
            and s.get("state") == "active"
            and isinstance(s.get("slot_id"), str)
        ]
        if active_slot_ids:
            live_docs = await db.forensic_jobs.find(
                {
                    "_id": {"$in": active_slot_ids},
                    "owner_id": owner_id,
                    "status": {"$in": list(ACTIVE_JOB_STATUSES)},
                },
                {"_id": 1},
            ).to_list(length=len(active_slot_ids))
            live_ids = {str(doc["_id"]) for doc in live_docs}
            stale_active_ids = [sid for sid in active_slot_ids if sid not in live_ids]
            if stale_active_ids:
                await quotas.update_one(
                    {"_id": owner_id},
                    {
                        "$pull": {
                            "slots": {
                                "slot_id": {"$in": stale_active_ids},
                                "state": "active",
                            }
                        },
                        "$set": {"updated_at": now},
                    },
                )
                reserved = await quotas.find_one_and_update(
                    slot_filter,
                    slot_push,
                    return_document=ReturnDocument.AFTER,
                )
                if reserved is not None:
                    return unique_ids
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    raise HTTPException(
        status_code=429,
        detail=(
            f"Active background job limit reached (maximum {max_active} concurrent jobs; "
            f"batch requires {k} slots). Wait for existing jobs to finish or cancel queued jobs."
        ),
    )


async def plant_reservation_tombstone(
    db: Any,
    owner_id: str,
    slot_id: str,
    now: datetime | None = None,
) -> str:
    """Safely plant a permanent `_id` tombstone for an uninserted `slot_id` before releasing quota.

    Returns one of:
    - `"tombstoned"`: permanent tombstone inserted (or already present); safe to release slot.
    - `"active_job"`: nonterminal job already exists in `forensic_jobs`; slot must be promoted to active.
    - `"terminal_job"`: terminal job already exists; safe to release slot.
    - `"uncertain"`: unrecognized state or cross-owner collision; caller must fail closed and keep slot.
    """
    ts = now or datetime.now(timezone.utc)
    tombstone_doc = {
        "_id": slot_id,
        "record_type": RESERVATION_TOMBSTONE_STATUS,
        "owner_id": owner_id,
        "status": RESERVATION_TOMBSTONE_STATUS,
        "stage": "cancelled",
        "staging_ref": None,
        "created_at": ts,
        "updated_at": ts,
        "completed_at": ts,
        "expires_at": None,
    }
    try:
        await db.forensic_jobs.insert_one(tombstone_doc)
        return "tombstoned"
    except DuplicateKeyError:
        existing = await db.forensic_jobs.find_one(
            {"_id": slot_id, "owner_id": owner_id},
            {"_id": 1, "owner_id": 1, "status": 1, "record_type": 1},
        )
        if existing is None:
            return "uncertain"
        if _is_tombstone_doc(existing):
            return "tombstoned"
        if existing.get("status") in ACTIVE_JOB_STATUSES:
            return "active_job"
        if existing.get("status") in TERMINAL_JOB_STATUSES:
            return "terminal_job"
        return "uncertain"


async def release_inflight_job_slots(
    db: Any,
    owner_id: str,
    slot_ids: list[str],
) -> None:
    """Idempotently release ONLY in-flight (`reserved`/`committing`) slots; never touches `active` slots."""
    quotas = getattr(db, "user_job_quotas", None)
    if quotas is None or not slot_ids:
        return
    try:
        await quotas.update_one(
            {"_id": owner_id},
            {
                "$pull": {
                    "slots": {
                        "slot_id": {"$in": list(slot_ids)},
                        "state": {"$in": list(_INFLIGHT_SLOT_STATES)},
                    }
                },
                "$set": {"updated_at": datetime.now(timezone.utc)},
            },
        )
    except Exception as exc:
        logger.warning(
            "Failed to release in-flight batch quota slots (%s)",
            type(exc).__name__,
            extra={
                "event": "jobs.batch_quota_release_warning",
                "actor_id": owner_id,
                "error_type": type(exc).__name__,
            },
        )


async def fence_and_begin_commit_slot(
    db: Any,
    owner_id: str,
    slot_id: str,
    *,
    commit_lease_seconds: int = RESERVATION_LEASE_SECONDS,
) -> bool:
    """Atomically verify an unexpired `"reserved"` slot and transition it to `"committing"` (R-H1b).

    Must succeed immediately before `db.forensic_jobs.insert_one()`. Because both
    this transition and `_reconcile_expired_reservations()` operate atomically on
    the same single `user_job_quotas` document, a competing expiry prune cannot
    simultaneously evict the slot once it transitions to `"committing"` with a
    fresh lease. Raises 503 on DB failure (fails closed).
    """
    now = datetime.now(timezone.utc)
    new_expires_at = now + timedelta(seconds=max(1, int(commit_lease_seconds)))
    quotas = db.user_job_quotas
    try:
        updated = await quotas.find_one_and_update(
            {
                "_id": owner_id,
                "slots": {
                    "$elemMatch": {
                        "slot_id": slot_id,
                        "state": "reserved",
                        "reservation_expires_at": {"$gt": now},
                    }
                },
            },
            {
                "$set": {
                    "slots.$.state": "committing",
                    "slots.$.reservation_expires_at": new_expires_at,
                    "slots.$.commit_started_at": now,
                    "updated_at": now,
                }
            },
            return_document=ReturnDocument.AFTER,
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    return updated is not None


async def activate_job_slot(db: Any, owner_id: str, slot_id: str) -> None:
    """Promote an in-flight reserved/committing slot to `state="active"` after durable job insert."""
    quotas = getattr(db, "user_job_quotas", None)
    if quotas is None or not slot_id:
        return
    try:
        await quotas.update_one(
            {
                "_id": owner_id,
                "slots": {
                    "$elemMatch": {
                        "slot_id": slot_id,
                        "state": {"$in": list(_INFLIGHT_SLOT_STATES)},
                    }
                },
            },
            {
                "$set": {
                    "slots.$.state": "active",
                    "slots.$.reservation_expires_at": None,
                    "updated_at": datetime.now(timezone.utc),
                }
            },
        )
    except Exception as exc:
        logger.warning(
            "Failed to promote reserved job quota slot to active (%s)",
            type(exc).__name__,
            extra={
                "event": "jobs.quota_activate_warning",
                "actor_id": owner_id,
                "job_id": slot_id,
                "error_type": type(exc).__name__,
            },
        )


async def _record_pending_staging_cleanup(
    db: Any,
    *,
    job_id: str,
    owner_id: str,
    staging_ref: dict[str, Any],
    reason: str,
) -> None:
    """Preserve staging_ref for deferred cleanup if vault deletion fails during an aborted enqueue."""
    pending = getattr(db, "staging_cleanup_pending", None)
    if pending is None:
        return
    try:
        await pending.update_one(
            {"_id": job_id},
            {
                "$set": {
                    "owner_id": owner_id,
                    "staging_ref": staging_ref,
                    "reason": reason[:120],
                    "updated_at": datetime.now(timezone.utc),
                },
                "$setOnInsert": {"created_at": datetime.now(timezone.utc)},
            },
            upsert=True,
        )
    except Exception as exc:
        logger.warning(
            "Failed to record deferred staging cleanup reference (%s)",
            type(exc).__name__,
            extra={
                "event": "jobs.staging_cleanup_record_warning",
                "job_id": job_id,
                "actor_id": owner_id,
                "error_type": type(exc).__name__,
            },
        )


async def release_active_job_slot(db: Any, owner_id: str, slot_id: str) -> None:
    """Idempotently release ONLY the specific `slot_id` owned by this job/request."""
    quotas = getattr(db, "user_job_quotas", None)
    if quotas is None or not slot_id:
        return
    try:
        await quotas.update_one(
            {"_id": owner_id},
            {
                "$pull": {"slots": {"slot_id": slot_id}},
                "$set": {"updated_at": datetime.now(timezone.utc)},
            },
        )
    except Exception as exc:
        logger.warning(
            "Failed to release active job quota slot (%s)",
            type(exc).__name__,
            extra={
                "event": "jobs.quota_release_warning",
                "actor_id": owner_id,
                "job_id": slot_id,
                "error_type": type(exc).__name__,
            },
        )


async def _notify_redis_wakeup(job_id: str) -> None:
    """Best-effort Redis wake-up push; never fails durable job submission."""
    client = redis_client.client
    if client is None:
        return
    try:
        await client.lpush(REDIS_JOB_WAKEUP_QUEUE, job_id)
    except Exception as exc:
        logger.warning(
            "Redis wake-up signal failed; MongoDB sweeper will recover job (%s)",
            type(exc).__name__,
            extra={
                "event": "jobs.redis_wakeup_warning",
                "job_id": job_id,
                "error_type": type(exc).__name__,
            },
        )


async def enqueue_forensic_job(
    *,
    db: Any,
    user: UserPublic,
    file: UploadFile,
    case_id: str | None,
    idempotency_key_raw: str | None,
    request: Request,
) -> tuple[JobPublic, bool]:
    """Durably enqueue an asynchronous forensic scan job in MongoDB.

    Returns `(job_public, created)`:
    - `created=True`: newly enqueued durable job (HTTP 202 Accepted)
    - `created=False`: idempotent replay of an existing job (HTTP 200 OK)
    """
    cfg = get_settings()
    idempotency_key = validate_idempotency_key(idempotency_key_raw)
    filename, suffix = sanitize_upload_filename(file.filename)

    clean_case_id = (case_id or "").strip()[:120] or None
    if clean_case_id:
        try:
            linked_case = await db.cases.find_one({"_id": clean_case_id})
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        if not linked_case or linked_case.get("owner_id") != user.id:
            raise HTTPException(status_code=404, detail="Selected investigation case was not found.")
        if linked_case.get("status") == "archived":
            raise HTTPException(
                status_code=400,
                detail="Reopen an archived case before uploading new evidence into it.",
            )

    content, hashes, upload_size = await stream_upload_with_hashes(
        file,
        max_bytes=cfg.VERISHADE_MAX_UPLOAD_BYTES,
    )

    # Fast-path idempotency check before reserving a quota slot or writing staging bytes.
    if idempotency_key is not None:
        try:
            existing = await db.forensic_jobs.find_one(
                {"owner_id": user.id, "idempotency_key": idempotency_key}
            )
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        if existing is not None:
            if _idempotency_payload_matches(
                existing,
                original_sha256=hashes["sha256"],
                clean_case_id=clean_case_id,
            ):
                return job_doc_to_public(existing), False
            raise HTTPException(
                status_code=409,
                detail="Idempotency-Key was already used for a different file or case.",
            )

    job_id = str(uuid.uuid4())
    await reserve_active_job_slot(
        db,
        user.id,
        cfg.VERISHADE_MAX_ACTIVE_JOBS_PER_USER,
        slot_id=job_id,
    )
    quota_reserved = True
    staging_ref: dict[str, Any] | None = None

    try:
        staging_ref = await store_staging_artifact(
            content,
            content_type=file.content_type or "application/octet-stream",
        )
        now = datetime.now(timezone.utc)
        req_id = (
            getattr(getattr(request, "state", None), "request_id", None)
            or get_request_id()
        )
        job_doc: dict[str, Any] = {
            "_id": job_id,
            "job_type": "forensic_scan",
            "owner_id": user.id,
            "case_id": clean_case_id,
            "status": "queued",
            "stage": "queued",
            "filename": filename,
            "suffix": suffix,
            "declared_content_type": file.content_type,
            "original_sha256": hashes["sha256"],
            "original_md5": hashes["md5"],
            "original_size_bytes": upload_size,
            "staging_ref": staging_ref,
            "attempt": 0,
            "max_attempts": cfg.VERISHADE_JOB_MAX_ATTEMPTS,
            "next_retry_at": now,
            "worker_id": None,
            "lease_token": None,
            "lease_generation": 0,
            "lease_expires_at": None,
            "planned_investigation_id": str(uuid.uuid4()),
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
            # Terminal-only TTL: non-terminal jobs MUST keep expires_at=None.
            "expires_at": None,
        }
        if idempotency_key is not None:
            job_doc["idempotency_key"] = idempotency_key

        # R-H1b: Atomically verify unexpired reservation and transition to "committing"
        # with a fresh lease immediately before inserting into db.forensic_jobs.
        fenced = await fence_and_begin_commit_slot(db, user.id, job_id)
        if not fenced:
            raise HTTPException(
                status_code=503,
                detail="Job submission reservation expired while staging evidence. Please retry.",
            )

        try:
            insert_res = await db.forensic_jobs.insert_one(job_doc)
        except DuplicateKeyError:
            # Distinguish two causes of DuplicateKeyError:
            # 1) F-H1: `_id = job_id` collided with a reservation tombstone inserted while
            #    this request stalled after `fence_and_begin_commit_slot()`.
            # 2) Concurrent duplicate `Idempotency-Key` race on `uq_jobs_owner_idempotency`.
            deleted = await delete_staging_ref(staging_ref)
            if not deleted and staging_ref is not None:
                await _record_pending_staging_cleanup(
                    db,
                    job_id=job_id,
                    owner_id=user.id,
                    staging_ref=staging_ref,
                    reason="duplicate_key_conflict",
                )
            staging_ref = None
            await release_active_job_slot(db, user.id, job_id)
            quota_reserved = False

            try:
                tombstone_check = await db.forensic_jobs.find_one(
                    {"_id": job_id, "owner_id": user.id},
                    {"_id": 1, "status": 1, "record_type": 1},
                )
            except DB_EXCEPTIONS as exc:
                raise_db_unavailable(exc)
            if _is_tombstone_doc(tombstone_check):
                raise HTTPException(
                    status_code=503,
                    detail="Job submission reservation expired before commit. Please retry.",
                )

            if idempotency_key is None:
                raise HTTPException(status_code=503, detail="Job could not be queued due to an internal conflict.")
            try:
                existing = await db.forensic_jobs.find_one(
                    {
                        "owner_id": user.id,
                        "idempotency_key": idempotency_key,
                        "status": {"$in": list(ALL_JOB_STATUSES)},
                    }
                )
            except DB_EXCEPTIONS as exc:
                raise_db_unavailable(exc)
            if existing is not None and _idempotency_payload_matches(
                existing,
                original_sha256=hashes["sha256"],
                clean_case_id=clean_case_id,
            ):
                return job_doc_to_public(existing), False
            raise HTTPException(
                status_code=409,
                detail="Idempotency-Key was already used for a different file or case.",
            )
        except DB_EXCEPTIONS as exc:
            # F-M1: Ambiguous DB failure during insert_one (e.g., NetworkTimeout/AutoReconnect).
            # The write MAY have committed on MongoDB: do NOT blindly delete staging_ref
            # or blindly release the quota slot! Reconcile via an owner-scoped lookup.
            persisted: dict[str, Any] | None = None
            lookup_failed = False
            try:
                persisted = await db.forensic_jobs.find_one(
                    {"_id": job_id, "owner_id": user.id},
                    {"_id": 1, "owner_id": 1, "status": 1, "record_type": 1},
                )
            except DB_EXCEPTIONS:
                lookup_failed = True

            if not lookup_failed and _is_tombstone_doc(persisted):
                # Confirmed rejected by tombstone: safe to clean up staging and release slot.
                deleted = await delete_staging_ref(staging_ref)
                if not deleted and staging_ref is not None:
                    await _record_pending_staging_cleanup(
                        db,
                        job_id=job_id,
                        owner_id=user.id,
                        staging_ref=staging_ref,
                        reason="tombstoned_after_ambiguous_insert",
                    )
                staging_ref = None
                await release_active_job_slot(db, user.id, job_id)
                quota_reserved = False
                raise HTTPException(
                    status_code=503,
                    detail="Job submission reservation expired before commit. Please retry.",
                ) from exc

            if not lookup_failed and persisted is not None and persisted.get("status") in ACTIVE_JOB_STATUSES:
                # Write actually committed! Preserve staging_ref and promote quota to active.
                staging_ref = None
                quota_reserved = False
                await activate_job_slot(db, user.id, job_id)
                raise_db_unavailable(exc)

            # Outcome remains uncertain (lookup failed or write may still be in flight):
            # retain `committing` reservation and preserve staging_ref so expiry recovery
            # resolves safely without deleting a committed job's evidence or quota.
            staging_ref = None
            quota_reserved = False
            raise_db_unavailable(exc)

        if insert_res is not None and getattr(insert_res, "acknowledged", True) is False:
            raise HTTPException(
                status_code=503,
                detail="Job record could not be durably persisted by the database.",
            )
        await activate_job_slot(db, user.id, job_id)
        quota_reserved = False
    except Exception:
        if staging_ref is not None:
            deleted = await delete_staging_ref(staging_ref)
            if not deleted:
                await _record_pending_staging_cleanup(
                    db,
                    job_id=job_id,
                    owner_id=user.id,
                    staging_ref=staging_ref,
                    reason="enqueue_aborted",
                )
        if quota_reserved:
            await release_active_job_slot(db, user.id, job_id)
        raise

    await _notify_redis_wakeup(job_id)

    await record_audit_event(
        action="job.enqueue",
        resource_type="job",
        resource_id=job_id,
        actor=user,
        request=request,
        details={
            "filename": filename,
            "original_sha256": hashes["sha256"],
            "original_size_bytes": upload_size,
            "case_id": clean_case_id,
            "idempotency_key_present": idempotency_key is not None,
        },
    )
    logger.info(
        "Forensic background job enqueued",
        extra={
            "event": "jobs.enqueued",
            "job_id": job_id,
            "actor_id": user.id,
            "outcome": "success",
        },
    )
    return job_doc_to_public(job_doc), True


async def get_owned_job(
    db: Any,
    job_id: str,
    *,
    user: UserPublic,
    request: Request,
) -> JobPublic:
    """Return a single job owned by the authenticated user; 404 anti-enumeration otherwise."""
    try:
        doc = await db.forensic_jobs.find_one({"_id": job_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not doc or _is_tombstone_doc(doc):
        raise HTTPException(status_code=404, detail="Job not found.")
    if doc.get("owner_id") != user.id:
        await record_audit_event(
            action="job.access_denied",
            resource_type="job",
            resource_id=job_id,
            actor=user,
            outcome="denied",
            request=request,
            details={"attempted_action": "read"},
        )
        raise HTTPException(status_code=404, detail="Job not found.")
    return job_doc_to_public(doc)


async def list_owned_jobs(
    db: Any,
    *,
    user: UserPublic,
    response: Response,
    status_filter: str | None = None,
    limit: int = 25,
    cursor: str | None = None,
) -> list[JobPublic]:
    """List authenticated user's durable jobs with Stage 6.3B signed cursor pagination."""
    limit = max(1, min(limit, 100))
    normalized_status = (status_filter or "all").strip().lower() or "all"

    base_query: dict[str, Any] = {"owner_id": user.id}
    if normalized_status == "all":
        # Exclude internal reservation tombstones from user job listings.
        base_query["status"] = {"$in": list(ALL_JOB_STATUSES)}
    elif normalized_status == "active":
        base_query["status"] = {"$in": list(ACTIVE_JOB_STATUSES)}
    elif normalized_status in ALL_JOB_STATUSES:
        base_query["status"] = normalized_status
    else:
        raise HTTPException(status_code=400, detail="Unsupported job status filter.")

    sort_fields = [("created_at", -1), ("_id", -1)]
    sort_spec = format_sort_spec(sort_fields)
    flt = compute_filter_fingerprint({"status": normalized_status})

    query: dict[str, Any] = base_query
    if cursor is not None:
        decoded = decode_cursor(
            cursor,
            user_id=user.id,
            endpoint="jobs",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
        )
        query = apply_keyset_filter(
            base_query,
            build_descending_keyset_clause("created_at", decoded),
        )

    try:
        db_cursor = db.forensic_jobs.find(query).sort(sort_fields).limit(limit + 1)
        docs = await db_cursor.to_list(length=limit + 1)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    has_more = len(docs) > limit
    page_docs = docs[:limit]
    if has_more and page_docs:
        last_doc = page_docs[-1]
        next_cursor = encode_cursor(
            user_id=user.id,
            endpoint="jobs",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
            timestamp=last_doc["created_at"],
            record_id=str(last_doc["_id"]),
        )
        set_next_cursor_header(response, next_cursor)

    return [job_doc_to_public(doc) for doc in page_docs]


async def cancel_owned_job(
    db: Any,
    job_id: str,
    *,
    user: UserPublic,
    request: Request,
) -> JobPublic:
    """Race-safe cancellation of a queued or retry_wait job owned by the user."""
    try:
        existing = await db.forensic_jobs.find_one({"_id": job_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not existing or _is_tombstone_doc(existing):
        raise HTTPException(status_code=404, detail="Job not found.")
    if existing.get("owner_id") != user.id:
        await record_audit_event(
            action="job.access_denied",
            resource_type="job",
            resource_id=job_id,
            actor=user,
            outcome="denied",
            request=request,
            details={"attempted_action": "cancel"},
        )
        raise HTTPException(status_code=404, detail="Job not found.")

    cfg = get_settings()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=cfg.VERISHADE_JOB_RETENTION_DAYS)

    try:
        # L2: Preserve staging_ref and keep staging_cleaned=False until vault deletion
        # actually succeeds, so a crash or transient vault failure remains recoverable.
        previous_doc = await db.forensic_jobs.find_one_and_update(
            {
                "_id": job_id,
                "owner_id": user.id,
                "status": {"$in": list(CANCELLABLE_JOB_STATUSES)},
            },
            {
                "$set": {
                    "status": "cancelled",
                    "stage": "cancelled",
                    "completed_at": now,
                    "updated_at": now,
                    "expires_at": expires_at,
                    "completion_checkpoints.staging_cleaned": False,
                }
            },
            return_document=ReturnDocument.BEFORE,
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if previous_doc is None:
        try:
            current = await db.forensic_jobs.find_one({"_id": job_id, "owner_id": user.id})
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        current_status = (current or {}).get("status")
        if current_status == "processing":
            raise HTTPException(
                status_code=409,
                detail="Job is currently being processed by a worker and cannot be cancelled.",
            )
        raise HTTPException(
            status_code=409,
            detail=f"Job is already in terminal state '{current_status or 'unknown'}' and cannot be cancelled.",
        )

    staging_deleted = await delete_staging_ref(previous_doc.get("staging_ref"))
    if staging_deleted:
        try:
            await db.forensic_jobs.update_one(
                {"_id": job_id, "owner_id": user.id, "status": "cancelled"},
                {
                    "$set": {
                        "staging_ref": None,
                        "completion_checkpoints.staging_cleaned": True,
                        "updated_at": datetime.now(timezone.utc),
                    }
                },
            )
        except DB_EXCEPTIONS:
            pass

    await release_active_job_slot(db, user.id, job_id)

    await record_audit_event(
        action="job.cancel",
        resource_type="job",
        resource_id=job_id,
        actor=user,
        request=request,
        details={
            "previous_status": previous_doc.get("status"),
            "staging_cleaned": staging_deleted,
        },
    )
    logger.info(
        "Forensic background job cancelled",
        extra={
            "event": "jobs.cancelled",
            "job_id": job_id,
            "actor_id": user.id,
            "outcome": "success",
        },
    )

    cancelled_doc = dict(previous_doc)
    cancelled_doc.update(
        {
            "status": "cancelled",
            "stage": "cancelled",
            "completed_at": now,
            "updated_at": now,
            "expires_at": expires_at,
            "staging_ref": None if staging_deleted else previous_doc.get("staging_ref"),
        }
    )
    return job_doc_to_public(cancelled_doc)


async def get_async_pipeline_status(db: Any) -> dict[str, Any]:
    """Return zero-PII operational status of background workers and job queues (C7).

    Uses an explicit heartbeat freshness threshold rather than relying solely
    on asynchronous MongoDB TTL cleanup.
    """
    cfg = get_settings()
    stale_seconds = cfg.VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS
    fallback = {
        "worker_available": False,
        "active_workers": 0,
        "heartbeat_stale_threshold_seconds": stale_seconds,
        "queue_depth": {
            "queued": 0,
            "processing": 0,
            "retry_wait": 0,
        },
    }
    if db is None:
        return fallback

    now = datetime.now(timezone.utc)
    fresh_cutoff = now - timedelta(seconds=stale_seconds)

    try:
        heartbeats = getattr(db, "worker_heartbeats", None)
        jobs = getattr(db, "forensic_jobs", None)
        active_workers = (
            await heartbeats.count_documents({"last_heartbeat_at": {"$gte": fresh_cutoff}})
            if heartbeats is not None and callable(getattr(heartbeats, "count_documents", None))
            else 0
        )
        if jobs is not None and callable(getattr(jobs, "count_documents", None)):
            queued_count = await jobs.count_documents({"status": "queued"})
            processing_count = await jobs.count_documents({"status": "processing"})
            retry_wait_count = await jobs.count_documents({"status": "retry_wait"})
        else:
            queued_count = processing_count = retry_wait_count = 0
    except Exception:
        return fallback

    from app.services.relationship_lifecycle import get_intelligence_queue_metrics

    intel_metrics = await get_intelligence_queue_metrics(db)

    return {
        "worker_available": active_workers > 0,
        "active_workers": int(active_workers),
        "heartbeat_stale_threshold_seconds": stale_seconds,
        "queue_depth": {
            "queued": int(queued_count),
            "processing": int(processing_count),
            "retry_wait": int(retry_wait_count),
        },
        "intelligence_queue": intel_metrics,
    }
