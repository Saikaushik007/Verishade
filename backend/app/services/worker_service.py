"""Durable MongoDB-backed forensic background worker service (Stage 6.3C.3).

Architecture invariants:
- MongoDB (`forensic_jobs`, `worker_heartbeats`, `user_job_quotas`, `analyses`)
  is the sole authoritative source of truth for job ownership, leases, and state.
- Every active worker mutation enforces four-predicate lease fencing (C1):
  `(_id, status="processing", worker_id, lease_token, lease_generation, lease_expires_at > now)`.
- Attempt-safe artifact writes and deterministic C4 IDs prevent duplicate analyses,
  duplicate case-history entries, duplicate audit logs, or cross-attempt vault corruption.
- Graceful shutdown and lease reclamation increment `lease_generation` (C6) so stale
  workers are immediately fenced out.
- Worker liveness uses explicit `last_heartbeat_at` timestamps (C7).
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
import logging
import os
import random
import secrets
import socket
from typing import Any

from fastapi import HTTPException
from pymongo import ReturnDocument

from app.core.config import get_settings
from app.core.logging_config import reset_job_id, reset_request_id, set_job_id, set_request_id
from app.core.security import user_doc_to_public
from app.db.mongodb import DB_EXCEPTIONS
from app.models.security import UserPublic
from app.services.artifact_vault import (
    delete_staging_ref,
    retrieve_verified_staging_artifact,
)
from app.services.audit_logger import record_audit_event
from app.services.forensic_pipeline import run_forensic_pipeline
from app.services.job_service import (
    REDIS_JOB_WAKEUP_QUEUE,
    release_active_job_slot,
)
from app.services.storage import (
    ArtifactIntegrityError,
    ArtifactNotFoundError,
    InvalidStorageKeyError,
    StorageUnavailableError,
)

logger = logging.getLogger(__name__)

CLAIMABLE_JOB_STATUSES: tuple[str, ...] = ("queued", "retry_wait")


class LeaseLostError(RuntimeError):
    """Raised when a worker's active execution lease is expired, stolen, or invalidated."""


class PermanentJobError(RuntimeError):
    """Raised for non-retryable job errors (e.g., invalid media, corrupted staging, missing owner)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code[:80]
        self.message = message[:500]


def make_worker_id(prefix: str = "worker") -> str:
    """Generate a unique worker process identifier safe for logs and MongoDB _id."""
    host = (socket.gethostname() or "host").replace(" ", "-")[:32]
    return f"{prefix}-{host}-{os.getpid()}-{secrets.token_hex(4)}"


def _active_lease_filter(
    job_id: str,
    *,
    worker_id: str,
    lease_token: str,
    lease_generation: int,
    now: datetime,
) -> dict[str, Any]:
    """Four-predicate atomic lease fence enforced on every worker mutation (C1)."""
    return {
        "_id": job_id,
        "status": "processing",
        "worker_id": worker_id,
        "lease_token": lease_token,
        "lease_generation": lease_generation,
        "lease_expires_at": {"$gt": now},
    }


def compute_retry_backoff_seconds(
    attempt: int,
    *,
    base_seconds: int | None = None,
    max_seconds: int | None = None,
    jitter_fn: Callable[[float, float], float] | None = None,
) -> float:
    """Compute bounded exponential backoff with equal jitter (survives restarts via next_retry_at)."""
    cfg = get_settings()
    base = max(1, int(base_seconds if base_seconds is not None else cfg.VERISHADE_JOB_RETRY_BASE_SECONDS))
    cap = max(base, int(max_seconds if max_seconds is not None else cfg.VERISHADE_JOB_RETRY_MAX_SECONDS))
    exponent = max(0, int(attempt) - 1)
    ceiling = float(min(cap, base * (2**exponent)))
    rng = jitter_fn or random.uniform
    delay = float(rng(ceiling * 0.5, ceiling))
    return max(0.1, min(float(cap), delay))


def classify_execution_error(exc: Exception) -> tuple[str, str, bool]:
    """Classify an execution exception into `(code, sanitized_message, retryable)`."""
    if isinstance(exc, PermanentJobError):
        return exc.code, exc.message, False
    if isinstance(exc, ArtifactIntegrityError):
        return (
            "STAGING_INTEGRITY_FAILED",
            "Staged upload failed SHA-256 integrity verification.",
            False,
        )
    if isinstance(exc, ArtifactNotFoundError):
        return (
            "STAGING_ARTIFACT_MISSING",
            "Staged upload artifact could not be found in the evidence vault.",
            False,
        )
    if isinstance(exc, InvalidStorageKeyError):
        return (
            "INVALID_STAGING_REFERENCE",
            "Staged upload reference is invalid.",
            False,
        )
    if isinstance(exc, HTTPException):
        if 400 <= exc.status_code < 500:
            detail = str(exc.detail)[:400] if exc.detail else "File validation failed."
            return f"VALIDATION_HTTP_{exc.status_code}", detail, False
        return (
            f"UPSTREAM_HTTP_{exc.status_code}",
            "Temporary service error during forensic processing.",
            True,
        )
    if isinstance(exc, StorageUnavailableError):
        return (
            "VAULT_UNAVAILABLE",
            "Evidence vault was temporarily unavailable during processing.",
            True,
        )
    if isinstance(exc, DB_EXCEPTIONS):
        return (
            "DATABASE_UNAVAILABLE",
            "Database was temporarily unavailable during processing.",
            True,
        )
    return (
        "WORKER_EXECUTION_ERROR",
        "Unexpected error during forensic job execution.",
        True,
    )


async def record_worker_heartbeat(
    db: Any,
    worker_id: str,
    *,
    active_jobs: int = 0,
    concurrency: int = 1,
    now: datetime | None = None,
) -> None:
    """Upsert worker liveness record with explicit `last_heartbeat_at` timestamp (C7)."""
    if db is None:
        return
    heartbeats = getattr(db, "worker_heartbeats", None)
    if heartbeats is None:
        return
    cfg = get_settings()
    ts = now or datetime.now(timezone.utc)
    ttl_seconds = max(120, int(cfg.VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS) * 3)
    await heartbeats.update_one(
        {"_id": worker_id},
        {
            "$set": {
                "last_heartbeat_at": ts,
                "updated_at": ts,
                "active_jobs": max(0, int(active_jobs)),
                "concurrency": max(1, int(concurrency)),
                "expires_at": ts + timedelta(seconds=ttl_seconds),
            },
            "$setOnInsert": {"started_at": ts},
        },
        upsert=True,
    )


async def remove_worker_heartbeat(db: Any, worker_id: str) -> None:
    """Best-effort removal of a worker's heartbeat document on graceful shutdown."""
    heartbeats = getattr(db, "worker_heartbeats", None) if db is not None else None
    if heartbeats is None:
        return
    try:
        await heartbeats.delete_one({"_id": worker_id})
    except Exception:
        pass


async def claim_next_job(
    db: Any,
    worker_id: str,
    *,
    job_id: str | None = None,
    lease_seconds: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Atomically claim one eligible `queued` or `retry_wait` job from MongoDB.

    Uses `find_one_and_update` ordered FIFO by `(next_retry_at, created_at)` so
    multiple competing workers can never claim the same job concurrently.
    Cancelled, completed, failed, processing, and tombstone documents are excluded.
    """
    cfg = get_settings()
    ts = now or datetime.now(timezone.utc)
    lease_ttl = max(5, int(lease_seconds if lease_seconds is not None else cfg.VERISHADE_JOB_LEASE_SECONDS))
    lease_token = secrets.token_hex(16)

    query: dict[str, Any] = {
        "status": {"$in": list(CLAIMABLE_JOB_STATUSES)},
        "next_retry_at": {"$lte": ts},
    }
    if job_id is not None:
        query["_id"] = job_id

    claimed = await db.forensic_jobs.find_one_and_update(
        query,
        {
            "$set": {
                "status": "processing",
                "stage": "verifying_input",
                "worker_id": worker_id,
                "lease_token": lease_token,
                "lease_expires_at": ts + timedelta(seconds=lease_ttl),
                "updated_at": ts,
            },
            "$inc": {
                "attempt": 1,
                "lease_generation": 1,
            },
        },
        sort=[("next_retry_at", 1), ("created_at", 1)],
        return_document=ReturnDocument.AFTER,
    )
    if claimed is None:
        return None

    # Record first started_at without overwriting an earlier attempt's started_at.
    if claimed.get("started_at") is None:
        try:
            await db.forensic_jobs.update_one(
                {
                    **_active_lease_filter(
                        str(claimed["_id"]),
                        worker_id=worker_id,
                        lease_token=lease_token,
                        lease_generation=int(claimed["lease_generation"]),
                        now=ts,
                    ),
                    "started_at": None,
                },
                {"$set": {"started_at": ts}},
            )
            claimed["started_at"] = ts
        except DB_EXCEPTIONS:
            pass

    return claimed


async def renew_job_lease(
    db: Any,
    *,
    job_id: str,
    worker_id: str,
    lease_token: str,
    lease_generation: int,
    lease_seconds: int | None = None,
    now: datetime | None = None,
) -> bool:
    """Renew an active execution lease only if all four C1 fencing predicates hold."""
    cfg = get_settings()
    ts = now or datetime.now(timezone.utc)
    lease_ttl = max(5, int(lease_seconds if lease_seconds is not None else cfg.VERISHADE_JOB_LEASE_SECONDS))
    updated = await db.forensic_jobs.find_one_and_update(
        _active_lease_filter(
            job_id,
            worker_id=worker_id,
            lease_token=lease_token,
            lease_generation=lease_generation,
            now=ts,
        ),
        {
            "$set": {
                "lease_expires_at": ts + timedelta(seconds=lease_ttl),
                "updated_at": ts,
            }
        },
        return_document=ReturnDocument.AFTER,
    )
    return updated is not None


async def update_job_stage(
    db: Any,
    *,
    job_id: str,
    worker_id: str,
    lease_token: str,
    lease_generation: int,
    stage: str,
    now: datetime | None = None,
) -> bool:
    """Update job progress stage only while the four-predicate lease fence holds."""
    ts = now or datetime.now(timezone.utc)
    updated = await db.forensic_jobs.find_one_and_update(
        _active_lease_filter(
            job_id,
            worker_id=worker_id,
            lease_token=lease_token,
            lease_generation=lease_generation,
            now=ts,
        ),
        {"$set": {"stage": stage, "updated_at": ts}},
        return_document=ReturnDocument.AFTER,
    )
    return updated is not None


async def assert_active_lease(
    db: Any,
    *,
    job_id: str,
    worker_id: str,
    lease_token: str,
    lease_generation: int,
    now: datetime | None = None,
) -> None:
    """Verify all four C1 fencing predicates right before publishing durable artifacts/analyses."""
    ts = now or datetime.now(timezone.utc)
    doc = await db.forensic_jobs.find_one(
        _active_lease_filter(
            job_id,
            worker_id=worker_id,
            lease_token=lease_token,
            lease_generation=lease_generation,
            now=ts,
        ),
        {"_id": 1},
    )
    if doc is None:
        raise LeaseLostError(
            f"Worker '{worker_id}' lost active lease on job '{job_id}' (gen={lease_generation})."
        )


async def release_job_on_shutdown(
    db: Any,
    *,
    job_id: str,
    worker_id: str,
    lease_token: str,
    lease_generation: int,
    now: datetime | None = None,
) -> bool:
    """Release an unfinished job back to `retry_wait` on graceful shutdown and bump lease_generation (C6)."""
    ts = now or datetime.now(timezone.utc)
    released = await db.forensic_jobs.find_one_and_update(
        _active_lease_filter(
            job_id,
            worker_id=worker_id,
            lease_token=lease_token,
            lease_generation=lease_generation,
            now=ts,
        ),
        {
            "$set": {
                "status": "retry_wait",
                "stage": "queued",
                "next_retry_at": ts,
                "worker_id": None,
                "lease_token": None,
                "lease_expires_at": None,
                "updated_at": ts,
                "error": {
                    "code": "WORKER_SHUTDOWN_REQUEUED",
                    "message": "Worker shut down before completion; job requeued for recovery.",
                    "retryable": True,
                },
            },
            "$inc": {"lease_generation": 1},
        },
        return_document=ReturnDocument.AFTER,
    )
    return released is not None


async def _cleanup_terminal_job_staging(
    db: Any,
    *,
    job_id: str,
    owner_id: str,
    terminal_status: str,
    staging_ref: dict[str, Any] | None,
    planned_investigation_id: str | None = None,
) -> bool:
    """L2/W-H1-safe staging deletion: never delete a promoted canonical original artifact.

    Before deleting `staging_ref` from the vault, performs an owner-scoped lookup on
    `db.analyses` for `planned_investigation_id`. If `artifacts.original.storage_key`
    matches `staging_ref.storage_key`, preserves the vault object and clears only the
    job's `staging_ref` pointer. If the lookup fails, fails closed (preserves both the
    vault object and `staging_ref`).
    """
    if staging_ref is None:
        return True

    staging_key = staging_ref.get("storage_key") if isinstance(staging_ref, dict) else None
    if planned_investigation_id and isinstance(staging_key, str) and staging_key:
        try:
            existing_analysis = await db.analyses.find_one(
                {"_id": planned_investigation_id, "owner_id": owner_id},
                {"artifacts.original.storage_key": 1},
            )
        except Exception as exc:
            logger.warning(
                "Deferring staging deletion because canonical analysis lookup failed (%s)",
                type(exc).__name__,
                extra={
                    "event": "worker.staging_cleanup_deferred",
                    "job_id": job_id,
                    "actor_id": owner_id,
                    "error_type": type(exc).__name__,
                },
            )
            return False

        promoted_key = (
            ((existing_analysis or {}).get("artifacts") or {}).get("original") or {}
        ).get("storage_key")
        if isinstance(promoted_key, str) and promoted_key == staging_key:
            try:
                await db.forensic_jobs.update_one(
                    {"_id": job_id, "owner_id": owner_id, "status": terminal_status},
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
            return True

    deleted = await delete_staging_ref(staging_ref)
    if deleted:
        try:
            await db.forensic_jobs.update_one(
                {"_id": job_id, "owner_id": owner_id, "status": terminal_status},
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
    return deleted


async def reclaim_expired_leases(
    db: Any,
    *,
    batch_size: int = 50,
    now: datetime | None = None,
    jitter_fn: Callable[[float, float], float] | None = None,
) -> dict[str, int]:
    """Recover `processing` jobs whose execution lease has expired (crash recovery sweeper).

    Atomically bumps `lease_generation` on every reclaimed job so any stalled/zombie
    worker is immediately fenced out. Jobs with remaining attempts move to `retry_wait`
    with bounded exponential backoff; exhausted jobs transition to terminal `failed`
    with staging cleanup and quota slot release.
    """
    cfg = get_settings()
    ts = now or datetime.now(timezone.utc)
    expired_docs = await db.forensic_jobs.find(
        {
            "status": "processing",
            "lease_expires_at": {"$lte": ts},
        }
    ).limit(max(1, batch_size)).to_list(length=max(1, batch_size))

    requeued = 0
    failed = 0

    for doc in expired_docs:
        job_id = str(doc["_id"])
        owner_id = str(doc.get("owner_id") or "")
        attempt = int(doc.get("attempt", 1))
        max_attempts = int(doc.get("max_attempts", cfg.VERISHADE_JOB_MAX_ATTEMPTS))
        lease_gen = int(doc.get("lease_generation", 0))

        claim_filter = {
            "_id": job_id,
            "status": "processing",
            "lease_generation": lease_gen,
            "lease_expires_at": {"$lte": ts},
        }

        if attempt < max_attempts:
            delay = compute_retry_backoff_seconds(attempt, jitter_fn=jitter_fn)
            updated = await db.forensic_jobs.find_one_and_update(
                claim_filter,
                {
                    "$set": {
                        "status": "retry_wait",
                        "stage": "queued",
                        "next_retry_at": ts + timedelta(seconds=delay),
                        "worker_id": None,
                        "lease_token": None,
                        "lease_expires_at": None,
                        "updated_at": ts,
                        "error": {
                            "code": "WORKER_LEASE_EXPIRED",
                            "message": "Worker lease expired before completion; scheduled for retry.",
                            "retryable": True,
                        },
                    },
                    "$inc": {"lease_generation": 1},
                },
                return_document=ReturnDocument.AFTER,
            )
            if updated is not None:
                requeued += 1
                logger.warning(
                    "Reclaimed expired worker lease and scheduled retry",
                    extra={
                        "event": "worker.lease_reclaimed_retry",
                        "job_id": job_id,
                        "actor_id": owner_id,
                        "outcome": "retry_wait",
                    },
                )
        else:
            expires_at = ts + timedelta(days=cfg.VERISHADE_JOB_RETENTION_DAYS)
            previous = await db.forensic_jobs.find_one_and_update(
                claim_filter,
                {
                    "$set": {
                        "status": "failed",
                        "stage": "failed",
                        "completed_at": ts,
                        "updated_at": ts,
                        "expires_at": expires_at,
                        "worker_id": None,
                        "lease_token": None,
                        "lease_expires_at": None,
                        "completion_checkpoints.staging_cleaned": False,
                        "error": {
                            "code": "MAX_ATTEMPTS_EXCEEDED",
                            "message": "Job failed after exhausting maximum worker retry attempts.",
                            "retryable": False,
                        },
                    },
                    "$inc": {"lease_generation": 1},
                },
                return_document=ReturnDocument.BEFORE,
            )
            if previous is not None:
                failed += 1
                await _cleanup_terminal_job_staging(
                    db,
                    job_id=job_id,
                    owner_id=owner_id,
                    terminal_status="failed",
                    staging_ref=previous.get("staging_ref"),
                    planned_investigation_id=previous.get("planned_investigation_id"),
                )
                await release_active_job_slot(db, owner_id, job_id)
                await record_audit_event(
                    action="job.failed",
                    resource_type="job",
                    resource_id=job_id,
                    target_user_id=owner_id,
                    outcome="failure",
                    details={"code": "MAX_ATTEMPTS_EXCEEDED", "attempts": attempt},
                    dedupe_key=f"job:{job_id}:job.failed",
                )
                logger.error(
                    "Expired worker lease exhausted max attempts; marked failed",
                    extra={
                        "event": "worker.lease_reclaimed_failed",
                        "job_id": job_id,
                        "actor_id": owner_id,
                        "outcome": "failure",
                    },
                )

    return {"requeued": requeued, "failed": failed}


async def _fail_or_schedule_retry(
    db: Any,
    *,
    job_doc: dict[str, Any],
    worker_id: str,
    lease_token: str,
    lease_generation: int,
    exc: Exception,
    jitter_fn: Callable[[float, float], float] | None = None,
) -> str:
    """Atomically transition a failed attempt to `retry_wait` or terminal `failed` under C1 fence."""
    cfg = get_settings()
    ts = datetime.now(timezone.utc)
    job_id = str(job_doc["_id"])
    owner_id = str(job_doc.get("owner_id") or "")
    attempt = int(job_doc.get("attempt", 1))
    max_attempts = int(job_doc.get("max_attempts", cfg.VERISHADE_JOB_MAX_ATTEMPTS))
    code, message, retryable = classify_execution_error(exc)

    fence = _active_lease_filter(
        job_id,
        worker_id=worker_id,
        lease_token=lease_token,
        lease_generation=lease_generation,
        now=ts,
    )

    if retryable and attempt < max_attempts:
        delay = compute_retry_backoff_seconds(attempt, jitter_fn=jitter_fn)
        updated = await db.forensic_jobs.find_one_and_update(
            fence,
            {
                "$set": {
                    "status": "retry_wait",
                    "stage": "queued",
                    "next_retry_at": ts + timedelta(seconds=delay),
                    "worker_id": None,
                    "lease_token": None,
                    "lease_expires_at": None,
                    "updated_at": ts,
                    "error": {"code": code, "message": message, "retryable": True},
                },
                "$inc": {"lease_generation": 1},
            },
            return_document=ReturnDocument.AFTER,
        )
        if updated is None:
            return "lease_lost"
        logger.warning(
            "Forensic job attempt failed transiently; scheduled retry",
            extra={
                "event": "worker.job_retry_scheduled",
                "job_id": job_id,
                "actor_id": owner_id,
                "outcome": "retry_wait",
                "error_type": type(exc).__name__,
            },
        )
        return "retry_wait"

    expires_at = ts + timedelta(days=cfg.VERISHADE_JOB_RETENTION_DAYS)
    previous = await db.forensic_jobs.find_one_and_update(
        fence,
        {
            "$set": {
                "status": "failed",
                "stage": "failed",
                "completed_at": ts,
                "updated_at": ts,
                "expires_at": expires_at,
                "worker_id": None,
                "lease_token": None,
                "lease_expires_at": None,
                "completion_checkpoints.staging_cleaned": False,
                "error": {"code": code, "message": message, "retryable": False},
            },
            "$inc": {"lease_generation": 1},
        },
        return_document=ReturnDocument.BEFORE,
    )
    if previous is None:
        return "lease_lost"

    await _cleanup_terminal_job_staging(
        db,
        job_id=job_id,
        owner_id=owner_id,
        terminal_status="failed",
        staging_ref=previous.get("staging_ref"),
        planned_investigation_id=previous.get("planned_investigation_id"),
    )
    await release_active_job_slot(db, owner_id, job_id)
    await record_audit_event(
        action="job.failed",
        resource_type="job",
        resource_id=job_id,
        target_user_id=owner_id,
        outcome="failure",
        details={"code": code, "attempts": attempt, "retryable": retryable},
        dedupe_key=f"job:{job_id}:job.failed",
    )
    logger.error(
        "Forensic job reached terminal failed state",
        extra={
            "event": "worker.job_failed",
            "job_id": job_id,
            "actor_id": owner_id,
            "outcome": "failure",
            "error_type": type(exc).__name__,
        },
    )
    return "failed"


async def execute_claimed_job(
    db: Any,
    job_doc: dict[str, Any],
    *,
    worker_id: str,
    lease_seconds: int | None = None,
    jitter_fn: Callable[[float, float], float] | None = None,
) -> str:
    """Execute a claimed forensic job with active lease renewal, C1 fencing, and C4 idempotency.

    Returns one of: `"completed"`, `"retry_wait"`, `"failed"`, `"lease_lost"`, `"requeued_shutdown"`.
    """
    cfg = get_settings()
    job_id = str(job_doc["_id"])
    owner_id = str(job_doc.get("owner_id") or "")
    lease_token = str(job_doc.get("lease_token") or "")
    lease_generation = int(job_doc.get("lease_generation", 0))
    lease_ttl = max(5, int(lease_seconds if lease_seconds is not None else cfg.VERISHADE_JOB_LEASE_SECONDS))
    renew_interval = max(1.0, lease_ttl / 3.0)

    job_ctx_token = set_job_id(job_id)
    req_ctx_token = set_request_id(job_doc.get("request_id"))
    stop_keepalive = asyncio.Event()
    lease_lost_event = asyncio.Event()

    async def _keepalive_loop() -> None:
        while not stop_keepalive.is_set():
            try:
                await asyncio.wait_for(stop_keepalive.wait(), timeout=renew_interval)
                return
            except asyncio.TimeoutError:
                pass
            try:
                ok = await renew_job_lease(
                    db,
                    job_id=job_id,
                    worker_id=worker_id,
                    lease_token=lease_token,
                    lease_generation=lease_generation,
                    lease_seconds=lease_ttl,
                )
                if not ok:
                    lease_lost_event.set()
                    return
            except Exception as exc:
                logger.warning(
                    "Lease renewal encountered transient error (%s)",
                    type(exc).__name__,
                    extra={"event": "worker.lease_renew_warning", "job_id": job_id, "error_type": type(exc).__name__},
                )

    keepalive_task = asyncio.create_task(_keepalive_loop())

    async def _pre_persist_fence() -> None:
        if lease_lost_event.is_set():
            raise LeaseLostError(f"Lease already lost on job '{job_id}'.")
        await assert_active_lease(
            db,
            job_id=job_id,
            worker_id=worker_id,
            lease_token=lease_token,
            lease_generation=lease_generation,
        )

    async def _stage_callback(stage_name: str) -> None:
        if lease_lost_event.is_set():
            raise LeaseLostError(f"Lease already lost on job '{job_id}'.")
        ok = await update_job_stage(
            db,
            job_id=job_id,
            worker_id=worker_id,
            lease_token=lease_token,
            lease_generation=lease_generation,
            stage=stage_name,
        )
        if not ok:
            lease_lost_event.set()
            raise LeaseLostError(f"Failed fenced stage update '{stage_name}' on job '{job_id}'.")

    try:
        # 1. Verify active lease & load job owner
        await _pre_persist_fence()
        user_doc = await db.users.find_one({"_id": owner_id})
        if not user_doc or not user_doc.get("is_active", True):
            raise PermanentJobError(
                "JOB_OWNER_UNAVAILABLE",
                "Job owner account is missing or inactive.",
            )
        user: UserPublic = user_doc_to_public(user_doc)

        clean_case_id = job_doc.get("case_id")
        linked_case = None
        if clean_case_id:
            linked_case = await db.cases.find_one({"_id": clean_case_id, "owner_id": owner_id})
            if linked_case is None:
                raise PermanentJobError(
                    "CASE_NOT_FOUND",
                    "Linked investigation case no longer exists.",
                )

        # 2. Retrieve & SHA-256-verify staged input bytes (M2)
        staging_ref = job_doc.get("staging_ref")
        expected_sha256 = str(job_doc.get("original_sha256") or "")
        content = await retrieve_verified_staging_artifact(
            staging_ref,
            expected_sha256=expected_sha256,
        )
        hashes = {
            "sha256": expected_sha256,
            "md5": str(job_doc.get("original_md5") or ""),
        }
        planned_inv_id = str(job_doc.get("planned_investigation_id") or "")
        if not planned_inv_id:
            raise PermanentJobError("MISSING_INVESTIGATION_ID", "Job record is missing planned_investigation_id.")

        promote_original = bool(cfg.VERISHADE_RETAIN_ORIGINALS) and isinstance(staging_ref, dict)

        # 3. Execute shared Stage 6.3C.1 forensic pipeline with C1/C2/C4 safeguards
        result = await run_forensic_pipeline(
            db=db,
            user=user,
            content=content,
            hashes=hashes,
            filename=str(job_doc.get("filename") or "uploaded-file"),
            suffix=str(job_doc.get("suffix") or ""),
            declared_content_type=job_doc.get("declared_content_type"),
            clean_case_id=clean_case_id,
            linked_case=linked_case,
            uploaded_at=job_doc.get("created_at") or datetime.now(timezone.utc),
            request=None,
            investigation_id=planned_inv_id,
            existing_original_ref=staging_ref if promote_original else None,
            stage_callback=_stage_callback,
            pre_persist_fence=_pre_persist_fence,
            case_history_event_id=f"job:{job_id}:investigation_uploaded",
            audit_dedupe_key=f"job:{job_id}:investigation.create",
            completion_checkpoints=job_doc.get("completion_checkpoints"),
        )

        # 4. Fenced terminal transition to `completed` (C1 + C4)
        completed_at = datetime.now(timezone.utc)
        expires_at = completed_at + timedelta(days=cfg.VERISHADE_JOB_RETENTION_DAYS)
        completed_doc = await db.forensic_jobs.find_one_and_update(
            _active_lease_filter(
                job_id,
                worker_id=worker_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
                now=completed_at,
            ),
            {
                "$set": {
                    "status": "completed",
                    "stage": "completed",
                    "result_investigation_id": result.id,
                    "completed_at": completed_at,
                    "updated_at": completed_at,
                    "expires_at": expires_at,
                    "worker_id": None,
                    "lease_token": None,
                    "lease_expires_at": None,
                    "error": None,
                    "staging_ref": None if promote_original else staging_ref,
                    "completion_checkpoints.analysis_persisted": True,
                    "completion_checkpoints.case_history_recorded": True,
                    "completion_checkpoints.audit_recorded": True,
                    "completion_checkpoints.staging_cleaned": promote_original,
                },
                "$inc": {"lease_generation": 1},
            },
            return_document=ReturnDocument.AFTER,
        )
        if completed_doc is None:
            raise LeaseLostError(
                f"Worker '{worker_id}' lost active lease before completing job '{job_id}'."
            )

        # 5. Clean up staging object (unless promoted to canonical artifacts.original) & release quota
        if not promote_original:
            await _cleanup_terminal_job_staging(
                db,
                job_id=job_id,
                owner_id=owner_id,
                terminal_status="completed",
                staging_ref=staging_ref,
                planned_investigation_id=planned_inv_id,
            )
        await release_active_job_slot(db, owner_id, job_id)
        await record_audit_event(
            action="job.complete",
            resource_type="job",
            resource_id=job_id,
            actor=user,
            outcome="success",
            details={"investigation_id": result.id, "attempt": int(job_doc.get("attempt", 1))},
            dedupe_key=f"job:{job_id}:job.complete",
        )
        logger.info(
            "Forensic background job completed",
            extra={
                "event": "worker.job_completed",
                "job_id": job_id,
                "investigation_id": result.id,
                "actor_id": owner_id,
                "outcome": "success",
            },
        )
        return "completed"

    except LeaseLostError:
        logger.warning(
            "Stale worker aborted after losing job lease",
            extra={
                "event": "worker.lease_lost",
                "job_id": job_id,
                "actor_id": owner_id,
                "outcome": "aborted",
            },
        )
        return "lease_lost"

    except asyncio.CancelledError:
        # Graceful shutdown: release job back to retry_wait with incremented lease_generation (C6).
        try:
            await release_job_on_shutdown(
                db,
                job_id=job_id,
                worker_id=worker_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
            )
        except Exception as exc:
            logger.warning(
                "Could not release job during shutdown (%s); sweeper will recover",
                type(exc).__name__,
                extra={"event": "worker.shutdown_release_warning", "job_id": job_id, "error_type": type(exc).__name__},
            )
        return "requeued_shutdown"

    except Exception as exc:
        try:
            return await _fail_or_schedule_retry(
                db,
                job_doc=job_doc,
                worker_id=worker_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
                exc=exc,
                jitter_fn=jitter_fn,
            )
        except Exception as inner_exc:
            logger.error(
                "Failed to persist job error state (%s); sweeper will recover after lease expiry",
                type(inner_exc).__name__,
                extra={"event": "worker.error_transition_failed", "job_id": job_id, "error_type": type(inner_exc).__name__},
            )
            return "lease_lost"

    finally:
        stop_keepalive.set()
        keepalive_task.cancel()
        try:
            await keepalive_task
        except asyncio.CancelledError:
            pass
        except Exception:
            pass
        reset_request_id(req_ctx_token)
        reset_job_id(job_ctx_token)


async def check_worker_instance_health(
    db: Any,
    worker_id: str,
    *,
    now: datetime | None = None,
) -> bool:
    """Verify MongoDB responsiveness and a fresh heartbeat for a specific worker instance (C7/D-M3)."""
    if db is None or not isinstance(worker_id, str) or not worker_id.strip():
        return False
    heartbeats = getattr(db, "worker_heartbeats", None)
    if heartbeats is None:
        return False
    cfg = get_settings()
    ts = now or datetime.now(timezone.utc)
    fresh_cutoff = ts - timedelta(seconds=cfg.VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS)
    doc = await heartbeats.find_one(
        {
            "_id": worker_id.strip(),
            "last_heartbeat_at": {"$gte": fresh_cutoff},
        },
        {"_id": 1, "last_heartbeat_at": 1},
    )
    return doc is not None


async def pop_redis_wakeup_job_id(redis_conn: Any, *, timeout_seconds: float = 1.0) -> str | None:
    """Best-effort Redis wake-up consumer (`BLPOP`); returns job_id or None on timeout/outage."""
    if redis_conn is None:
        return None
    blpop_timeout = max(1, int(round(timeout_seconds)))
    try:
        item = await redis_conn.blpop(REDIS_JOB_WAKEUP_QUEUE, timeout=blpop_timeout)
    except (TimeoutError, asyncio.TimeoutError):
        # Idle BLPOP socket timeout is benign; MongoDB fallback polling remains authoritative.
        logger.debug(
            "Redis wake-up BLPOP timed out waiting for notification",
            extra={"event": "worker.redis_wakeup_timeout"},
        )
        return None
    except Exception as exc:
        logger.warning(
            "Redis wake-up BLPOP failed; falling back to MongoDB polling (%s)",
            type(exc).__name__,
            extra={"event": "worker.redis_wakeup_error", "error_type": type(exc).__name__},
        )
        return None
    if not item:
        return None
    raw_val = item[1] if isinstance(item, (list, tuple)) and len(item) >= 2 else item
    if isinstance(raw_val, bytes):
        return raw_val.decode("utf-8", errors="ignore").strip() or None
    return str(raw_val).strip() or None
