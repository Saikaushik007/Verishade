"""Standalone asynchronous forensic background worker process (Stage 6.3C.3).

Run with:
    python -m app.worker

MongoDB is the authoritative durable job store. Redis is used solely as a
best-effort wake-up channel (`BLPOP`) to reduce dispatch latency; workers
always recover and process jobs from MongoDB even if Redis is unavailable or
notifications are lost.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
from pathlib import Path
import signal
import sys
import tempfile
from typing import Any

from datetime import datetime
from app.core.config import get_settings
from app.core.logging_config import configure_logging
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.batch_service import reconcile_stale_committing_batches
from app.services.case_collaboration import reconcile_pending_revocation_cleanups
from app.services.job_service import reconcile_expired_quota_reservations_sweep
from app.services.relationship_lifecycle import (
    claim_next_intelligence_job,
    execute_claimed_intelligence_job,
    reclaim_expired_intelligence_leases,
)
from app.services.worker_service import (
    check_worker_instance_health,
    claim_next_job,
    execute_claimed_job,
    make_worker_id,
    pop_redis_wakeup_job_id,
    reclaim_expired_leases,
    record_worker_heartbeat,
    remove_worker_heartbeat,
)

logger = logging.getLogger(__name__)

DEFAULT_WORKER_ID_FILE = Path(tempfile.gettempdir()) / "verishade-worker.id"
WORKER_REDIS_MIN_SOCKET_TIMEOUT_SECONDS = 5.0


def _resolve_worker_id_file(override: str | Path | None = None) -> Path:
    if override is not None:
        return Path(override)
    env_path = os.getenv("VERISHADE_WORKER_ID_FILE", "").strip()
    if env_path:
        return Path(env_path)
    return DEFAULT_WORKER_ID_FILE


def _write_worker_id_file(path: Path, worker_id: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        tmp.write_text(worker_id.strip(), encoding="utf-8")
        tmp.replace(path)
    except OSError as exc:
        logger.warning(
            "Could not persist worker identity file (%s)",
            type(exc).__name__,
            extra={"event": "worker.id_file_write_warning", "error_type": type(exc).__name__},
        )


def _remove_worker_id_file(path: Path, expected_worker_id: str) -> None:
    try:
        if path.is_file() and path.read_text(encoding="utf-8").strip() == expected_worker_id:
            path.unlink(missing_ok=True)
    except OSError:
        pass


def _read_worker_id_file(path: Path) -> str | None:
    try:
        if not path.is_file():
            return None
        val = path.read_text(encoding="utf-8").strip()
        return val or None
    except OSError:
        return None


class ForensicWorkerRunner:
    """Bounded-concurrency async worker coordinator with graceful shutdown and fallback polling."""

    def __init__(
        self,
        *,
        db: Any,
        redis_conn: Any = None,
        worker_id: str | None = None,
        concurrency: int | None = None,
        poll_interval_seconds: float | None = None,
        heartbeat_interval_seconds: float | None = None,
        shutdown_grace_seconds: float | None = None,
    ) -> None:
        cfg = get_settings()
        self.db = db
        self.redis_conn = redis_conn
        self.worker_id = worker_id or make_worker_id()
        self.concurrency = max(1, int(concurrency if concurrency is not None else cfg.VERISHADE_WORKER_CONCURRENCY))
        self.poll_interval = float(
            poll_interval_seconds if poll_interval_seconds is not None else cfg.VERISHADE_WORKER_POLL_INTERVAL_SECONDS
        )
        self.heartbeat_interval = float(
            heartbeat_interval_seconds
            if heartbeat_interval_seconds is not None
            else cfg.VERISHADE_WORKER_HEARTBEAT_SECONDS
        )
        self.shutdown_grace = float(
            shutdown_grace_seconds
            if shutdown_grace_seconds is not None
            else cfg.VERISHADE_WORKER_SHUTDOWN_GRACE_SECONDS
        )
        self.stop_event = asyncio.Event()
        self._wake_event = asyncio.Event()
        self._pending_hint_ids: asyncio.Queue[str] = asyncio.Queue(maxsize=256)
        self._semaphore = asyncio.Semaphore(self.concurrency)
        self._in_flight: set[asyncio.Task[Any]] = set()
        self._last_batch_reconcile_monotonic: float = 0.0
        self.batch_reconcile_interval: float = 15.0

    def request_shutdown(self) -> None:
        """Signal the worker to stop claiming new jobs and enter graceful drain."""
        self.stop_event.set()
        self._wake_event.set()

    async def _spawn_claimed_job(self, job_doc: dict[str, Any]) -> None:
        async def _run() -> None:
            try:
                await execute_claimed_job(self.db, job_doc, worker_id=self.worker_id)
            finally:
                self._semaphore.release()
                self._wake_event.set()

        task = asyncio.create_task(_run())
        self._in_flight.add(task)
        task.add_done_callback(self._in_flight.discard)

    async def _spawn_claimed_intelligence_job(self, state_doc: dict[str, Any]) -> None:
        async def _run() -> None:
            try:
                outcome = await execute_claimed_intelligence_job(
                    self.db,
                    state_doc,
                    worker_id=self.worker_id,
                )
                logger.info(
                    "Case relationship intelligence background job finished",
                    extra={
                        "event": "worker.intelligence_job_finished",
                        "worker_id": self.worker_id,
                        "case_id": str(state_doc.get("_id", "")),
                        "outcome": outcome,
                    },
                )
            except Exception as exc:
                logger.warning(
                    "Case relationship intelligence job encountered error (%s)",
                    type(exc).__name__,
                    extra={
                        "event": "worker.intelligence_job_error",
                        "worker_id": self.worker_id,
                        "case_id": str(state_doc.get("_id", "")),
                        "error_type": type(exc).__name__,
                    },
                )
            finally:
                self._semaphore.release()
                self._wake_event.set()

        task = asyncio.create_task(_run())
        self._in_flight.add(task)
        task.add_done_callback(self._in_flight.discard)

    async def run_periodic_batch_reconciliation(
        self,
        *,
        now: datetime | None = None,
        force: bool = False,
    ) -> dict[str, int]:
        """Periodic, error-isolated maintenance sweep for stale batches & expired quota slots."""
        loop = asyncio.get_running_loop()
        mono_now = loop.time()
        if not force and self._last_batch_reconcile_monotonic > 0.0:
            if (mono_now - self._last_batch_reconcile_monotonic) < self.batch_reconcile_interval:
                return {"reconciled_batches": 0, "promoted_active": 0, "tombstoned": 0, "slots_released": 0, "owners_checked": 0}
        self._last_batch_reconcile_monotonic = mono_now

        result = {"reconciled_batches": 0, "promoted_active": 0, "tombstoned": 0, "slots_released": 0, "owners_checked": 0}
        if getattr(self.db, "case_batches", None) is not None:
            try:
                batch_res = await reconcile_stale_committing_batches(self.db, now=now)
                result.update(batch_res)
                if batch_res.get("reconciled_batches", 0) > 0:
                    logger.info(
                        "Periodic worker reconciled stale committing batches",
                        extra={
                            "event": "worker.batch_reconcile",
                            "worker_id": self.worker_id,
                            **batch_res,
                        },
                    )
            except Exception as exc:
                logger.warning(
                    "Periodic stale-batch reconciler encountered error (%s)",
                    type(exc).__name__,
                    extra={
                        "event": "worker.batch_reconcile_error",
                        "worker_id": self.worker_id,
                        "error_type": type(exc).__name__,
                    },
                )

        try:
            quota_res = await reconcile_expired_quota_reservations_sweep(self.db, now=now)
            result["owners_checked"] = quota_res.get("owners_checked", 0)
        except Exception as exc:
            logger.warning(
                "Periodic quota-reservation sweeper encountered error (%s)",
                type(exc).__name__,
                extra={
                    "event": "worker.quota_reconcile_error",
                    "worker_id": self.worker_id,
                    "error_type": type(exc).__name__,
                },
            )

        if getattr(self.db, "case_collaborators", None) is not None:
            try:
                rev_res = await reconcile_pending_revocation_cleanups(
                    self.db,
                    now=now,
                    worker_id=self.worker_id,
                )
                result.update(rev_res)
                if rev_res.get("revocations_checked", 0) > 0:
                    logger.info(
                        "Periodic worker reconciled pending collaborator revocation cleanups",
                        extra={
                            "event": "worker.revocation_reconcile",
                            "worker_id": self.worker_id,
                            **rev_res,
                        },
                    )
            except Exception as exc:
                logger.warning(
                    "Periodic collaborator-revocation reconciler encountered error (%s)",
                    type(exc).__name__,
                    extra={
                        "event": "worker.revocation_reconcile_error",
                        "worker_id": self.worker_id,
                        "error_type": type(exc).__name__,
                    },
                )
        return result

    async def poll_and_dispatch_once(self) -> int:
        """Reclaim expired leases, reconcile stale batches/quotas, and claim available jobs."""
        if self.stop_event.is_set():
            return 0
        try:
            await reclaim_expired_leases(self.db)
        except Exception as exc:
            logger.warning(
                "Expired-lease sweeper encountered error (%s)",
                type(exc).__name__,
                extra={"event": "worker.sweeper_error", "error_type": type(exc).__name__},
            )
        try:
            await reclaim_expired_intelligence_leases(self.db)
        except Exception as exc:
            logger.warning(
                "Expired intelligence-lease sweeper encountered error (%s)",
                type(exc).__name__,
                extra={"event": "worker.intelligence_sweeper_error", "error_type": type(exc).__name__},
            )
        await self.run_periodic_batch_reconciliation()

        dispatched = 0
        while not self.stop_event.is_set():
            if self._semaphore.locked():
                break
            await self._semaphore.acquire()
            hint_id: str | None = None
            try:
                hint_id = self._pending_hint_ids.get_nowait()
            except asyncio.QueueEmpty:
                hint_id = None

            claimed: dict[str, Any] | None = None
            try:
                if hint_id is not None:
                    claimed = await claim_next_job(self.db, self.worker_id, job_id=hint_id)
                if claimed is None:
                    claimed = await claim_next_job(self.db, self.worker_id)
            except Exception as exc:
                self._semaphore.release()
                logger.warning(
                    "Job claim query failed (%s)",
                    type(exc).__name__,
                    extra={"event": "worker.claim_error", "error_type": type(exc).__name__},
                )
                break

            if claimed is not None:
                await self._spawn_claimed_job(claimed)
                dispatched += 1
                continue

            # No primary forensic scan job available; claim a pending case intelligence job (fair FIFO)
            claimed_intel: dict[str, Any] | None = None
            try:
                claimed_intel = await claim_next_intelligence_job(self.db, self.worker_id)
            except Exception as exc:
                self._semaphore.release()
                logger.warning(
                    "Intelligence job claim query failed (%s)",
                    type(exc).__name__,
                    extra={"event": "worker.intelligence_claim_error", "error_type": type(exc).__name__},
                )
                break

            if claimed_intel is None:
                self._semaphore.release()
                break

            await self._spawn_claimed_intelligence_job(claimed_intel)
            dispatched += 1

        return dispatched

    async def _heartbeat_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                await record_worker_heartbeat(
                    self.db,
                    self.worker_id,
                    active_jobs=len(self._in_flight),
                    concurrency=self.concurrency,
                )
            except Exception as exc:
                logger.warning(
                    "Worker heartbeat write failed (%s)",
                    type(exc).__name__,
                    extra={"event": "worker.heartbeat_error", "error_type": type(exc).__name__},
                )
            try:
                await asyncio.wait_for(self.stop_event.wait(), timeout=self.heartbeat_interval)
            except asyncio.TimeoutError:
                pass

    async def _redis_wakeup_loop(self) -> None:
        while not self.stop_event.is_set():
            if self.redis_conn is None:
                try:
                    await asyncio.wait_for(self.stop_event.wait(), timeout=self.poll_interval)
                except asyncio.TimeoutError:
                    pass
                continue
            job_id = await pop_redis_wakeup_job_id(self.redis_conn, timeout_seconds=1.0)
            if job_id is not None:
                try:
                    self._pending_hint_ids.put_nowait(job_id)
                except asyncio.QueueFull:
                    pass
                self._wake_event.set()

    async def run(self) -> None:
        """Run heartbeat, Redis wake-up, and MongoDB fallback polling loops until shutdown."""
        logger.info(
            "Starting VeriShade forensic background worker",
            extra={"event": "worker.started", "outcome": "success"},
        )
        hb_task = asyncio.create_task(self._heartbeat_loop())
        redis_task = asyncio.create_task(self._redis_wakeup_loop())

        try:
            while not self.stop_event.is_set():
                # W-M1: Clear BEFORE polling so any wake-up arriving during poll_and_dispatch_once()
                # remains set and triggers an immediate follow-up cycle without sleeping.
                self._wake_event.clear()
                await self.poll_and_dispatch_once()
                if self.stop_event.is_set() or self._wake_event.is_set():
                    continue
                try:
                    await asyncio.wait_for(self._wake_event.wait(), timeout=self.poll_interval)
                except asyncio.TimeoutError:
                    pass
        finally:
            self.stop_event.set()
            hb_task.cancel()
            redis_task.cancel()
            await asyncio.gather(hb_task, redis_task, return_exceptions=True)

            # Graceful drain of active tasks up to VERISHADE_WORKER_SHUTDOWN_GRACE_SECONDS
            if self._in_flight:
                done, pending = await asyncio.wait(
                    list(self._in_flight),
                    timeout=self.shutdown_grace,
                )
                _ = done
                if pending:
                    for task in pending:
                        task.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)

            await remove_worker_heartbeat(self.db, self.worker_id)
            logger.info(
                "VeriShade forensic background worker stopped cleanly",
                extra={"event": "worker.stopped", "outcome": "success"},
            )


async def run_worker_healthcheck(
    *,
    worker_id: str | None = None,
    worker_id_file: str | Path | None = None,
) -> int:
    """Instance-specific container healthcheck (`python -m app.worker --healthcheck`).

    Returns exit code 0 iff MongoDB is reachable AND the specific worker instance
    identified by `--worker-id`, `VERISHADE_WORKER_ID`, or the local worker identity
    file has a fresh heartbeat within `VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS`.
    """
    configure_logging()
    target_worker_id = (
        (worker_id or "").strip()
        or os.getenv("VERISHADE_WORKER_ID", "").strip()
        or (_read_worker_id_file(_resolve_worker_id_file(worker_id_file)) or "")
    )
    if not target_worker_id:
        return 1

    try:
        # A4-M2: Read-only healthcheck connection (skip index DDL; connect() already pings).
        connected = await mongodb.connect(ensure_indexes=False)
        if not connected:
            return 1
        healthy = await check_worker_instance_health(mongodb.db, target_worker_id)
        return 0 if healthy else 1
    except Exception:
        return 1
    finally:
        try:
            await mongodb.close()
        except Exception:
            pass


async def run_worker_process(
    *,
    worker_id: str | None = None,
    worker_id_file: str | Path | None = None,
) -> None:
    """Standalone process entrypoint connecting MongoDB + best-effort Redis and handling signals."""
    configure_logging()
    cfg = get_settings()
    cfg.validate_runtime_settings()

    resolved_worker_id = (
        (worker_id or "").strip()
        or os.getenv("VERISHADE_WORKER_ID", "").strip()
        or make_worker_id()
    )
    id_file = _resolve_worker_id_file(worker_id_file)

    try:
        # A4-M3: Atomically overwrite any stale crashed-predecessor ID file BEFORE
        # connecting to MongoDB/Redis so --healthcheck can never accept a dead
        # predecessor's still-fresh heartbeat during startup or startup failure.
        _write_worker_id_file(id_file, resolved_worker_id)

        # W-C1: Explicitly initialize MongoDB connection before requiring active DB readiness.
        await mongodb.connect()
        db = await mongodb.require_db()
        # D-M2: Ensure Redis socket_timeout safely exceeds 1s BLPOP blocking timeout.
        worker_redis_socket_timeout = max(
            cfg.REDIS_CONNECT_TIMEOUT_SECONDS + 2.0,
            WORKER_REDIS_MIN_SOCKET_TIMEOUT_SECONDS,
        )
        await redis_client.connect(socket_timeout_override=worker_redis_socket_timeout)

        runner = ForensicWorkerRunner(
            db=db,
            redis_conn=redis_client.client,
            worker_id=resolved_worker_id,
        )
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, runner.request_shutdown)
            except (NotImplementedError, RuntimeError):
                # Windows event loops do not support loop.add_signal_handler; signal.signal fallback.
                signal.signal(sig, lambda *_args: runner.request_shutdown())

        await runner.run()
    finally:
        _remove_worker_id_file(id_file, resolved_worker_id)
        # O1: Close Redis then MongoDB independently so a close failure never skips
        # the other resource or masks an earlier startup/runner exception.
        try:
            await redis_client.close()
        except Exception as exc:
            logger.warning(
                "Error closing Redis client during worker shutdown (%s)",
                type(exc).__name__,
                extra={"event": "worker.redis_close_warning", "error_type": type(exc).__name__},
            )
        try:
            await mongodb.close()
        except Exception as exc:
            logger.warning(
                "Error closing MongoDB client during worker shutdown (%s)",
                type(exc).__name__,
                extra={"event": "worker.mongo_close_warning", "error_type": type(exc).__name__},
            )


def _parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="VeriShade AI Forensic Background Worker")
    parser.add_argument(
        "--healthcheck",
        action="store_true",
        help="Verify MongoDB connectivity and a fresh heartbeat for this worker instance.",
    )
    parser.add_argument(
        "--worker-id",
        default=None,
        help="Explicit worker instance ID (defaults to VERISHADE_WORKER_ID or instance ID file).",
    )
    parser.add_argument(
        "--worker-id-file",
        default=None,
        help="Path to local worker instance ID file used by --healthcheck.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_cli_args(argv)
    if args.healthcheck:
        return asyncio.run(
            run_worker_healthcheck(
                worker_id=args.worker_id,
                worker_id_file=args.worker_id_file,
            )
        )
    asyncio.run(
        run_worker_process(
            worker_id=args.worker_id,
            worker_id_file=args.worker_id_file,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
