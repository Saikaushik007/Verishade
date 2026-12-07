"""Standalone asynchronous forensic background worker process (Stage 6.3C.3).

Run with:
    python -m app.worker

MongoDB is the authoritative durable job store. Redis is used solely as a
best-effort wake-up channel (`BLPOP`) to reduce dispatch latency; workers
always recover and process jobs from MongoDB even if Redis is unavailable or
notifications are lost.
"""

from __future__ import annotations

import asyncio
import logging
import signal
from typing import Any

from app.core.config import get_settings
from app.core.logging_config import configure_logging
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.worker_service import (
    claim_next_job,
    execute_claimed_job,
    make_worker_id,
    pop_redis_wakeup_job_id,
    reclaim_expired_leases,
    record_worker_heartbeat,
    remove_worker_heartbeat,
)

logger = logging.getLogger(__name__)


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

    async def poll_and_dispatch_once(self) -> int:
        """Reclaim expired leases and claim available jobs up to remaining concurrency."""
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

            if claimed is None:
                self._semaphore.release()
                break

            await self._spawn_claimed_job(claimed)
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


async def run_worker_process() -> None:
    """Standalone process entrypoint connecting MongoDB + best-effort Redis and handling signals."""
    configure_logging()
    cfg = get_settings()
    cfg.validate_runtime_settings()

    try:
        # W-C1: Explicitly initialize MongoDB connection before requiring active DB readiness.
        await mongodb.connect()
        db = await mongodb.require_db()
        await redis_client.connect()

        runner = ForensicWorkerRunner(db=db, redis_conn=redis_client.client)
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, runner.request_shutdown)
            except (NotImplementedError, RuntimeError):
                # Windows event loops do not support loop.add_signal_handler; signal.signal fallback.
                signal.signal(sig, lambda *_args: runner.request_shutdown())

        await runner.run()
    finally:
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


if __name__ == "__main__":
    asyncio.run(run_worker_process())
