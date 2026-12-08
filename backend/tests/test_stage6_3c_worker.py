"""Stage 6.3C.3 verification tests: worker claiming, C1 fencing, crash recovery, retries, cancellation, shutdown, and Redis outage resilience."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient
from PIL import Image
from pymongo.errors import ConnectionFailure

from app.db.indexes import ensure_security_indexes
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.artifact_vault import retrieve_verified_staging_artifact
from app.services.rate_limiter import dev_memory_quota_store
from app.services.storage import StorageUnavailableError
from app.services.worker_service import (
    LeaseLostError,
    _cleanup_terminal_job_staging,
    assert_active_lease,
    claim_next_job,
    compute_retry_backoff_seconds,
    execute_claimed_job,
    pop_redis_wakeup_job_id,
    reclaim_expired_leases,
    record_worker_heartbeat,
    release_job_on_shutdown,
    remove_worker_heartbeat,
    renew_job_lease,
)
from app.worker import ForensicWorkerRunner, run_worker_process
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


def _make_jpeg(color: str = "#2a5d84") -> bytes:
    img = Image.new("RGB", (140, 100), color)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92)
    return buf.getvalue()


class _FailingBlpopRedis:
    async def blpop(self, key: str, timeout: int = 1):
        raise RuntimeError("simulated redis outage during blpop")


class _DuplicateQueueRedis:
    def __init__(self, items: list[str]) -> None:
        self._items = list(items)

    async def blpop(self, key: str, timeout: int = 1):
        if self._items:
            return (key, self._items.pop(0))
        await asyncio.sleep(0.02)
        return None


class Stage63C3WorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory(prefix="verishade_63c3_vault_")
        self.vault_dir = Path(self._tmp_dir.name)
        self._env_patch = patch.dict(
            os.environ,
            {
                "VERISHADE_VAULT_BACKEND": "local",
                "VERISHADE_VAULT_LOCAL_DIR": str(self.vault_dir),
                "VERISHADE_RETAIN_ORIGINALS": "false",
                "VERISHADE_JOB_MAX_ATTEMPTS": "3",
                "VERISHADE_JOB_LEASE_SECONDS": "60",
                "VERISHADE_JOB_RETRY_BASE_SECONDS": "2",
                "VERISHADE_JOB_RETRY_MAX_SECONDS": "10",
                "VERISHADE_MAX_ACTIVE_JOBS_PER_USER": "5",
                "VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS": "60",
            },
            clear=False,
        )
        self._env_patch.start()

        self.db = MemoryDatabase()
        asyncio.run(ensure_security_indexes(self.db))
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()
        self.app = create_app()

    def tearDown(self) -> None:
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis
        dev_memory_quota_store.clear()
        self._env_patch.stop()
        self._tmp_dir.cleanup()

    def _register(self, email: str, role: str = "user") -> tuple[TestClient, dict, str]:
        client = TestClient(self.app)
        resp = client.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "password": "WorkerTestPassword!2026",
                "full_name": email.split("@")[0].title(),
            },
            headers={"Origin": ORIGIN},
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        data = resp.json()
        if role != "user":
            for rec in self.db.users.records:
                if rec["_id"] == data["user"]["id"]:
                    rec["role"] = role
        return client, data["user"], data["csrf_token"]

    def _enqueue_job(
        self,
        client: TestClient,
        csrf: str,
        *,
        filename: str = "evidence.jpg",
        payload: bytes | None = None,
        case_id: str | None = None,
    ) -> dict:
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}
        data = {"case_id": case_id} if case_id else {}
        resp = client.post(
            "/api/v1/jobs",
            data=data,
            files={"file": (filename, payload if payload is not None else _make_jpeg(), "image/jpeg")},
            headers=headers,
        )
        self.assertEqual(resp.status_code, 202, resp.text)
        return resp.json()

    def _vault_files(self) -> list[Path]:
        return [p for p in self.vault_dir.rglob("*") if p.is_file()]

    def test_end_to_end_job_claim_execution_result_retrieval_and_quota_release(self) -> None:
        client, user, csrf = self._register("e2e-worker@verishade.test")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}
        case_id = client.post("/api/v1/cases", json={"title": "Async Case"}, headers=headers).json()["_id"]
        submitted = self._enqueue_job(client, csrf, filename="async_sample.jpg", case_id=case_id)
        job_id = submitted["job_id"]

        # Quota holds 1 active slot before execution
        quota_before = asyncio.run(self.db.user_job_quotas.find_one({"_id": user["id"]}))
        self.assertEqual(len(quota_before["slots"]), 1)

        claimed = asyncio.run(claim_next_job(self.db, "worker-1"))
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed["_id"], job_id)
        self.assertEqual(claimed["status"], "processing")
        self.assertEqual(claimed["attempt"], 1)
        self.assertEqual(claimed["lease_generation"], 1)

        outcome = asyncio.run(execute_claimed_job(self.db, claimed, worker_id="worker-1"))
        self.assertEqual(outcome, "completed")

        # Job API exposes completed status + result_investigation_id
        polled = client.get(f"/api/v1/jobs/{job_id}")
        self.assertEqual(polled.status_code, 200)
        polled_body = polled.json()
        self.assertEqual(polled_body["status"], "completed")
        self.assertEqual(polled_body["stage"], "completed")
        inv_id = polled_body["result_investigation_id"]
        self.assertTrue(inv_id)

        # Resulting investigation is retrievable via standard /api/v1/scan/{id}
        scan_resp = client.get(f"/api/v1/scan/{inv_id}")
        self.assertEqual(scan_resp.status_code, 200, scan_resp.text)
        self.assertEqual(scan_resp.json()["filename"], "async_sample.jpg")
        self.assertEqual(scan_resp.json()["case_id"], case_id)

        # Case history recorded exactly once, quota slot released, staging cleaned, terminal TTL set
        case_doc = asyncio.run(self.db.cases.find_one({"_id": case_id}))
        upload_events = [h for h in case_doc["history"] if h.get("action") == "investigation_uploaded"]
        self.assertEqual(len(upload_events), 1)
        self.assertEqual(upload_events[0]["event_id"], f"job:{job_id}:investigation_uploaded")

        stored_job = asyncio.run(self.db.forensic_jobs.find_one({"_id": job_id}))
        self.assertIsNone(stored_job["staging_ref"])
        self.assertTrue(stored_job["completion_checkpoints"]["staging_cleaned"])
        self.assertIsNotNone(stored_job["expires_at"])

        quota_after = asyncio.run(self.db.user_job_quotas.find_one({"_id": user["id"]}))
        self.assertEqual(len(quota_after["slots"]), 0)

        # Terminal completed job cannot be re-claimed
        self.assertIsNone(asyncio.run(claim_next_job(self.db, "worker-2")))

    def test_multiple_workers_competing_for_same_job_only_one_wins(self) -> None:
        client, _user, csrf = self._register("compete@verishade.test")
        submitted = self._enqueue_job(client, csrf)
        job_id = submitted["job_id"]

        async def _race() -> list[dict | None]:
            return await asyncio.gather(*[claim_next_job(self.db, f"worker-{i}") for i in range(6)])

        results = asyncio.run(_race())
        winners = [r for r in results if r is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(winners[0]["_id"], job_id)
        self.assertEqual(winners[0]["attempt"], 1)

    def test_lease_renewal_enforces_four_predicate_c1_fence(self) -> None:
        client, _user, csrf = self._register("lease@verishade.test")
        submitted = self._enqueue_job(client, csrf)
        job_id = submitted["job_id"]

        claimed = asyncio.run(claim_next_job(self.db, "worker-a", lease_seconds=30))
        token = claimed["lease_token"]
        gen = claimed["lease_generation"]

        # Valid owner renews successfully
        self.assertTrue(
            asyncio.run(
                renew_job_lease(
                    self.db,
                    job_id=job_id,
                    worker_id="worker-a",
                    lease_token=token,
                    lease_generation=gen,
                    lease_seconds=60,
                )
            )
        )
        # Wrong worker_id / token / generation all rejected
        self.assertFalse(
            asyncio.run(
                renew_job_lease(
                    self.db,
                    job_id=job_id,
                    worker_id="worker-b",
                    lease_token=token,
                    lease_generation=gen,
                )
            )
        )
        self.assertFalse(
            asyncio.run(
                renew_job_lease(
                    self.db,
                    job_id=job_id,
                    worker_id="worker-a",
                    lease_token="wrong-token",
                    lease_generation=gen,
                )
            )
        )
        self.assertFalse(
            asyncio.run(
                renew_job_lease(
                    self.db,
                    job_id=job_id,
                    worker_id="worker-a",
                    lease_token=token,
                    lease_generation=gen + 1,
                )
            )
        )
        # Expired lease_expires_at <= now immediately rejected even before sweeper runs (C1!)
        past = datetime.now(timezone.utc) - timedelta(seconds=5)
        asyncio.run(
            self.db.forensic_jobs.update_one({"_id": job_id}, {"$set": {"lease_expires_at": past}})
        )
        self.assertFalse(
            asyncio.run(
                renew_job_lease(
                    self.db,
                    job_id=job_id,
                    worker_id="worker-a",
                    lease_token=token,
                    lease_generation=gen,
                )
            )
        )
        with self.assertRaises(LeaseLostError):
            asyncio.run(
                assert_active_lease(
                    self.db,
                    job_id=job_id,
                    worker_id="worker-a",
                    lease_token=token,
                    lease_generation=gen,
                )
            )

    def test_expired_lease_recovery_and_stale_worker_fencing_c1_c2(self) -> None:
        client, _user, csrf = self._register("stale@verishade.test")
        submitted = self._enqueue_job(client, csrf)
        job_id = submitted["job_id"]

        # Worker A claims job, then stalls until lease expires
        claimed_a = asyncio.run(claim_next_job(self.db, "worker-a", lease_seconds=30))
        past = datetime.now(timezone.utc) - timedelta(seconds=10)
        asyncio.run(
            self.db.forensic_jobs.update_one({"_id": job_id}, {"$set": {"lease_expires_at": past}})
        )

        # Sweeper reclaims expired lease -> retry_wait with incremented lease_generation
        reclaimed = asyncio.run(reclaim_expired_leases(self.db, jitter_fn=lambda lo, hi: 0.1))
        self.assertEqual(reclaimed, {"requeued": 1, "failed": 0})
        after_sweep = asyncio.run(self.db.forensic_jobs.find_one({"_id": job_id}))
        self.assertEqual(after_sweep["status"], "retry_wait")
        self.assertEqual(after_sweep["lease_generation"], claimed_a["lease_generation"] + 1)

        # Worker B claims the recovered job and completes it
        future_now = datetime.now(timezone.utc) + timedelta(seconds=5)
        claimed_b = asyncio.run(claim_next_job(self.db, "worker-b", now=future_now))
        self.assertIsNotNone(claimed_b)
        self.assertEqual(claimed_b["attempt"], 2)
        self.assertEqual(asyncio.run(execute_claimed_job(self.db, claimed_b, worker_id="worker-b")), "completed")
        canonical_files = {p.relative_to(self.vault_dir).as_posix() for p in self._vault_files()}

        # Stale Worker A wakes up and attempts to execute with its old lease -> immediately fenced!
        stale_outcome = asyncio.run(execute_claimed_job(self.db, claimed_a, worker_id="worker-a"))
        self.assertEqual(stale_outcome, "lease_lost")

        # Worker B's completed job and canonical vault artifacts remain untouched!
        final_job = asyncio.run(self.db.forensic_jobs.find_one({"_id": job_id}))
        self.assertEqual(final_job["status"], "completed")
        self.assertEqual(
            {p.relative_to(self.vault_dir).as_posix() for p in self._vault_files()},
            canonical_files,
        )

    def test_crash_after_analysis_persist_recovers_idempotently_on_retry_c4(self) -> None:
        client, _user, csrf = self._register("c4crash@verishade.test")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}
        case_id = client.post("/api/v1/cases", json={"title": "C4 Recovery"}, headers=headers).json()["_id"]
        submitted = self._enqueue_job(client, csrf, case_id=case_id)
        job_id = submitted["job_id"]

        # Attempt 1: crash right AFTER db.analyses.insert_one() and BEFORE job completion update
        claimed_1 = asyncio.run(claim_next_job(self.db, "worker-crash-1"))
        orig_fau = self.db.forensic_jobs.find_one_and_update

        async def _crash_on_complete(query, update, **kwargs):
            if update.get("$set", {}).get("status") == "completed":
                raise RuntimeError("simulated worker crash right before job completion")
            return await orig_fau(query, update, **kwargs)

        with patch.object(self.db.forensic_jobs, "find_one_and_update", side_effect=_crash_on_complete):
            outcome_1 = asyncio.run(
                execute_claimed_job(self.db, claimed_1, worker_id="worker-crash-1", jitter_fn=lambda lo, hi: 0.1)
            )
        self.assertEqual(outcome_1, "retry_wait")

        # Analysis already exists in db.analyses; job is in retry_wait
        job_mid = asyncio.run(self.db.forensic_jobs.find_one({"_id": job_id}))
        self.assertEqual(job_mid["status"], "retry_wait")
        self.assertIsNotNone(
            asyncio.run(self.db.analyses.find_one({"_id": job_mid["planned_investigation_id"]}))
        )

        # Attempt 2: recovers cleanly via M1/C4 DuplicateKeyError without duplicating analysis, history, or audit!
        claimed_2 = asyncio.run(
            claim_next_job(self.db, "worker-recover-2", now=datetime.now(timezone.utc) + timedelta(seconds=5))
        )
        self.assertIsNotNone(claimed_2)
        outcome_2 = asyncio.run(execute_claimed_job(self.db, claimed_2, worker_id="worker-recover-2"))
        self.assertEqual(outcome_2, "completed")

        self.assertEqual(len(self.db.analyses.records), 1)
        case_doc = asyncio.run(self.db.cases.find_one({"_id": case_id}))
        self.assertEqual(
            len([h for h in case_doc["history"] if h.get("action") == "investigation_uploaded"]),
            1,
        )
        inv_audits = [a for a in self.db.audit_logs.records if a["action"] == "investigation.create"]
        self.assertEqual(len(inv_audits), 1)

    def test_retry_backoff_and_max_attempts_terminal_failure(self) -> None:
        # Verify bounded exponential backoff with jitter
        d1 = compute_retry_backoff_seconds(1, base_seconds=5, max_seconds=120, jitter_fn=lambda lo, hi: hi)
        d2 = compute_retry_backoff_seconds(2, base_seconds=5, max_seconds=120, jitter_fn=lambda lo, hi: hi)
        d9 = compute_retry_backoff_seconds(9, base_seconds=5, max_seconds=120, jitter_fn=lambda lo, hi: hi)
        self.assertEqual(d1, 5.0)
        self.assertEqual(d2, 10.0)
        self.assertEqual(d9, 120.0)

        client, user, csrf = self._register("retry@verishade.test")
        submitted = self._enqueue_job(client, csrf)
        job_id = submitted["job_id"]

        with patch(
            "app.services.worker_service.retrieve_verified_staging_artifact",
            side_effect=StorageUnavailableError("transient S3 outage"),
        ):
            # Attempts 1 & 2 -> retry_wait; Attempt 3 (max_attempts=3) -> terminal failed!
            for expected_attempt, expected_outcome in ((1, "retry_wait"), (2, "retry_wait"), (3, "failed")):
                claimed = asyncio.run(
                    claim_next_job(
                        self.db,
                        f"worker-r{expected_attempt}",
                        now=datetime.now(timezone.utc) + timedelta(minutes=expected_attempt),
                    )
                )
                self.assertIsNotNone(claimed)
                self.assertEqual(claimed["attempt"], expected_attempt)
                res = asyncio.run(
                    execute_claimed_job(
                        self.db,
                        claimed,
                        worker_id=f"worker-r{expected_attempt}",
                        jitter_fn=lambda lo, hi: 0.1,
                    )
                )
                self.assertEqual(res, expected_outcome)

        final_doc = asyncio.run(self.db.forensic_jobs.find_one({"_id": job_id}))
        self.assertEqual(final_doc["status"], "failed")
        self.assertEqual(final_doc["error"]["code"], "VAULT_UNAVAILABLE")
        self.assertFalse(final_doc["error"]["retryable"])
        self.assertIsNotNone(final_doc["expires_at"])
        self.assertIsNone(final_doc["staging_ref"])
        self.assertEqual(len(self._vault_files()), 0)
        quota_doc = asyncio.run(self.db.user_job_quotas.find_one({"_id": user["id"]}))
        self.assertEqual(len(quota_doc["slots"]), 0)

    def test_permanent_failure_does_not_retry_and_cleans_up_immediately(self) -> None:
        client, user, csrf = self._register("permfail@verishade.test")
        # Upload bytes that fail image format validation (.jpg extension with plain text bytes -> HTTP 415)
        submitted = self._enqueue_job(client, csrf, filename="not_an_image.jpg", payload=b"plain text not jpeg")
        job_id = submitted["job_id"]

        claimed = asyncio.run(claim_next_job(self.db, "worker-perm"))
        outcome = asyncio.run(execute_claimed_job(self.db, claimed, worker_id="worker-perm"))
        self.assertEqual(outcome, "failed")

        doc = asyncio.run(self.db.forensic_jobs.find_one({"_id": job_id}))
        self.assertEqual(doc["status"], "failed")
        self.assertEqual(doc["attempt"], 1)
        self.assertEqual(doc["error"]["code"], "VALIDATION_HTTP_415")
        self.assertFalse(doc["error"]["retryable"])
        self.assertEqual(len(self._vault_files()), 0)
        self.assertEqual(len(asyncio.run(self.db.user_job_quotas.find_one({"_id": user["id"]}))["slots"]), 0)

    def test_cancelled_job_never_claimed_and_cancelled_mid_run_cannot_complete(self) -> None:
        client, _user, csrf = self._register("cancel-worker@verishade.test")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}

        # 1. Cancelled job is never claimed by workers
        j1 = self._enqueue_job(client, csrf)
        self.assertEqual(client.post(f"/api/v1/jobs/{j1['job_id']}/cancel", headers=headers).status_code, 200)
        self.assertIsNone(asyncio.run(claim_next_job(self.db, "worker-c1")))

        # 2. Job forced to cancelled mid-execution cannot be marked completed by stale worker
        j2 = self._enqueue_job(client, csrf)
        claimed = asyncio.run(claim_next_job(self.db, "worker-c2"))
        asyncio.run(
            self.db.forensic_jobs.update_one(
                {"_id": j2["job_id"]},
                {"$set": {"status": "cancelled", "stage": "cancelled"}},
            )
        )
        outcome = asyncio.run(execute_claimed_job(self.db, claimed, worker_id="worker-c2"))
        self.assertEqual(outcome, "lease_lost")
        final_j2 = asyncio.run(self.db.forensic_jobs.find_one({"_id": j2["job_id"]}))
        self.assertEqual(final_j2["status"], "cancelled")

    def test_graceful_shutdown_bumps_lease_generation_and_requeues_unfinished_job_c6(self) -> None:
        client, _user, csrf = self._register("shutdown@verishade.test")
        submitted = self._enqueue_job(client, csrf)
        job_id = submitted["job_id"]

        started_exec = asyncio.Event()
        never_finishes = asyncio.Event()

        async def _blocking_pipeline(**_kwargs):
            started_exec.set()
            await never_finishes.wait()

        async def _run() -> None:
            runner = ForensicWorkerRunner(
                db=self.db,
                redis_conn=None,
                worker_id="worker-shutdown-1",
                concurrency=1,
                poll_interval_seconds=0.05,
                heartbeat_interval_seconds=0.5,
                shutdown_grace_seconds=0.05,
            )
            with patch("app.services.worker_service.run_forensic_pipeline", side_effect=_blocking_pipeline):
                runner_task = asyncio.create_task(runner.run())
                await asyncio.wait_for(started_exec.wait(), timeout=2.0)
                mid_doc = await self.db.forensic_jobs.find_one({"_id": job_id})
                gen_before_shutdown = mid_doc["lease_generation"]

                runner.request_shutdown()
                await asyncio.wait_for(runner_task, timeout=2.0)

            after_doc = await self.db.forensic_jobs.find_one({"_id": job_id})
            self.assertEqual(after_doc["status"], "retry_wait")
            self.assertIsNone(after_doc["worker_id"])
            self.assertIsNone(after_doc["lease_token"])
            # C6: lease_generation incremented on shutdown release!
            self.assertEqual(after_doc["lease_generation"], gen_before_shutdown + 1)
            # Heartbeat deregistered cleanly
            self.assertIsNone(await self.db.worker_heartbeats.find_one({"_id": "worker-shutdown-1"}))

        asyncio.run(_run())

    def test_redis_outage_lost_and_duplicate_notifications_still_process_via_mongodb_polling(self) -> None:
        client, _user, csrf = self._register("redis-resilience@verishade.test", role="admin")
        # Enqueue job with NO Redis notification (lost notification)
        j1 = self._enqueue_job(client, csrf, filename="lost_notif.jpg")
        # Enqueue second job and feed duplicate Redis hints
        j2 = self._enqueue_job(client, csrf, filename="dup_notif.jpg")

        # 1. Failing Redis BLPOP degrades safely to None
        self.assertIsNone(asyncio.run(pop_redis_wakeup_job_id(_FailingBlpopRedis(), timeout_seconds=1.0)))

        # 2. Worker with duplicate Redis notifications + lost notification processes both jobs exactly once
        async def _run() -> None:
            dup_redis = _DuplicateQueueRedis([j2["job_id"], j2["job_id"], j2["job_id"]])
            runner = ForensicWorkerRunner(
                db=self.db,
                redis_conn=dup_redis,
                worker_id="worker-poll-1",
                concurrency=2,
                poll_interval_seconds=0.05,
                heartbeat_interval_seconds=0.2,
                shutdown_grace_seconds=2.0,
            )
            runner_task = asyncio.create_task(runner.run())
            try:
                for _ in range(60):
                    d1 = await self.db.forensic_jobs.find_one({"_id": j1["job_id"]})
                    d2 = await self.db.forensic_jobs.find_one({"_id": j2["job_id"]})
                    if d1["status"] == "completed" and d2["status"] == "completed":
                        break
                    await asyncio.sleep(0.05)
                # Verify worker heartbeat is visible in admin telemetry (C7)
                hb = await self.db.worker_heartbeats.find_one({"_id": "worker-poll-1"})
                self.assertIsNotNone(hb)
            finally:
                runner.request_shutdown()
                await asyncio.wait_for(runner_task, timeout=3.0)

        asyncio.run(_run())
        self.assertEqual(asyncio.run(self.db.forensic_jobs.find_one({"_id": j1["job_id"]}))["status"], "completed")
        self.assertEqual(asyncio.run(self.db.forensic_jobs.find_one({"_id": j2["job_id"]}))["status"], "completed")
        self.assertEqual(len(self.db.analyses.records), 2)

        # Verify record_worker_heartbeat / remove_worker_heartbeat integrates with /health/ready & telemetry
        asyncio.run(record_worker_heartbeat(self.db, "worker-hb-check", active_jobs=1, concurrency=2))
        ready_up = client.get("/health/ready").json()
        self.assertTrue(ready_up["async_jobs"]["worker_available"])
        self.assertEqual(ready_up["async_jobs"]["active_workers"], 1)
        asyncio.run(remove_worker_heartbeat(self.db, "worker-hb-check"))
        ready_down = client.get("/health/ready").json()
        self.assertFalse(ready_down["async_jobs"]["worker_available"])

    def test_w_c1_run_worker_process_connects_before_require_db_and_closes_on_exit_and_failure(self) -> None:
        """W-C1: run_worker_process() initializes MongoDB before require_db and always closes connections."""
        events: list[str] = []
        state = {"connected": False}

        async def _fake_connect() -> bool:
            events.append("mongo.connect")
            state["connected"] = True
            return True

        async def _fake_require_db():
            events.append("mongo.require_db")
            if not state["connected"]:
                raise HTTPException(status_code=503, detail="not connected")
            return self.db

        async def _fake_mongo_close() -> None:
            events.append("mongo.close")
            state["connected"] = False

        redis_timeout_overrides: list[float | None] = []

        async def _fake_redis_connect(*, socket_timeout_override: float | None = None) -> bool:
            events.append("redis.connect")
            redis_timeout_overrides.append(socket_timeout_override)
            return False

        async def _fake_redis_close() -> None:
            events.append("redis.close")

        async def _fake_runner_run(self_runner) -> None:
            events.append("runner.run")

        # 1. Healthy startup: connect -> require_db -> redis.connect -> runner.run -> close both
        with patch.object(mongodb, "connect", side_effect=_fake_connect), patch.object(
            mongodb, "require_db", side_effect=_fake_require_db
        ), patch.object(mongodb, "close", side_effect=_fake_mongo_close), patch.object(
            redis_client, "connect", side_effect=_fake_redis_connect
        ), patch.object(redis_client, "close", side_effect=_fake_redis_close), patch.object(
            ForensicWorkerRunner, "run", new=_fake_runner_run
        ):
            asyncio.run(run_worker_process())

        self.assertEqual(
            events,
            ["mongo.connect", "mongo.require_db", "redis.connect", "runner.run", "redis.close", "mongo.close"],
        )

        # 2. Failed MongoDB connect: runner MUST NOT start; close still runs
        events.clear()
        state["connected"] = False

        async def _fail_connect() -> bool:
            events.append("mongo.connect_fail")
            return False

        with patch.object(mongodb, "connect", side_effect=_fail_connect), patch.object(
            mongodb, "require_db", side_effect=_fake_require_db
        ), patch.object(mongodb, "close", side_effect=_fake_mongo_close), patch.object(
            redis_client, "connect", side_effect=_fake_redis_connect
        ), patch.object(redis_client, "close", side_effect=_fake_redis_close), patch.object(
            ForensicWorkerRunner, "run", new=_fake_runner_run
        ):
            with self.assertRaises(HTTPException) as exc:
                asyncio.run(run_worker_process())
            self.assertEqual(exc.exception.status_code, 503)

        self.assertNotIn("runner.run", events)
        self.assertEqual(events, ["mongo.connect_fail", "mongo.require_db", "redis.close", "mongo.close"])

        # 3. Runner raises an exception: close still runs cleanly
        events.clear()
        state["connected"] = False

        async def _exploding_run(self_runner) -> None:
            events.append("runner.explode")
            raise RuntimeError("boom")

        with patch.object(mongodb, "connect", side_effect=_fake_connect), patch.object(
            mongodb, "require_db", side_effect=_fake_require_db
        ), patch.object(mongodb, "close", side_effect=_fake_mongo_close), patch.object(
            redis_client, "connect", side_effect=_fake_redis_connect
        ), patch.object(redis_client, "close", side_effect=_fake_redis_close), patch.object(
            ForensicWorkerRunner, "run", new=_exploding_run
        ):
            with self.assertRaises(RuntimeError):
                asyncio.run(run_worker_process())

        self.assertEqual(
            events,
            ["mongo.connect", "mongo.require_db", "redis.connect", "runner.explode", "redis.close", "mongo.close"],
        )

        # 4. O1: Redis close failure must NOT skip MongoDB close and must NOT mask runner exception
        events.clear()
        state["connected"] = False

        async def _failing_redis_close() -> None:
            events.append("redis.close_fail")
            raise RuntimeError("redis close failed")

        async def _runner_value_error(self_runner) -> None:
            events.append("runner.value_error")
            raise ValueError("original runner failure")

        with patch.object(mongodb, "connect", side_effect=_fake_connect), patch.object(
            mongodb, "require_db", side_effect=_fake_require_db
        ), patch.object(mongodb, "close", side_effect=_fake_mongo_close), patch.object(
            redis_client, "connect", side_effect=_fake_redis_connect
        ), patch.object(redis_client, "close", side_effect=_failing_redis_close), patch.object(
            ForensicWorkerRunner, "run", new=_runner_value_error
        ):
            with self.assertRaises(ValueError) as ctx:
                asyncio.run(run_worker_process())
            self.assertEqual(str(ctx.exception), "original runner failure")

        self.assertEqual(
            events,
            [
                "mongo.connect",
                "mongo.require_db",
                "redis.connect",
                "runner.value_error",
                "redis.close_fail",
                "mongo.close",
            ],
        )

    def test_w_h1_retained_original_preserved_on_final_attempt_failure_and_lookup_error_fails_closed(self) -> None:
        """W-H1: Promoted canonical original artifact is NEVER deleted by final-attempt failure cleanup."""
        with patch.dict(os.environ, {"VERISHADE_RETAIN_ORIGINALS": "true"}, clear=False):
            client, user, csrf = self._register("wh1-retain@verishade.test")
            raw_jpeg = _make_jpeg("#994422")
            submitted = self._enqueue_job(client, csrf, filename="retain_orig.jpg", payload=raw_jpeg)
            job_id = submitted["job_id"]

            # Put job on its final attempt (attempt=2 -> claim makes attempt=3 == max_attempts=3)
            asyncio.run(self.db.forensic_jobs.update_one({"_id": job_id}, {"$set": {"attempt": 2}}))
            claimed = asyncio.run(claim_next_job(self.db, "worker-wh1"))
            self.assertEqual(claimed["attempt"], 3)
            staging_ref = dict(claimed["staging_ref"])
            planned_inv_id = claimed["planned_investigation_id"]

            # Crash right AFTER db.analyses.insert_one() (which promoted staging_ref -> artifacts.original)
            # and BEFORE job completion update!
            orig_fau = self.db.forensic_jobs.find_one_and_update

            async def _crash_on_complete(query, update, **kwargs):
                if update.get("$set", {}).get("status") == "completed":
                    raise RuntimeError("crash before job completion on final attempt")
                return await orig_fau(query, update, **kwargs)

            with patch.object(self.db.forensic_jobs, "find_one_and_update", side_effect=_crash_on_complete):
                outcome = asyncio.run(execute_claimed_job(self.db, claimed, worker_id="worker-wh1"))
            self.assertEqual(outcome, "failed")

            # Canonical analysis exists AND its promoted original artifact MUST still exist on disk & pass SHA-256!
            analysis_doc = asyncio.run(self.db.analyses.find_one({"_id": planned_inv_id}))
            self.assertIsNotNone(analysis_doc)
            self.assertEqual(analysis_doc["artifacts"]["original"]["storage_key"], staging_ref["storage_key"])
            verified_bytes = asyncio.run(
                retrieve_verified_staging_artifact(staging_ref, expected_sha256=staging_ref["sha256"])
            )
            self.assertEqual(verified_bytes, raw_jpeg)

            # Repeated cleanup calls MUST still preserve the promoted canonical original
            self.assertTrue(
                asyncio.run(
                    _cleanup_terminal_job_staging(
                        self.db,
                        job_id=job_id,
                        owner_id=user["id"],
                        terminal_status="failed",
                        staging_ref=staging_ref,
                        planned_investigation_id=planned_inv_id,
                    )
                )
            )
            self.assertEqual(
                asyncio.run(retrieve_verified_staging_artifact(staging_ref, expected_sha256=staging_ref["sha256"])),
                raw_jpeg,
            )

            # Lookup failure during cleanup MUST fail closed (preserve artifact and return False)
            j2 = self._enqueue_job(client, csrf, filename="lookup_fail.jpg", payload=raw_jpeg)
            j2_doc = asyncio.run(self.db.forensic_jobs.find_one({"_id": j2["job_id"]}))
            j2_ref = dict(j2_doc["staging_ref"])
            with patch.object(self.db.analyses, "find_one", side_effect=ConnectionFailure("db lookup down")):
                res_fail_closed = asyncio.run(
                    _cleanup_terminal_job_staging(
                        self.db,
                        job_id=j2["job_id"],
                        owner_id=user["id"],
                        terminal_status="failed",
                        staging_ref=j2_ref,
                        planned_investigation_id=j2_doc["planned_investigation_id"],
                    )
                )
            self.assertFalse(res_fail_closed)
            self.assertEqual(
                asyncio.run(retrieve_verified_staging_artifact(j2_ref, expected_sha256=j2_ref["sha256"])),
                raw_jpeg,
            )

            # Genuinely unpromoted staging artifact IS still deleted normally
            res_unpromoted = asyncio.run(
                _cleanup_terminal_job_staging(
                    self.db,
                    job_id=j2["job_id"],
                    owner_id=user["id"],
                    terminal_status="failed",
                    staging_ref=j2_ref,
                    planned_investigation_id=j2_doc["planned_investigation_id"],
                )
            )
            self.assertTrue(res_unpromoted)
            self.assertFalse((self.vault_dir / Path(j2_ref["storage_key"])).exists())

    def test_w_m1_wakeup_signal_during_poll_triggers_immediate_second_dispatch(self) -> None:
        """W-M1: A wake-up arriving while poll_and_dispatch_once() awaits is NOT lost."""
        poll_count = 0
        second_poll_ran = asyncio.Event()

        async def _run() -> None:
            runner = ForensicWorkerRunner(
                db=self.db,
                redis_conn=None,
                worker_id="worker-wm1",
                concurrency=1,
                poll_interval_seconds=10.0,  # Long interval proves we did NOT sleep 10s!
                heartbeat_interval_seconds=5.0,
                shutdown_grace_seconds=1.0,
            )

            async def _instrumented_poll() -> int:
                nonlocal poll_count
                poll_count += 1
                if poll_count == 1:
                    # Signal arrives DURING poll_and_dispatch_once()
                    runner._wake_event.set()
                elif poll_count >= 2:
                    second_poll_ran.set()
                    runner.request_shutdown()
                return 0

            with patch.object(runner, "poll_and_dispatch_once", side_effect=_instrumented_poll):
                task = asyncio.create_task(runner.run())
                # Must fire almost immediately (well under the 10s poll_interval!)
                await asyncio.wait_for(second_poll_ran.wait(), timeout=1.0)
                await asyncio.wait_for(task, timeout=1.0)

        asyncio.run(_run())
        self.assertGreaterEqual(poll_count, 2)

    def test_w_l1_concurrent_dual_sweeper_reclaims_once_and_blocks_stale_worker(self) -> None:
        """W-L1: Two concurrent reclaim_expired_leases() sweepers reclaim an expired job exactly once."""
        client, user, csrf = self._register("dual-sweep@verishade.test")
        j1 = self._enqueue_job(client, csrf)
        j2 = self._enqueue_job(client, csrf)

        # Job 1: attempt 1 < max_attempts -> exactly 1 requeue across 2 concurrent sweepers
        c1 = asyncio.run(claim_next_job(self.db, "worker-s1"))
        # Job 2: final attempt (attempt=3 == max_attempts=3) -> exactly 1 terminal failure + 1 quota release
        asyncio.run(self.db.forensic_jobs.update_one({"_id": j2["job_id"]}, {"$set": {"attempt": 2}}))
        c2 = asyncio.run(claim_next_job(self.db, "worker-s2"))

        past = datetime.now(timezone.utc) - timedelta(seconds=15)
        for jid in (j1["job_id"], j2["job_id"]):
            asyncio.run(self.db.forensic_jobs.update_one({"_id": jid}, {"$set": {"lease_expires_at": past}}))

        async def _dual_sweep():
            return await asyncio.gather(
                reclaim_expired_leases(self.db, jitter_fn=lambda lo, hi: 0.1),
                reclaim_expired_leases(self.db, jitter_fn=lambda lo, hi: 0.1),
            )

        r1, r2 = asyncio.run(_dual_sweep())
        self.assertEqual(r1["requeued"] + r2["requeued"], 1)
        self.assertEqual(r1["failed"] + r2["failed"], 1)

        d1 = asyncio.run(self.db.forensic_jobs.find_one({"_id": j1["job_id"]}))
        d2 = asyncio.run(self.db.forensic_jobs.find_one({"_id": j2["job_id"]}))
        self.assertEqual(d1["status"], "retry_wait")
        self.assertEqual(d1["lease_generation"], c1["lease_generation"] + 1)
        self.assertEqual(d2["status"], "failed")
        self.assertEqual(d2["lease_generation"], c2["lease_generation"] + 1)

        # Only job 1 retains its quota slot; job 2 released cleanly once
        q_doc = asyncio.run(self.db.user_job_quotas.find_one({"_id": user["id"]}))
        self.assertEqual([s["slot_id"] for s in q_doc["slots"]], [j1["job_id"]])

        # Stale worker generations cannot renew or mutate reclaimed jobs
        self.assertFalse(
            asyncio.run(
                renew_job_lease(
                    self.db,
                    job_id=j1["job_id"],
                    worker_id="worker-s1",
                    lease_token=c1["lease_token"],
                    lease_generation=c1["lease_generation"],
                )
            )
        )


if __name__ == "__main__":
    unittest.main()
