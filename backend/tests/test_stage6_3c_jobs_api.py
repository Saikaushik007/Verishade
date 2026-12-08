"""Stage 6.3C.2 verification tests: durable job store, idempotency, atomic quotas, staging, and /api/v1/jobs API."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException, UploadFile
from fastapi.testclient import TestClient
from PIL import Image
from pymongo.errors import ConnectionFailure, DuplicateKeyError, NetworkTimeout

from app.db.indexes import ensure_security_indexes
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.models.security import UserPublic
from app.services.artifact_vault import (
    cleanup_orphan_staging_artifacts,
    retrieve_verified_staging_artifact,
    store_artifact,
    store_staging_artifact,
)
from app.services.audit_logger import record_audit_event
from app.services.forensic_pipeline import run_forensic_pipeline
from app.services.job_service import (
    ACTIVE_JOB_STATUSES,
    RESERVATION_TOMBSTONE_STATUS,
    _reconcile_expired_reservations,
    activate_job_slot,
    enqueue_forensic_job,
    fence_and_begin_commit_slot,
    release_active_job_slot,
    reserve_active_job_slot,
)
from app.services.rate_limiter import dev_memory_quota_store
from app.services.storage import (
    ArtifactIntegrityError,
    ArtifactNotFoundError,
    InvalidStorageKeyError,
    StorageUnavailableError,
)
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


def _make_jpeg(color: str = "#336699") -> bytes:
    img = Image.new("RGB", (120, 90), color)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92)
    return buf.getvalue()


class _FailingRedis:
    async def lpush(self, key: str, value: str) -> int:
        raise RuntimeError("simulated redis outage")


class _RecordingRedis:
    def __init__(self) -> None:
        self.pushed: list[tuple[str, str]] = []

    async def lpush(self, key: str, value: str) -> int:
        self.pushed.append((key, value))
        return len(self.pushed)


class Stage63CJobsApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory(prefix="verishade_63c2_vault_")
        self.vault_dir = Path(self._tmp_dir.name)
        self._env_patch = patch.dict(
            os.environ,
            {
                "VERISHADE_VAULT_BACKEND": "local",
                "VERISHADE_VAULT_LOCAL_DIR": str(self.vault_dir),
                "VERISHADE_MAX_ACTIVE_JOBS_PER_USER": "3",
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
                "password": "StrongJobPassword!2026",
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

    def _vault_files(self) -> list[Path]:
        return [p for p in self.vault_dir.rglob("*") if p.is_file()]

    def test_enqueue_durable_job_staging_audit_and_redis_wakeup(self) -> None:
        recorder = _RecordingRedis()
        redis_client.client = recorder
        client, _user, csrf = self._register("enqueue@verishade.test")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}

        resp = client.post(
            "/api/v1/jobs",
            files={"file": ("evidence.jpg", _make_jpeg(), "image/jpeg")},
            headers=headers,
        )
        self.assertEqual(resp.status_code, 202, resp.text)
        body = resp.json()
        self.assertEqual(body["status"], "queued")
        self.assertEqual(body["stage"], "queued")
        self.assertEqual(body["attempt"], 0)
        self.assertIsNone(body["result_investigation_id"])
        self.assertEqual(len(body["original_sha256"]), 64)

        # Public response must never leak internal vault keys, lease tokens, or owner_id
        for forbidden in ("staging_ref", "lease_token", "worker_id", "owner_id", "completion_checkpoints"):
            self.assertNotIn(forbidden, body)

        # Durable MongoDB doc must exist with terminal-only TTL (expires_at=None)
        doc = asyncio.run(self.db.forensic_jobs.find_one({"_id": body["job_id"]}))
        self.assertIsNotNone(doc)
        self.assertIsNone(doc["expires_at"])
        self.assertIsInstance(doc["staging_ref"], dict)
        self.assertEqual(len(self._vault_files()), 1)

        # Redis best-effort wake-up received job_id
        self.assertEqual(len(recorder.pushed), 1)
        self.assertEqual(recorder.pushed[0][1], body["job_id"])

        # Audit event recorded
        audits = [a for a in self.db.audit_logs.records if a["action"] == "job.enqueue"]
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0]["resource_id"], body["job_id"])

        # GET /api/v1/jobs/{job_id} returns the same sanitized record
        fetched = client.get(f"/api/v1/jobs/{body['job_id']}")
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.json()["job_id"], body["job_id"])

    def test_enqueue_succeeds_during_redis_outage_and_worker_absence(self) -> None:
        redis_client.client = _FailingRedis()
        client, _user, csrf = self._register("redisdown@verishade.test", role="admin")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}

        # Enqueue must still succeed with HTTP 202 when Redis fails and zero workers are active
        resp = client.post(
            "/api/v1/jobs",
            files={"file": ("offline.jpg", _make_jpeg(), "image/jpeg")},
            headers=headers,
        )
        self.assertEqual(resp.status_code, 202, resp.text)

        # /health/ready remains 200 (worker absence must not fail API readiness)
        ready = client.get("/health/ready")
        self.assertEqual(ready.status_code, 200, ready.text)
        ready_json = ready.json()
        self.assertTrue(ready_json["ready"])
        self.assertFalse(ready_json["async_jobs"]["worker_available"])
        self.assertEqual(ready_json["async_jobs"]["active_workers"], 0)
        self.assertFalse(ready_json["async_jobs"]["required"])

        # Admin telemetry exposes worker absence + queue depth without degrading API status
        telem = client.get("/api/v1/admin/telemetry")
        self.assertEqual(telem.status_code, 200, telem.text)
        telem_json = telem.json()
        self.assertEqual(telem_json["status"], "healthy")
        self.assertFalse(telem_json["async_jobs"]["worker_available"])
        self.assertEqual(telem_json["async_jobs"]["queue_depth"]["queued"], 1)

    def test_worker_heartbeat_explicit_freshness_threshold_c7(self) -> None:
        admin_client, _user, _csrf = self._register("hb-admin@verishade.test", role="admin")
        now = datetime.now(timezone.utc)

        # Insert a STALE heartbeat whose TTL expires_at has NOT yet fired (C7 test)
        asyncio.run(
            self.db.worker_heartbeats.insert_one(
                {
                    "_id": "worker-stale",
                    "last_heartbeat_at": now - timedelta(seconds=120),
                    "expires_at": now + timedelta(seconds=60),
                }
            )
        )
        telem_stale = admin_client.get("/api/v1/admin/telemetry").json()
        self.assertFalse(telem_stale["async_jobs"]["worker_available"])
        self.assertEqual(telem_stale["async_jobs"]["active_workers"], 0)

        # Insert a FRESH heartbeat
        asyncio.run(
            self.db.worker_heartbeats.insert_one(
                {
                    "_id": "worker-fresh",
                    "last_heartbeat_at": now - timedelta(seconds=5),
                    "expires_at": now + timedelta(seconds=60),
                }
            )
        )
        telem_fresh = admin_client.get("/api/v1/admin/telemetry").json()
        self.assertTrue(telem_fresh["async_jobs"]["worker_available"])
        self.assertEqual(telem_fresh["async_jobs"]["active_workers"], 1)

    def test_idempotency_key_deduplication_conflict_validation_and_user_isolation(self) -> None:
        client_a, _user_a, csrf_a = self._register("idem-a@verishade.test")
        client_b, _user_b, csrf_b = self._register("idem-b@verishade.test")
        headers_a = {"Origin": ORIGIN, "X-CSRF-Token": csrf_a}
        headers_b = {"Origin": ORIGIN, "X-CSRF-Token": csrf_b}

        img1 = _make_jpeg("#112233")
        img2 = _make_jpeg("#998877")

        # Invalid Idempotency-Key -> 400
        bad = client_a.post(
            "/api/v1/jobs",
            files={"file": ("a.jpg", img1, "image/jpeg")},
            headers={**headers_a, "Idempotency-Key": "short!"},
        )
        self.assertEqual(bad.status_code, 400)

        # First submission -> 202
        first = client_a.post(
            "/api/v1/jobs",
            files={"file": ("a.jpg", img1, "image/jpeg")},
            headers={**headers_a, "Idempotency-Key": "client-key-0001"},
        )
        self.assertEqual(first.status_code, 202, first.text)
        first_id = first.json()["job_id"]
        self.assertEqual(len(self._vault_files()), 1)

        # Duplicate submission with identical payload -> 200, same job_id, zero duplicate staging files
        replay = client_a.post(
            "/api/v1/jobs",
            files={"file": ("a.jpg", img1, "image/jpeg")},
            headers={**headers_a, "Idempotency-Key": "client-key-0001"},
        )
        self.assertEqual(replay.status_code, 200, replay.text)
        self.assertEqual(replay.json()["job_id"], first_id)
        self.assertEqual(len(self._vault_files()), 1)

        # Same key with different payload -> 409 Conflict
        conflict = client_a.post(
            "/api/v1/jobs",
            files={"file": ("b.jpg", img2, "image/jpeg")},
            headers={**headers_a, "Idempotency-Key": "client-key-0001"},
        )
        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(len(self._vault_files()), 1)

        # Different user using the exact same Idempotency-Key -> 202 isolated
        other = client_b.post(
            "/api/v1/jobs",
            files={"file": ("a.jpg", img1, "image/jpeg")},
            headers={**headers_b, "Idempotency-Key": "client-key-0001"},
        )
        self.assertEqual(other.status_code, 202, other.text)
        self.assertNotEqual(other.json()["job_id"], first_id)

    def test_concurrent_duplicate_key_race_rolls_back_staging_and_quota(self) -> None:
        client, user, csrf = self._register("race@verishade.test")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf, "Idempotency-Key": "race-key-00001"}
        img = _make_jpeg("#445566")

        first = client.post(
            "/api/v1/jobs",
            files={"file": ("race.jpg", img, "image/jpeg")},
            headers=headers,
        )
        self.assertEqual(first.status_code, 202)
        first_id = first.json()["job_id"]
        self.assertEqual(len(self._vault_files()), 1)

        # Simulate a concurrent race where fast-path find_one misses once, then insert_one hits DuplicateKeyError
        orig_find_one = self.db.forensic_jobs.find_one
        call_count = {"n": 0}

        async def _racy_find_one(query, projection=None):
            if "idempotency_key" in query and call_count["n"] == 0:
                call_count["n"] += 1
                return None
            return await orig_find_one(query, projection)

        with patch.object(self.db.forensic_jobs, "find_one", side_effect=_racy_find_one):
            second = client.post(
                "/api/v1/jobs",
                files={"file": ("race.jpg", img, "image/jpeg")},
                headers=headers,
            )
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(second.json()["job_id"], first_id)
        # Newly written staging object was rolled back; quota slot count remains 1
        self.assertEqual(len(self._vault_files()), 1)
        quota_doc = asyncio.run(self.db.user_job_quotas.find_one({"_id": user["id"]}))
        self.assertEqual(len(quota_doc["slots"]), 1)

    def test_mongodb_insert_failure_rolls_back_staging_and_quota(self) -> None:
        """Definitive unacknowledged insert_one rolls back staging and releases quota immediately."""
        client, user, csrf = self._register("dbfail@verishade.test")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}

        self.db.forensic_jobs.insert_acknowledged = False
        resp = client.post(
            "/api/v1/jobs",
            files={"file": ("fail.jpg", _make_jpeg(), "image/jpeg")},
            headers=headers,
        )
        self.db.forensic_jobs.insert_acknowledged = True

        self.assertEqual(resp.status_code, 503)
        self.assertEqual(len(self._vault_files()), 0)
        quota_doc = asyncio.run(self.db.user_job_quotas.find_one({"_id": user["id"]}))
        self.assertEqual(len(quota_doc["slots"]), 0)

    def test_atomic_active_job_quota_limit_reconciliation_and_cancel_release(self) -> None:
        client, user, csrf = self._register("quota@verishade.test")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}

        job_ids: list[str] = []
        for idx in range(3):
            res = client.post(
                "/api/v1/jobs",
                files={"file": (f"q{idx}.jpg", _make_jpeg(), "image/jpeg")},
                headers=headers,
            )
            self.assertEqual(res.status_code, 202, res.text)
            job_ids.append(res.json()["job_id"])

        # 4th active job exceeds VERISHADE_MAX_ACTIVE_JOBS_PER_USER=3 -> 429
        fourth = client.post(
            "/api/v1/jobs",
            files={"file": ("q3.jpg", _make_jpeg(), "image/jpeg")},
            headers=headers,
        )
        self.assertEqual(fourth.status_code, 429)

        # Cancel one job -> releases quota slot and deletes its staging file
        cancelled = client.post(f"/api/v1/jobs/{job_ids[0]}/cancel", headers=headers)
        self.assertEqual(cancelled.status_code, 200, cancelled.text)
        self.assertEqual(cancelled.json()["status"], "cancelled")
        self.assertEqual(len(self._vault_files()), 2)

        # Now another job succeeds
        fifth = client.post(
            "/api/v1/jobs",
            files={"file": ("q4.jpg", _make_jpeg(), "image/jpeg")},
            headers=headers,
        )
        self.assertEqual(fifth.status_code, 202, fifth.text)

        # Simulate stale active slots (jobs completed in forensic_jobs before crash released slots)
        for rec in self.db.forensic_jobs.records:
            rec["status"] = "completed"
        recovered = client.post(
            "/api/v1/jobs",
            files={"file": ("recovered.jpg", _make_jpeg(), "image/jpeg")},
            headers=headers,
        )
        self.assertEqual(recovered.status_code, 202, recovered.text)
        quota_doc = asyncio.run(self.db.user_job_quotas.find_one({"_id": user["id"]}))
        self.assertEqual(len(quota_doc["slots"]), 1)
        self.assertEqual(quota_doc["slots"][0]["state"], "active")

    def test_cancel_state_conflicts_and_owner_isolation(self) -> None:
        client_a, _user_a, csrf_a = self._register("owner-a@verishade.test")
        client_b, _user_b, csrf_b = self._register("owner-b@verishade.test")
        headers_a = {"Origin": ORIGIN, "X-CSRF-Token": csrf_a}
        headers_b = {"Origin": ORIGIN, "X-CSRF-Token": csrf_b}

        res = client_a.post(
            "/api/v1/jobs",
            files={"file": ("priv.jpg", _make_jpeg(), "image/jpeg")},
            headers=headers_a,
        )
        self.assertEqual(res.status_code, 202)
        job_id = res.json()["job_id"]

        # Unauthenticated -> 401
        anon = TestClient(self.app)
        self.assertEqual(anon.get(f"/api/v1/jobs/{job_id}").status_code, 401)
        self.assertEqual(
            anon.post(
                "/api/v1/jobs",
                files={"file": ("x.jpg", _make_jpeg(), "image/jpeg")},
                headers={"Origin": ORIGIN},
            ).status_code,
            401,
        )

        # Missing CSRF token -> 403
        self.assertEqual(
            client_a.post(f"/api/v1/jobs/{job_id}/cancel", headers={"Origin": ORIGIN}).status_code,
            403,
        )

        # Cross-user GET and cancel -> 404 anti-enumeration + job.access_denied audit
        self.assertEqual(client_b.get(f"/api/v1/jobs/{job_id}").status_code, 404)
        self.assertEqual(client_b.post(f"/api/v1/jobs/{job_id}/cancel", headers=headers_b).status_code, 404)
        denied_audits = [a for a in self.db.audit_logs.records if a["action"] == "job.access_denied"]
        self.assertEqual(len(denied_audits), 2)

        # Processing job cannot be cancelled -> 409
        asyncio.run(
            self.db.forensic_jobs.update_one(
                {"_id": job_id},
                {"$set": {"status": "processing", "stage": "forensic_analysis"}},
            )
        )
        proc_cancel = client_a.post(f"/api/v1/jobs/{job_id}/cancel", headers=headers_a)
        self.assertEqual(proc_cancel.status_code, 409)

        # Completed job cannot be cancelled -> 409
        asyncio.run(
            self.db.forensic_jobs.update_one(
                {"_id": job_id},
                {"$set": {"status": "completed", "stage": "completed"}},
            )
        )
        done_cancel = client_a.post(f"/api/v1/jobs/{job_id}/cancel", headers=headers_a)
        self.assertEqual(done_cancel.status_code, 409)

    def test_list_jobs_signed_cursor_pagination_and_status_filter(self) -> None:
        client_a, _user_a, csrf_a = self._register("page-a@verishade.test")
        client_b, _user_b, _csrf_b = self._register("page-b@verishade.test")
        headers_a = {"Origin": ORIGIN, "X-CSRF-Token": csrf_a}

        created_ids: list[str] = []
        for idx in range(3):
            res = client_a.post(
                "/api/v1/jobs",
                files={"file": (f"p{idx}.jpg", _make_jpeg(), "image/jpeg")},
                headers=headers_a,
            )
            self.assertEqual(res.status_code, 202)
            created_ids.append(res.json()["job_id"])

        # Cancel the first job so we have 2 active + 1 cancelled
        self.assertEqual(client_a.post(f"/api/v1/jobs/{created_ids[0]}/cancel", headers=headers_a).status_code, 200)

        page1 = client_a.get("/api/v1/jobs?limit=2")
        self.assertEqual(page1.status_code, 200)
        self.assertEqual(len(page1.json()), 2)
        next_cursor = page1.headers.get("X-Next-Cursor")
        self.assertTrue(next_cursor)

        page2 = client_a.get(f"/api/v1/jobs?limit=2&cursor={next_cursor}")
        self.assertEqual(page2.status_code, 200)
        self.assertEqual(len(page2.json()), 1)
        self.assertIsNone(page2.headers.get("X-Next-Cursor"))

        seen_ids = [item["job_id"] for item in page1.json()] + [item["job_id"] for item in page2.json()]
        self.assertEqual(set(seen_ids), set(created_ids))

        # Status=active excludes the cancelled job
        active = client_a.get("/api/v1/jobs?status=active")
        self.assertEqual(active.status_code, 200)
        self.assertEqual(len(active.json()), 2)

        # Cross-user cursor reuse rejected with 400
        self.assertEqual(client_b.get(f"/api/v1/jobs?limit=2&cursor={next_cursor}").status_code, 400)

    def test_audit_log_dedupe_key_is_idempotent(self) -> None:
        first_id = asyncio.run(
            record_audit_event(
                action="investigation.create",
                resource_type="investigation",
                resource_id="inv-1",
                dedupe_key="job_complete:job-1:inv-1",
            )
        )
        second_id = asyncio.run(
            record_audit_event(
                action="investigation.create",
                resource_type="investigation",
                resource_id="inv-1",
                dedupe_key="job_complete:job-1:inv-1",
            )
        )
        self.assertIsNotNone(first_id)
        self.assertIsNone(second_id)
        matching = [r for r in self.db.audit_logs.records if r.get("dedupe_key") == "job_complete:job-1:inv-1"]
        self.assertEqual(len(matching), 1)

    def test_h1_concurrent_burst_never_exceeds_quota_and_protects_inflight_reservations(self) -> None:
        """H1/M3: Genuine asyncio.gather burst against max_active=3 with interleaved staging writes."""
        now = datetime.now(timezone.utc)
        user = UserPublic(
            id="u-burst-h1",
            email="burst@verishade.test",
            full_name="Burst User",
            role="user",
            is_active=True,
            email_verified=True,
            discovery_approved=False,
            elevated_evidence_access=False,
            created_at=now,
            updated_at=now,
        )
        img = _make_jpeg("#225588")
        orig_store = store_staging_artifact
        entered_count = 0
        all_reserved_entered = asyncio.Event()

        async def _barrier_store(data: bytes, *, content_type: str, backend=None):
            nonlocal entered_count
            entered_count += 1
            if entered_count >= 3:
                all_reserved_entered.set()
            await all_reserved_entered.wait()
            return await orig_store(data, content_type=content_type, backend=backend)

        async def _submit_one(idx: int) -> tuple[str, int]:
            upload = UploadFile(file=io.BytesIO(img), filename=f"burst_{idx}.jpg")
            try:
                job, created = await enqueue_forensic_job(
                    db=self.db,
                    user=user,
                    file=upload,
                    case_id=None,
                    idempotency_key_raw=None,
                    request=None,  # type: ignore[arg-type]
                )
                return ("ok", 202 if created else 200)
            except HTTPException as exc:
                return ("err", exc.status_code)

        async def _run() -> None:
            with patch("app.services.job_service.store_staging_artifact", side_effect=_barrier_store):
                results = await asyncio.gather(*[_submit_one(i) for i in range(12)])
            accepted = [r for r in results if r == ("ok", 202)]
            rejected = [r for r in results if r == ("err", 429)]
            self.assertEqual(len(accepted), 3, f"Burst exceeded cap: {results}")
            self.assertEqual(len(rejected), 9)
            self.assertEqual(len(self.db.forensic_jobs.records), 3)
            quota_doc = await self.db.user_job_quotas.find_one({"_id": user.id})
            self.assertEqual(len(quota_doc["slots"]), 3)
            self.assertTrue(all(s["state"] == "active" for s in quota_doc["slots"]))

        asyncio.run(_run())

    def test_h1_live_inflight_reservation_not_evicted_and_expired_reservation_recovered(self) -> None:
        """H1: Reconciliation never evicts a live reserved slot, but prunes expired reserved slots."""
        owner_id = "u-inflight-h1"

        async def _run() -> None:
            # Reserve 3 live in-flight slots (NONE inserted into forensic_jobs yet!)
            for idx in range(3):
                await reserve_active_job_slot(self.db, owner_id, max_active=3, slot_id=f"live-{idx}")

            # 4th concurrent caller MUST get 429 and MUST NOT evict any live reserved slot
            with self.assertRaises(HTTPException) as ctx:
                await reserve_active_job_slot(self.db, owner_id, max_active=3, slot_id="live-3")
            self.assertEqual(ctx.exception.status_code, 429)
            q = await self.db.user_job_quotas.find_one({"_id": owner_id})
            self.assertEqual({s["slot_id"] for s in q["slots"]}, {"live-0", "live-1", "live-2"})

            # Expire ONE reserved slot (simulating an API process crash mid-staging)
            past = datetime.now(timezone.utc) - timedelta(seconds=10)
            q_live = next(r for r in self.db.user_job_quotas.records if r["_id"] == owner_id)
            q_live["slots"][0]["reservation_expires_at"] = past

            # New caller safely prunes ONLY the expired slot and acquires a slot
            new_slot = await reserve_active_job_slot(self.db, owner_id, max_active=3, slot_id="live-3")
            self.assertEqual(new_slot, "live-3")
            q_after = await self.db.user_job_quotas.find_one({"_id": owner_id})
            self.assertEqual({s["slot_id"] for s in q_after["slots"]}, {"live-1", "live-2", "live-3"})

            # Idempotent double release only removes its own slot_id
            await release_active_job_slot(self.db, owner_id, "live-3")
            await release_active_job_slot(self.db, owner_id, "live-3")
            q_rel = await self.db.user_job_quotas.find_one({"_id": owner_id})
            self.assertEqual({s["slot_id"] for s in q_rel["slots"]}, {"live-1", "live-2"})

        asyncio.run(_run())

    def test_h1_concurrent_duplicate_idempotency_key_burst_real_interleaving(self) -> None:
        """H1/M3: Real asyncio.gather burst of 8 duplicate Idempotency-Key uploads without mocking find_one."""
        now = datetime.now(timezone.utc)
        user = UserPublic(
            id="u-idem-burst",
            email="idem-burst@verishade.test",
            full_name="Idem Burst",
            role="user",
            is_active=True,
            email_verified=True,
            discovery_approved=False,
            elevated_evidence_access=False,
            created_at=now,
            updated_at=now,
        )
        img = _make_jpeg("#664422")
        orig_store = store_staging_artifact
        entered = 0
        all_three_in_staging = asyncio.Event()

        async def _barrier_store(data: bytes, *, content_type: str, backend=None):
            nonlocal entered
            entered += 1
            if entered >= 3:
                all_three_in_staging.set()
            await all_three_in_staging.wait()
            return await orig_store(data, content_type=content_type, backend=backend)

        async def _submit() -> tuple[str, bool]:
            upload = UploadFile(file=io.BytesIO(img), filename="dup.jpg")
            job, created = await enqueue_forensic_job(
                db=self.db,
                user=user,
                file=upload,
                case_id=None,
                idempotency_key_raw="concurrent-idem-0001",
                request=None,  # type: ignore[arg-type]
            )
            return (job.job_id, created)

        async def _run() -> None:
            # All 3 quota slots enter staging simultaneously via deterministic barrier;
            # only 1 wins insert_one, the others hit DuplicateKeyError, roll back staging + slot, and replay 200.
            with patch("app.services.job_service.store_staging_artifact", side_effect=_barrier_store):
                results = await asyncio.gather(*[_submit() for _ in range(3)])
            job_ids = {jid for jid, _ in results}
            created_count = sum(1 for _, c in results if c)
            self.assertEqual(len(job_ids), 1)
            self.assertEqual(created_count, 1)
            self.assertEqual(len(self._vault_files()), 1)
            quota_doc = await self.db.user_job_quotas.find_one({"_id": user.id})
            self.assertEqual(len(quota_doc["slots"]), 1)

        asyncio.run(_run())

    def test_m1_duplicate_analysis_recovery_completes_case_history_and_audit_without_duplicates(self) -> None:
        """M1: Crash after db.analyses.insert_one() -> retry completes missing history & audit safely."""
        now = datetime.now(timezone.utc)
        user = UserPublic(
            id="u-m1-recover",
            email="m1@verishade.test",
            full_name="M1 Tester",
            role="user",
            is_active=True,
            email_verified=True,
            discovery_approved=False,
            elevated_evidence_access=False,
            created_at=now,
            updated_at=now,
        )
        case_id = "case-m1-001"
        case_doc = {
            "_id": case_id,
            "owner_id": user.id,
            "title": "M1 Recovery Case",
            "status": "open",
            "history": [],
            "updated_at": now,
        }
        asyncio.run(self.db.cases.insert_one(case_doc))

        img = _make_jpeg("#778899")
        import hashlib

        hashes = {
            "sha256": hashlib.sha256(img).hexdigest(),
            "md5": hashlib.md5(img).hexdigest(),
        }
        det_inv_id = "11111111-2222-4333-8444-555555555555"
        event_id = "job:job-m1:investigation_uploaded"
        dedupe_key = "job:job-m1:investigation.create"

        # Attempt 1: simulate crash immediately AFTER db.analyses.insert_one() succeeds
        orig_case_update = self.db.cases.update_one

        async def _crash_after_insert(query, update, upsert=False):
            raise RuntimeError("simulated worker crash before case history & audit")

        with patch.object(self.db.cases, "update_one", side_effect=_crash_after_insert):
            with self.assertRaises(RuntimeError):
                asyncio.run(
                    run_forensic_pipeline(
                        db=self.db,
                        user=user,
                        content=img,
                        hashes=hashes,
                        filename="m1.jpg",
                        suffix=".jpg",
                        declared_content_type="image/jpeg",
                        clean_case_id=case_id,
                        linked_case=case_doc,
                        uploaded_at=now,
                        investigation_id=det_inv_id,
                        case_history_event_id=event_id,
                        audit_dedupe_key=dedupe_key,
                    )
                )

        # Canonical analysis and its vault files exist, but case history & audit are still missing
        canonical_doc = asyncio.run(self.db.analyses.find_one({"_id": det_inv_id}))
        self.assertIsNotNone(canonical_doc)
        canonical_keys = {
            ref["storage_key"]
            for ref in canonical_doc["artifacts"].values()
            if isinstance(ref, dict) and ref.get("storage_key")
        }
        self.assertGreaterEqual(len(canonical_keys), 1)
        self.assertEqual(len(asyncio.run(self.db.cases.find_one({"_id": case_id}))["history"]), 0)
        self.assertEqual(len([a for a in self.db.audit_logs.records if a.get("dedupe_key") == dedupe_key]), 0)

        # Attempt 2 (retry): hits DuplicateKeyError on db.analyses, rolls back ONLY attempt-local
        # vault files, preserves canonical files, and completes case.history + audit_logs!
        recovered = asyncio.run(
            run_forensic_pipeline(
                db=self.db,
                user=user,
                content=img,
                hashes=hashes,
                filename="m1.jpg",
                suffix=".jpg",
                declared_content_type="image/jpeg",
                clean_case_id=case_id,
                linked_case=case_doc,
                uploaded_at=now,
                investigation_id=det_inv_id,
                case_history_event_id=event_id,
                audit_dedupe_key=dedupe_key,
            )
        )
        self.assertEqual(recovered.id, det_inv_id)
        # Canonical vault files still exist on disk and no attempt-2 duplicate files lingered
        vault_rel_keys = {p.relative_to(self.vault_dir).as_posix() for p in self._vault_files()}
        self.assertEqual(vault_rel_keys, canonical_keys)
        # Case history & audit recorded exactly once
        updated_case = asyncio.run(self.db.cases.find_one({"_id": case_id}))
        self.assertEqual(len(updated_case["history"]), 1)
        self.assertEqual(updated_case["history"][0]["event_id"], event_id)
        self.assertEqual(len([a for a in self.db.audit_logs.records if a.get("dedupe_key") == dedupe_key]), 1)

        # Attempt 3 (idempotent re-run): still zero duplicates!
        asyncio.run(
            run_forensic_pipeline(
                db=self.db,
                user=user,
                content=img,
                hashes=hashes,
                filename="m1.jpg",
                suffix=".jpg",
                declared_content_type="image/jpeg",
                clean_case_id=case_id,
                linked_case=case_doc,
                uploaded_at=now,
                investigation_id=det_inv_id,
                case_history_event_id=event_id,
                audit_dedupe_key=dedupe_key,
            )
        )
        self.assertEqual(len(asyncio.run(self.db.cases.find_one({"_id": case_id}))["history"]), 1)
        self.assertEqual(len([a for a in self.db.audit_logs.records if a.get("dedupe_key") == dedupe_key]), 1)

    def test_m2_verified_staging_retrieval_and_safe_orphan_cleanup(self) -> None:
        """M2: Staging SHA-256 verification and fail-safe orphan cleanup."""
        payload = _make_jpeg("#abcdef")
        ref = asyncio.run(store_staging_artifact(payload, content_type="image/jpeg"))

        # Valid retrieval succeeds
        retrieved = asyncio.run(
            retrieve_verified_staging_artifact(ref, expected_sha256=ref["sha256"])
        )
        self.assertEqual(retrieved, payload)

        # Expected digest mismatch -> ArtifactIntegrityError
        with self.assertRaises(ArtifactIntegrityError):
            asyncio.run(
                retrieve_verified_staging_artifact(ref, expected_sha256="0" * 64)
            )

        # On-disk byte tampering -> ArtifactIntegrityError
        target_file = self.vault_dir / Path(ref["storage_key"])
        target_file.write_bytes(b"corrupted-bytes")
        with self.assertRaises(ArtifactIntegrityError):
            asyncio.run(
                retrieve_verified_staging_artifact(ref, expected_sha256=ref["sha256"])
            )

        # Missing object -> ArtifactNotFoundError; invalid ref -> InvalidStorageKeyError
        target_file.unlink()
        with self.assertRaises(ArtifactNotFoundError):
            asyncio.run(
                retrieve_verified_staging_artifact(ref, expected_sha256=ref["sha256"])
            )
        with self.assertRaises(InvalidStorageKeyError):
            asyncio.run(
                retrieve_verified_staging_artifact(None, expected_sha256=ref["sha256"])
            )

        # Orphan cleanup safety matrix:
        # 1. Active job staging ref (aged) -> MUST NOT be deleted
        active_job_ref = asyncio.run(store_staging_artifact(b"active-job", content_type="application/octet-stream"))
        asyncio.run(self.db.forensic_jobs.insert_one({"_id": "j-active", "staging_ref": active_job_ref}))
        # 2. Canonical analysis artifact (aged) -> MUST NOT be deleted
        canonical_ref = asyncio.run(store_artifact(b"canonical-art", content_type="image/jpeg", artifact_kind="preview"))
        asyncio.run(self.db.analyses.insert_one({"_id": "a-canon", "artifacts": {"preview": canonical_ref}}))
        # 3. Recent unreferenced object -> MUST NOT be deleted
        recent_orphan = asyncio.run(store_staging_artifact(b"recent-orphan", content_type="application/octet-stream"))
        # 4. Aged unreferenced orphan -> MUST be deleted
        old_orphan = asyncio.run(store_staging_artifact(b"old-orphan", content_type="application/octet-stream"))

        old_ts = (datetime.now(timezone.utc) - timedelta(hours=48)).timestamp()
        for r in (active_job_ref, canonical_ref, old_orphan):
            p = self.vault_dir / Path(r["storage_key"])
            os.utime(p, (old_ts, old_ts))

        # Fail-closed when DB reference check fails: 0 files deleted
        with patch.object(self.db.analyses, "find", side_effect=ConnectionFailure("db down")):
            with self.assertRaises(StorageUnavailableError):
                asyncio.run(cleanup_orphan_staging_artifacts(self.db, max_age_hours=24))
        self.assertEqual(len(self._vault_files()), 4)

        # Normal run deletes ONLY old_orphan
        summary = asyncio.run(cleanup_orphan_staging_artifacts(self.db, max_age_hours=24))
        self.assertEqual(summary["deleted"], 1)
        self.assertEqual(summary["skipped_referenced"], 2)
        self.assertEqual(summary["skipped_recent"], 1)
        remaining = {p.relative_to(self.vault_dir).as_posix() for p in self._vault_files()}
        self.assertEqual(
            remaining,
            {active_job_ref["storage_key"], canonical_ref["storage_key"], recent_orphan["storage_key"]},
        )

    def test_m3_memory_db_array_dot_path_parity(self) -> None:
        """M3: Verify MemoryDatabase matches MongoDB for array-of-docs dot-path $ne and equality."""
        asyncio.run(
            self.db.cases.insert_one(
                {
                    "_id": "c-m3",
                    "owner_id": "u1",
                    "history": [
                        {"event_id": "evt-1", "action": "created"},
                        {"event_id": "evt-2", "action": "uploaded"},
                    ],
                }
            )
        )
        # Existing event_id prevents duplicate $push
        res_dup = asyncio.run(
            self.db.cases.update_one(
                {"_id": "c-m3", "history.event_id": {"$ne": "evt-2"}},
                {"$push": {"history": {"event_id": "evt-2", "action": "dup"}}},
            )
        )
        self.assertEqual(res_dup.matched_count, 0)
        self.assertEqual(len(asyncio.run(self.db.cases.find_one({"_id": "c-m3"}))["history"]), 2)

        # Missing event_id permits $push
        res_new = asyncio.run(
            self.db.cases.update_one(
                {"_id": "c-m3", "history.event_id": {"$ne": "evt-3"}},
                {"$push": {"history": {"event_id": "evt-3", "action": "new"}}},
            )
        )
        self.assertEqual(res_new.matched_count, 1)
        self.assertEqual(len(asyncio.run(self.db.cases.find_one({"_id": "c-m3"}))["history"]), 3)

        # Equality query matches element inside array
        found = asyncio.run(self.db.cases.find_one({"history.event_id": "evt-3"}))
        self.assertIsNotNone(found)
        self.assertIsNone(asyncio.run(self.db.cases.find_one({"history.event_id": "evt-999"})))

    def test_l2_cancel_preserves_staging_ref_when_vault_delete_fails(self) -> None:
        """L2: Vault delete failure during cancel must NOT falsely mark staging_cleaned=True."""
        client, _user, csrf = self._register("l2-cancel@verishade.test")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}

        res = client.post(
            "/api/v1/jobs",
            files={"file": ("l2.jpg", _make_jpeg(), "image/jpeg")},
            headers=headers,
        )
        self.assertEqual(res.status_code, 202)
        job_id = res.json()["job_id"]

        with patch("app.services.job_service.delete_staging_ref", return_value=False):
            cancelled = client.post(f"/api/v1/jobs/{job_id}/cancel", headers=headers)
        self.assertEqual(cancelled.status_code, 200, cancelled.text)

        stored = asyncio.run(self.db.forensic_jobs.find_one({"_id": job_id}))
        self.assertEqual(stored["status"], "cancelled")
        self.assertFalse(stored["completion_checkpoints"]["staging_cleaned"])
        self.assertIsNotNone(stored["staging_ref"])
        self.assertEqual(len(self._vault_files()), 1)

    def test_l3_case_checks_case_idempotency_conflict_and_public_staging_rejection(self) -> None:
        """L3: Case ownership/archived checks, same-file/different-case 409, and /artifacts/staging 400."""
        client_a, _user_a, csrf_a = self._register("l3-a@verishade.test")
        client_b, _user_b, csrf_b = self._register("l3-b@verishade.test")
        headers_a = {"Origin": ORIGIN, "X-CSRF-Token": csrf_a}
        headers_b = {"Origin": ORIGIN, "X-CSRF-Token": csrf_b}

        case_a1 = client_a.post("/api/v1/cases", json={"title": "Case A1"}, headers=headers_a).json()["_id"]
        case_a2 = client_a.post("/api/v1/cases", json={"title": "Case A2"}, headers=headers_a).json()["_id"]
        case_b1 = client_b.post("/api/v1/cases", json={"title": "Case B1"}, headers=headers_b).json()["_id"]
        # Archive case_a2 after testing case mismatch
        img = _make_jpeg("#553377")

        # Cross-user case_id -> 404 anti-enumeration
        cross_case = client_a.post(
            "/api/v1/jobs",
            data={"case_id": case_b1},
            files={"file": ("x.jpg", img, "image/jpeg")},
            headers=headers_a,
        )
        self.assertEqual(cross_case.status_code, 404)

        # Same Idempotency-Key + same file + different case_id -> 409 Conflict
        first = client_a.post(
            "/api/v1/jobs",
            data={"case_id": case_a1},
            files={"file": ("x.jpg", img, "image/jpeg")},
            headers={**headers_a, "Idempotency-Key": "case-conflict-001"},
        )
        self.assertEqual(first.status_code, 202)
        conflict = client_a.post(
            "/api/v1/jobs",
            data={"case_id": case_a2},
            files={"file": ("x.jpg", img, "image/jpeg")},
            headers={**headers_a, "Idempotency-Key": "case-conflict-001"},
        )
        self.assertEqual(conflict.status_code, 409)

        # Archived case -> 400 Bad Request
        arch = client_a.patch(f"/api/v1/cases/{case_a2}", json={"status": "archived"}, headers=headers_a)
        self.assertEqual(arch.status_code, 200)
        archived_job = client_a.post(
            "/api/v1/jobs",
            data={"case_id": case_a2},
            files={"file": ("y.jpg", img, "image/jpeg")},
            headers=headers_a,
        )
        self.assertEqual(archived_job.status_code, 400)

        # Public staging artifact download via /api/v1/scan/{id}/artifacts/staging -> 400
        scan = client_a.post(
            "/api/v1/scan",
            files={"file": ("pub.jpg", img, "image/jpeg")},
            headers=headers_a,
        )
        self.assertEqual(scan.status_code, 200)
        scan_id = scan.json()["_id"]
        staging_dl = client_a.get(f"/api/v1/scan/{scan_id}/artifacts/staging")
        self.assertEqual(staging_dl.status_code, 400)

    def test_r_h1a_crash_after_job_insert_before_activation_preserves_quota_and_fails_closed(self) -> None:
        """Test A (R-H1a): Crash before activate_job_slot() must NEVER lose quota after lease expiry."""
        now = datetime.now(timezone.utc)
        user = UserPublic(
            id="u-rh1a-crash",
            email="rh1a@verishade.test",
            full_name="RH1A Tester",
            role="user",
            is_active=True,
            email_verified=True,
            discovery_approved=False,
            elevated_evidence_access=False,
            created_at=now,
            updated_at=now,
        )

        async def _run() -> None:
            # Fill 2 active slots + 1 slot whose job was inserted into forensic_jobs but
            # whose process crashed BEFORE activate_job_slot() ran.
            for idx in range(2):
                jid = f"rh1a-active-{idx}"
                await reserve_active_job_slot(self.db, user.id, max_active=3, slot_id=jid)
                await self.db.forensic_jobs.insert_one(
                    {"_id": jid, "owner_id": user.id, "status": "queued", "created_at": now}
                )
                await activate_job_slot(self.db, user.id, jid)

            crashed_jid = "rh1a-crashed-before-activate"
            await reserve_active_job_slot(self.db, user.id, max_active=3, slot_id=crashed_jid)
            self.assertTrue(await fence_and_begin_commit_slot(self.db, user.id, crashed_jid))
            await self.db.forensic_jobs.insert_one(
                {"_id": crashed_jid, "owner_id": user.id, "status": "queued", "created_at": now}
            )
            # Simulate crash before activate_job_slot() and lease expiration
            past = now - timedelta(seconds=120)
            q_rec = next(r for r in self.db.user_job_quotas.records if r["_id"] == user.id)
            for s in q_rec["slots"]:
                if s["slot_id"] == crashed_jid:
                    s["reservation_expires_at"] = past

            # DB lookup failure during recovery MUST fail closed (503) and keep the uncertain slot
            with patch.object(self.db.forensic_jobs, "find", side_effect=ConnectionFailure("lookup outage")):
                with self.assertRaises(HTTPException) as err_ctx:
                    await reserve_active_job_slot(self.db, user.id, max_active=3, slot_id="rh1a-req-b")
                self.assertEqual(err_ctx.exception.status_code, 503)
            q_uncertain = await self.db.user_job_quotas.find_one({"_id": user.id})
            self.assertEqual(len(q_uncertain["slots"]), 3)

            # Request B attempts to enqueue after DB recovers -> expired slot with queued job is
            # PROMOTED to state="active" (not pruned), so Request B is rejected with 429!
            with self.assertRaises(HTTPException) as cap_ctx:
                await reserve_active_job_slot(self.db, user.id, max_active=3, slot_id="rh1a-req-b")
            self.assertEqual(cap_ctx.exception.status_code, 429)

            q_after = await self.db.user_job_quotas.find_one({"_id": user.id})
            self.assertEqual(len(q_after["slots"]), 3)
            crashed_slot = next(s for s in q_after["slots"] if s["slot_id"] == crashed_jid)
            self.assertEqual(crashed_slot["state"], "active")
            self.assertIsNone(crashed_slot["reservation_expires_at"])

            # Repeated recovery calls are strictly idempotent (no duplicate slots or count drift)
            await _reconcile_expired_reservations(self.db, user.id, datetime.now(timezone.utc))
            await _reconcile_expired_reservations(self.db, user.id, datetime.now(timezone.utc))
            q_idem = await self.db.user_job_quotas.find_one({"_id": user.id})
            self.assertEqual(len(q_idem["slots"]), 3)

        asyncio.run(_run())

    def test_r_h1b_slow_staging_exceeding_lease_fences_insert_and_preserves_failed_cleanup(self) -> None:
        """Test B (R-H1b): Staging exceeding lease cannot insert unreserved job; cleanup preserved on failure."""
        now = datetime.now(timezone.utc)
        user = UserPublic(
            id="u-rh1b-slow",
            email="rh1b@verishade.test",
            full_name="RH1B Tester",
            role="user",
            is_active=True,
            email_verified=True,
            discovery_approved=False,
            elevated_evidence_access=False,
            created_at=now,
            updated_at=now,
        )
        img = _make_jpeg("#123456")

        async def _run() -> None:
            # 2 existing active jobs consume 2 of 3 slots
            for idx in range(2):
                jid = f"rh1b-existing-{idx}"
                await reserve_active_job_slot(self.db, user.id, max_active=3, slot_id=jid)
                await self.db.forensic_jobs.insert_one(
                    {"_id": jid, "owner_id": user.id, "status": "queued", "created_at": now}
                )
                await activate_job_slot(self.db, user.id, jid)

            orig_store = store_staging_artifact
            staging_entered = asyncio.Event()
            resume_req_a = asyncio.Event()

            async def _slow_staging_for_a(data: bytes, *, content_type: str, backend=None):
                ref = await orig_store(data, content_type=content_type, backend=backend)
                if not staging_entered.is_set():
                    staging_entered.set()
                    await resume_req_a.wait()
                return ref

            async def _req_a():
                upload = UploadFile(file=io.BytesIO(img), filename="slow_a.jpg")
                return await enqueue_forensic_job(
                    db=self.db,
                    user=user,
                    file=upload,
                    case_id=None,
                    idempotency_key_raw=None,
                    request=None,  # type: ignore[arg-type]
                )

            async def _req_b():
                upload = UploadFile(file=io.BytesIO(img), filename="fast_b.jpg")
                return await enqueue_forensic_job(
                    db=self.db,
                    user=user,
                    file=upload,
                    case_id=None,
                    idempotency_key_raw=None,
                    request=None,  # type: ignore[arg-type]
                )

            with patch("app.services.job_service.store_staging_artifact", side_effect=_slow_staging_for_a):
                task_a = asyncio.create_task(_req_a())
                await staging_entered.wait()

                # Simulate Request A's reservation lease expiring during slow staging
                past = datetime.now(timezone.utc) - timedelta(seconds=10)
                q_rec = next(r for r in self.db.user_job_quotas.records if r["_id"] == user.id)
                for s in q_rec["slots"]:
                    if s["state"] == "reserved":
                        s["reservation_expires_at"] = past

                # Request B safely prunes A's expired absent reservation and takes slot #3
                job_b, created_b = await _req_b()
                self.assertTrue(created_b)
                self.assertEqual(job_b.status, "queued")

                # Resume Request A after staging completes -> MUST fail pre-insert fence (503)
                # and MUST NOT insert a 4th queued job; its staged file is cleaned up!
                resume_req_a.set()
                with self.assertRaises(HTTPException) as exc_a:
                    await task_a
                self.assertEqual(exc_a.exception.status_code, 503)

            # Exactly 3 nonterminal jobs exist (never exceeded max_active=3)
            active_jobs = await self.db.forensic_jobs.count_documents(
                {"owner_id": user.id, "status": {"$in": ["queued", "processing", "retry_wait"]}}
            )
            self.assertEqual(active_jobs, 3)
            q_final = await self.db.user_job_quotas.find_one({"_id": user.id})
            self.assertEqual(len(q_final["slots"]), 3)
            # Only Request B's staged file remains on disk (Request A's staged file was deleted)
            self.assertEqual(len(self._vault_files()), 1)

            # Now verify deferred cleanup reference preservation when delete_staging_ref fails on fence loss
            user2 = user.model_copy(update={"id": "u-rh1b-cleanup-fail", "email": "rh1b2@verishade.test"})
            with patch("app.services.job_service.fence_and_begin_commit_slot", return_value=False), patch(
                "app.services.job_service.delete_staging_ref", return_value=False
            ):
                with self.assertRaises(HTTPException) as exc_c:
                    await enqueue_forensic_job(
                        db=self.db,
                        user=user2,
                        file=UploadFile(file=io.BytesIO(img), filename="fail_clean.jpg"),
                        case_id=None,
                        idempotency_key_raw=None,
                        request=None,  # type: ignore[arg-type]
                    )
                self.assertEqual(exc_c.exception.status_code, 503)
            # Cleanup reference was durably preserved in staging_cleanup_pending
            self.assertEqual(len(self.db.staging_cleanup_pending.records), 1)
            self.assertEqual(self.db.staging_cleanup_pending.records[0]["owner_id"], user2.id)
            self.assertIsInstance(self.db.staging_cleanup_pending.records[0]["staging_ref"], dict)

        asyncio.run(_run())

    def test_r_h1_concurrent_recovery_activation_renewal_and_cross_user_isolation(self) -> None:
        """Additional concurrency & edge-case tests for R-H1a and R-H1b."""
        now = datetime.now(timezone.utc)
        past = now - timedelta(seconds=90)
        owner_a = "u-conc-a"
        owner_b = "u-conc-b"

        async def _run() -> None:
            # 1. Two processes concurrently recovering the same expired reservation with a live job
            await reserve_active_job_slot(self.db, owner_a, max_active=3, slot_id="slot-live-1")
            await self.db.forensic_jobs.insert_one(
                {"_id": "slot-live-1", "owner_id": owner_a, "status": "queued", "created_at": now}
            )
            q_a = next(r for r in self.db.user_job_quotas.records if r["_id"] == owner_a)
            q_a["slots"][0]["reservation_expires_at"] = past

            await asyncio.gather(
                _reconcile_expired_reservations(self.db, owner_a, now),
                _reconcile_expired_reservations(self.db, owner_a, now),
                activate_job_slot(self.db, owner_a, "slot-live-1"),
            )
            q_a_after = await self.db.user_job_quotas.find_one({"_id": owner_a})
            self.assertEqual(len(q_a_after["slots"]), 1)
            self.assertEqual(q_a_after["slots"][0]["state"], "active")

            # 2. Recovery racing with terminal job completion -> expired slot removed cleanly
            await reserve_active_job_slot(self.db, owner_a, max_active=3, slot_id="slot-term-1")
            await self.db.forensic_jobs.insert_one(
                {"_id": "slot-term-1", "owner_id": owner_a, "status": "completed", "created_at": now}
            )
            q_a_live = next(r for r in self.db.user_job_quotas.records if r["_id"] == owner_a)
            for s in q_a_live["slots"]:
                if s["slot_id"] == "slot-term-1":
                    s["reservation_expires_at"] = past

            await asyncio.gather(
                _reconcile_expired_reservations(self.db, owner_a, now),
                _reconcile_expired_reservations(self.db, owner_a, now),
            )
            q_a_term = await self.db.user_job_quotas.find_one({"_id": owner_a})
            self.assertEqual([s["slot_id"] for s in q_a_term["slots"]], ["slot-live-1"])

            # 3. Renewal (fence_and_begin_commit_slot) racing with expiry pruning on valid unexpired slot
            await reserve_active_job_slot(self.db, owner_a, max_active=3, slot_id="slot-renew-1")
            fenced_res, _ = await asyncio.gather(
                fence_and_begin_commit_slot(self.db, owner_a, "slot-renew-1"),
                _reconcile_expired_reservations(self.db, owner_a, now),
            )
            self.assertTrue(fenced_res)
            q_renew = await self.db.user_job_quotas.find_one({"_id": owner_a})
            renewed_slot = next(s for s in q_renew["slots"] if s["slot_id"] == "slot-renew-1")
            self.assertEqual(renewed_slot["state"], "committing")

            # 4. MongoDB update failure during fence_and_begin_commit_slot fails closed (503)
            with patch.object(
                self.db.user_job_quotas, "find_one_and_update", side_effect=ConnectionFailure("fence db fail")
            ):
                with self.assertRaises(HTTPException) as fence_err:
                    await fence_and_begin_commit_slot(self.db, owner_a, "slot-renew-1")
                self.assertEqual(fence_err.exception.status_code, 503)

            # 5. Cross-user isolation: Owner B recovery NEVER touches Owner A's expired slots
            await reserve_active_job_slot(self.db, owner_a, max_active=3, slot_id="slot-a-iso")
            q_a_iso = next(r for r in self.db.user_job_quotas.records if r["_id"] == owner_a)
            for s in q_a_iso["slots"]:
                if s["slot_id"] == "slot-a-iso":
                    s["reservation_expires_at"] = past
            await reserve_active_job_slot(self.db, owner_b, max_active=3, slot_id="slot-b-1")
            await _reconcile_expired_reservations(self.db, owner_b, now)
            q_a_check = await self.db.user_job_quotas.find_one({"_id": owner_a})
            self.assertIn("slot-a-iso", [s["slot_id"] for s in q_a_check["slots"]])

        asyncio.run(_run())

    def test_f_h1_committing_lease_expires_before_insert_blocked_by_tombstone(self) -> None:
        """Test A (F-H1): Pause Request A AFTER commit fence and BEFORE insert_one -> tombstone blocks stale insert."""
        client, reg_user, csrf = self._register("fh1-tombstone@verishade.test")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}
        now = datetime.now(timezone.utc)
        user = UserPublic(
            id=reg_user["id"],
            email=reg_user["email"],
            full_name=reg_user["full_name"],
            role="user",
            is_active=True,
            email_verified=True,
            discovery_approved=False,
            elevated_evidence_access=False,
            created_at=now,
            updated_at=now,
        )
        img = _make_jpeg("#234567")

        async def _run() -> str:
            # Fill 2 of 3 active slots
            for idx in range(2):
                jid = f"fh1-active-{idx}"
                await reserve_active_job_slot(self.db, user.id, max_active=3, slot_id=jid)
                await self.db.forensic_jobs.insert_one(
                    {
                        "_id": jid,
                        "owner_id": user.id,
                        "status": "queued",
                        "stage": "queued",
                        "filename": f"a{idx}.jpg",
                        "original_sha256": "a" * 64,
                        "attempt": 0,
                        "max_attempts": 3,
                        "created_at": now,
                        "updated_at": now,
                        "expires_at": None,
                    }
                )
                await activate_job_slot(self.db, user.id, jid)

            orig_fence = fence_and_begin_commit_slot
            fenced_a = asyncio.Event()
            resume_a = asyncio.Event()
            stalled_slot_id: dict[str, str] = {}

            async def _pausing_fence(db, owner_id: str, slot_id: str, **kwargs) -> bool:
                ok = await orig_fence(db, owner_id, slot_id, **kwargs)
                if ok and not fenced_a.is_set():
                    stalled_slot_id["id"] = slot_id
                    fenced_a.set()
                    await resume_a.wait()
                return ok

            async def _req_a():
                return await enqueue_forensic_job(
                    db=self.db,
                    user=user,
                    file=UploadFile(file=io.BytesIO(img), filename="stalled_a.jpg"),
                    case_id=None,
                    idempotency_key_raw="fh1-idem-key-0001",
                    request=None,  # type: ignore[arg-type]
                )

            async def _req_b():
                return await enqueue_forensic_job(
                    db=self.db,
                    user=user,
                    file=UploadFile(file=io.BytesIO(img), filename="fresh_b.jpg"),
                    case_id=None,
                    idempotency_key_raw=None,
                    request=None,  # type: ignore[arg-type]
                )

            with patch("app.services.job_service.fence_and_begin_commit_slot", side_effect=_pausing_fence):
                task_a = asyncio.create_task(_req_a())
                await fenced_a.wait()

                # Expire Request A's committing lease while it is paused before insert_one
                past = datetime.now(timezone.utc) - timedelta(seconds=10)
                q_rec = next(r for r in self.db.user_job_quotas.records if r["_id"] == user.id)
                for s in q_rec["slots"]:
                    if s["slot_id"] == stalled_slot_id["id"]:
                        self.assertEqual(s["state"], "committing")
                        s["reservation_expires_at"] = past

                # Request B reconciles -> plants permanent tombstone for stalled_slot_id, frees slot, reserves slot #3
                job_b, created_b = await _req_b()
                self.assertTrue(created_b)
                tomb = await self.db.forensic_jobs.find_one({"_id": stalled_slot_id["id"]})
                self.assertIsNotNone(tomb)
                self.assertEqual(tomb["status"], RESERVATION_TOMBSTONE_STATUS)
                # Permanent tombstone: expires_at MUST be None so MongoDB TTL can never delete it
                self.assertIsNone(tomb["expires_at"])

                # Resume Request A -> insert_one hits DuplicateKeyError on tombstone _id -> rejected 503!
                resume_a.set()
                with self.assertRaises(HTTPException) as exc_a:
                    await task_a
                self.assertEqual(exc_a.exception.status_code, 503)

            # Total nonterminal jobs MUST remain exactly 3; quota slots == 3; only Request B's staging file remains
            nonterminal = await self.db.forensic_jobs.count_documents(
                {"owner_id": user.id, "status": {"$in": list(ACTIVE_JOB_STATUSES)}}
            )
            self.assertEqual(nonterminal, 3)
            q_final = await self.db.user_job_quotas.find_one({"_id": user.id})
            self.assertEqual(len(q_final["slots"]), 3)
            self.assertEqual(len(self._vault_files()), 1)

            # Worker-facing dispatch query excludes tombstones
            dispatchable = await self.db.forensic_jobs.find(
                {"status": {"$in": ["queued", "retry_wait"]}}
            ).to_list(length=50)
            self.assertNotIn(stalled_slot_id["id"], [d["_id"] for d in dispatchable])
            return stalled_slot_id["id"]

        tombstone_id = asyncio.run(_run())

        # Normal user job listings, GET/{id}, and cancel/{id} NEVER expose tombstones
        listed = client.get("/api/v1/jobs")
        self.assertEqual(listed.status_code, 200)
        self.assertNotIn(tombstone_id, [j["job_id"] for j in listed.json()])
        self.assertEqual(client.get(f"/api/v1/jobs/{tombstone_id}").status_code, 404)
        self.assertEqual(client.post(f"/api/v1/jobs/{tombstone_id}/cancel", headers=headers).status_code, 404)

    def test_f_m1_ambiguous_insert_after_commit_preserves_job_staging_and_quota(self) -> None:
        """Test B (F-M1): insert_one commits on MongoDB then raises NetworkTimeout -> job, staging, quota preserved."""
        now = datetime.now(timezone.utc)
        user = UserPublic(
            id="u-fm1-committed",
            email="fm1@verishade.test",
            full_name="FM1 Committed",
            role="user",
            is_active=True,
            email_verified=True,
            discovery_approved=False,
            elevated_evidence_access=False,
            created_at=now,
            updated_at=now,
        )
        img = _make_jpeg("#789abc")
        orig_insert = self.db.forensic_jobs.insert_one

        async def _commit_then_timeout(doc):
            await orig_insert(doc)
            raise NetworkTimeout("simulated timeout after commit")

        async def _run() -> None:
            with patch.object(self.db.forensic_jobs, "insert_one", side_effect=_commit_then_timeout):
                with self.assertRaises(HTTPException) as exc:
                    await enqueue_forensic_job(
                        db=self.db,
                        user=user,
                        file=UploadFile(file=io.BytesIO(img), filename="committed.jpg"),
                        case_id=None,
                        idempotency_key_raw="fm1-idem-commit-001",
                        request=None,  # type: ignore[arg-type]
                    )
                self.assertEqual(exc.exception.status_code, 503)

            # Committed queued job, staging file, and active quota slot MUST all be preserved!
            self.assertEqual(len(self.db.forensic_jobs.records), 1)
            self.assertEqual(self.db.forensic_jobs.records[0]["status"], "queued")
            self.assertEqual(len(self._vault_files()), 1)
            q_doc = await self.db.user_job_quotas.find_one({"_id": user.id})
            self.assertEqual(len(q_doc["slots"]), 1)
            self.assertEqual(q_doc["slots"][0]["state"], "active")

            # Client retry with the same Idempotency-Key safely replays 200 without duplicating!
            replayed, created = await enqueue_forensic_job(
                db=self.db,
                user=user,
                file=UploadFile(file=io.BytesIO(img), filename="committed.jpg"),
                case_id=None,
                idempotency_key_raw="fm1-idem-commit-001",
                request=None,  # type: ignore[arg-type]
            )
            self.assertFalse(created)
            self.assertEqual(replayed.job_id, self.db.forensic_jobs.records[0]["_id"])
            self.assertEqual(len(self.db.forensic_jobs.records), 1)
            self.assertEqual(len(self._vault_files()), 1)

        asyncio.run(_run())

    def test_f_m1_ambiguous_insert_before_write_retains_committing_until_tombstone_recovery(self) -> None:
        """Test C (F-M1): NetworkTimeout before write retains committing slot until reconciliation tombstones it."""
        now = datetime.now(timezone.utc)
        user = UserPublic(
            id="u-fm1-uncommitted",
            email="fm1b@verishade.test",
            full_name="FM1 Uncommitted",
            role="user",
            is_active=True,
            email_verified=True,
            discovery_approved=False,
            elevated_evidence_access=False,
            created_at=now,
            updated_at=now,
        )
        img = _make_jpeg("#345678")

        async def _timeout_before_write(_doc):
            raise NetworkTimeout("simulated timeout before write")

        async def _run() -> None:
            with patch.object(self.db.forensic_jobs, "insert_one", side_effect=_timeout_before_write):
                with self.assertRaises(HTTPException) as exc:
                    await enqueue_forensic_job(
                        db=self.db,
                        user=user,
                        file=UploadFile(file=io.BytesIO(img), filename="uncommitted.jpg"),
                        case_id=None,
                        idempotency_key_raw=None,
                        request=None,  # type: ignore[arg-type]
                    )
                self.assertEqual(exc.exception.status_code, 503)

            # Uncertain outcome: committing slot and staging file preserved (NOT blindly released!)
            q_doc = await self.db.user_job_quotas.find_one({"_id": user.id})
            self.assertEqual(len(q_doc["slots"]), 1)
            self.assertEqual(q_doc["slots"][0]["state"], "committing")
            self.assertEqual(len(self._vault_files()), 1)

            # Once committing lease expires, concurrent reconcilers plant tombstone & release slot safely
            past = datetime.now(timezone.utc) - timedelta(seconds=10)
            q_live = next(r for r in self.db.user_job_quotas.records if r["_id"] == user.id)
            tomb_id = q_live["slots"][0]["slot_id"]
            q_live["slots"][0]["reservation_expires_at"] = past

            await asyncio.gather(
                _reconcile_expired_reservations(self.db, user.id, datetime.now(timezone.utc)),
                _reconcile_expired_reservations(self.db, user.id, datetime.now(timezone.utc)),
            )
            q_after = await self.db.user_job_quotas.find_one({"_id": user.id})
            self.assertEqual(len(q_after["slots"]), 0)
            tomb = await self.db.forensic_jobs.find_one({"_id": tomb_id})
            self.assertEqual(tomb["status"], RESERVATION_TOMBSTONE_STATUS)

        asyncio.run(_run())

    def test_f_h1_tombstone_race_where_real_insert_wins_promotes_slot(self) -> None:
        """If Request A's insert_one wins right before tombstone insert_one, tombstone hits DuplicateKeyError and promotes slot."""
        now = datetime.now(timezone.utc)
        owner = "u-tomb-race"
        slot_id = "slot-insert-wins"

        async def _run() -> None:
            await reserve_active_job_slot(self.db, owner, max_active=3, slot_id=slot_id)
            self.assertTrue(await fence_and_begin_commit_slot(self.db, owner, slot_id))
            q_live = next(r for r in self.db.user_job_quotas.records if r["_id"] == owner)
            q_live["slots"][0]["reservation_expires_at"] = now - timedelta(seconds=10)

            orig_insert = self.db.forensic_jobs.insert_one

            async def _racy_insert(doc):
                if doc.get("status") == RESERVATION_TOMBSTONE_STATUS:
                    # Simulate Request A's real queued job landing right before tombstone insert_one
                    await orig_insert({"_id": slot_id, "owner_id": owner, "status": "queued", "created_at": now})
                return await orig_insert(doc)

            with patch.object(self.db.forensic_jobs, "insert_one", side_effect=_racy_insert):
                await _reconcile_expired_reservations(self.db, owner, now)

            # Slot MUST be promoted to active (NEVER pulled!)
            q_after = await self.db.user_job_quotas.find_one({"_id": owner})
            self.assertEqual(len(q_after["slots"]), 1)
            self.assertEqual(q_after["slots"][0]["state"], "active")

        asyncio.run(_run())

    def test_permanent_tombstone_not_ttl_deleted_and_unrecognized_status_fails_closed(self) -> None:
        """Permanent tombstones (expires_at=None) block stale inserts indefinitely while terminal jobs retain TTL."""
        client, reg_user, csrf = self._register("perm-tomb@verishade.test")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}
        now = datetime.now(timezone.utc)
        owner = reg_user["id"]

        # 1. Ordinary cancelled job retains BSON datetime expires_at for ttl_jobs_terminal_expires_at
        res = client.post(
            "/api/v1/jobs",
            files={"file": ("cancel_ttl.jpg", _make_jpeg(), "image/jpeg")},
            headers=headers,
        )
        self.assertEqual(res.status_code, 202)
        cancelled_id = res.json()["job_id"]
        self.assertEqual(client.post(f"/api/v1/jobs/{cancelled_id}/cancel", headers=headers).status_code, 200)
        cancelled_doc = asyncio.run(self.db.forensic_jobs.find_one({"_id": cancelled_id}))
        self.assertIsInstance(cancelled_doc["expires_at"], datetime)

        async def _run() -> None:
            # 2. Expired committing reservation produces permanent tombstone (expires_at=None)
            tomb_id = "perm-tomb-slot-1"
            await reserve_active_job_slot(self.db, owner, max_active=3, slot_id=tomb_id)
            self.assertTrue(await fence_and_begin_commit_slot(self.db, owner, tomb_id))
            q_live = next(r for r in self.db.user_job_quotas.records if r["_id"] == owner)
            q_live["slots"][0]["reservation_expires_at"] = now - timedelta(seconds=10)

            await _reconcile_expired_reservations(self.db, owner, now)
            tomb = await self.db.forensic_jobs.find_one({"_id": tomb_id})
            self.assertIsNotNone(tomb)
            self.assertEqual(tomb["status"], RESERVATION_TOMBSTONE_STATUS)
            self.assertIsNone(tomb["expires_at"])

            # Simulate MongoDB TTL sweep 48 hours later: only docs with datetime expires_at <= future are deleted
            future_48h = now + timedelta(hours=48)
            ttl_eligible = [
                d["_id"]
                for d in self.db.forensic_jobs.records
                if isinstance(d.get("expires_at"), datetime) and d["expires_at"] <= future_48h
            ]
            self.assertNotIn(tomb_id, ttl_eligible)

            # Even 48h later, stale insert_one with tomb_id is blocked by DuplicateKeyError
            with self.assertRaises(DuplicateKeyError):
                await self.db.forensic_jobs.insert_one(
                    {"_id": tomb_id, "owner_id": owner, "status": "queued", "created_at": now}
                )

            # 3. Unrecognized job status during reconciliation fails closed (preserves slot)
            weird_id = "unrecognized-status-slot"
            await reserve_active_job_slot(self.db, owner, max_active=3, slot_id=weird_id)
            await self.db.forensic_jobs.insert_one(
                {"_id": weird_id, "owner_id": owner, "status": "unknown_future_state", "created_at": now}
            )
            q_live2 = next(r for r in self.db.user_job_quotas.records if r["_id"] == owner)
            for s in q_live2["slots"]:
                if s["slot_id"] == weird_id:
                    s["reservation_expires_at"] = now - timedelta(seconds=10)

            await _reconcile_expired_reservations(self.db, owner, now)
            q_after = await self.db.user_job_quotas.find_one({"_id": owner})
            self.assertIn(weird_id, [s["slot_id"] for s in q_after["slots"]])

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
