"""Stage 8.1 comprehensive tests: batch orchestration, partial acceptance, quota, crash recovery, idempotency & security."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import io
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException, UploadFile
from fastapi.testclient import TestClient
from PIL import Image
from pymongo.errors import DuplicateKeyError
from starlette.datastructures import Headers

import main as app_main
from app.core.security import utc_now
from app.db.indexes import ensure_security_indexes
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.models.security import UserPublic
from app.services.batch_service import (
    BATCH_RECONCILE_THRESHOLD_SECONDS,
    MAX_BATCH_FILES,
    enqueue_batch_jobs,
    get_owned_batch_status,
    reconcile_stale_committing_batches,
)
from app.services.job_service import (
    RESERVATION_TOMBSTONE_STATUS,
    reserve_active_job_slots,
)
from app.services.rate_limiter import dev_memory_quota_store
from app.services.worker_service import claim_next_job, execute_claimed_job
from tests._memory_db import MemoryDatabase


def _make_png(color: tuple[int, int, int]) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), color=color).save(buf, format="PNG")
    return buf.getvalue()


def _make_upload(name: str, data: bytes, content_type: str = "image/png") -> UploadFile:
    return UploadFile(
        file=io.BytesIO(data),
        filename=name,
        headers=Headers({"content-type": content_type}),
    )


class _DummyRequest:
    def __init__(self) -> None:
        self.state = type("_State", (), {"request_id": "req-batch-test"})()
        self.headers = {}
        self.client = None


def _make_user(uid: str, email: str, name: str = "Analyst") -> UserPublic:
    now = utc_now()
    return UserPublic(
        id=uid,
        email=email,
        full_name=name,
        role="analyst",
        created_at=now,
        updated_at=now,
    )


class Stage81BatchOrchestrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        self.db = MemoryDatabase()
        asyncio.run(ensure_security_indexes(self.db))
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()
        self.vault_tmp = tempfile.TemporaryDirectory(prefix="verishade_s81_vault_")
        self.env_patch = patch.dict(
            os.environ,
            {
                "VERISHADE_VAULT_BACKEND": "local",
                "VERISHADE_VAULT_LOCAL_DIR": self.vault_tmp.name,
                "VERISHADE_RETAIN_ORIGINALS": "false",
                "VERISHADE_MAX_ACTIVE_JOBS_PER_USER": "5",
                "VERISHADE_SCAN_RATE_LIMIT_PER_MINUTE": "100",
            },
            clear=False,
        )
        self.env_patch.start()

        async def _noop_connect(*_a, **_kw):
            return True

        async def _noop_close(*_a, **_kw):
            return None

        self.db_connect_patch = patch.object(mongodb, "connect", side_effect=_noop_connect)
        self.db_close_patch = patch.object(mongodb, "close", side_effect=_noop_close)
        self.redis_connect_patch = patch.object(redis_client, "connect", side_effect=_noop_connect)
        self.redis_close_patch = patch.object(redis_client, "close", side_effect=_noop_close)
        self.db_connect_patch.start()
        self.db_close_patch.start()
        self.redis_connect_patch.start()
        self.redis_close_patch.start()

    def tearDown(self) -> None:
        self.redis_close_patch.stop()
        self.redis_connect_patch.stop()
        self.db_close_patch.stop()
        self.db_connect_patch.stop()
        self.env_patch.stop()
        self.vault_tmp.cleanup()
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis
        dev_memory_quota_store.clear()

    def _register_and_login(self, client: TestClient, email: str, password: str = "StrongBatchPass!123") -> tuple[dict, str]:
        resp = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": password, "full_name": email.split("@")[0]},
            headers={"Origin": "http://localhost:5173"},
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        data = resp.json()
        return data["user"], data["csrf_token"]

    def _create_case(self, client: TestClient, csrf: str, title: str = "Batch Case") -> str:
        resp = client.post(
            "/api/v1/cases",
            json={"title": title},
            headers={"X-CSRF-Token": csrf, "Origin": "http://localhost:5173"},
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        data = resp.json()
        return data.get("id") or data["_id"]

    # --- Functional, partial acceptance, worker completion & case batch list ---

    def test_batch_partial_acceptance_worker_execution_and_all_invalid_rejection(self):
        with TestClient(app_main.app) as client:
            _user, csrf = self._register_and_login(client, "alice81@example.com")
            case_id = self._create_case(client, csrf, "Mixed Batch Case")
            hdrs = {"X-CSRF-Token": csrf, "Origin": "http://localhost:5173"}

            # 1. Mixed valid (2 PNGs) + invalid (.exe) -> 202 Accepted with 2 accepted, 1 rejected
            png1 = _make_png((20, 80, 140))
            png2 = _make_png((180, 60, 40))
            res = client.post(
                "/api/v1/jobs/batch",
                data={"case_id": case_id},
                files=[
                    ("files", ("good1.png", png1, "image/png")),
                    ("files", ("bad.exe", b"MZ\x90\x00notanimage", "application/octet-stream")),
                    ("files", ("good2.png", png2, "image/png")),
                ],
                headers=hdrs,
            )
            self.assertEqual(res.status_code, 202, res.text)
            body = res.json()
            self.assertEqual(body["case_id"], case_id)
            self.assertEqual(body["status"], "queued")
            self.assertEqual(body["counts"]["total_submitted"], 3)
            self.assertEqual(body["counts"]["accepted"], 2)
            self.assertEqual(body["counts"]["rejected"], 1)
            self.assertEqual(body["counts"]["queued"], 2)
            self.assertEqual(len(body["rejected_files"]), 1)
            self.assertEqual(body["rejected_files"][0]["filename"], "bad.exe")
            batch_id = body["batch_id"]

            # Execute both durable jobs through existing lease-fenced worker
            async def _run_worker_twice():
                for _ in range(2):
                    claimed = await claim_next_job(self.db, "w-s81")
                    self.assertIsNotNone(claimed)
                    outcome = await execute_claimed_job(self.db, claimed, worker_id="w-s81")
                    self.assertEqual(outcome, "completed")

            asyncio.run(_run_worker_twice())

            # Status endpoint derives completed progress directly from forensic_jobs
            st = client.get(f"/api/v1/jobs/batch/{batch_id}")
            self.assertEqual(st.status_code, 200)
            st_body = st.json()
            self.assertEqual(st_body["status"], "completed")
            self.assertEqual(st_body["counts"]["completed"], 2)
            self.assertTrue(all(it["result_investigation_id"] for it in st_body["items"]))

            # Case batches listing returns the batch
            listed = client.get(f"/api/v1/cases/{case_id}/batches")
            self.assertEqual(listed.status_code, 200)
            self.assertEqual(len(listed.json()), 1)
            self.assertEqual(listed.json()[0]["batch_id"], batch_id)

            # 2. All files invalid -> 415 Unsupported Media Type
            bad_all = client.post(
                "/api/v1/jobs/batch",
                data={"case_id": case_id},
                files=[
                    ("files", ("a.exe", b"MZ\x90\x00", "application/octet-stream")),
                    ("files", ("b.sh", b"#!/bin/sh\necho hi", "text/plain")),
                ],
                headers=hdrs,
            )
            self.assertEqual(bad_all.status_code, 415, bad_all.text)

            # 3. Exceeding MAX_BATCH_FILES -> 400
            too_many = [("files", (f"f{i}.png", png1, "image/png")) for i in range(MAX_BATCH_FILES + 1)]
            over = client.post("/api/v1/jobs/batch", files=too_many, headers=hdrs)
            self.assertEqual(over.status_code, 400)

    # --- Idempotency & unique-index race recovery ---

    def test_idempotency_replay_conflict_and_concurrent_unique_index_race(self):
        with TestClient(app_main.app) as client:
            _user, csrf = self._register_and_login(client, "idem81@example.com")
            case_a = self._create_case(client, csrf, "Case A")
            case_b = self._create_case(client, csrf, "Case B")
            png1 = _make_png((10, 20, 30))
            png2 = _make_png((40, 50, 60))
            png3 = _make_png((70, 80, 90))
            idem_key = "batch-idem-key-0001"
            hdrs = {"X-CSRF-Token": csrf, "Origin": "http://localhost:5173", "Idempotency-Key": idem_key}

            r1 = client.post(
                "/api/v1/jobs/batch",
                data={"case_id": case_a},
                files=[("files", ("a.png", png1, "image/png")), ("files", ("b.png", png2, "image/png"))],
                headers=hdrs,
            )
            self.assertEqual(r1.status_code, 202)
            b1 = r1.json()
            self.assertFalse(b1["replayed"])

            # Replay with same key, same case, same file hashes (even renamed + reversed order!) -> 200 replay
            r2 = client.post(
                "/api/v1/jobs/batch",
                data={"case_id": case_a},
                files=[("files", ("renamed_b.png", png2, "image/png")), ("files", ("renamed_a.png", png1, "image/png"))],
                headers=hdrs,
            )
            self.assertEqual(r2.status_code, 200)
            self.assertTrue(r2.json()["replayed"])
            self.assertEqual(r2.json()["batch_id"], b1["batch_id"])

            # Same key + different case -> 409 Conflict
            r3 = client.post(
                "/api/v1/jobs/batch",
                data={"case_id": case_b},
                files=[("files", ("a.png", png1, "image/png")), ("files", ("b.png", png2, "image/png"))],
                headers=hdrs,
            )
            self.assertEqual(r3.status_code, 409)

            # Same key + different file hashes -> 409 Conflict
            r4 = client.post(
                "/api/v1/jobs/batch",
                data={"case_id": case_a},
                files=[("files", ("a.png", png1, "image/png")), ("files", ("c.png", png3, "image/png"))],
                headers=hdrs,
            )
            self.assertEqual(r4.status_code, 409)

            # Verify no double-charged quota slots (still exactly 2 slots for the 2 accepted jobs)
            quota_doc = asyncio.run(self.db.user_job_quotas.find_one({"_id": _user["id"]}))
            self.assertEqual(len(quota_doc["slots"]), 2)

    def test_concurrent_unique_index_race_releases_loser_slots(self):
        user = _make_user("u-race", "race@example.com", "Race")
        png1 = _make_png((99, 10, 10))
        req = _DummyRequest()
        winner_key = "concurrent-key-9999"

        # Pre-seed a race where initial find_one returns None, then insert_one hits DuplicateKeyError
        first_resp, created = asyncio.run(
            enqueue_batch_jobs(
                db=self.db,
                user=user,
                files=[_make_upload("x.png", png1)],
                case_id=None,
                idempotency_key_raw=winner_key,
                request=req,  # type: ignore[arg-type]
            )
        )
        self.assertTrue(created)

        real_find_one = self.db.case_batches.find_one
        call_count = 0

        async def _raced_find_one(query, *args, **kwargs):
            nonlocal call_count
            if query.get("idempotency_key") == winner_key:
                call_count += 1
                if call_count == 1:
                    return None  # Simulate pre-insert check missing concurrent winner
            return await real_find_one(query, *args, **kwargs)

        with patch.object(self.db.case_batches, "find_one", side_effect=_raced_find_one):
            replay_resp, created2 = asyncio.run(
                enqueue_batch_jobs(
                    db=self.db,
                    user=user,
                    files=[_make_upload("x.png", png1)],
                    case_id=None,
                    idempotency_key_raw=winner_key,
                    request=req,  # type: ignore[arg-type]
                )
            )
        self.assertFalse(created2)
        self.assertTrue(replay_resp.replayed)
        self.assertEqual(replay_resp.batch_id, first_resp.batch_id)
        # Loser's reserved slot was tombstoned & released -> only 1 active slot remains
        qdoc = asyncio.run(self.db.user_job_quotas.find_one({"_id": "u-race"}))
        self.assertEqual(len(qdoc["slots"]), 1)

    # --- Quota capacity & concurrent atomic K-slot reservation ---

    def test_quota_exact_boundary_over_capacity_and_concurrent_reservations(self):
        async def _run():
            # Max active = 5; two concurrent 3-slot reservations -> exactly ONE succeeds, ONE gets 429
            res = await asyncio.gather(
                reserve_active_job_slots(self.db, "u-quota", 5, ["s1", "s2", "s3"]),
                reserve_active_job_slots(self.db, "u-quota", 5, ["s4", "s5", "s6"]),
                return_exceptions=True,
            )
            ok = [r for r in res if isinstance(r, list)]
            errs = [r for r in res if isinstance(r, HTTPException)]
            self.assertEqual(len(ok), 1)
            self.assertEqual(len(errs), 1)
            self.assertEqual(errs[0].status_code, 429)

            # Exact remaining boundary: 2 more slots fit (3 + 2 == 5)
            extra = await reserve_active_job_slots(self.db, "u-quota", 5, ["s7", "s8"])
            self.assertEqual(extra, ["s7", "s8"])
            qdoc = await self.db.user_job_quotas.find_one({"_id": "u-quota"})
            self.assertEqual(len(qdoc["slots"]), 5)

        asyncio.run(_run())

    # --- Crash boundaries & 60s stale-batch reconciliation ---

    def test_crash_boundaries_and_60s_reconciliation_idempotency(self):
        user = _make_user("u-crash", "crash@example.com", "Crash")
        req = _DummyRequest()
        p1, p2 = _make_png((11, 22, 33)), _make_png((44, 55, 66))

        # Boundary 1: crash before quota reservation -> 0 slots reserved
        async def fail_pre_quota(stage, _ctx):
            if stage == "before_quota_reservation":
                raise RuntimeError("crash-before-quota")

        with self.assertRaises(RuntimeError):
            asyncio.run(enqueue_batch_jobs(db=self.db, user=user, files=[_make_upload("a.png", p1)], case_id=None, idempotency_key_raw=None, request=req, _fault_hook=fail_pre_quota))  # type: ignore[arg-type]
        self.assertIsNone(asyncio.run(self.db.user_job_quotas.find_one({"_id": "u-crash"})))

        # Boundary 2: crash after quota reservation before batch insert -> slots tombstoned & released
        async def fail_after_quota(stage, _ctx):
            if stage == "after_quota_before_batch_insert":
                raise RuntimeError("crash-after-quota")

        with self.assertRaises(RuntimeError):
            asyncio.run(enqueue_batch_jobs(db=self.db, user=user, files=[_make_upload("a.png", p1)], case_id=None, idempotency_key_raw=None, request=req, _fault_hook=fail_after_quota))  # type: ignore[arg-type]
        qdoc = asyncio.run(self.db.user_job_quotas.find_one({"_id": "u-crash"}))
        self.assertEqual(len(qdoc["slots"]), 0)

        # Boundary 3 & 4: crash during partial job insert (job 0 inserted & active, job 1 uninserted)
        async def fail_second_job(stage, ctx):
            if stage == "during_job_insert" and ctx.get("index") == 1:
                raise RuntimeError("crash-during-second-job")

        with self.assertRaises(RuntimeError):
            asyncio.run(enqueue_batch_jobs(
                db=self.db, user=user,
                files=[_make_upload("a.png", p1), _make_upload("b.png", p2)],
                case_id=None, idempotency_key_raw=None, request=req, _fault_hook=fail_second_job,  # type: ignore[arg-type]
            ))
        # Job 0's active slot MUST be preserved; Job 1's uninserted slot MUST be tombstoned & released!
        qdoc = asyncio.run(self.db.user_job_quotas.find_one({"_id": "u-crash"}))
        self.assertEqual(len(qdoc["slots"]), 1)
        self.assertEqual(qdoc["slots"][0]["state"], "active")
        tombstones = [d for d in self.db.forensic_jobs.records if d.get("status") == RESERVATION_TOMBSTONE_STATUS]
        self.assertGreaterEqual(len(tombstones), 2)

        # Boundary 5: stale committing batch where job A WAS inserted (slot still committing) and job B was NEVER inserted
        now = utc_now()
        stale_ts = now - timedelta(seconds=BATCH_RECONCILE_THRESHOLD_SECONDS + 5)
        asyncio.run(self.db.user_job_quotas.update_one(
            {"_id": "u-rec"},
            {"$set": {
                "slots": [
                    {"slot_id": "j-live", "state": "committing", "reserved_at": stale_ts, "reservation_expires_at": now - timedelta(seconds=1)},
                    {"slot_id": "j-missing", "state": "reserved", "reserved_at": stale_ts, "reservation_expires_at": now - timedelta(seconds=1)},
                ],
                "updated_at": stale_ts,
            }},
            upsert=True,
        ))
        asyncio.run(self.db.forensic_jobs.insert_one({
            "_id": "j-live", "owner_id": "u-rec", "status": "queued", "stage": "queued", "filename": "live.png", "created_at": stale_ts,
        }))
        asyncio.run(self.db.case_batches.insert_one({
            "_id": "b-stale",
            "schema_version": 1,
            "owner_id": "u-rec",
            "case_id": None,
            "status": "committing",
            "reservation_state": "reserved",
            "expected_job_ids": ["j-live", "j-missing"],
            "expected_items": [
                {"job_id": "j-live", "filename": "live.png"},
                {"job_id": "j-missing", "filename": "missing.png"},
            ],
            "rejected_files": [],
            "created_at": stale_ts,
            "updated_at": stale_ts,
        }))

        # Concurrent reconciler execution -> idempotent, promotes j-live to active, tombstones & releases j-missing
        r_a, r_b = asyncio.run(self._run_concurrent_reconcile(now))
        self.assertGreaterEqual(r_a["reconciled_batches"] + r_b["reconciled_batches"], 1)

        rec_quota = asyncio.run(self.db.user_job_quotas.find_one({"_id": "u-rec"}))
        self.assertEqual(len(rec_quota["slots"]), 1)
        self.assertEqual(rec_quota["slots"][0]["slot_id"], "j-live")
        self.assertEqual(rec_quota["slots"][0]["state"], "active")  # NEVER released!

        missing_doc = asyncio.run(self.db.forensic_jobs.find_one({"_id": "j-missing"}))
        self.assertIsNotNone(missing_doc)
        self.assertEqual(missing_doc["status"], RESERVATION_TOMBSTONE_STATUS)

        # Status reports j-live as queued and j-missing as enqueue_failed
        rec_user = _make_user("u-rec", "rec@example.com", "Rec")
        st = asyncio.run(get_owned_batch_status(self.db, "b-stale", user=rec_user, request=req, now=now))  # type: ignore[arg-type]
        self.assertTrue(st.reconciled)
        self.assertEqual(st.counts.queued, 1)
        self.assertEqual(st.counts.enqueue_failed, 1)

        # Fresh committing batch (< 60s) with missing job MUST stay `committing`, NOT `enqueue_failed`
        asyncio.run(self.db.case_batches.insert_one({
            "_id": "b-fresh",
            "schema_version": 1,
            "owner_id": "u-rec",
            "case_id": None,
            "status": "committing",
            "expected_job_ids": ["j-inflight"],
            "expected_items": [{"job_id": "j-inflight", "filename": "inflight.png"}],
            "rejected_files": [],
            "created_at": now - timedelta(seconds=5),
            "updated_at": now - timedelta(seconds=5),
        }))
        st_fresh = asyncio.run(get_owned_batch_status(self.db, "b-fresh", user=rec_user, request=req, now=now))  # type: ignore[arg-type]
        self.assertEqual(st_fresh.status, "committing")
        self.assertEqual(st_fresh.counts.committing, 1)
        self.assertEqual(st_fresh.counts.enqueue_failed, 0)

    async def _run_concurrent_reconcile(self, now: datetime):
        return await asyncio.gather(
            reconcile_stale_committing_batches(self.db, owner_id="u-rec", now=now),
            reconcile_stale_committing_batches(self.db, owner_id="u-rec", now=now),
        )

    # --- Cancellation & Security (IDOR, CSRF, Legal Hold) ---

    def test_cancellation_respects_processing_jobs_and_security_isolation(self):
        with TestClient(app_main.app) as alice_client, TestClient(app_main.app) as bob_client:
            _alice, alice_csrf = self._register_and_login(alice_client, "alice_sec@example.com")
            _bob, bob_csrf = self._register_and_login(bob_client, "bob_sec@example.com")
            alice_case = self._create_case(alice_client, alice_csrf, "Alice Private Case")

            png1, png2 = _make_png((5, 100, 200)), _make_png((200, 100, 5))

            # CSRF missing -> 403
            no_csrf = alice_client.post(
                "/api/v1/jobs/batch",
                data={"case_id": alice_case},
                files=[("files", ("a.png", png1, "image/png"))],
                headers={"Origin": "http://localhost:5173"},
            )
            self.assertEqual(no_csrf.status_code, 403)

            # Bob cannot attach a batch to Alice's case -> 404 IDOR blocked
            bob_idor = bob_client.post(
                "/api/v1/jobs/batch",
                data={"case_id": alice_case},
                files=[("files", ("a.png", png1, "image/png"))],
                headers={"X-CSRF-Token": bob_csrf, "Origin": "http://localhost:5173"},
            )
            self.assertEqual(bob_idor.status_code, 404)

            # Alice submits 2-file batch
            sub = alice_client.post(
                "/api/v1/jobs/batch",
                data={"case_id": alice_case},
                files=[("files", ("a.png", png1, "image/png")), ("files", ("b.png", png2, "image/png"))],
                headers={"X-CSRF-Token": alice_csrf, "Origin": "http://localhost:5173"},
            )
            self.assertEqual(sub.status_code, 202)
            batch_id = sub.json()["batch_id"]

            # Bob cannot inspect or cancel Alice's batch -> 404
            self.assertEqual(bob_client.get(f"/api/v1/jobs/batch/{batch_id}").status_code, 404)
            self.assertEqual(
                bob_client.post(
                    f"/api/v1/jobs/batch/{batch_id}/cancel",
                    headers={"X-CSRF-Token": bob_csrf, "Origin": "http://localhost:5173"},
                ).status_code,
                404,
            )

            # Claim 1 job so it is `processing`, leave the other `queued`
            claimed = asyncio.run(claim_next_job(self.db, "w-cancel"))
            self.assertIsNotNone(claimed)

            # Alice cancels batch -> cancels ONLY the queued job; never claims processing job was cancelled
            c1 = alice_client.post(
                f"/api/v1/jobs/batch/{batch_id}/cancel",
                headers={"X-CSRF-Token": alice_csrf, "Origin": "http://localhost:5173"},
            )
            self.assertEqual(c1.status_code, 200)
            c1_body = c1.json()
            self.assertEqual(c1_body["cancelled_count"], 1)
            self.assertEqual(c1_body["already_running_count"], 1)
            self.assertEqual(c1_body["counts"]["cancelled"], 1)
            self.assertEqual(c1_body["counts"]["processing"], 1)

            # Repeated cancel is idempotent (cancelled_count == 0)
            c2 = alice_client.post(
                f"/api/v1/jobs/batch/{batch_id}/cancel",
                headers={"X-CSRF-Token": alice_csrf, "Origin": "http://localhost:5173"},
            )
            self.assertEqual(c2.status_code, 200)
            self.assertEqual(c2.json()["cancelled_count"], 0)
            self.assertEqual(c2.json()["already_running_count"], 1)

            # RBAC: standard user cannot apply legal hold (403); promoted analyst can (200)
            hold_denied = alice_client.post(
                f"/api/v1/cases/{alice_case}/retention-hold",
                json={"reason": "Legal preservation hold for litigation review."},
                headers={"X-CSRF-Token": alice_csrf, "Origin": "http://localhost:5173"},
            )
            self.assertEqual(hold_denied.status_code, 403)

            asyncio.run(self.db.users.update_one({"_id": _alice["id"]}, {"$set": {"role": "admin"}}))
            hold = alice_client.post(
                f"/api/v1/cases/{alice_case}/retention-hold",
                json={"reason": "Legal preservation hold for litigation review."},
                headers={"X-CSRF-Token": alice_csrf, "Origin": "http://localhost:5173"},
            )
            self.assertEqual(hold.status_code, 200)
            del_blocked = alice_client.delete(
                f"/api/v1/cases/{alice_case}",
                headers={"X-CSRF-Token": alice_csrf, "Origin": "http://localhost:5173"},
            )
            self.assertEqual(del_blocked.status_code, 409)

            rel = alice_client.post(
                f"/api/v1/cases/{alice_case}/retention-hold/release",
                json={"reason": "Litigation hold formally released by counsel."},
                headers={"X-CSRF-Token": alice_csrf, "Origin": "http://localhost:5173"},
            )
            self.assertEqual(rel.status_code, 200)
            del_ok = alice_client.delete(
                f"/api/v1/cases/{alice_case}",
                headers={"X-CSRF-Token": alice_csrf, "Origin": "http://localhost:5173"},
            )
            self.assertEqual(del_ok.status_code, 200)
            unlinked = asyncio.run(self.db.case_batches.find_one({"_id": batch_id}))
            self.assertIsNone(unlinked["case_id"])

    def test_abandoned_batch_and_orphaned_quota_recovered_by_worker_without_user_polling(self):
        from app.worker import ForensicWorkerRunner

        now = utc_now()
        stale_ts = now - timedelta(seconds=BATCH_RECONCILE_THRESHOLD_SECONDS + 15)

        # Scenario A: Abandoned stale committing batch (no user ever polls status or lists batches)
        asyncio.run(self.db.user_job_quotas.update_one(
            {"_id": "owner-abandoned"},
            {"$set": {
                "slots": [
                    {"slot_id": "ab-live", "state": "committing", "reserved_at": stale_ts, "reservation_expires_at": now - timedelta(seconds=5)},
                    {"slot_id": "ab-missing", "state": "reserved", "reserved_at": stale_ts, "reservation_expires_at": now - timedelta(seconds=5)},
                ],
                "updated_at": stale_ts,
            }},
            upsert=True,
        ))
        asyncio.run(self.db.forensic_jobs.insert_one({
            "_id": "ab-live", "owner_id": "owner-abandoned", "batch_id": "batch-abandoned",
            "status": "queued", "stage": "queued", "filename": "live.png", "created_at": stale_ts,
        }))
        asyncio.run(self.db.case_batches.insert_one({
            "_id": "batch-abandoned",
            "schema_version": 1,
            "owner_id": "owner-abandoned",
            "case_id": None,
            "status": "committing",
            "expected_job_ids": ["ab-live", "ab-missing"],
            "expected_items": [
                {"job_id": "ab-live", "filename": "live.png"},
                {"job_id": "ab-missing", "filename": "missing.png"},
            ],
            "rejected_files": [],
            "created_at": stale_ts,
            "updated_at": stale_ts,
        }))

        # Scenario B: Orphaned expired quota reservation with NO case_batches doc (crash before batch insert)
        asyncio.run(self.db.user_job_quotas.update_one(
            {"_id": "owner-orphan-quota"},
            {"$set": {
                "slots": [
                    {"slot_id": "orphan-s1", "state": "reserved", "reserved_at": stale_ts, "reservation_expires_at": now - timedelta(seconds=5)},
                ],
                "updated_at": stale_ts,
            }},
            upsert=True,
        ))

        runner = ForensicWorkerRunner(db=self.db, worker_id="w-periodic-test", concurrency=1)
        # Run periodic reconciliation directly (ZERO user HTTP requests)
        summary = asyncio.run(runner.run_periodic_batch_reconciliation(now=now, force=True))
        self.assertEqual(summary["reconciled_batches"], 1)
        self.assertEqual(summary["promoted_active"], 1)
        self.assertEqual(summary["tombstoned"], 1)
        self.assertGreaterEqual(summary["owners_checked"], 1)

        # Verify Scenario A: batch reconciled, ab-live promoted to active, ab-missing tombstoned & released
        b_after = asyncio.run(self.db.case_batches.find_one({"_id": "batch-abandoned"}))
        self.assertEqual(b_after["status"], "reconciled")
        q_ab = asyncio.run(self.db.user_job_quotas.find_one({"_id": "owner-abandoned"}))
        self.assertEqual(len(q_ab["slots"]), 1)
        self.assertEqual(q_ab["slots"][0]["slot_id"], "ab-live")
        self.assertEqual(q_ab["slots"][0]["state"], "active")
        t_ab = asyncio.run(self.db.forensic_jobs.find_one({"_id": "ab-missing"}))
        self.assertEqual(t_ab["status"], RESERVATION_TOMBSTONE_STATUS)

        # Verify Scenario B: orphaned quota slot tombstoned & released without any batch doc
        q_or = asyncio.run(self.db.user_job_quotas.find_one({"_id": "owner-orphan-quota"}))
        self.assertEqual(len(q_or["slots"]), 0)
        t_or = asyncio.run(self.db.forensic_jobs.find_one({"_id": "orphan-s1"}))
        self.assertEqual(t_or["status"], RESERVATION_TOMBSTONE_STATUS)

        # Verify repeated sweep is idempotent and errors in reconciliation never terminate the worker
        summary2 = asyncio.run(runner.run_periodic_batch_reconciliation(now=now, force=True))
        self.assertEqual(summary2["reconciled_batches"], 0)
        with patch("app.worker.reconcile_stale_committing_batches", side_effect=RuntimeError("transient-db-blip")):
            dispatched = asyncio.run(runner.poll_and_dispatch_once())
            self.assertIsInstance(dispatched, int)


if __name__ == "__main__":
    unittest.main()
