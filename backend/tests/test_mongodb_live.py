"""Live MongoDB and Redis integration tests (strictly enforced in CI, honest skip when absent locally)."""

import asyncio
import io
import os
import tempfile
import unittest
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx
from PIL import Image

from app.db.redis import redis_client
from main import create_app


def _make_jpeg() -> bytes:
    img = Image.new("RGB", (120, 90), "#4a7c59")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92)
    return buf.getvalue()


class LiveInfrastructureIntegrationTests(unittest.TestCase):
    """Distinguishes real service integration checks from in-memory fixture tests."""

    def test_live_redis_ping_when_service_available(self):
        require_live_redis = os.getenv("VERISHADE_REQUIRE_LIVE_REDIS", "").lower() in {"1", "true", "yes"}

        async def _probe_redis() -> bool:
            client = redis_client
            prev = client.client
            try:
                return await client.connect()
            finally:
                await client.close()
                client.client = prev

        reachable = asyncio.run(_probe_redis())
        if not reachable:
            if require_live_redis:
                self.fail("VERISHADE_REQUIRE_LIVE_REDIS=1 is set, but Redis is not reachable.")
            self.skipTest("Live Redis instance is not running on configured REDIS_URL.")
        self.assertTrue(reachable)

    def test_live_mongodb_scan_persistence_readiness_and_report_roundtrip(self):
        require_live_mongo = os.getenv("VERISHADE_REQUIRE_LIVE_MONGO", "").lower() in {"1", "true", "yes"}
        test_db_name = f"verishade_live_test_{uuid.uuid4().hex[:10]}"

        async def _probe_mongo() -> bool:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            probe_client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=800, connectTimeoutMS=800)
            try:
                res = await probe_client.admin.command("ping")
                return bool(res.get("ok", 0))
            except Exception:
                return False
            finally:
                probe_client.close()

        reachable = asyncio.run(_probe_mongo())
        if not reachable:
            if require_live_mongo:
                self.fail("VERISHADE_REQUIRE_LIVE_MONGO=1 is set, but MongoDB is not reachable.")
            self.skipTest(
                "Live MongoDB service is not running locally; skipping live DB roundtrip (enforced in CI via VERISHADE_REQUIRE_LIVE_MONGO=1)."
            )

        with tempfile.TemporaryDirectory(prefix="verishade_live_vault_") as vault_tmp, patch.dict(
            os.environ,
            {
                "DATABASE_NAME": test_db_name,
                "MONGODB_CONNECT_TIMEOUT_MS": "2000",
                "VERISHADE_VAULT_BACKEND": "local",
                "VERISHADE_VAULT_LOCAL_DIR": vault_tmp,
            },
            clear=False,
        ):
            app = create_app()
            try:
                with TestClient(app) as client:
                    ready = client.get("/health/ready")
                    self.assertEqual(ready.status_code, 200, ready.text)
                    self.assertEqual(ready.json()["dependencies"]["mongodb"]["status"], "connected")

                    reg = client.post(
                        "/api/v1/auth/register",
                        json={
                            "email": "live@verishade.test",
                            "password": "LiveMongoPassword!2026",
                            "full_name": "Live Mongo Tester",
                        },
                        headers={"Origin": "http://localhost:5173"},
                    )
                    self.assertEqual(reg.status_code, 201, reg.text)
                    csrf = reg.json()["csrf_token"]
                    headers = {"Origin": "http://localhost:5173", "X-CSRF-Token": csrf}

                    created_case = client.post(
                        "/api/v1/cases",
                        json={"title": "Live MongoDB Case", "description": "CI integration verification"},
                        headers=headers,
                    )
                    self.assertEqual(created_case.status_code, 201, created_case.text)
                    case_id = created_case.json()["_id"]

                    uploaded = client.post(
                        "/api/v1/scan",
                        data={"case_id": case_id},
                        files={"file": ("live_evidence.jpg", _make_jpeg(), "image/jpeg")},
                        headers=headers,
                    )
                    self.assertEqual(uploaded.status_code, 200, uploaded.text)
                    self.assertTrue(uploaded.headers.get("X-Request-ID"))
                    self.assertEqual(uploaded.headers.get("X-Content-Type-Options"), "nosniff")
                    scan_id = uploaded.json()["_id"]

                    fetched = client.get(f"/api/v1/scan/{scan_id}")
                    self.assertEqual(fetched.status_code, 200)
                    self.assertEqual(fetched.json()["filename"], "live_evidence.jpg")
                    self.assertEqual(fetched.json()["case_id"], case_id)

                    artifact_dl = client.get(f"/api/v1/scan/{scan_id}/artifacts/preview")
                    self.assertEqual(artifact_dl.status_code, 200)
                    self.assertEqual(artifact_dl.headers.get("X-Storage-Mode"), "vault")
                    self.assertTrue(artifact_dl.headers.get("X-Artifact-SHA256"))

                    pdf = client.get(f"/api/v1/scan/{scan_id}/report")
                    self.assertEqual(pdf.status_code, 200)
                    self.assertTrue(pdf.content.startswith(b"%PDF"))

                    # Second user cannot access first user's live MongoDB investigation.
                    # Share the active TestClient transport/portal so requests execute on the same
                    # ASGI lifespan event loop as Motor & Redis while keeping an isolated cookie jar.
                    with httpx.Client(
                        transport=client._transport,
                        base_url=str(client.base_url),
                        headers={"user-agent": "testclient"},
                    ) as other_client:
                        other_reg = other_client.post(
                            "/api/v1/auth/register",
                            json={
                                "email": "second-live@verishade.test",
                                "password": "LiveMongoPassword!2026",
                                "full_name": "Second Tester",
                            },
                            headers={"Origin": "http://localhost:5173"},
                        )
                        self.assertEqual(other_reg.status_code, 201, other_reg.text)
                        self.assertEqual(other_client.get(f"/api/v1/scan/{scan_id}").status_code, 404)

                    # Logout revokes first user's session in real MongoDB
                    logout_res = client.post("/api/v1/auth/logout", headers=headers)
                    self.assertEqual(logout_res.status_code, 200, logout_res.text)
                    self.assertEqual(client.get(f"/api/v1/scan/{scan_id}").status_code, 401)
            finally:
                async def _drop_test_db():
                    from motor.motor_asyncio import AsyncIOMotorClient

                    mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
                    cleanup = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=2000)
                    try:
                        await cleanup.drop_database(test_db_name)
                    finally:
                        cleanup.close()

                asyncio.run(_drop_test_db())

    def test_live_mongodb_stage6_3b_indexes_explain_and_cursor_pagination(self):
        """Authoritative live MongoDB 7 verification of Stage 6.3B indexes, explain plans, partial index exclusion, and keyset pagination."""
        require_live_mongo = os.getenv("VERISHADE_REQUIRE_LIVE_MONGO", "").lower() in {"1", "true", "yes"}
        test_db_name = f"verishade_live_63b_{uuid.uuid4().hex[:10]}"

        async def _probe_mongo() -> bool:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            probe_client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=800, connectTimeoutMS=800)
            try:
                res = await probe_client.admin.command("ping")
                return bool(res.get("ok", 0))
            except Exception:
                return False
            finally:
                probe_client.close()

        if not asyncio.run(_probe_mongo()):
            if require_live_mongo:
                self.fail("VERISHADE_REQUIRE_LIVE_MONGO=1 is set, but MongoDB is not reachable.")
            self.skipTest("Live MongoDB service is not running locally; skipping live explain verification.")

        from datetime import datetime, timedelta, timezone
        from app.db.indexes import ensure_security_indexes

        def _extract_winning_stages(explain_doc: dict) -> list[str]:
            """Extract stages strictly from executionStages / winningPlan (never rejectedPlans)."""
            stages: list[str] = []

            def _walk(node: object) -> None:
                if isinstance(node, dict):
                    if "stage" in node:
                        stages.append(str(node["stage"]))
                    for child_key in ("inputStage", "queryPlan", "executionStages", "winningPlan"):
                        if child_key in node:
                            _walk(node[child_key])
                    for list_key in ("inputStages", "shards", "stages"):
                        if list_key in node and isinstance(node[list_key], list):
                            for item in node[list_key]:
                                _walk(item)
                    if "$cursor" in node and isinstance(node["$cursor"], dict):
                        _walk(node["$cursor"].get("executionStats", {}).get("executionStages"))
                        _walk(node["$cursor"].get("queryPlanner", {}).get("winningPlan"))

            exec_stages = explain_doc.get("executionStats", {}).get("executionStages")
            if exec_stages is not None:
                _walk(exec_stages)
            elif "stages" in explain_doc:
                _walk(explain_doc)
            else:
                _walk(explain_doc.get("queryPlanner", {}).get("winningPlan"))
            return stages

        def _extract_winning_index_names(explain_doc: dict) -> set[str]:
            """Extract index names strictly from winning execution stages (never rejectedPlans)."""
            names: set[str] = set()

            def _walk(node: object) -> None:
                if isinstance(node, dict):
                    if "indexName" in node:
                        names.add(str(node["indexName"]))
                    for child_key in ("inputStage", "queryPlan", "executionStages", "winningPlan"):
                        if child_key in node:
                            _walk(node[child_key])
                    for list_key in ("inputStages", "shards", "stages"):
                        if list_key in node and isinstance(node[list_key], list):
                            for item in node[list_key]:
                                _walk(item)
                    if "$cursor" in node and isinstance(node["$cursor"], dict):
                        _walk(node["$cursor"].get("executionStats", {}).get("executionStages"))
                        _walk(node["$cursor"].get("queryPlanner", {}).get("winningPlan"))

            exec_stages = explain_doc.get("executionStats", {}).get("executionStages")
            if exec_stages is not None:
                _walk(exec_stages)
            elif "stages" in explain_doc:
                _walk(explain_doc)
            else:
                _walk(explain_doc.get("queryPlanner", {}).get("winningPlan"))
            return names

        async def _verify_live_explain() -> None:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=2000, tz_aware=True)
            db = client[test_db_name]
            try:
                ok = await ensure_security_indexes(db)
                self.assertTrue(ok)

                # 1. Verify both Phase 5 and Stage 6.3B indexes coexist
                analyses_idx = await db.analyses.index_information()
                for expected_name in (
                    "ix_analyses_owner_uploaded",
                    "ix_analyses_owner_case",
                    "ix_analyses_owner_uploaded_id",
                    "ix_analyses_owner_case_uploaded_id",
                    "ix_analyses_owner_images_uploaded",
                ):
                    self.assertIn(expected_name, analyses_idx)
                self.assertIn("partialFilterExpression", analyses_idx["ix_analyses_owner_images_uploaded"])

                cases_idx = await db.cases.index_information()
                self.assertIn("ix_cases_owner_updated", cases_idx)
                self.assertIn("ix_cases_owner_updated_id", cases_idx)

                audit_idx = await db.audit_logs.index_information()
                self.assertIn("ix_audit_logs_timestamp", audit_idx)
                self.assertIn("ix_audit_logs_timestamp_id", audit_idx)
                self.assertIn("ix_audit_logs_action_timestamp_id", audit_idx)

                # Seed realistic mixed-MIME analyses + audit logs
                owner_id = str(uuid.uuid4())
                case_id = str(uuid.uuid4())
                base_ts = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)
                docs = []
                for i in range(20):
                    is_img = i < 8
                    docs.append(
                        {
                            "_id": str(uuid.uuid4()),
                            "owner_id": owner_id,
                            "case_id": case_id if i < 6 else None,
                            "filename": f"item_{i}.{'jpg' if is_img else 'pdf'}",
                            "file_type": "image/jpeg" if is_img else "application/pdf",
                            "upload_timestamp": base_ts + timedelta(seconds=i // 2),
                        }
                    )
                await db.analyses.insert_many(docs)

                audit_docs = [
                    {
                        "_id": str(uuid.uuid4()),
                        "timestamp": base_ts + timedelta(seconds=i),
                        "action": "user.login_failed" if i < 5 else "user.login",
                    }
                    for i in range(15)
                ]
                await db.audit_logs.insert_many(audit_docs)

                # 2. Explain get_case() query: winning plan uses IXSCAN on ix_analyses_owner_case_uploaded_id, no SORT/COLLSCAN
                case_explain = await db.command(
                    {
                        "explain": {
                            "find": "analyses",
                            "filter": {"owner_id": owner_id, "case_id": case_id},
                            "sort": {"upload_timestamp": -1, "_id": -1},
                            "limit": 200,
                        },
                        "verbosity": "executionStats",
                    }
                )
                case_stages = _extract_winning_stages(case_explain)
                self.assertIn("ix_analyses_owner_case_uploaded_id", _extract_winning_index_names(case_explain))
                self.assertIn("IXSCAN", case_stages)
                self.assertNotIn("SORT", case_stages)
                self.assertNotIn("COLLSCAN", case_stages)

                # 3. Explain similarity lookup: winning plan selects partial index ix_analyses_owner_images_uploaded,
                # excludes 12 PDF docs, zero blocking SORT stage, zero COLLSCAN
                sim_explain = await db.command(
                    {
                        "explain": {
                            "find": "analyses",
                            "filter": {
                                "owner_id": owner_id,
                                "file_type": {"$in": ["image/jpeg", "image/png", "image/webp", "image/gif"]},
                            },
                            "sort": {"upload_timestamp": -1, "_id": -1},
                            "limit": 300,
                        },
                        "verbosity": "executionStats",
                    }
                )
                sim_stages = _extract_winning_stages(sim_explain)
                self.assertIn("ix_analyses_owner_images_uploaded", _extract_winning_index_names(sim_explain))
                self.assertIn("IXSCAN", sim_stages)
                self.assertNotIn("SORT", sim_stages)
                self.assertNotIn("COLLSCAN", sim_stages)
                self.assertEqual(sim_explain["executionStats"]["nReturned"], 8)
                self.assertEqual(sim_explain["executionStats"]["totalDocsExamined"], 8)

                # 4. Explain admin_list_audit_logs(action=...): winning plan uses IXSCAN on ix_audit_logs_action_timestamp_id
                audit_explain = await db.command(
                    {
                        "explain": {
                            "find": "audit_logs",
                            "filter": {"action": "user.login_failed"},
                            "sort": {"timestamp": -1, "_id": -1},
                            "limit": 100,
                        },
                        "verbosity": "executionStats",
                    }
                )
                audit_stages = _extract_winning_stages(audit_explain)
                self.assertIn("ix_audit_logs_action_timestamp_id", _extract_winning_index_names(audit_explain))
                self.assertIn("IXSCAN", audit_stages)
                self.assertNotIn("SORT", audit_stages)
                self.assertNotIn("COLLSCAN", audit_stages)
                self.assertEqual(audit_explain["executionStats"]["nReturned"], 5)

                # 5. Verify list_cases() $match + $group aggregation explain plan and exact count
                agg_pipeline = [
                    {"$match": {"owner_id": owner_id, "case_id": {"$in": [case_id]}}},
                    {"$group": {"_id": "$case_id", "count": {"$sum": 1}}},
                ]
                agg_explain = await db.command(
                    {
                        "explain": {
                            "aggregate": "analyses",
                            "pipeline": agg_pipeline,
                            "cursor": {},
                        },
                        "verbosity": "executionStats",
                    }
                )
                agg_stages = _extract_winning_stages(agg_explain)
                self.assertIn("IXSCAN", agg_stages)
                self.assertNotIn("COLLSCAN", agg_stages)
                agg_rows = await db.analyses.aggregate(agg_pipeline).to_list(length=10)
                self.assertEqual(agg_rows, [{"_id": case_id, "count": 6}])
            finally:
                await client.drop_database(test_db_name)
                client.close()

        asyncio.run(_verify_live_explain())

    def test_multi_client_lifespan_preserves_motor_event_loop_affinity(self):
        """Regression test reproducing Motor's single-event-loop affinity across two isolated cookie jars."""
        from app.db.mongodb import mongodb
        from app.services.rate_limiter import dev_memory_quota_store
        from tests._memory_db import MemoryDatabase

        class _LoopBoundDatabase(MemoryDatabase):
            def __init__(self, bound_loop: asyncio.AbstractEventLoop):
                super().__init__(online=True)
                self._bound_loop = bound_loop

            async def command(self, name: str) -> dict[str, float]:
                if asyncio.get_running_loop() is not self._bound_loop:
                    raise RuntimeError("Task got Future attached to a different loop")
                return await super().command(name)

        prev_db = mongodb.db
        prev_redis = redis_client.client
        dev_memory_quota_store.clear()

        app = create_app()

        from contextlib import asynccontextmanager

        @asynccontextmanager
        async def _loop_bound_lifespan(_app):
            mongodb.db = _LoopBoundDatabase(asyncio.get_running_loop())
            redis_client.client = None
            yield
            mongodb.db = None

        app.router.lifespan_context = _loop_bound_lifespan
        try:
            with TestClient(app) as first_client:
                first_reg = first_client.post(
                    "/api/v1/auth/register",
                    json={
                        "email": "loop1@verishade.test",
                        "password": "LoopAffinityPassword!2026",
                        "full_name": "First Client",
                    },
                    headers={"Origin": "http://localhost:5173"},
                )
                self.assertEqual(first_reg.status_code, 201, first_reg.text)

                with httpx.Client(
                    transport=first_client._transport,
                    base_url=str(first_client.base_url),
                    headers={"user-agent": "testclient"},
                ) as second_client:
                    second_reg = second_client.post(
                        "/api/v1/auth/register",
                        json={
                            "email": "loop2@verishade.test",
                            "password": "LoopAffinityPassword!2026",
                            "full_name": "Second Client",
                        },
                        headers={"Origin": "http://localhost:5173"},
                    )
                    self.assertEqual(second_reg.status_code, 201, second_reg.text)
                    self.assertEqual(
                        second_client.get("/api/v1/auth/me").json()["user"]["email"],
                        "loop2@verishade.test",
                    )

                # First client's session cookie remains intact after second_client exits
                self.assertEqual(
                    first_client.get("/api/v1/auth/me").json()["user"]["email"],
                    "loop1@verishade.test",
                )
        finally:
            dev_memory_quota_store.clear()
            mongodb.db = prev_db
            redis_client.client = prev_redis

    def test_live_mongodb_stage6_3c_job_indexes_idempotency_and_quotas(self):
        """Live MongoDB 7 verification of Stage 6.3C indexes, partial unique idempotency, and atomic quotas."""
        require_live_mongo = os.getenv("VERISHADE_REQUIRE_LIVE_MONGO", "").lower() in {"1", "true", "yes"}
        test_db_name = f"verishade_live_63c_{uuid.uuid4().hex[:10]}"

        async def _probe_mongo() -> bool:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            probe_client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=800, connectTimeoutMS=800)
            try:
                res = await probe_client.admin.command("ping")
                return bool(res.get("ok", 0))
            except Exception:
                return False
            finally:
                probe_client.close()

        if not asyncio.run(_probe_mongo()):
            if require_live_mongo:
                self.fail("VERISHADE_REQUIRE_LIVE_MONGO=1 is set, but MongoDB is not reachable.")
            self.skipTest("Live MongoDB service is not running locally; skipping live Stage 6.3C index verification.")

        from datetime import datetime, timedelta, timezone
        from fastapi import HTTPException
        from pymongo.errors import DuplicateKeyError
        from app.db.indexes import ensure_security_indexes
        from app.models.security import UserPublic
        from app.services.artifact_vault import store_staging_artifact
        from app.services.job_service import (
            ALL_JOB_STATUSES,
            RESERVATION_TOMBSTONE_STATUS,
            _reconcile_expired_reservations,
            activate_job_slot,
            cancel_owned_job,
            fence_and_begin_commit_slot,
            release_active_job_slot,
            reserve_active_job_slot,
        )

        async def _verify_63c(vault_dir: str) -> None:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=2000)
            db = client[test_db_name]
            now = datetime.now(timezone.utc)
            try:
                # 1. Idempotent index creation (including L1 ix_jobs_owner_status_created_id)
                ok = await ensure_security_indexes(db)
                self.assertTrue(ok)
                self.assertTrue(await ensure_security_indexes(db))

                job_idx = await db.forensic_jobs.index_information()
                for expected in (
                    "uq_jobs_owner_idempotency",
                    "ix_jobs_owner_created_id",
                    "ix_jobs_owner_status",
                    "ix_jobs_owner_status_created_id",
                    "ix_jobs_dispatch_fifo",
                    "ix_jobs_processing_lease",
                    "ttl_jobs_terminal_expires_at",
                ):
                    self.assertIn(expected, job_idx)

                hb_idx = await db.worker_heartbeats.index_information()
                self.assertIn("ttl_worker_heartbeats_expires_at", hb_idx)

                audit_idx = await db.audit_logs.index_information()
                self.assertIn("uq_audit_logs_dedupe_key", audit_idx)

                # 2. Partial unique index uq_jobs_owner_idempotency:
                # Multiple docs WITHOUT idempotency_key coexist for the same owner.
                await db.forensic_jobs.insert_one({"_id": "j-no-key-1", "owner_id": "u1", "status": "queued", "created_at": now})
                await db.forensic_jobs.insert_one({"_id": "j-no-key-2", "owner_id": "u1", "status": "queued", "created_at": now})

                # Duplicate (owner_id, idempotency_key) is rejected by MongoDB 7.
                await db.forensic_jobs.insert_one({"_id": "j-key-1", "owner_id": "u1", "idempotency_key": "idem-live-0001", "status": "queued", "created_at": now})
                with self.assertRaises(DuplicateKeyError):
                    await db.forensic_jobs.insert_one({"_id": "j-key-2", "owner_id": "u1", "idempotency_key": "idem-live-0001", "status": "queued", "created_at": now})

                # Same idempotency_key under a different owner succeeds.
                await db.forensic_jobs.insert_one({"_id": "j-key-u2", "owner_id": "u2", "idempotency_key": "idem-live-0001", "status": "queued", "created_at": now})

                # 3. Partial unique index uq_audit_logs_dedupe_key:
                await db.audit_logs.insert_one({"_id": "a-no-dedupe-1", "action": "test", "timestamp": now})
                await db.audit_logs.insert_one({"_id": "a-no-dedupe-2", "action": "test", "timestamp": now})
                await db.audit_logs.insert_one({"_id": "a-dedupe-1", "action": "test", "dedupe_key": "job:live:1", "timestamp": now})
                with self.assertRaises(DuplicateKeyError):
                    await db.audit_logs.insert_one({"_id": "a-dedupe-2", "action": "test", "dedupe_key": "job:live:1", "timestamp": now})

                # 4. Real quota reservation, activation, idempotent release, and concurrent burst cap:
                burst_owner = "u-quota-live"

                async def _attempt_reserve(idx: int) -> str | int:
                    try:
                        return await reserve_active_job_slot(db, burst_owner, max_active=3, slot_id=f"slot-{idx}")
                    except HTTPException as exc:
                        return exc.status_code

                burst_results = await asyncio.gather(*[_attempt_reserve(i) for i in range(12)])
                reserved_ids = [r for r in burst_results if isinstance(r, str)]
                rejected_codes = [r for r in burst_results if isinstance(r, int)]
                self.assertEqual(len(reserved_ids), 3, f"Expected exactly 3 reservations, got {burst_results}")
                self.assertEqual(rejected_codes, [429] * 9)

                quota_doc = await db.user_job_quotas.find_one({"_id": burst_owner})
                self.assertEqual(len(quota_doc["slots"]), 3)

                # Promote and idempotently release one slot twice -> still 2 slots left
                await activate_job_slot(db, burst_owner, reserved_ids[0])
                await release_active_job_slot(db, burst_owner, reserved_ids[0])
                await release_active_job_slot(db, burst_owner, reserved_ids[0])
                quota_after = await db.user_job_quotas.find_one({"_id": burst_owner})
                self.assertEqual(len(quota_after["slots"]), 2)

                # 5. cancel_owned_job ReturnDocument.BEFORE preserves pre-update staging_ref & cleans vault
                cancel_owner = UserPublic(
                    id="u-cancel-live",
                    email="cancel-live@verishade.test",
                    full_name="Cancel Live",
                    role="user",
                    is_active=True,
                    email_verified=True,
                    discovery_approved=False,
                    elevated_evidence_access=False,
                    created_at=now,
                    updated_at=now,
                )
                cancel_job_id = str(uuid.uuid4())
                await reserve_active_job_slot(db, cancel_owner.id, max_active=3, slot_id=cancel_job_id)
                staging_ref = await store_staging_artifact(b"live-cancel-payload", content_type="image/jpeg")
                await db.forensic_jobs.insert_one(
                    {
                        "_id": cancel_job_id,
                        "owner_id": cancel_owner.id,
                        "status": "queued",
                        "stage": "queued",
                        "filename": "cancel.jpg",
                        "original_sha256": staging_ref["sha256"],
                        "staging_ref": staging_ref,
                        "attempt": 0,
                        "max_attempts": 3,
                        "completion_checkpoints": {"staging_cleaned": False},
                        "created_at": now,
                        "updated_at": now,
                        "expires_at": None,
                    }
                )
                await activate_job_slot(db, cancel_owner.id, cancel_job_id)
                cancelled = await cancel_owned_job(db, cancel_job_id, user=cancel_owner, request=None)  # type: ignore[arg-type]
                self.assertEqual(cancelled.status, "cancelled")

                stored_after = await db.forensic_jobs.find_one({"_id": cancel_job_id})
                self.assertIsNone(stored_after["staging_ref"])
                self.assertTrue(stored_after["completion_checkpoints"]["staging_cleaned"])
                self.assertIsNotNone(stored_after["expires_at"])

                cancel_quota = await db.user_job_quotas.find_one({"_id": cancel_owner.id})
                self.assertEqual(len(cancel_quota["slots"]), 0)

                # 6. R-H1a & R-H1b on real MongoDB 7:
                # Crash-interruption recovery (expired reserved/committing slot with existing queued job)
                rh_owner = "u-rh1-live"
                for idx in range(2):
                    jid = f"rh-live-active-{idx}"
                    await reserve_active_job_slot(db, rh_owner, max_active=3, slot_id=jid)
                    await db.forensic_jobs.insert_one(
                        {"_id": jid, "owner_id": rh_owner, "status": "queued", "created_at": now}
                    )
                    await activate_job_slot(db, rh_owner, jid)

                crashed_id = "rh-live-crashed"
                await reserve_active_job_slot(db, rh_owner, max_active=3, slot_id=crashed_id)
                self.assertTrue(await fence_and_begin_commit_slot(db, rh_owner, crashed_id))
                await db.forensic_jobs.insert_one(
                    {"_id": crashed_id, "owner_id": rh_owner, "status": "queued", "created_at": now}
                )
                # Expire the committing slot to simulate crash before activate_job_slot
                await db.user_job_quotas.update_one(
                    {"_id": rh_owner, "slots.slot_id": crashed_id},
                    {"$set": {"slots.$.reservation_expires_at": now - timedelta(seconds=120)}},
                )
                # Concurrent recovery on live MongoDB 7 promotes crashed_id to active (never prunes!)
                await asyncio.gather(
                    _reconcile_expired_reservations(db, rh_owner, datetime.now(timezone.utc)),
                    _reconcile_expired_reservations(db, rh_owner, datetime.now(timezone.utc)),
                )
                rh_q = await db.user_job_quotas.find_one({"_id": rh_owner})
                self.assertEqual(len(rh_q["slots"]), 3)
                promoted = next(s for s in rh_q["slots"] if s["slot_id"] == crashed_id)
                self.assertEqual(promoted["state"], "active")
                self.assertIsNone(promoted["reservation_expires_at"])

                # Quota cap remains enforced (429) after recovery
                with self.assertRaises(HTTPException) as cap_exc:
                    await reserve_active_job_slot(db, rh_owner, max_active=3, slot_id="rh-live-overflow")
                self.assertEqual(cap_exc.exception.status_code, 429)

                # R-H1b & F-H1: Expired reservation fencing + tombstone blocking stale insert on live MongoDB 7
                fence_owner = "u-rh1b-live"
                await reserve_active_job_slot(db, fence_owner, max_active=3, slot_id="rh-expired-fence")
                await db.user_job_quotas.update_one(
                    {"_id": fence_owner, "slots.slot_id": "rh-expired-fence"},
                    {"$set": {"slots.$.reservation_expires_at": now - timedelta(seconds=30)}},
                )
                self.assertFalse(await fence_and_begin_commit_slot(db, fence_owner, "rh-expired-fence"))

                # Expired committing slot with absent job -> concurrent reconcilers plant tombstone & free slot
                tomb_owner = "u-fh1-tomb-live"
                tomb_slot = "fh1-live-tomb-slot"
                await reserve_active_job_slot(db, tomb_owner, max_active=3, slot_id=tomb_slot)
                self.assertTrue(await fence_and_begin_commit_slot(db, tomb_owner, tomb_slot))
                await db.user_job_quotas.update_one(
                    {"_id": tomb_owner, "slots.slot_id": tomb_slot},
                    {"$set": {"slots.$.reservation_expires_at": now - timedelta(seconds=30)}},
                )
                await asyncio.gather(
                    _reconcile_expired_reservations(db, tomb_owner, datetime.now(timezone.utc)),
                    _reconcile_expired_reservations(db, tomb_owner, datetime.now(timezone.utc)),
                )
                tomb_doc = await db.forensic_jobs.find_one({"_id": tomb_slot})
                self.assertIsNotNone(tomb_doc)
                self.assertEqual(tomb_doc["status"], RESERVATION_TOMBSTONE_STATUS)
                # Permanent tombstone: expires_at MUST be None so ttl_jobs_terminal_expires_at never deletes it
                self.assertIsNone(tomb_doc["expires_at"])
                tomb_q = await db.user_job_quotas.find_one({"_id": tomb_owner})
                self.assertEqual(len(tomb_q["slots"]), 0)

                # Stale late insert_one with tomb_slot MUST fail with DuplicateKeyError on live MongoDB 7
                with self.assertRaises(DuplicateKeyError):
                    await db.forensic_jobs.insert_one(
                        {"_id": tomb_slot, "owner_id": tomb_owner, "status": "queued", "created_at": now}
                    )
                # Normal user listing query excludes tombstones
                visible = await db.forensic_jobs.find(
                    {"owner_id": tomb_owner, "status": {"$in": list(ALL_JOB_STATUSES)}}
                ).to_list(length=10)
                self.assertEqual(visible, [])
            finally:
                await client.drop_database(test_db_name)
                client.close()

        with tempfile.TemporaryDirectory(prefix="verishade_live_63c_vault_") as vault_tmp, patch.dict(
            os.environ,
            {
                "VERISHADE_VAULT_BACKEND": "local",
                "VERISHADE_VAULT_LOCAL_DIR": vault_tmp,
            },
            clear=False,
        ):
            asyncio.run(_verify_63c(vault_tmp))

    def test_live_redis_stage6_3c3_wakeup_queue_roundtrip(self):
        """Live Redis 7 verification of best-effort LPUSH -> BLPOP wake-up queue."""
        require_live_redis = os.getenv("VERISHADE_REQUIRE_LIVE_REDIS", "").lower() in {"1", "true", "yes"}
        from app.services.job_service import REDIS_JOB_WAKEUP_QUEUE
        from app.services.worker_service import pop_redis_wakeup_job_id

        async def _probe_and_roundtrip() -> str | None:
            client = redis_client
            prev = client.client
            try:
                if not await client.connect():
                    return None
                token_id = f"live-wakeup-{uuid.uuid4().hex[:10]}"
                await client.client.lpush(REDIS_JOB_WAKEUP_QUEUE, token_id)
                popped = await pop_redis_wakeup_job_id(client.client, timeout_seconds=2.0)
                return popped if popped == token_id else f"mismatch:{popped}"
            finally:
                await client.close()
                client.client = prev

        res = asyncio.run(_probe_and_roundtrip())
        if res is None:
            if require_live_redis:
                self.fail("VERISHADE_REQUIRE_LIVE_REDIS=1 is set, but Redis is not reachable.")
            self.skipTest("Live Redis instance is not running on configured REDIS_URL.")
        self.assertTrue(res.startswith("live-wakeup-"), f"Unexpected Redis wakeup result: {res}")

    def test_live_mongodb_stage6_3c3_worker_claim_fencing_and_recovery(self):
        """Live MongoDB 7 verification of concurrent worker claiming, C1 lease fencing, C6 shutdown release, and crash recovery."""
        require_live_mongo = os.getenv("VERISHADE_REQUIRE_LIVE_MONGO", "").lower() in {"1", "true", "yes"}
        test_db_name = f"verishade_live_63c3_{uuid.uuid4().hex[:10]}"

        async def _probe_mongo() -> bool:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            probe_client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=800, connectTimeoutMS=800)
            try:
                res = await probe_client.admin.command("ping")
                return bool(res.get("ok", 0))
            except Exception:
                return False
            finally:
                probe_client.close()

        if not asyncio.run(_probe_mongo()):
            if require_live_mongo:
                self.fail("VERISHADE_REQUIRE_LIVE_MONGO=1 is set, but MongoDB is not reachable.")
            self.skipTest("Live MongoDB service is not running locally; skipping live Stage 6.3C.3 worker verification.")

        from datetime import datetime, timedelta, timezone
        from app.db.indexes import ensure_security_indexes
        from app.services.artifact_vault import store_staging_artifact
        from app.services.job_service import activate_job_slot, reserve_active_job_slot
        from app.services.worker_service import (
            LeaseLostError,
            assert_active_lease,
            claim_next_job,
            execute_claimed_job,
            reclaim_expired_leases,
            record_worker_heartbeat,
            release_job_on_shutdown,
            remove_worker_heartbeat,
            renew_job_lease,
        )

        async def _verify_63c3() -> None:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=2000)
            db = client[test_db_name]
            now = datetime.now(timezone.utc)
            try:
                self.assertTrue(await ensure_security_indexes(db))

                # Seed owner user + durable queued job
                owner_id = str(uuid.uuid4())
                await db.users.insert_one(
                    {
                        "_id": owner_id,
                        "email": "worker-live@verishade.test",
                        "email_normalized": "worker-live@verishade.test",
                        "full_name": "Live Worker Owner",
                        "role": "user",
                        "is_active": True,
                        "email_verified": True,
                        "discovery_approved": False,
                        "elevated_evidence_access": False,
                        "created_at": now,
                        "updated_at": now,
                    }
                )
                job_id = str(uuid.uuid4())
                planned_inv_id = str(uuid.uuid4())
                img_bytes = _make_jpeg()
                staging_ref = await store_staging_artifact(img_bytes, content_type="image/jpeg")
                await reserve_active_job_slot(db, owner_id, max_active=5, slot_id=job_id)
                await db.forensic_jobs.insert_one(
                    {
                        "_id": job_id,
                        "job_type": "forensic_scan",
                        "owner_id": owner_id,
                        "case_id": None,
                        "status": "queued",
                        "stage": "queued",
                        "filename": "live_worker.jpg",
                        "suffix": ".jpg",
                        "declared_content_type": "image/jpeg",
                        "original_sha256": staging_ref["sha256"],
                        "original_md5": "0" * 32,
                        "original_size_bytes": len(img_bytes),
                        "staging_ref": staging_ref,
                        "attempt": 0,
                        "max_attempts": 3,
                        "next_retry_at": now,
                        "worker_id": None,
                        "lease_token": None,
                        "lease_generation": 0,
                        "lease_expires_at": None,
                        "planned_investigation_id": planned_inv_id,
                        "result_investigation_id": None,
                        "completion_checkpoints": {
                            "analysis_persisted": False,
                            "case_history_recorded": False,
                            "audit_recorded": False,
                            "staging_cleaned": False,
                        },
                        "error": None,
                        "request_id": "req-live-worker",
                        "created_at": now,
                        "started_at": None,
                        "updated_at": now,
                        "completed_at": None,
                        "expires_at": None,
                    }
                )
                await activate_job_slot(db, owner_id, job_id)

                # 1. 6 workers compete concurrently on live MongoDB 7 -> exactly 1 winner
                claims = await asyncio.gather(*[claim_next_job(db, f"live-w-{i}") for i in range(6)])
                winners = [c for c in claims if c is not None]
                self.assertEqual(len(winners), 1)
                claimed = winners[0]
                w_id = claimed["worker_id"]
                w_tok = claimed["lease_token"]
                w_gen = claimed["lease_generation"]

                # 2. C1 lease renewal succeeds for owner, fails for other worker
                self.assertTrue(
                    await renew_job_lease(db, job_id=job_id, worker_id=w_id, lease_token=w_tok, lease_generation=w_gen)
                )
                self.assertFalse(
                    await renew_job_lease(db, job_id=job_id, worker_id="other-w", lease_token=w_tok, lease_generation=w_gen)
                )

                # 3. C6 graceful shutdown bumps lease_generation & fences out old worker
                self.assertTrue(
                    await release_job_on_shutdown(db, job_id=job_id, worker_id=w_id, lease_token=w_tok, lease_generation=w_gen)
                )
                with self.assertRaises(LeaseLostError):
                    await assert_active_lease(db, job_id=job_id, worker_id=w_id, lease_token=w_tok, lease_generation=w_gen)

                # 4. Reclaim & execute to completion on live MongoDB 7
                claimed_2 = await claim_next_job(db, "live-w-final", now=datetime.now(timezone.utc) + timedelta(seconds=2))
                self.assertIsNotNone(claimed_2)
                self.assertGreater(claimed_2["lease_generation"], w_gen)

                # Simulate lease expiry + concurrent dual-sweeper recovery on live MongoDB 7
                await db.forensic_jobs.update_one(
                    {"_id": job_id},
                    {"$set": {"lease_expires_at": now - timedelta(seconds=10)}},
                )
                sweep_a, sweep_b = await asyncio.gather(
                    reclaim_expired_leases(db, jitter_fn=lambda lo, hi: 0.1),
                    reclaim_expired_leases(db, jitter_fn=lambda lo, hi: 0.1),
                )
                self.assertEqual(sweep_a["requeued"] + sweep_b["requeued"], 1)

                claimed_3 = await claim_next_job(db, "live-w-exec", now=datetime.now(timezone.utc) + timedelta(seconds=5))
                self.assertIsNotNone(claimed_3)
                outcome = await execute_claimed_job(db, claimed_3, worker_id="live-w-exec")
                self.assertEqual(outcome, "completed")

                final_job = await db.forensic_jobs.find_one({"_id": job_id})
                self.assertEqual(final_job["status"], "completed")
                self.assertEqual(final_job["result_investigation_id"], planned_inv_id)
                self.assertIsNone(final_job["staging_ref"])
                self.assertIsNotNone(await db.analyses.find_one({"_id": planned_inv_id}))
                self.assertEqual(len((await db.user_job_quotas.find_one({"_id": owner_id}))["slots"]), 0)

                # 5. Heartbeat upsert & cleanup
                await record_worker_heartbeat(db, "live-w-exec", active_jobs=0, concurrency=2)
                self.assertIsNotNone(await db.worker_heartbeats.find_one({"_id": "live-w-exec"}))
                await remove_worker_heartbeat(db, "live-w-exec")
                self.assertIsNone(await db.worker_heartbeats.find_one({"_id": "live-w-exec"}))
            finally:
                await client.drop_database(test_db_name)
                client.close()

        with tempfile.TemporaryDirectory(prefix="verishade_live_63c3_vault_") as vault_tmp, patch.dict(
            os.environ,
            {
                "VERISHADE_VAULT_BACKEND": "local",
                "VERISHADE_VAULT_LOCAL_DIR": vault_tmp,
                "VERISHADE_RETAIN_ORIGINALS": "false",
            },
            clear=False,
        ):
            asyncio.run(_verify_63c3())

    def test_live_mongodb_stage8_0_phash_bands_explain_and_backfill(self):
        """Live MongoDB 7 verification of Stage 8.0 IXSCAN query plans and idempotent backfill."""
        require_live_mongo = os.getenv("VERISHADE_REQUIRE_LIVE_MONGO", "").lower() in {"1", "true", "yes"}
        test_db_name = f"verishade_live_80_{uuid.uuid4().hex[:10]}"

        async def _probe_mongo() -> bool:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            probe_client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=800, connectTimeoutMS=800)
            try:
                res = await probe_client.admin.command("ping")
                return bool(res.get("ok", 0))
            except Exception:
                return False
            finally:
                probe_client.close()

        if not asyncio.run(_probe_mongo()):
            if require_live_mongo:
                self.fail("VERISHADE_REQUIRE_LIVE_MONGO=1 is set, but MongoDB is not reachable.")
            self.skipTest("Live MongoDB service is not running locally; skipping live Stage 8.0 explain verification.")

        from datetime import datetime, timedelta, timezone
        from pathlib import Path
        import sys
        from motor.motor_asyncio import AsyncIOMotorClient
        from app.db.indexes import ensure_security_indexes
        from app.services.image_similarity import compute_phash_bands, fetch_similarity_candidates

        repo_root = Path(__file__).resolve().parents[2]
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        from scripts.backfill_phash_bands import backfill_phash_bands

        def _collect_plan_info(node: object, stages: list[str], indexes: set[str]) -> None:
            if isinstance(node, dict):
                if "stage" in node:
                    stages.append(str(node["stage"]))
                if "indexName" in node:
                    indexes.add(str(node["indexName"]))
                for key in ("executionStages", "winningPlan", "queryPlan", "inputStage"):
                    if key in node:
                        _collect_plan_info(node[key], stages, indexes)
                for key in ("inputStages", "shards", "stages"):
                    if isinstance(node.get(key), list):
                        for child in node[key]:
                            _collect_plan_info(child, stages, indexes)

        async def _verify_80() -> None:
            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=3000, tz_aware=True)
            db = client[test_db_name]
            try:
                self.assertTrue(await ensure_security_indexes(db))
                idx_info = await db.analyses.index_information()
                self.assertIn("ix_analyses_owner_phash_bands", idx_info)
                self.assertIn("ix_analyses_owner_sha256", idx_info)

                base_ts = datetime(2026, 12, 1, tzinfo=timezone.utc)
                target_hash = "0f1e2d3c4b5a6978"
                target_bands = compute_phash_bands(target_hash)
                docs = []
                for i in range(40):
                    h = target_hash if i == 5 else f"{(0x1000000000000000 + i * 0x1000100010001):016x}"
                    doc = {
                        "_id": f"inv-{i:04d}",
                        "owner_id": "owner-80" if i < 30 else "owner-other",
                        "filename": f"img_{i}.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": base_ts + timedelta(seconds=i),
                        "metadata": {
                            "hashes": {"sha256": f"{i:064x}"},
                            "forensics": {"perceptual_hash": h},
                        },
                    }
                    if i >= 10:
                        doc["metadata"]["forensics"]["phash_bands"] = compute_phash_bands(h)
                    docs.append(doc)
                await db.analyses.insert_many(docs)

                # 1. Verify dry-run + live backfill + idempotence on real MongoDB 7
                dry = await backfill_phash_bands(db, batch_size=5, dry_run=True)
                self.assertEqual(dry["updated"], 10)
                live = await backfill_phash_bands(db, batch_size=5, dry_run=False)
                self.assertEqual(live["updated"], 10)
                self.assertEqual(live["failed"], 0)
                noop = await backfill_phash_bands(db, batch_size=5, dry_run=False)
                self.assertEqual(noop["updated"], 0)

                # 2. Verify IXSCAN on ix_analyses_owner_phash_bands via explain("executionStats")
                band_explain = await db.command({
                    "explain": {
                        "find": "analyses",
                        "filter": {
                            "owner_id": "owner-80",
                            "metadata.forensics.phash_bands": {"$in": target_bands},
                        },
                        "sort": {"upload_timestamp": -1, "_id": -1},
                        "limit": 1001,
                    },
                    "verbosity": "executionStats",
                })
                band_stages: list[str] = []
                band_indexes: set[str] = set()
                _collect_plan_info(band_explain.get("executionStats", {}), band_stages, band_indexes)
                self.assertIn("IXSCAN", band_stages)
                self.assertNotIn("COLLSCAN", band_stages)
                self.assertIn("ix_analyses_owner_phash_bands", band_indexes)

                # 3. Verify IXSCAN on ix_analyses_owner_sha256 via explain("executionStats")
                sha_explain = await db.command({
                    "explain": {
                        "find": "analyses",
                        "filter": {
                            "owner_id": "owner-80",
                            "metadata.hashes.sha256": f"{5:064x}",
                        },
                        "sort": {"upload_timestamp": -1, "_id": -1},
                        "limit": 20,
                    },
                    "verbosity": "executionStats",
                })
                sha_stages: list[str] = []
                sha_indexes: set[str] = set()
                _collect_plan_info(sha_explain.get("executionStats", {}), sha_stages, sha_indexes)
                self.assertIn("IXSCAN", sha_stages)
                self.assertNotIn("COLLSCAN", sha_stages)
                self.assertIn("ix_analyses_owner_sha256", sha_indexes)

                # 4. Verify live fetch_similarity_candidates finds inv-0005 and isolates owner-other
                cands, trunc = await fetch_similarity_candidates(
                    db, "owner-80", sha256=f"{5:064x}", image_hash=target_hash, image_mime_types=("image/jpeg",)
                )
                self.assertFalse(trunc)
                self.assertIn("inv-0005", [c["_id"] for c in cands])
                self.assertTrue(all(c["_id"] < "inv-0030" for c in cands))
            finally:
                await client.drop_database(test_db_name)
                client.close()

        asyncio.run(_verify_80())

    def test_live_mongodb_stage8_1_batch_orchestration_and_indexes(self):
        """Live standalone MongoDB 7 verification of Stage 8.1 indexes, atomic K-slot quota, idempotency, and reconciliation."""
        require_live_mongo = os.getenv("VERISHADE_REQUIRE_LIVE_MONGO", "").lower() in {"1", "true", "yes"}
        test_db_name = f"verishade_live_81_{uuid.uuid4().hex[:10]}"

        async def _probe_mongo() -> bool:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            probe_client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=800, connectTimeoutMS=800)
            try:
                res = await probe_client.admin.command("ping")
                return bool(res.get("ok", 0))
            except Exception:
                return False
            finally:
                probe_client.close()

        if not asyncio.run(_probe_mongo()):
            if require_live_mongo:
                self.fail("VERISHADE_REQUIRE_LIVE_MONGO=1 is set, but MongoDB is not reachable.")
            self.skipTest("Live MongoDB service is not running locally; skipping live Stage 8.1 batch verification.")

        from datetime import datetime, timedelta, timezone
        from fastapi import HTTPException
        from motor.motor_asyncio import AsyncIOMotorClient
        from pymongo.errors import DuplicateKeyError
        from app.db.indexes import ensure_security_indexes
        from app.services.batch_service import (
            BATCH_RECONCILE_THRESHOLD_SECONDS,
            reconcile_stale_committing_batches,
        )
        from app.services.job_service import (
            RESERVATION_TOMBSTONE_STATUS,
            reserve_active_job_slots,
        )

        async def _verify_81() -> None:
            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=3000, tz_aware=True)
            db = client[test_db_name]
            try:
                self.assertTrue(await ensure_security_indexes(db))
                batch_idx = await db.case_batches.index_information()
                job_idx = await db.forensic_jobs.index_information()
                self.assertIn("uq_case_batches_owner_idempotency", batch_idx)
                self.assertIn("ix_case_batches_owner_case_created", batch_idx)
                self.assertIn("ix_case_batches_committing_created", batch_idx)
                self.assertIn("ix_jobs_owner_batch_created", job_idx)

                # 1. Verify standalone atomic K-slot reservation under concurrency (zero transactions)
                r1, r2 = await asyncio.gather(
                    reserve_active_job_slots(db, "owner-81", 4, ["s1", "s2", "s3"]),
                    reserve_active_job_slots(db, "owner-81", 4, ["s4", "s5", "s6"]),
                    return_exceptions=True,
                )
                ok_res = [r for r in (r1, r2) if isinstance(r, list)]
                err_res = [r for r in (r1, r2) if isinstance(r, HTTPException)]
                self.assertEqual(len(ok_res), 1)
                self.assertEqual(len(err_res), 1)
                self.assertEqual(err_res[0].status_code, 429)

                # 2. Verify unique owner-scoped idempotency index on case_batches
                now = datetime.now(timezone.utc)
                await db.case_batches.insert_one({
                    "_id": "batch-1",
                    "owner_id": "owner-81",
                    "case_id": "case-1",
                    "idempotency_key": "live-idem-key-1",
                    "status": "active",
                    "created_at": now,
                    "updated_at": now,
                })
                with self.assertRaises(DuplicateKeyError):
                    await db.case_batches.insert_one({
                        "_id": "batch-2",
                        "owner_id": "owner-81",
                        "case_id": "case-1",
                        "idempotency_key": "live-idem-key-1",
                        "status": "active",
                        "created_at": now,
                        "updated_at": now,
                    })

                # 3. Verify live stale committing batch reconciliation (promotes live, tombstones missing)
                stale_ts = now - timedelta(seconds=BATCH_RECONCILE_THRESHOLD_SECONDS + 10)
                await db.user_job_quotas.update_one(
                    {"_id": "owner-rec"},
                    {"$set": {
                        "slots": [
                            {"slot_id": "live-j1", "state": "committing", "reserved_at": stale_ts, "reservation_expires_at": now - timedelta(seconds=1)},
                            {"slot_id": "live-j2", "state": "reserved", "reserved_at": stale_ts, "reservation_expires_at": now - timedelta(seconds=1)},
                        ],
                        "updated_at": stale_ts,
                    }},
                    upsert=True,
                )
                await db.forensic_jobs.insert_one({
                    "_id": "live-j1", "owner_id": "owner-rec", "batch_id": "batch-stale", "status": "queued", "stage": "queued", "created_at": stale_ts,
                })
                await db.case_batches.insert_one({
                    "_id": "batch-stale",
                    "owner_id": "owner-rec",
                    "case_id": None,
                    "status": "committing",
                    "expected_job_ids": ["live-j1", "live-j2"],
                    "expected_items": [{"job_id": "live-j1", "filename": "a.png"}, {"job_id": "live-j2", "filename": "b.png"}],
                    "rejected_files": [],
                    "created_at": stale_ts,
                    "updated_at": stale_ts,
                })
                rec = await reconcile_stale_committing_batches(db, owner_id="owner-rec", now=now)
                self.assertEqual(rec["reconciled_batches"], 1)
                self.assertEqual(rec["promoted_active"], 1)
                self.assertEqual(rec["tombstoned"], 1)
                tomb = await db.forensic_jobs.find_one({"_id": "live-j2"})
                self.assertEqual(tomb["status"], RESERVATION_TOMBSTONE_STATUS)
                qdoc = await db.user_job_quotas.find_one({"_id": "owner-rec"})
                self.assertEqual(len(qdoc["slots"]), 1)
                self.assertEqual(qdoc["slots"][0]["slot_id"], "live-j1")
                self.assertEqual(qdoc["slots"][0]["state"], "active")
            finally:
                await client.drop_database(test_db_name)
                client.close()

        asyncio.run(_verify_81())

    def test_live_mongodb_stage8_1_true_process_crash_recovery(self):
        """Live standalone MongoDB 7 test proving recovery across all 5 boundaries after abrupt os._exit(137)."""
        require_live_mongo = os.getenv("VERISHADE_REQUIRE_LIVE_MONGO", "").lower() in {"1", "true", "yes"}
        test_db_name = f"verishade_live_81_crash_{uuid.uuid4().hex[:10]}"

        async def _probe_mongo() -> bool:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            probe_client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=800, connectTimeoutMS=800)
            try:
                res = await probe_client.admin.command("ping")
                return bool(res.get("ok", 0))
            except Exception:
                return False
            finally:
                probe_client.close()

        if not asyncio.run(_probe_mongo()):
            if require_live_mongo:
                self.fail("VERISHADE_REQUIRE_LIVE_MONGO=1 is set, but MongoDB is not reachable.")
            self.skipTest("Live MongoDB service is not running locally; skipping live process-crash recovery test.")

        import subprocess
        import sys
        from datetime import datetime, timedelta, timezone
        from pathlib import Path
        from motor.motor_asyncio import AsyncIOMotorClient
        from app.db.indexes import ensure_security_indexes
        from app.services.job_service import RESERVATION_TOMBSTONE_STATUS
        from app.worker import ForensicWorkerRunner

        mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
        backend_dir = str(Path(__file__).resolve().parents[1])

        child_script = """
import asyncio, os, sys
from datetime import datetime, timezone
from motor.motor_asyncio import AsyncIOMotorClient
from app.services.job_service import (
    activate_job_slot,
    fence_and_begin_commit_slot,
    reserve_active_job_slots,
)

async def run():
    mongo_url, db_name, boundary = sys.argv[1], sys.argv[2], sys.argv[3]
    client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=3000, tz_aware=True)
    db = client[db_name]
    now = datetime.now(timezone.utc)
    owner = f"owner-{boundary}"
    s1, s2 = f"{boundary}-j1", f"{boundary}-j2"
    batch_id = f"batch-{boundary}"

    await reserve_active_job_slots(db, owner, 5, [s1, s2])
    if boundary == "b1_after_quota":
        os._exit(137)

    await db.case_batches.insert_one({
        "_id": batch_id,
        "schema_version": 1,
        "owner_id": owner,
        "case_id": None,
        "status": "committing",
        "reservation_state": "reserved",
        "expected_job_ids": [s1, s2],
        "expected_items": [{"job_id": s1, "filename": "a.png"}, {"job_id": s2, "filename": "b.png"}],
        "rejected_files": [],
        "created_at": now,
        "updated_at": now,
    })
    if boundary == "b2_after_batch_insert":
        os._exit(137)

    await fence_and_begin_commit_slot(db, owner, s1)
    await db.forensic_jobs.insert_one({
        "_id": s1, "owner_id": owner, "batch_id": batch_id,
        "status": "queued", "stage": "queued", "filename": "a.png", "created_at": now,
    })
    if boundary == "b3_partial_job_insert":
        await activate_job_slot(db, owner, s1)
        os._exit(137)

    await fence_and_begin_commit_slot(db, owner, s2)
    await db.forensic_jobs.insert_one({
        "_id": s2, "owner_id": owner, "batch_id": batch_id,
        "status": "queued", "stage": "queued", "filename": "b.png", "created_at": now,
    })
    if boundary == "b4_all_jobs_before_promo":
        os._exit(137)

    await activate_job_slot(db, owner, s1)
    if boundary == "b5_partial_promo":
        os._exit(137)

asyncio.run(run())
"""

        async def _verify_crash_recovery() -> None:
            client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=3000, tz_aware=True)
            db = client[test_db_name]
            try:
                self.assertTrue(await ensure_security_indexes(db))

                boundaries = [
                    "b1_after_quota",
                    "b2_after_batch_insert",
                    "b3_partial_job_insert",
                    "b4_all_jobs_before_promo",
                    "b5_partial_promo",
                ]
                env = dict(os.environ)
                env["PYTHONPATH"] = backend_dir

                # Spawn a separate OS process for each boundary and terminate abruptly with os._exit(137)
                for b in boundaries:
                    proc = subprocess.run(
                        [sys.executable, "-c", child_script, mongo_url, test_db_name, b],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(proc.returncode, 137, f"Boundary {b} stderr={proc.stderr}")

                # Fresh worker instance runs periodic reconciliation after 60s threshold (ZERO user polling)
                future_now = datetime.now(timezone.utc) + timedelta(seconds=65)
                runner_a = ForensicWorkerRunner(db=db, worker_id="w-fresh-a", concurrency=1)
                runner_b = ForensicWorkerRunner(db=db, worker_id="w-fresh-b", concurrency=1)
                await asyncio.gather(
                    runner_a.run_periodic_batch_reconciliation(now=future_now, force=True),
                    runner_b.run_periodic_batch_reconciliation(now=future_now, force=True),
                )

                # B1: crashed after quota reserve (no batch doc) -> both slots tombstoned & released
                q1 = await db.user_job_quotas.find_one({"_id": "owner-b1_after_quota"})
                self.assertEqual(len(q1["slots"]), 0)
                for sid in ("b1_after_quota-j1", "b1_after_quota-j2"):
                    self.assertEqual((await db.forensic_jobs.find_one({"_id": sid}))["status"], RESERVATION_TOMBSTONE_STATUS)

                # B2: crashed after batch insert (0 jobs) -> batch reconciled, both slots tombstoned & released
                self.assertEqual((await db.case_batches.find_one({"_id": "batch-b2_after_batch_insert"}))["status"], "reconciled")
                self.assertEqual(len((await db.user_job_quotas.find_one({"_id": "owner-b2_after_batch_insert"}))["slots"]), 0)
                for sid in ("b2_after_batch_insert-j1", "b2_after_batch_insert-j2"):
                    self.assertEqual((await db.forensic_jobs.find_one({"_id": sid}))["status"], RESERVATION_TOMBSTONE_STATUS)

                # B3: partial job insert (j1 active, j2 missing) -> j1 kept active, j2 tombstoned & released
                self.assertEqual((await db.case_batches.find_one({"_id": "batch-b3_partial_job_insert"}))["status"], "reconciled")
                q3 = await db.user_job_quotas.find_one({"_id": "owner-b3_partial_job_insert"})
                self.assertEqual([(s["slot_id"], s["state"]) for s in q3["slots"]], [("b3_partial_job_insert-j1", "active")])
                self.assertEqual((await db.forensic_jobs.find_one({"_id": "b3_partial_job_insert-j2"}))["status"], RESERVATION_TOMBSTONE_STATUS)

                # B4: all jobs inserted before promotion -> BOTH promoted to active (never released!)
                self.assertEqual((await db.case_batches.find_one({"_id": "batch-b4_all_jobs_before_promo"}))["status"], "reconciled")
                q4 = await db.user_job_quotas.find_one({"_id": "owner-b4_all_jobs_before_promo"})
                self.assertEqual(sorted((s["slot_id"], s["state"]) for s in q4["slots"]), [
                    ("b4_all_jobs_before_promo-j1", "active"),
                    ("b4_all_jobs_before_promo-j2", "active"),
                ])

                # B5: partial promotion (j1 active, j2 committing) -> BOTH active (never released!)
                self.assertEqual((await db.case_batches.find_one({"_id": "batch-b5_partial_promo"}))["status"], "reconciled")
                q5 = await db.user_job_quotas.find_one({"_id": "owner-b5_partial_promo"})
                self.assertEqual(sorted((s["slot_id"], s["state"]) for s in q5["slots"]), [
                    ("b5_partial_promo-j1", "active"),
                    ("b5_partial_promo-j2", "active"),
                ])

                # Repeated sweep is 100% idempotent
                again = await runner_a.run_periodic_batch_reconciliation(now=future_now, force=True)
                self.assertEqual(again["reconciled_batches"], 0)
            finally:
                await client.drop_database(test_db_name)
                client.close()

        asyncio.run(_verify_crash_recovery())

    def test_live_mongodb_stage8_2_evidence_graph_query_plan_and_isolation(self):
        """Live standalone MongoDB 7 verification of Stage 8.2 Evidence Graph IXSCAN, isolation, caps, and on-demand updates."""
        require_live_mongo = os.getenv("VERISHADE_REQUIRE_LIVE_MONGO", "").lower() in {"1", "true", "yes"}
        test_db_name = f"verishade_live_82_{uuid.uuid4().hex[:10]}"

        async def _probe_mongo() -> bool:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            probe_client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=800, connectTimeoutMS=800)
            try:
                res = await probe_client.admin.command("ping")
                return bool(res.get("ok", 0))
            except Exception:
                return False
            finally:
                probe_client.close()

        if not asyncio.run(_probe_mongo()):
            if require_live_mongo:
                self.fail("VERISHADE_REQUIRE_LIVE_MONGO=1 is set, but MongoDB is not reachable.")
            self.skipTest("Live MongoDB service is not running locally; skipping Stage 8.2 live graph verification.")

        from datetime import datetime, timedelta, timezone
        from fastapi import HTTPException
        from starlette.requests import Request as StarletteRequest
        from app.db.indexes import ensure_security_indexes
        from app.models.security import UserPublic
        from app.services.evidence_graph import (
            GRAPH_ANALYSIS_PROJECTION,
            MAX_GRAPH_EDGES,
            MAX_GRAPH_NODES,
            build_case_evidence_graph,
        )

        async def _verify_stage82() -> None:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=2000)
            db = client[test_db_name]
            now = datetime.now(timezone.utc)
            dummy_req = StarletteRequest({"type": "http", "method": "GET", "path": "/api/v1/cases/test/graph", "headers": []})
            owner_a = UserPublic(
                id="owner-82-a",
                email="owner82a@verishade.test",
                full_name="Owner 82A",
                role="analyst",
                is_active=True,
                email_verified=True,
                created_at=now,
                updated_at=now,
            )
            owner_b = UserPublic(
                id="owner-82-b",
                email="owner82b@verishade.test",
                full_name="Owner 82B",
                role="analyst",
                is_active=True,
                email_verified=True,
                created_at=now,
                updated_at=now,
            )
            try:
                self.assertTrue(await ensure_security_indexes(db))

                case_a1 = "case-82-alpha"
                case_a2 = "case-82-beta"
                case_archived = "case-82-archived"
                await db.cases.insert_many([
                    {"_id": case_a1, "owner_id": owner_a.id, "title": "Alpha", "status": "open", "created_at": now, "updated_at": now},
                    {"_id": case_a2, "owner_id": owner_a.id, "title": "Beta", "status": "open", "created_at": now, "updated_at": now},
                    {"_id": case_archived, "owner_id": owner_a.id, "title": "Archived", "status": "archived", "created_at": now, "updated_at": now},
                ])

                # Insert 105 owned docs in case_a1 (exceeds MAX_GRAPH_NODES=100), plus cross-case and cross-owner docs
                sha_common = "a" * 64
                bulk_docs = [
                    {
                        "_id": f"a1-inv-{idx:03d}",
                        "owner_id": owner_a.id,
                        "case_id": case_a1,
                        "filename": f"img-{idx:03d}.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": now + timedelta(seconds=idx),
                        "trust_score": 55.0,
                        "verdict": "Inconclusive",
                        "metadata": {"hashes": {"sha256": sha_common}},
                        "provenance": {"manifest_found": False},
                        "discovery": {},
                    }
                    for idx in range(MAX_GRAPH_NODES + 5)
                ]
                bulk_docs.append({
                    "_id": "a2-cross-case",
                    "owner_id": owner_a.id,
                    "case_id": case_a2,
                    "filename": "other-case.jpg",
                    "file_type": "image/jpeg",
                    "upload_timestamp": now + timedelta(seconds=500),
                    "trust_score": 55.0,
                    "verdict": "Inconclusive",
                    "metadata": {"hashes": {"sha256": sha_common}},
                })
                bulk_docs.append({
                    "_id": "b-cross-owner",
                    "owner_id": owner_b.id,
                    "case_id": case_a1,
                    "filename": "other-owner.jpg",
                    "file_type": "image/jpeg",
                    "upload_timestamp": now + timedelta(seconds=501),
                    "trust_score": 55.0,
                    "verdict": "Inconclusive",
                    "metadata": {"hashes": {"sha256": sha_common}},
                })
                await db.analyses.insert_many(bulk_docs)

                # 1. Verify IXSCAN on ix_analyses_owner_case_uploaded_id via explain("executionStats")
                explain = await (
                    db.analyses.find({"owner_id": owner_a.id, "case_id": case_a1}, GRAPH_ANALYSIS_PROJECTION)
                    .sort([("upload_timestamp", -1), ("_id", -1)])
                    .limit(MAX_GRAPH_NODES + 1)
                    .explain()
                )
                plan_str = str(explain)
                self.assertIn("IXSCAN", plan_str)
                self.assertIn("ix_analyses_owner_case_uploaded_id", plan_str)

                # 2. Verify hard caps, truncation disclosure, and zero cross-case / cross-owner leakage
                graph = await build_case_evidence_graph(db, case_a1, user=owner_a, request=dummy_req)
                self.assertEqual(len(graph.nodes), MAX_GRAPH_NODES)
                self.assertEqual(len(graph.edges), MAX_GRAPH_EDGES)
                self.assertTrue(graph.truncation.nodes_truncated)
                self.assertTrue(graph.truncation.edges_truncated)
                node_ids = {n.id for n in graph.nodes}
                self.assertNotIn("a2-cross-case", node_ids)
                self.assertNotIn("b-cross-owner", node_ids)
                for edge in graph.edges:
                    self.assertIn(edge.source, node_ids)
                    self.assertIn(edge.target, node_ids)

                # 3. Verify owner isolation (404) and archived case rejection (400)
                with self.assertRaises(HTTPException) as ctx_b:
                    await build_case_evidence_graph(db, case_a1, user=owner_b, request=dummy_req)
                self.assertEqual(ctx_b.exception.status_code, 404)

                with self.assertRaises(HTTPException) as ctx_arch:
                    await build_case_evidence_graph(db, case_archived, user=owner_a, request=dummy_req)
                self.assertEqual(ctx_arch.exception.status_code, 400)

                # 4. Verify immediate reflection of detach/delete in case_a2 (on-demand, no persisted edges)
                await db.analyses.insert_one({
                    "_id": "a2-pair",
                    "owner_id": owner_a.id,
                    "case_id": case_a2,
                    "filename": "pair.jpg",
                    "file_type": "image/jpeg",
                    "upload_timestamp": now + timedelta(seconds=502),
                    "trust_score": 55.0,
                    "verdict": "Inconclusive",
                    "metadata": {"hashes": {"sha256": sha_common}},
                })
                g_before = await build_case_evidence_graph(db, case_a2, user=owner_a, request=dummy_req)
                self.assertEqual(len(g_before.edges), 1)

                await db.analyses.update_one({"_id": "a2-pair"}, {"$set": {"case_id": None}})
                g_after_detach = await build_case_evidence_graph(db, case_a2, user=owner_a, request=dummy_req)
                self.assertEqual(len(g_after_detach.nodes), 1)
                self.assertEqual(g_after_detach.edges, [])

                await db.analyses.delete_one({"_id": "a2-cross-case"})
                g_after_delete = await build_case_evidence_graph(db, case_a2, user=owner_a, request=dummy_req)
                self.assertEqual(g_after_delete.nodes, [])
                self.assertEqual(g_after_delete.edges, [])
            finally:
                await client.drop_database(test_db_name)
                client.close()

        asyncio.run(_verify_stage82())

    def test_live_mongodb_stage8_3_portable_package_export_and_offline_verify(self):
        """Live standalone MongoDB 7 verification of Stage 8.3 Portable Package export, isolation, vault integrity, and offline CLI verification."""
        require_live_mongo = os.getenv("VERISHADE_REQUIRE_LIVE_MONGO", "").lower() in {"1", "true", "yes"}
        test_db_name = f"verishade_live_83_{uuid.uuid4().hex[:10]}"

        async def _probe_mongo() -> bool:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            probe_client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=800, connectTimeoutMS=800)
            try:
                res = await probe_client.admin.command("ping")
                return bool(res.get("ok", 0))
            except Exception:
                return False
            finally:
                probe_client.close()

        if not asyncio.run(_probe_mongo()):
            if require_live_mongo:
                self.fail("VERISHADE_REQUIRE_LIVE_MONGO=1 is set, but MongoDB is not reachable.")
            self.skipTest("Live MongoDB service is not running locally; skipping Stage 8.3 live package verification.")

        from datetime import datetime, timezone
        import hashlib
        import json
        import subprocess
        import sys
        import zipfile
        from fastapi import HTTPException
        from starlette.requests import Request as StarletteRequest
        from app.db.indexes import ensure_security_indexes
        from app.models.security import UserPublic
        from app.services.artifact_vault import store_artifact
        from app.services.evidence_package import cleanup_temp_file, export_case_evidence_package

        verifier_script = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "verify_evidence_package.py")
        )

        async def _verify_stage83(vault_dir: str) -> None:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=2000)
            db = client[test_db_name]
            now = datetime.now(timezone.utc)
            dummy_req = StarletteRequest({"type": "http", "method": "POST", "path": "/api/v1/cases/test/export-package", "headers": []})
            owner_a = UserPublic(
                id="owner-83-a",
                email="owner83a@verishade.test",
                full_name="Owner 83A",
                role="analyst",
                is_active=True,
                email_verified=True,
                created_at=now,
                updated_at=now,
            )
            owner_b = UserPublic(
                id="owner-83-b",
                email="owner83b@verishade.test",
                full_name="Owner 83B",
                role="analyst",
                is_active=True,
                email_verified=True,
                created_at=now,
                updated_at=now,
            )
            prev_vault = os.environ.get("VERISHADE_VAULT_LOCAL_DIR")
            os.environ["VERISHADE_VAULT_LOCAL_DIR"] = vault_dir
            exported_path = None
            try:
                self.assertTrue(await ensure_security_indexes(db))

                case_a = "case-83-live"
                case_other = "case-83-other"
                case_arch = "case-83-archived"
                await db.cases.insert_many([
                    {"_id": case_a, "owner_id": owner_a.id, "title": "Live Export Case", "status": "open", "created_at": now, "updated_at": now},
                    {"_id": case_other, "owner_id": owner_a.id, "title": "Other Case", "status": "open", "created_at": now, "updated_at": now},
                    {"_id": case_arch, "owner_id": owner_a.id, "title": "Archived", "status": "archived", "created_at": now, "updated_at": now},
                ])

                preview_bytes = b"\xff\xd8\xff\xe0live-mongo-83-preview\xff\xd9"
                preview_ref = await store_artifact(preview_bytes, content_type="image/jpeg", artifact_kind="preview")

                await db.analyses.insert_many([
                    {
                        "_id": "live-83-owned",
                        "owner_id": owner_a.id,
                        "case_id": case_a,
                        "filename": "photo.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": now,
                        "trust_score": 50.0,
                        "verdict": "Inconclusive",
                        "metadata": {"hashes": {"sha256": hashlib.sha256(preview_bytes).hexdigest()}},
                        "artifacts": {"preview": preview_ref},
                        "provenance": {"manifest_found": False},
                        "discovery": {},
                    },
                    {
                        "_id": "live-83-cross-case",
                        "owner_id": owner_a.id,
                        "case_id": case_other,
                        "filename": "other.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": now,
                        "trust_score": 50.0,
                        "verdict": "Inconclusive",
                        "metadata": {},
                        "artifacts": {},
                    },
                    {
                        "_id": "live-83-cross-owner",
                        "owner_id": owner_b.id,
                        "case_id": case_a,
                        "filename": "sneaky.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": now,
                        "trust_score": 50.0,
                        "verdict": "Inconclusive",
                        "metadata": {},
                        "artifacts": {},
                    },
                ])

                # Non-owner -> 404; archived -> 400
                with self.assertRaises(HTTPException) as ctx_b:
                    await export_case_evidence_package(db, case_a, user=owner_b, request=dummy_req)
                self.assertEqual(ctx_b.exception.status_code, 404)

                with self.assertRaises(HTTPException) as ctx_arch:
                    await export_case_evidence_package(db, case_arch, user=owner_a, request=dummy_req)
                self.assertEqual(ctx_arch.exception.status_code, 400)

                # Export succeeds and passes isolated offline verifier CLI
                exported = await export_case_evidence_package(db, case_a, user=owner_a, request=dummy_req)
                exported_path = exported.temp_path
                self.assertEqual(exported.investigation_count, 1)

                env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
                proc = subprocess.run(
                    [sys.executable, verifier_script, exported.temp_path, "--json"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                ver = json.loads(proc.stdout)
                self.assertTrue(ver["valid"], ver)
                self.assertEqual(ver["manifest_sha256"], exported.manifest_sha256)

                with zipfile.ZipFile(exported.temp_path, "r") as zf:
                    names = set(zf.namelist())
                    self.assertIn("evidence/live-83-owned/artifacts/preview.jpg", names)
                    self.assertFalse(any("live-83-cross-case" in n for n in names))
                    self.assertFalse(any("live-83-cross-owner" in n for n in names))
            finally:
                cleanup_temp_file(exported_path)
                if prev_vault is None:
                    os.environ.pop("VERISHADE_VAULT_LOCAL_DIR", None)
                else:
                    os.environ["VERISHADE_VAULT_LOCAL_DIR"] = prev_vault
                await client.drop_database(test_db_name)
                client.close()

        with tempfile.TemporaryDirectory() as vault_tmp:
            asyncio.run(_verify_stage83(vault_tmp))

    def test_live_mongodb_stage8_4_case_timeline_ixscan_isolation_and_authority(self):
        """Live standalone MongoDB 7 verification of Stage 8.4 Case Timeline IXSCAN, isolation, authority filter, and on-demand updates."""
        require_live_mongo = os.getenv("VERISHADE_REQUIRE_LIVE_MONGO", "").lower() in {"1", "true", "yes"}
        test_db_name = f"verishade_live_84_{uuid.uuid4().hex[:10]}"

        async def _probe_mongo() -> bool:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            probe_client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=800, connectTimeoutMS=800)
            try:
                res = await probe_client.admin.command("ping")
                return bool(res.get("ok", 0))
            except Exception:
                return False
            finally:
                probe_client.close()

        if not asyncio.run(_probe_mongo()):
            if require_live_mongo:
                self.fail("VERISHADE_REQUIRE_LIVE_MONGO=1 is set, but MongoDB is not reachable.")
            self.skipTest("Live MongoDB service is not running locally; skipping Stage 8.4 live timeline verification.")

        from datetime import datetime, timezone
        from fastapi import HTTPException
        from starlette.requests import Request as StarletteRequest
        from app.db.indexes import ensure_security_indexes
        from app.models.security import UserPublic
        from app.services.case_timeline import (
            MAX_TIMELINE_ANALYSES,
            MAX_TIMELINE_BATCHES,
            TIMELINE_ANALYSIS_PROJECTION,
            TIMELINE_BATCH_PROJECTION,
            build_case_timeline,
        )

        async def _verify_stage84() -> None:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=2000)
            db = client[test_db_name]
            now = datetime.now(timezone.utc)
            dummy_req = StarletteRequest({"type": "http", "method": "GET", "path": "/api/v1/cases/test/timeline", "headers": []})
            owner_a = UserPublic(
                id="owner-84-a",
                email="owner84a@verishade.test",
                full_name="Owner 84A",
                role="analyst",
                is_active=True,
                email_verified=True,
                created_at=now,
                updated_at=now,
            )
            owner_b = UserPublic(
                id="owner-84-b",
                email="owner84b@verishade.test",
                full_name="Owner 84B",
                role="analyst",
                is_active=True,
                email_verified=True,
                created_at=now,
                updated_at=now,
            )
            try:
                self.assertTrue(await ensure_security_indexes(db))

                case_a = "case-84-live"
                case_other = "case-84-other"
                case_arch = "case-84-archived"
                await db.cases.insert_many([
                    {
                        "_id": case_a,
                        "owner_id": owner_a.id,
                        "title": "Timeline Live Case",
                        "status": "open",
                        "created_at": now,
                        "updated_at": now,
                        "history": [{"timestamp": now, "action": "case_created", "detail": "Created live case."}],
                    },
                    {"_id": case_other, "owner_id": owner_a.id, "title": "Other", "status": "open", "created_at": now, "updated_at": now},
                    {"_id": case_arch, "owner_id": owner_a.id, "title": "Archived", "status": "archived", "created_at": now, "updated_at": now},
                ])
                await db.analyses.insert_many([
                    {
                        "_id": "live-84-owned",
                        "owner_id": owner_a.id,
                        "case_id": case_a,
                        "filename": "scene.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": now,
                        "metadata": {"forensics": {"exif": {"DateTimeOriginal": "2026:11:10 08:00:00"}}},
                        "provenance": {"manifest_found": False},
                        "discovery": {},
                    },
                    {
                        "_id": "live-84-cross-case",
                        "owner_id": owner_a.id,
                        "case_id": case_other,
                        "filename": "other.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": now,
                        "metadata": {},
                    },
                    {
                        "_id": "live-84-cross-owner",
                        "owner_id": owner_b.id,
                        "case_id": case_a,
                        "filename": "sneaky.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": now,
                        "metadata": {},
                    },
                ])
                await db.case_batches.insert_one({
                    "_id": "batch-84-live",
                    "owner_id": owner_a.id,
                    "case_id": case_a,
                    "status": "committed",
                    "created_at": now,
                    "expected_job_ids": ["j1"],
                    "rejected_files": [],
                })

                # 1. Verify IXSCAN on both analyses and case_batches queries
                exp_a = await (
                    db.analyses.find({"owner_id": owner_a.id, "case_id": case_a}, TIMELINE_ANALYSIS_PROJECTION)
                    .sort([("upload_timestamp", -1), ("_id", -1)])
                    .limit(MAX_TIMELINE_ANALYSES + 1)
                    .explain()
                )
                self.assertIn("IXSCAN", str(exp_a))
                self.assertIn("ix_analyses_owner_case_uploaded_id", str(exp_a))

                exp_b = await (
                    db.case_batches.find({"owner_id": owner_a.id, "case_id": case_a}, TIMELINE_BATCH_PROJECTION)
                    .sort([("created_at", -1), ("_id", -1)])
                    .limit(MAX_TIMELINE_BATCHES + 1)
                    .explain()
                )
                self.assertIn("IXSCAN", str(exp_b))
                self.assertIn("ix_case_batches_owner_case_created", str(exp_b))

                # 2. Verify owner/case isolation & authority separation
                tl = await build_case_timeline(db, case_a, user=owner_a, request=dummy_req)
                inv_ids = {e.investigation_id for e in tl.events if e.investigation_id}
                self.assertEqual(inv_ids, {"live-84-owned"})
                self.assertIn("system_recorded", tl.summary.by_authority)
                self.assertIn("unauthenticated_metadata", tl.summary.by_authority)
                self.assertEqual(tl.trust_score_impact, 0.0)

                # Non-owner -> 404; archived -> 400
                with self.assertRaises(HTTPException) as ctx_b:
                    await build_case_timeline(db, case_a, user=owner_b, request=dummy_req)
                self.assertEqual(ctx_b.exception.status_code, 404)

                with self.assertRaises(HTTPException) as ctx_arch:
                    await build_case_timeline(db, case_arch, user=owner_a, request=dummy_req)
                self.assertEqual(ctx_arch.exception.status_code, 400)

                # Detach immediately removes investigation events
                await db.analyses.update_one({"_id": "live-84-owned"}, {"$set": {"case_id": None}})
                tl_after = await build_case_timeline(db, case_a, user=owner_a, request=dummy_req)
                self.assertEqual({e.investigation_id for e in tl_after.events if e.investigation_id}, set())
            finally:
                await client.drop_database(test_db_name)
                client.close()

        asyncio.run(_verify_stage84())

    def test_live_mongodb_stage8_5_pairwise_comparison_isolation_and_vault(self):
        """Live standalone MongoDB 7 verification of Stage 8.5 Pairwise Comparison isolation, symmetry, and vault integrity."""
        require_live_mongo = os.getenv("VERISHADE_REQUIRE_LIVE_MONGO", "").lower() in {"1", "true", "yes"}
        test_db_name = f"verishade_live_85_{uuid.uuid4().hex[:10]}"

        async def _probe_mongo() -> bool:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            probe_client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=800, connectTimeoutMS=800)
            try:
                res = await probe_client.admin.command("ping")
                return bool(res.get("ok", 0))
            except Exception:
                return False
            finally:
                probe_client.close()

        if not asyncio.run(_probe_mongo()):
            if require_live_mongo:
                self.fail("VERISHADE_REQUIRE_LIVE_MONGO=1 is set, but MongoDB is not reachable.")
            self.skipTest("Live MongoDB service is not running locally; skipping Stage 8.5 live comparison verification.")

        from datetime import datetime, timedelta, timezone
        from fastapi import HTTPException
        from starlette.requests import Request as StarletteRequest
        from app.db.indexes import ensure_security_indexes
        from app.models.comparison import PairwiseComparisonRequest
        from app.models.security import UserPublic
        from app.services.artifact_vault import store_artifact
        from app.services.evidence_comparison import compare_case_evidence_pair

        async def _verify_stage85(vault_dir: str) -> None:
            from motor.motor_asyncio import AsyncIOMotorClient

            mongo_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=2000)
            db = client[test_db_name]
            now = datetime.now(timezone.utc)
            dummy_req = StarletteRequest({"type": "http", "method": "POST", "path": "/api/v1/cases/test/compare", "headers": []})
            owner_a = UserPublic(
                id="owner-85-a",
                email="owner85a@verishade.test",
                full_name="Owner 85A",
                role="analyst",
                is_active=True,
                email_verified=True,
                created_at=now,
                updated_at=now,
            )
            owner_b = UserPublic(
                id="owner-85-b",
                email="owner85b@verishade.test",
                full_name="Owner 85B",
                role="analyst",
                is_active=True,
                email_verified=True,
                created_at=now,
                updated_at=now,
            )
            prev_vault = os.environ.get("VERISHADE_VAULT_LOCAL_DIR")
            os.environ["VERISHADE_VAULT_LOCAL_DIR"] = vault_dir
            try:
                self.assertTrue(await ensure_security_indexes(db))

                case_a = "case-85-live"
                case_other = "case-85-other"
                case_arch = "case-85-archived"
                await db.cases.insert_many([
                    {"_id": case_a, "owner_id": owner_a.id, "title": "Compare Live", "status": "open", "created_at": now, "updated_at": now},
                    {"_id": case_other, "owner_id": owner_a.id, "title": "Other", "status": "open", "created_at": now, "updated_at": now},
                    {"_id": case_arch, "owner_id": owner_a.id, "title": "Archived", "status": "archived", "created_at": now, "updated_at": now},
                ])

                ref1 = await store_artifact(b"\xff\xd8\xff\xe0live-85-1\xff\xd9", content_type="image/jpeg", artifact_kind="preview")
                ref2 = await store_artifact(b"\xff\xd8\xff\xe0live-85-2\xff\xd9", content_type="image/jpeg", artifact_kind="preview")

                await db.analyses.insert_many([
                    {
                        "_id": "live-85-a",
                        "owner_id": owner_a.id,
                        "case_id": case_a,
                        "filename": "a.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": now,
                        "trust_score": 50.0,
                        "verdict": "Inconclusive",
                        "metadata": {"size": 1024, "hashes": {"sha256": "a" * 64}, "forensics": {"format": "JPEG", "width": 640, "height": 480, "perceptual_hash": "0000000000000000"}},
                        "artifacts": {"preview": ref1},
                    },
                    {
                        "_id": "live-85-b",
                        "owner_id": owner_a.id,
                        "case_id": case_a,
                        "filename": "b.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": now + timedelta(seconds=60),
                        "trust_score": 50.0,
                        "verdict": "Inconclusive",
                        "metadata": {"size": 1024, "hashes": {"sha256": "b" * 64}, "forensics": {"format": "JPEG", "width": 640, "height": 480, "perceptual_hash": "000000000000000f"}},
                        "artifacts": {"preview": ref2},
                    },
                    {
                        "_id": "live-85-other-case",
                        "owner_id": owner_a.id,
                        "case_id": case_other,
                        "filename": "c.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": now,
                        "metadata": {},
                    },
                    {
                        "_id": "live-85-other-owner",
                        "owner_id": owner_b.id,
                        "case_id": case_a,
                        "filename": "d.jpg",
                        "file_type": "image/jpeg",
                        "upload_timestamp": now,
                        "metadata": {},
                    },
                ])

                # Symmetry + vault verification pass
                r1 = await compare_case_evidence_pair(
                    db, case_a,
                    PairwiseComparisonRequest(left_investigation_id="live-85-a", right_investigation_id="live-85-b", verify_vault_artifacts=True),
                    user=owner_a, request=dummy_req,
                )
                r2 = await compare_case_evidence_pair(
                    db, case_a,
                    PairwiseComparisonRequest(left_investigation_id="live-85-b", right_investigation_id="live-85-a", verify_vault_artifacts=True),
                    user=owner_a, request=dummy_req,
                )
                self.assertEqual(r1.comparison_id, r2.comparison_id)
                self.assertEqual(r1.summary.by_status, r2.summary.by_status)
                self.assertTrue(r1.summary.vault_artifacts_verified)
                self.assertEqual(r1.trust_score_impact, 0.0)

                # Isolation: non-owner (404), cross-case (404), cross-owner item (404), archived (400)
                with self.assertRaises(HTTPException) as ctx_b:
                    await compare_case_evidence_pair(
                        db, case_a,
                        PairwiseComparisonRequest(left_investigation_id="live-85-a", right_investigation_id="live-85-b"),
                        user=owner_b, request=dummy_req,
                    )
                self.assertEqual(ctx_b.exception.status_code, 404)

                with self.assertRaises(HTTPException) as ctx_cc:
                    await compare_case_evidence_pair(
                        db, case_a,
                        PairwiseComparisonRequest(left_investigation_id="live-85-a", right_investigation_id="live-85-other-case"),
                        user=owner_a, request=dummy_req,
                    )
                self.assertEqual(ctx_cc.exception.status_code, 404)

                with self.assertRaises(HTTPException) as ctx_co:
                    await compare_case_evidence_pair(
                        db, case_a,
                        PairwiseComparisonRequest(left_investigation_id="live-85-a", right_investigation_id="live-85-other-owner"),
                        user=owner_a, request=dummy_req,
                    )
                self.assertEqual(ctx_co.exception.status_code, 404)

                with self.assertRaises(HTTPException) as ctx_arch:
                    await compare_case_evidence_pair(
                        db, case_arch,
                        PairwiseComparisonRequest(left_investigation_id="live-85-a", right_investigation_id="live-85-b"),
                        user=owner_a, request=dummy_req,
                    )
                self.assertEqual(ctx_arch.exception.status_code, 400)
            finally:
                if prev_vault is None:
                    os.environ.pop("VERISHADE_VAULT_LOCAL_DIR", None)
                else:
                    os.environ["VERISHADE_VAULT_LOCAL_DIR"] = prev_vault
                await client.drop_database(test_db_name)
                client.close()

        with tempfile.TemporaryDirectory() as vault_tmp:
            asyncio.run(_verify_stage85(vault_tmp))


if __name__ == "__main__":
    unittest.main()
