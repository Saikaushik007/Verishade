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


if __name__ == "__main__":
    unittest.main()
