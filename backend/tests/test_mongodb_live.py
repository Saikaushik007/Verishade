"""Live MongoDB and Redis integration tests (strictly enforced in CI, honest skip when absent locally)."""

import asyncio
import io
import os
import unittest
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient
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

        with patch.dict(
            os.environ,
            {"DATABASE_NAME": test_db_name, "MONGODB_CONNECT_TIMEOUT_MS": "2000"},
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

                    uploaded = client.post(
                        "/api/v1/scan",
                        files={"file": ("live_evidence.jpg", _make_jpeg(), "image/jpeg")},
                        headers={"Origin": "http://localhost:5173", "X-CSRF-Token": csrf},
                    )
                    self.assertEqual(uploaded.status_code, 200, uploaded.text)
                    scan_id = uploaded.json()["_id"]

                    fetched = client.get(f"/api/v1/scan/{scan_id}")
                    self.assertEqual(fetched.status_code, 200)
                    self.assertEqual(fetched.json()["filename"], "live_evidence.jpg")

                    pdf = client.get(f"/api/v1/scan/{scan_id}/report")
                    self.assertEqual(pdf.status_code, 200)
                    self.assertTrue(pdf.content.startswith(b"%PDF"))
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


if __name__ == "__main__":
    unittest.main()
