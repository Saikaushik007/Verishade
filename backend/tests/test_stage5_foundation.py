"""Stage 5.0 tests: centralized configuration, liveness/readiness, and persistence reliability."""

import copy
import io
import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from PIL import Image
from pymongo.errors import ConnectionFailure, PyMongoError

from app.core.config import ConfigurationError, Settings, get_settings
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.metadata import metadata_extractor
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase


def _sample_png() -> bytes:
    image = Image.new("RGB", (96, 96), "#356859")
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


class _ToggleableCollection:
    def __init__(self):
        self.records: list[dict] = []
        self.fail_insert: Exception | None = None
        self.insert_acknowledged: bool = True

    def find(self, query=None, projection=None):
        records = list(self.records)

        class _Cursor:
            def sort(self, *_a):
                return self

            def limit(self, count):
                nonlocal records
                records = records[:count]
                return self

            async def to_list(self, length=None):
                return copy.deepcopy(records[:length])

        return _Cursor()

    async def find_one(self, query, _projection=None):
        return copy.deepcopy(
            next((item for item in self.records if item.get("_id") == query.get("_id")), None)
        )

    async def insert_one(self, document):
        if self.fail_insert is not None:
            raise self.fail_insert
        if self.insert_acknowledged:
            self.records.append(copy.deepcopy(document))
        return types.SimpleNamespace(
            acknowledged=self.insert_acknowledged,
            inserted_id=document.get("_id"),
        )


class _ToggleableDatabase:
    def __init__(self, online: bool = True):
        self.online = online
        self.analyses = _ToggleableCollection()

    async def command(self, name: str):
        if not self.online:
            raise ConnectionFailure("simulated MongoDB outage")
        if name == "ping":
            return {"ok": 1.0}
        return {"ok": 1.0}


class _ToggleableRedis:
    def __init__(self, online: bool = True):
        self.online = online

    async def ping(self) -> bool:
        if not self.online:
            raise ConnectionError("simulated Redis outage")
        return True


class CentralizedConfigTests(unittest.TestCase):
    def test_dotenv_with_phase2_to_phase5_and_unknown_vars_loads_without_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                "\n".join([
                    "VERISHADE_ENV=development",
                    "VERISHADE_AI_MODEL_ID=Tamarillo/ai-image-forensics-guard-tiny",
                    "VERISHADE_WEB_DISCOVERY_ENABLED=true",
                    "VERISHADE_WEB_DISCOVERY_PROVIDER=google_vision",
                    "GOOGLE_CLOUD_PROJECT=demo-project",
                    "CORS_ORIGINS=http://localhost:5173,https://app.example.org",
                    "UNRELATED_HOST_VAR=ignored_safely",
                ]),
                encoding="utf-8",
            )
            with patch.dict(os.environ, {}, clear=False):
                for key in (
                    "VERISHADE_ENV",
                    "VERISHADE_AI_MODEL_ID",
                    "VERISHADE_WEB_DISCOVERY_ENABLED",
                    "GOOGLE_CLOUD_PROJECT",
                    "CORS_ORIGINS",
                ):
                    os.environ.pop(key, None)
                loaded = Settings(_env_file=str(env_path))

        self.assertTrue(loaded.VERISHADE_WEB_DISCOVERY_ENABLED)
        self.assertEqual(loaded.GOOGLE_CLOUD_PROJECT, "demo-project")
        self.assertEqual(
            loaded.CORS_ORIGINS,
            ["http://localhost:5173", "https://app.example.org"],
        )

    def test_production_validation_rejects_weak_secret_without_leaking_value(self):
        weak_value = "short-secret-12345"
        cfg = Settings(
            VERISHADE_ENV="production",
            VERISHADE_SECRET_KEY=weak_value,
            CORS_ORIGINS=["https://verishade.example.org"],
        )
        with self.assertRaises(ConfigurationError) as ctx:
            cfg.validate_runtime_settings()
        self.assertNotIn(weak_value, str(ctx.exception))
        self.assertNotIn(weak_value, repr(cfg))

    def test_production_validation_rejects_wildcard_cors_and_insecure_cookies(self):
        strong_secret = "x" * 48
        wildcard = Settings(
            VERISHADE_ENV="production",
            VERISHADE_SECRET_KEY=strong_secret,
            CORS_ORIGINS=["*"],
        )
        with self.assertRaisesRegex(ConfigurationError, "CORS_ORIGINS"):
            wildcard.validate_runtime_settings()

        insecure_cookie = Settings(
            VERISHADE_ENV="production",
            VERISHADE_SECRET_KEY=strong_secret,
            CORS_ORIGINS=["https://verishade.example.org"],
            VERISHADE_COOKIE_SECURE=False,
        )
        with self.assertRaisesRegex(ConfigurationError, "VERISHADE_COOKIE_SECURE"):
            insecure_cookie.validate_runtime_settings()

    def test_partial_smtp_and_missing_trust_anchor_file_fail_clearly(self):
        partial_smtp = Settings(
            VERISHADE_SMTP_HOST="smtp.example.org",
            VERISHADE_SMTP_PASSWORD="sensitive-smtp-password",
        )
        with self.assertRaises(ConfigurationError) as smtp_err:
            partial_smtp.validate_runtime_settings()
        self.assertNotIn("sensitive-smtp-password", str(smtp_err.exception))

        missing_pem = Settings(
            VERISHADE_C2PA_TRUST_ANCHORS_FILE="/nonexistent/path/anchors.pem"
        )
        with self.assertRaisesRegex(ConfigurationError, "VERISHADE_C2PA_TRUST_ANCHORS_FILE"):
            missing_pem.validate_runtime_settings()


class DatabaseReliabilityAndReadinessTests(unittest.TestCase):
    def setUp(self):
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        self.fake_db = MemoryDatabase(online=True)
        self.fake_redis = _ToggleableRedis(online=True)
        mongodb.db = self.fake_db
        redis_client.client = self.fake_redis
        dev_memory_quota_store.clear()

        app = create_app()
        # Test route & probe behavior directly without overriding our toggleable handles in lifespan
        app.router.lifespan_context = None
        self.client = TestClient(app)
        reg = self.client.post(
            "/api/v1/auth/register",
            json={
                "email": "foundation@verishade.test",
                "password": "FoundationPassphrase!2026",
                "full_name": "Foundation User",
            },
            headers={"Origin": "http://localhost:5173"},
        )
        assert reg.status_code == 201, reg.text
        self.csrf = reg.json()["csrf_token"]
        self.headers = {"Origin": "http://localhost:5173", "X-CSRF-Token": self.csrf}
        self.meta_patch = patch.object(
            metadata_extractor,
            "extract",
            side_effect=lambda content, filename: {
                "mime_type": "image/png",
                "filename": filename,
                "size": len(content),
                "exif": {},
            },
        )
        self.meta_patch.start()

    def tearDown(self):
        self.meta_patch.stop()
        dev_memory_quota_store.clear()
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis

    def test_liveness_stays_200_when_mongodb_and_redis_are_unavailable(self):
        self.fake_db.online = False
        self.fake_redis.online = False

        live = self.client.get("/health/live")
        self.assertEqual(live.status_code, 200)
        self.assertEqual(live.json()["status"], "alive")

        ready = self.client.get("/health/ready")
        self.assertEqual(ready.status_code, 503)
        self.assertFalse(ready.json()["ready"])
        self.assertEqual(ready.json()["dependencies"]["mongodb"]["status"], "unavailable")

        legacy_health = self.client.get("/health")
        self.assertEqual(legacy_health.status_code, 503)

    def test_mongodb_unavailable_blocks_upload_and_reconnect_restores_service(self):
        self.fake_db.online = False
        failed_upload = self.client.post(
            "/api/v1/scan",
            files={"file": ("evidence.png", _sample_png(), "image/png")},
            headers=self.headers,
        )
        self.assertEqual(failed_upload.status_code, 503)
        self.assertEqual(len(self.fake_db.analyses.records), 0)

        # Simulate MongoDB reconnecting
        self.fake_db.online = True
        ready = self.client.get("/health/ready")
        self.assertEqual(ready.status_code, 200)
        self.assertTrue(ready.json()["ready"])

        recovered_upload = self.client.post(
            "/api/v1/scan",
            files={"file": ("evidence.png", _sample_png(), "image/png")},
            headers=self.headers,
        )
        self.assertEqual(recovered_upload.status_code, 200, recovered_upload.text)
        self.assertEqual(len(self.fake_db.analyses.records), 1)

    def test_failed_persistence_or_unacknowledged_write_never_returns_200(self):
        self.fake_db.analyses.fail_insert = PyMongoError("disk full on primary")
        write_error = self.client.post(
            "/api/v1/scan",
            files={"file": ("evidence.png", _sample_png(), "image/png")},
            headers=self.headers,
        )
        self.assertEqual(write_error.status_code, 503)
        self.assertNotIn("disk full", write_error.text)

        self.fake_db.analyses.fail_insert = None
        self.fake_db.analyses.insert_acknowledged = False
        unack = self.client.post(
            "/api/v1/scan",
            files={"file": ("evidence.png", _sample_png(), "image/png")},
            headers=self.headers,
        )
        self.assertEqual(unack.status_code, 503)
        self.assertEqual(len(self.fake_db.analyses.records), 0)

    def test_production_readiness_requires_redis_while_development_allows_optional_redis(self):
        self.fake_db.online = True
        self.fake_redis.online = False

        with patch.dict(os.environ, {"VERISHADE_ENV": "development"}, clear=False):
            dev_ready = self.client.get("/health/ready")
            self.assertEqual(dev_ready.status_code, 200)
            self.assertFalse(dev_ready.json()["dependencies"]["redis"]["required"])

        with patch.dict(
            os.environ,
            {
                "VERISHADE_ENV": "production",
                "VERISHADE_SECRET_KEY": "p" * 48,
                "CORS_ORIGINS": "https://verishade.example.org",
            },
            clear=False,
        ):
            self.assertTrue(get_settings().is_production)
            prod_ready = self.client.get("/health/ready")
            self.assertEqual(prod_ready.status_code, 503)
            self.assertTrue(prod_ready.json()["dependencies"]["redis"]["required"])
            self.assertEqual(prod_ready.json()["dependencies"]["redis"]["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
