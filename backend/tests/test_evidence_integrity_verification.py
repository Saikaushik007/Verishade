"""Tests for POST /api/v1/scan/{scan_id}/verify-integrity using production artifacts schema."""

import asyncio
import hashlib
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.rate_limiter import dev_memory_quota_store
from app.services.storage.base import ArtifactNotFoundError, VaultStorageError, generate_opaque_storage_key
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


class _FakeStorageBackend:
    def __init__(self, mapping=None, exc=None):
        self.mapping = mapping or {}
        self.exc = exc

    async def get_bytes(self, storage_key: str) -> bytes:
        if self.exc is not None:
            raise self.exc
        if storage_key not in self.mapping:
            raise ArtifactNotFoundError(f"Missing {storage_key}")
        return self.mapping[storage_key]


class EvidenceIntegrityVerificationTests(unittest.TestCase):
    def setUp(self):
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        self.db = MemoryDatabase()
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        app = create_app()
        app.router.lifespan_context = None
        self.app = app
        self.client = TestClient(app)

    def tearDown(self):
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis
        dev_memory_quota_store.clear()

    def _register_and_headers(self, email: str, full_name: str, client: TestClient | None = None) -> tuple[str, dict[str, str]]:
        active_client = client or self.client
        resp = active_client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "StrongPassword123!", "full_name": full_name},
            headers={"Origin": ORIGIN, "X-Requested-With": "VeriShadeWeb"},
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        data = resp.json()
        return data["user"]["id"], {
            "Origin": ORIGIN,
            "X-Requested-With": "VeriShadeWeb",
            "X-CSRF-Token": data["csrf_token"],
        }

    def _ref(self, key: str, sha: str, size: int) -> dict:
        return {
            "backend": "local",
            "storage_key": key,
            "sha256": sha,
            "byte_size": size,
            "content_type": "image/png",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

    def test_verify_integrity_production_schema_outcomes_and_authorization(self):
        owner_id, owner_headers = self._register_and_headers("owner-int@verishade.test", "Owner")
        other_client = TestClient(self.app)
        _, other_headers = self._register_and_headers("other-int@verishade.test", "Other", client=other_client)

        raw_orig = b"original-evidence-bytes"
        raw_prev = b"preview-evidence-bytes"
        orig_sha = hashlib.sha256(raw_orig).hexdigest()
        prev_sha = hashlib.sha256(raw_prev).hexdigest()

        orig_key = generate_opaque_storage_key()
        prev_key = generate_opaque_storage_key()

        asyncio.run(
            self.db.analyses.insert_one(
                {
                    "_id": "scan-int-1",
                    "owner_id": owner_id,
                    "filename": "sample.png",
                    "mime_type": "image/png",
                    "created_at": datetime.now(timezone.utc),
                    "ingestion": {"original_sha256": orig_sha},
                    "artifacts": {
                        "original": self._ref(orig_key, orig_sha, len(raw_orig)),
                        "preview": self._ref(prev_key, prev_sha, len(raw_prev)),
                    },
                }
            )
        )

        # 1. Verified original + preview
        ok_backend = _FakeStorageBackend({orig_key: raw_orig, prev_key: raw_prev})
        with patch("app.services.artifact_vault.get_storage_backend", return_value=ok_backend):
            resp = self.client.post("/api/v1/scan/scan-int-1/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["status"], "verified")
        self.assertTrue(resp.json()["original"]["match"])
        self.assertTrue(resp.json()["preview"]["match"])

        # 2. Non-owner rejected with 404
        non_owner = other_client.post("/api/v1/scan/scan-int-1/verify-integrity", json={}, headers=other_headers)
        self.assertEqual(non_owner.status_code, 404)

        # 3. Genuine digest mismatch -> mismatch
        tampered_backend = _FakeStorageBackend({orig_key: b"tampered-bytes", prev_key: raw_prev})
        with patch("app.services.artifact_vault.get_storage_backend", return_value=tampered_backend):
            mismatch_resp = self.client.post("/api/v1/scan/scan-int-1/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(mismatch_resp.status_code, 200)
        self.assertEqual(mismatch_resp.json()["status"], "mismatch")
        self.assertFalse(mismatch_resp.json()["original"]["match"])

        # 4. Storage unavailable -> unavailable (never mismatch)
        outage_backend = _FakeStorageBackend(exc=VaultStorageError("S3 timeout"))
        with patch("app.services.artifact_vault.get_storage_backend", return_value=outage_backend):
            outage_resp = self.client.post("/api/v1/scan/scan-int-1/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(outage_resp.status_code, 200)
        self.assertEqual(outage_resp.json()["status"], "unavailable")
        self.assertIsNone(outage_resp.json()["original"]["match"])

        # 5. Missing preview while original verified -> does not falsely claim verified
        missing_prev_backend = _FakeStorageBackend({orig_key: raw_orig})
        with patch("app.services.artifact_vault.get_storage_backend", return_value=missing_prev_backend):
            partial_resp = self.client.post("/api/v1/scan/scan-int-1/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(partial_resp.status_code, 200)
        self.assertEqual(partial_resp.json()["status"], "unavailable")
        self.assertEqual(partial_resp.json()["original"]["status"], "verified")
        self.assertEqual(partial_resp.json()["preview"]["status"], "unavailable")

        # 6. Original absent + preview verified -> original_not_retained_preview_verified
        prev_only_key = generate_opaque_storage_key()
        asyncio.run(
            self.db.analyses.insert_one(
                {
                    "_id": "scan-int-prev-only",
                    "owner_id": owner_id,
                    "filename": "prev.png",
                    "mime_type": "image/png",
                    "created_at": datetime.now(timezone.utc),
                    "ingestion": {"original_sha256": orig_sha},
                    "artifacts": {
                        "preview": self._ref(prev_only_key, prev_sha, len(raw_prev)),
                    },
                }
            )
        )
        prev_only_backend = _FakeStorageBackend({prev_only_key: raw_prev})
        with patch("app.services.artifact_vault.get_storage_backend", return_value=prev_only_backend):
            prev_resp = self.client.post("/api/v1/scan/scan-int-prev-only/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(prev_resp.status_code, 200)
        self.assertEqual(prev_resp.json()["status"], "original_not_retained_preview_verified")

        # 7. Ref digest mismatch while ingestion digest matches -> mismatch
        bad_ref_key = generate_opaque_storage_key()
        asyncio.run(
            self.db.analyses.insert_one(
                {
                    "_id": "scan-int-bad-ref",
                    "owner_id": owner_id,
                    "filename": "badref.png",
                    "mime_type": "image/png",
                    "created_at": datetime.now(timezone.utc),
                    "ingestion": {"original_sha256": orig_sha},
                    "artifacts": {
                        "original": self._ref(bad_ref_key, "0" * 64, len(raw_orig)),
                    },
                }
            )
        )
        with patch("app.services.artifact_vault.get_storage_backend", return_value=_FakeStorageBackend({bad_ref_key: raw_orig})):
            bad_ref_resp = self.client.post("/api/v1/scan/scan-int-bad-ref/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(bad_ref_resp.status_code, 200)
        self.assertEqual(bad_ref_resp.json()["status"], "mismatch")

        # 8. Ingestion digest mismatch while ref digest matches -> mismatch
        bad_ing_key = generate_opaque_storage_key()
        asyncio.run(
            self.db.analyses.insert_one(
                {
                    "_id": "scan-int-bad-ing",
                    "owner_id": owner_id,
                    "filename": "bading.png",
                    "mime_type": "image/png",
                    "created_at": datetime.now(timezone.utc),
                    "ingestion": {"original_sha256": "1" * 64},
                    "artifacts": {
                        "original": self._ref(bad_ing_key, orig_sha, len(raw_orig)),
                    },
                }
            )
        )
        with patch("app.services.artifact_vault.get_storage_backend", return_value=_FakeStorageBackend({bad_ing_key: raw_orig})):
            bad_ing_resp = self.client.post("/api/v1/scan/scan-int-bad-ing/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(bad_ing_resp.status_code, 200)
        self.assertEqual(bad_ing_resp.json()["status"], "mismatch")

        # 9. Missing ingestion digest with valid ref digest -> verified
        no_ing_key = generate_opaque_storage_key()
        asyncio.run(
            self.db.analyses.insert_one(
                {
                    "_id": "scan-int-no-ing",
                    "owner_id": owner_id,
                    "filename": "noing.png",
                    "mime_type": "image/png",
                    "created_at": datetime.now(timezone.utc),
                    "ingestion": {},
                    "artifacts": {
                        "original": self._ref(no_ing_key, orig_sha, len(raw_orig)),
                    },
                }
            )
        )
        with patch("app.services.artifact_vault.get_storage_backend", return_value=_FakeStorageBackend({no_ing_key: raw_orig})):
            no_ing_resp = self.client.post("/api/v1/scan/scan-int-no-ing/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(no_ing_resp.status_code, 200)
        self.assertEqual(no_ing_resp.json()["status"], "verified")

        # 10. Backend factory raising VaultStorageError -> unavailable
        with patch("app.services.artifact_vault.get_storage_backend", side_effect=VaultStorageError("bad backend config")):
            init_err_resp = self.client.post("/api/v1/scan/scan-int-1/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(init_err_resp.status_code, 200)
        self.assertEqual(init_err_resp.json()["status"], "unavailable")

        # 11. Legacy inline artifact: verified, mismatch, and malformed data URI
        import base64
        inline_b64 = base64.b64encode(raw_orig).decode("ascii")
        asyncio.run(
            self.db.analyses.insert_one(
                {
                    "_id": "scan-int-inline-ok",
                    "owner_id": owner_id,
                    "filename": "inline.png",
                    "mime_type": "image/png",
                    "created_at": datetime.now(timezone.utc),
                    "ingestion": {"original_sha256": orig_sha},
                    "artifacts": {"original": f"data:image/png;base64,{inline_b64}"},
                }
            )
        )
        inline_ok = self.client.post("/api/v1/scan/scan-int-inline-ok/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(inline_ok.status_code, 200)
        self.assertEqual(inline_ok.json()["status"], "verified")

        asyncio.run(
            self.db.analyses.insert_one(
                {
                    "_id": "scan-int-inline-bad",
                    "owner_id": owner_id,
                    "filename": "inlinebad.png",
                    "mime_type": "image/png",
                    "created_at": datetime.now(timezone.utc),
                    "ingestion": {"original_sha256": "2" * 64},
                    "artifacts": {"original": f"data:image/png;base64,{inline_b64}"},
                }
            )
        )
        inline_bad = self.client.post("/api/v1/scan/scan-int-inline-bad/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(inline_bad.status_code, 200)
        self.assertEqual(inline_bad.json()["status"], "mismatch")

        asyncio.run(
            self.db.analyses.insert_one(
                {
                    "_id": "scan-int-inline-malformed",
                    "owner_id": owner_id,
                    "filename": "inlinemal.png",
                    "mime_type": "image/png",
                    "created_at": datetime.now(timezone.utc),
                    "ingestion": {"original_sha256": orig_sha},
                    "artifacts": {"original": "data:image/png;base64,!!!invalid!!!"},
                }
            )
        )
        inline_mal = self.client.post("/api/v1/scan/scan-int-inline-malformed/verify-integrity", json={}, headers=owner_headers)
        self.assertEqual(inline_mal.status_code, 200)
        self.assertEqual(inline_mal.json()["status"], "unavailable")
