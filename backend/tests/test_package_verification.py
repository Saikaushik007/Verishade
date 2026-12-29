"""Tests for POST /api/v1/cases/{case_id}/verify-package."""

import hashlib
import io
import json
import unittest
import zipfile

from fastapi.testclient import TestClient

from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


def _build_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


class CasePackageVerificationTests(unittest.TestCase):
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

    def _register_and_headers(self, email: str, full_name: str, client: TestClient | None = None):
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

    def test_verify_package_valid_tampered_traversal_and_authorization(self):
        _, owner_headers = self._register_and_headers("owner-pkg@verishade.test", "Owner")
        other_client = TestClient(self.app)
        _, other_headers = self._register_and_headers("other-pkg@verishade.test", "Other", client=other_client)

        case_resp = self.client.post("/api/v1/cases", json={"title": "Package Case"}, headers=owner_headers)
        self.assertEqual(case_resp.status_code, 201, case_resp.text)
        case_body = case_resp.json()
        case_id = case_body.get("id") or case_body.get("_id") or case_body.get("case_id")

        art_bytes = b"forensic-artifact-bytes"
        art_sha = hashlib.sha256(art_bytes).hexdigest()
        manifest = json.dumps({"artifacts": [{"package_path": "artifacts/a.png", "sha256": art_sha}]}).encode("utf-8")

        valid_zip = _build_zip({"manifest.json": manifest, "artifacts/a.png": art_bytes})
        ok_resp = self.client.post(
            f"/api/v1/cases/{case_id}/verify-package",
            files={"file": ("pkg.zip", valid_zip, "application/zip")},
            headers=owner_headers,
        )
        self.assertEqual(ok_resp.status_code, 200, ok_resp.text)
        self.assertEqual(ok_resp.json()["status"], "verified")
        self.assertEqual(ok_resp.json()["integrity_level"], "level_1_sha256")
        self.assertFalse(ok_resp.json()["signed"])

        # Tampered artifact -> status failed
        tampered_zip = _build_zip({"manifest.json": manifest, "artifacts/a.png": b"tampered"})
        bad_resp = self.client.post(
            f"/api/v1/cases/{case_id}/verify-package",
            files={"file": ("pkg.zip", tampered_zip, "application/zip")},
            headers=owner_headers,
        )
        self.assertEqual(bad_resp.status_code, 200)
        self.assertEqual(bad_resp.json()["status"], "failed")
        self.assertEqual(bad_resp.json()["mismatches"], 1)

        # Path traversal -> 400
        traversal_zip = _build_zip({"../evil.txt": b"x", "manifest.json": manifest})
        trav_resp = self.client.post(
            f"/api/v1/cases/{case_id}/verify-package",
            files={"file": ("evil.zip", traversal_zip, "application/zip")},
            headers=owner_headers,
        )
        self.assertEqual(trav_resp.status_code, 400)

        # Non-owner -> 404
        non_owner = other_client.post(
            f"/api/v1/cases/{case_id}/verify-package",
            files={"file": ("pkg.zip", valid_zip, "application/zip")},
            headers=other_headers,
        )
        self.assertEqual(non_owner.status_code, 404)
