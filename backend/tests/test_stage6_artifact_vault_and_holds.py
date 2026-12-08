"""Stage 6.2 tests: Evidence Artifact Vault, SHA-256 integrity verification, legacy inline-base64 read-through, S3/MinIO SigV4 adapter, and audited case retention holds."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx
from PIL import Image

from app.core.config import ConfigurationError, get_settings
from app.core.logging_config import build_log_handler
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.metadata import metadata_extractor
from app.services.rate_limiter import dev_memory_quota_store
from app.services.storage import (
    ArtifactNotFoundError,
    InvalidStorageKeyError,
    LocalVaultStorage,
    S3CompatibleVaultStorage,
    StorageUnavailableError,
    generate_opaque_storage_key,
)
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


def _sample_jpeg(color: str = "#2a5d4a") -> bytes:
    img = Image.new("RGB", (140, 100), color)
    # Add a contrasting block so ELA produces a non-empty heatmap PNG.
    for x in range(20, 80):
        for y in range(20, 70):
            img.putpixel((x, y), (210, 40, 40))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92)
    return buf.getvalue()


class Stage62ArtifactVaultAndHoldsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        self.db = MemoryDatabase()
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        self.tmp_vault = tempfile.TemporaryDirectory(prefix="verishade_vault_test_")
        self.vault_dir = Path(self.tmp_vault.name)
        self.env_patch = patch.dict(
            os.environ,
            {
                "VERISHADE_VAULT_BACKEND": "local",
                "VERISHADE_VAULT_LOCAL_DIR": str(self.vault_dir),
                "VERISHADE_RETAIN_ORIGINALS": "false",
            },
            clear=False,
        )
        self.env_patch.start()

        app = create_app()
        app.router.lifespan_context = None
        self.app = app

        self.meta_patch = patch.object(
            metadata_extractor,
            "extract",
            side_effect=lambda content, filename: {
                "mime_type": "image/jpeg",
                "filename": filename,
                "size": len(content),
                "exif": {},
            },
        )
        self.meta_patch.start()

        self.log_stream = io.StringIO()
        self.capture_handler = build_log_handler(stream=self.log_stream, log_format="json")
        self.capture_handler.setLevel(logging.DEBUG)
        self.app_logger = logging.getLogger("app")
        self.app_logger.addHandler(self.capture_handler)

    def tearDown(self) -> None:
        self.app_logger.removeHandler(self.capture_handler)
        self.meta_patch.stop()
        self.env_patch.stop()
        self.tmp_vault.cleanup()
        dev_memory_quota_store.clear()
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis

    def _register(
        self,
        email: str,
        *,
        bootstrap_admin: bool = False,
        password: str = "VaultSecurityPass!2026",
    ) -> tuple[TestClient, dict, str]:
        client = TestClient(self.app)
        env = {"VERISHADE_INITIAL_ADMIN_EMAIL": email} if bootstrap_admin else {}
        with patch.dict(os.environ, env, clear=False):
            r = client.post(
                "/api/v1/auth/register",
                json={
                    "email": email,
                    "password": password,
                    "full_name": "Vault Investigator",
                },
                headers={"Origin": ORIGIN},
            )
        self.assertEqual(r.status_code, 201, r.text)
        body = r.json()
        return client, body["user"], body["csrf_token"]

    def _vault_files(self) -> list[Path]:
        return [p for p in self.vault_dir.rglob("*") if p.is_file()]

    def test_local_vault_upload_retrieval_distinct_hashes_and_no_path_leakage(self) -> None:
        raw_jpeg = _sample_jpeg()
        original_sha = hashlib.sha256(raw_jpeg).hexdigest()

        with patch.dict(os.environ, {"VERISHADE_RETAIN_ORIGINALS": "true"}, clear=False):
            client, _user, csrf = self._register("vault-owner@verishade.test")
            up = client.post(
                "/api/v1/scan",
                files={"file": ("../../../etc/passwd_photo.jpg", raw_jpeg, "image/jpeg")},
                headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            )
            self.assertEqual(up.status_code, 200, up.text)
            payload = up.json()
            scan_id = payload["_id"]

            # MongoDB document must store vault references, NOT inline base64 visualizations.
            stored_doc = asyncio.run(self.db.analyses.find_one({"_id": scan_id}))
            self.assertNotIn("visualizations", stored_doc["metadata"]["forensics"])
            self.assertIn("original", stored_doc["artifacts"])
            self.assertIn("preview", stored_doc["artifacts"])
            self.assertIn("ela", stored_doc["artifacts"])
            self.assertTrue(stored_doc["ingestion"]["original_retained"])

            # All persisted artifacts (original, preview, ela, plus any Phase 7 analyzer heatmaps)
            # exist 1-to-1 as opaque files inside vault_dir with distinct SHA-256 digests.
            disk_files = self._vault_files()
            self.assertGreaterEqual(len(disk_files), 3)
            self.assertEqual(len(disk_files), len(stored_doc["artifacts"]))
            for disk_file in disk_files:
                self.assertTrue(disk_file.resolve().is_relative_to(self.vault_dir.resolve()))
                self.assertNotIn("passwd", disk_file.name)

            orig_hash = stored_doc["artifacts"]["original"]["sha256"]
            prev_hash = stored_doc["artifacts"]["preview"]["sha256"]
            ela_hash = stored_doc["artifacts"]["ela"]["sha256"]
            self.assertEqual(orig_hash, original_sha)
            self.assertEqual(len({orig_hash, prev_hash, ela_hash}), 3)

            # Public API responses must NEVER expose internal filesystem paths or storage keys.
            fetched = client.get(f"/api/v1/scan/{scan_id}")
            self.assertEqual(fetched.status_code, 200, fetched.text)
            fetched_text = fetched.text
            self.assertNotIn(str(self.vault_dir), fetched_text)
            self.assertNotIn("storage_key", fetched_text)
            self.assertTrue(
                fetched.json()["metadata"]["forensics"]["visualizations"]["image_preview"].startswith(
                    "data:image/jpeg;base64,"
                )
            )

            # Dedicated artifact list & verified binary downloads
            art_list = client.get(f"/api/v1/scan/{scan_id}/artifacts")
            self.assertEqual(art_list.status_code, 200)
            self.assertNotIn("storage_key", art_list.text)
            self.assertNotIn(str(self.vault_dir), art_list.text)
            kinds = {item["kind"] for item in art_list.json()["artifacts"]}
            self.assertTrue({"original", "preview", "ela"}.issubset(kinds))
            self.assertEqual(kinds, set(stored_doc["artifacts"].keys()))

            dl_orig = client.get(f"/api/v1/scan/{scan_id}/artifacts/original")
            self.assertEqual(dl_orig.status_code, 200)
            self.assertEqual(dl_orig.content, raw_jpeg)
            self.assertEqual(dl_orig.headers.get("X-Artifact-SHA256"), original_sha)
            self.assertEqual(dl_orig.headers.get("X-Storage-Mode"), "vault")
            self.assertEqual(dl_orig.headers.get("Cache-Control"), "private, no-store")

            dl_prev = client.get(f"/api/v1/scan/{scan_id}/artifacts/preview")
            self.assertEqual(dl_prev.status_code, 200)
            self.assertEqual(hashlib.sha256(dl_prev.content).hexdigest(), prev_hash)

    def test_tampered_and_missing_artifacts_fail_closed_and_audit(self) -> None:
        client, _user, csrf = self._register("integrity@verishade.test")
        up = client.post(
            "/api/v1/scan",
            files={"file": ("clean.jpg", _sample_jpeg(), "image/jpeg")},
            headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
        )
        self.assertEqual(up.status_code, 200)
        scan_id = up.json()["_id"]

        stored_doc = asyncio.run(self.db.analyses.find_one({"_id": scan_id}))
        preview_key = stored_doc["artifacts"]["preview"]["storage_key"]
        preview_path = self.vault_dir / Path(preview_key)
        self.assertTrue(preview_path.is_file())

        # 1. Tamper with stored artifact bytes on disk
        original_bytes = preview_path.read_bytes()
        tampered_marker = b"TAMPERED_SECRET_BYTES_DO_NOT_LOG"
        preview_path.write_bytes(original_bytes[:-16] + tampered_marker)

        tampered_dl = client.get(f"/api/v1/scan/{scan_id}/artifacts/preview")
        self.assertEqual(tampered_dl.status_code, 500)
        self.assertIn("SHA-256 integrity verification", tampered_dl.json()["detail"])
        self.assertNotIn(tampered_marker.decode("ascii"), tampered_dl.text)

        # Visualizations and scan fetch must ALSO refuse to serve tampered bytes
        self.assertEqual(client.get(f"/api/v1/scan/{scan_id}/visualizations").status_code, 500)
        self.assertEqual(client.get(f"/api/v1/scan/{scan_id}").status_code, 500)

        # Security audit event recorded and logs must NOT contain raw evidence bytes
        integrity_audits = asyncio.run(
            self.db.audit_logs.find({"action": "artifact.integrity_failed"}).to_list(length=10)
        )
        self.assertGreaterEqual(len(integrity_audits), 1)
        self.assertNotIn("TAMPERED_SECRET_BYTES_DO_NOT_LOG", self.log_stream.getvalue())

        # 2. Delete artifact out-of-band to simulate missing storage object
        preview_path.unlink()
        missing_dl = client.get(f"/api/v1/scan/{scan_id}/artifacts/preview")
        self.assertEqual(missing_dl.status_code, 500)
        self.assertIn("missing from the vault", missing_dl.json()["detail"])
        missing_audits = asyncio.run(
            self.db.audit_logs.find({"action": "artifact.missing"}).to_list(length=10)
        )
        self.assertEqual(len(missing_audits), 1)

    def test_unauthorized_cross_user_and_path_traversal_blocked(self) -> None:
        owner_client, _owner, owner_csrf = self._register("art-owner@verishade.test")
        other_client, _other, _other_csrf = self._register("art-intruder@verishade.test")

        up = owner_client.post(
            "/api/v1/scan",
            files={"file": ("private.jpg", _sample_jpeg(), "image/jpeg")},
            headers={"Origin": ORIGIN, "X-CSRF-Token": owner_csrf},
        )
        self.assertEqual(up.status_code, 200)
        scan_id = up.json()["_id"]

        anon = TestClient(self.app)
        self.assertEqual(anon.get(f"/api/v1/scan/{scan_id}/artifacts").status_code, 401)
        self.assertEqual(anon.get(f"/api/v1/scan/{scan_id}/artifacts/preview").status_code, 401)

        # Cross-user access returns 404 to prevent enumeration
        self.assertEqual(other_client.get(f"/api/v1/scan/{scan_id}/artifacts").status_code, 404)
        self.assertEqual(other_client.get(f"/api/v1/scan/{scan_id}/artifacts/preview").status_code, 404)

        # Invalid/traversal artifact kinds rejected at router or handler layer
        self.assertIn(
            owner_client.get(f"/api/v1/scan/{scan_id}/artifacts/..%2Fetc%2Fpasswd").status_code,
            {400, 404},
        )
        self.assertEqual(owner_client.get(f"/api/v1/scan/{scan_id}/artifacts/arbitrary").status_code, 400)

        # Direct LocalVaultStorage path traversal & malformed key defense
        local_store = LocalVaultStorage(self.vault_dir)
        for bad_key in (
            "../outside.bin",
            "v1/../../etc/passwd",
            "/etc/passwd",
            "C:\\Windows\\System32\\cmd.exe",
            "v1/aa/bb/not-hex.bin",
            "v1/aa/bb/" + ("a" * 64) + ".bin\x00.txt",
        ):
            with self.assertRaises(InvalidStorageKeyError):
                asyncio.run(local_store.put_bytes(bad_key, b"abc", content_type="image/jpeg"))
            with self.assertRaises(InvalidStorageKeyError):
                asyncio.run(local_store.get_bytes(bad_key))
            with self.assertRaises(InvalidStorageKeyError):
                asyncio.run(local_store.delete(bad_key))

    def test_failed_and_incomplete_uploads_leave_zero_orphaned_files(self) -> None:
        # 1. Low-level atomic write failure leaves zero temp or partial files on disk
        local_store = LocalVaultStorage(self.vault_dir)
        key = generate_opaque_storage_key()
        with patch("app.services.storage.local_vault.os.replace", side_effect=OSError("Simulated disk full")):
            with self.assertRaises(StorageUnavailableError):
                asyncio.run(local_store.put_bytes(key, b"evidence-bytes", content_type="image/jpeg"))
        self.assertEqual(self._vault_files(), [])

        # 2. Mid-scan MongoDB insert failure rolls back all newly written vault files
        client, _user, csrf = self._register("rollback@verishade.test")
        with patch.object(self.db.analyses, "insert_one", side_effect=OSError("Mongo write interrupted")):
            failed = client.post(
                "/api/v1/scan",
                files={"file": ("aborted.jpg", _sample_jpeg(), "image/jpeg")},
                headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            )
        self.assertEqual(failed.status_code, 503)
        self.assertEqual(self._vault_files(), [])

    def test_legacy_inline_base64_read_through_and_reversible_migration(self) -> None:
        admin_client, admin_user, admin_csrf = self._register(
            "legacy-admin@verishade.test", bootstrap_admin=True
        )
        owner_client, owner_user, _owner_csrf = self._register("legacy-owner@verishade.test")

        # Grant elevated_evidence_access to admin (revokes sessions per Phase 5; re-login to continue)
        priv = admin_client.patch(
            f"/api/v1/admin/users/{admin_user['id']}/privileges",
            json={
                "elevated_evidence_access": True,
                "reason": "Enable audited legacy artifact migration oversight",
            },
            headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
        )
        self.assertEqual(priv.status_code, 200, priv.text)
        relogin = admin_client.post(
            "/api/v1/auth/login",
            json={"email": "legacy-admin@verishade.test", "password": "VaultSecurityPass!2026"},
            headers={"Origin": ORIGIN},
        )
        self.assertEqual(relogin.status_code, 200, relogin.text)
        admin_csrf = relogin.json()["csrf_token"]

        legacy_preview_bytes = _sample_jpeg("#1d4e89")
        legacy_preview_sha = hashlib.sha256(legacy_preview_bytes).hexdigest()
        legacy_uri = "data:image/jpeg;base64," + base64.b64encode(legacy_preview_bytes).decode("ascii")
        legacy_id = "legacy-scan-2025-0001"
        legacy_doc = {
            "_id": legacy_id,
            "owner_id": owner_user["id"],
            "case_id": None,
            "filename": "historic_upload.jpg",
            "file_type": "image/jpeg",
            "upload_timestamp": datetime.now(timezone.utc),
            "trust_score": 55.0,
            "processed_time": 0.42,
            "verdict": "Inconclusive",
            "evidence_chain": [],
            "transformations": [],
            "metadata": {
                "hashes": {"sha256": legacy_preview_sha},
                "forensics": {
                    "artifact_hashes": {"preview_sha256": legacy_preview_sha, "ela_sha256": None},
                    "visualizations": {"image_preview": legacy_uri, "ela_heatmap": None},
                },
            },
            "ingestion": {
                "original_sha256": legacy_preview_sha,
                "preview_sha256": legacy_preview_sha,
                "original_retained": False,
            },
            "correlation": {},
            "provenance": {},
            "discovery": {},
        }
        asyncio.run(self.db.analyses.insert_one(legacy_doc))

        # Read-through works seamlessly without mutating or deleting legacy MongoDB data
        dl = owner_client.get(f"/api/v1/scan/{legacy_id}/artifacts/preview")
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.content, legacy_preview_bytes)
        self.assertEqual(dl.headers.get("X-Storage-Mode"), "legacy_inline")
        self.assertEqual(dl.headers.get("X-Artifact-SHA256"), legacy_preview_sha)

        viz = owner_client.get(f"/api/v1/scan/{legacy_id}/visualizations")
        self.assertEqual(viz.status_code, 200)
        self.assertEqual(viz.json()["image_preview"], legacy_uri)

        # Legacy doc remained untouched in MongoDB and zero vault files were written on read
        unchanged = asyncio.run(self.db.analyses.find_one({"_id": legacy_id}))
        self.assertNotIn("artifacts", unchanged)
        self.assertEqual(unchanged["metadata"]["forensics"]["visualizations"]["image_preview"], legacy_uri)
        self.assertEqual(self._vault_files(), [])

        # Audited, reversible migration copies legacy bytes into vault while keeping legacy inline copy
        mig = admin_client.post(
            f"/api/v1/admin/investigations/{legacy_id}/migrate-artifacts",
            json={
                "reason": "Reversible vault migration test preserving legacy inline fallback",
                "keep_legacy_inline": True,
            },
            headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
        )
        self.assertEqual(mig.status_code, 200, mig.text)
        self.assertEqual(mig.json()["migrated_kinds"], ["preview"])
        self.assertEqual(len(self._vault_files()), 1)

        after_mig = asyncio.run(self.db.analyses.find_one({"_id": legacy_id}))
        self.assertIn("preview", after_mig["artifacts"])
        self.assertEqual(after_mig["metadata"]["forensics"]["visualizations"]["image_preview"], legacy_uri)

        # Subsequent retrieval now serves from vault with SHA-256 verification
        dl_after = owner_client.get(f"/api/v1/scan/{legacy_id}/artifacts/preview")
        self.assertEqual(dl_after.status_code, 200)
        self.assertEqual(dl_after.headers.get("X-Storage-Mode"), "vault")
        self.assertEqual(dl_after.content, legacy_preview_bytes)

    def test_case_retention_holds_rbac_deletion_guards_and_audit_trail(self) -> None:
        admin_client, admin_user, admin_csrf = self._register(
            "hold-admin@verishade.test", bootstrap_admin=True
        )
        user_client, _regular_user, user_csrf = self._register("hold-user@verishade.test")
        analyst_client, analyst_user, _analyst_csrf = self._register("hold-analyst@verishade.test")

        # Grant admin elevated_evidence_access (re-login after privilege session rotation) and promote analyst
        self.assertEqual(
            admin_client.patch(
                f"/api/v1/admin/users/{admin_user['id']}/privileges",
                json={
                    "elevated_evidence_access": True,
                    "reason": "Enable legal retention hold oversight on user cases",
                },
                headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
            ).status_code,
            200,
        )
        admin_relogin = admin_client.post(
            "/api/v1/auth/login",
            json={"email": "hold-admin@verishade.test", "password": "VaultSecurityPass!2026"},
            headers={"Origin": ORIGIN},
        )
        self.assertEqual(admin_relogin.status_code, 200, admin_relogin.text)
        admin_csrf = admin_relogin.json()["csrf_token"]
        self.assertEqual(
            admin_client.patch(
                f"/api/v1/admin/users/{analyst_user['id']}/role",
                json={"role": "analyst", "reason": "Assign analyst role for retention hold RBAC testing"},
                headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
            ).status_code,
            200,
        )
        analyst_login = analyst_client.post(
            "/api/v1/auth/login",
            json={"email": "hold-analyst@verishade.test", "password": "VaultSecurityPass!2026"},
            headers={"Origin": ORIGIN},
        )
        self.assertEqual(analyst_login.status_code, 200)
        analyst_csrf = analyst_login.json()["csrf_token"]

        # Regular user creates two cases and uploads an image into case 1
        c1 = user_client.post(
            "/api/v1/cases",
            json={"title": "Held Evidence Case", "description": "Subject to legal hold"},
            headers={"Origin": ORIGIN, "X-CSRF-Token": user_csrf},
        )
        self.assertEqual(c1.status_code, 201)
        case1_id = c1.json()["_id"]

        c2 = user_client.post(
            "/api/v1/cases",
            json={"title": "Other Unheld Case"},
            headers={"Origin": ORIGIN, "X-CSRF-Token": user_csrf},
        )
        self.assertEqual(c2.status_code, 201)
        case2_id = c2.json()["_id"]

        up = user_client.post(
            "/api/v1/scan",
            data={"case_id": case1_id},
            files={"file": ("evidence_held.jpg", _sample_jpeg(), "image/jpeg")},
            headers={"Origin": ORIGIN, "X-CSRF-Token": user_csrf},
        )
        self.assertEqual(up.status_code, 200)
        scan_id = up.json()["_id"]
        vault_count_before = len(self._vault_files())
        self.assertGreaterEqual(vault_count_before, 1)

        # Regular user CANNOT place a retention hold (403)
        user_hold = user_client.post(
            f"/api/v1/cases/{case1_id}/retention-hold",
            json={"reason": "Regular user attempting unauthorized retention hold"},
            headers={"Origin": ORIGIN, "X-CSRF-Token": user_csrf},
        )
        self.assertEqual(user_hold.status_code, 403)

        # Cross-user analyst CANNOT touch regular user's case (404)
        self.assertEqual(
            analyst_client.post(
                f"/api/v1/cases/{case1_id}/retention-hold",
                json={"reason": "Cross-user analyst should never access another user case"},
                headers={"Origin": ORIGIN, "X-CSRF-Token": analyst_csrf},
            ).status_code,
            404,
        )

        # Elevated admin places retention hold on user's case -> 200
        held = admin_client.post(
            f"/api/v1/cases/{case1_id}/retention-hold",
            json={"reason": "Preservation order #2026-88 pending forensic review"},
            headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
        )
        self.assertEqual(held.status_code, 200, held.text)
        self.assertTrue(held.json()["retention_hold"]["active"])

        # While hold is active, ALL deletion / detach / move bypass attempts are BLOCKED (409)
        self.assertEqual(
            user_client.delete(
                f"/api/v1/scan/{scan_id}",
                headers={"Origin": ORIGIN, "X-CSRF-Token": user_csrf},
            ).status_code,
            409,
        )
        self.assertEqual(
            user_client.delete(
                f"/api/v1/cases/{case1_id}/investigations/{scan_id}",
                headers={"Origin": ORIGIN, "X-CSRF-Token": user_csrf},
            ).status_code,
            409,
        )
        self.assertEqual(
            user_client.post(
                f"/api/v1/cases/{case2_id}/investigations/{scan_id}",
                headers={"Origin": ORIGIN, "X-CSRF-Token": user_csrf},
            ).status_code,
            409,
        )
        self.assertEqual(
            user_client.delete(
                f"/api/v1/cases/{case1_id}",
                headers={"Origin": ORIGIN, "X-CSRF-Token": user_csrf},
            ).status_code,
            409,
        )
        self.assertEqual(
            user_client.delete(
                f"/api/v1/discovery/{scan_id}",
                headers={"Origin": ORIGIN, "X-CSRF-Token": user_csrf},
            ).status_code,
            409,
        )

        # Regular user CANNOT release the hold (403)
        self.assertEqual(
            user_client.post(
                f"/api/v1/cases/{case1_id}/retention-hold/release",
                json={"reason": "Regular user trying to bypass legal retention hold"},
                headers={"Origin": ORIGIN, "X-CSRF-Token": user_csrf},
            ).status_code,
            403,
        )
        # Vault files are still completely intact
        self.assertEqual(len(self._vault_files()), vault_count_before)

        # Admin releases the retention hold -> 200
        released = admin_client.post(
            f"/api/v1/cases/{case1_id}/retention-hold/release",
            json={"reason": "Preservation order #2026-88 formally closed by counsel"},
            headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
        )
        self.assertEqual(released.status_code, 200, released.text)
        self.assertFalse(released.json()["retention_hold"]["active"])

        # After release, owner can delete the investigation and its vault artifacts are cleaned up
        deleted = user_client.delete(
            f"/api/v1/scan/{scan_id}",
            headers={"Origin": ORIGIN, "X-CSRF-Token": user_csrf},
        )
        self.assertEqual(deleted.status_code, 200, deleted.text)
        self.assertEqual(self._vault_files(), [])

        # Analyst CAN place and release their own hold, but CANNOT release an admin-placed hold
        ac = analyst_client.post(
            "/api/v1/cases",
            json={"title": "Analyst Owned Case"},
            headers={"Origin": ORIGIN, "X-CSRF-Token": analyst_csrf},
        )
        analyst_case_id = ac.json()["_id"]
        self.assertEqual(
            analyst_client.post(
                f"/api/v1/cases/{analyst_case_id}/retention-hold",
                json={"reason": "Analyst initiating preservation hold during review"},
                headers={"Origin": ORIGIN, "X-CSRF-Token": analyst_csrf},
            ).status_code,
            200,
        )
        self.assertEqual(
            analyst_client.post(
                f"/api/v1/cases/{analyst_case_id}/retention-hold/release",
                json={"reason": "Analyst releasing own hold after review completion"},
                headers={"Origin": ORIGIN, "X-CSRF-Token": analyst_csrf},
            ).status_code,
            200,
        )
        # Admin places hold on analyst's case -> analyst gets 403 trying to release it
        self.assertEqual(
            admin_client.post(
                f"/api/v1/cases/{analyst_case_id}/retention-hold",
                json={"reason": "Administrator escalating legal hold on analyst case"},
                headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
            ).status_code,
            200,
        )
        self.assertEqual(
            analyst_client.post(
                f"/api/v1/cases/{analyst_case_id}/retention-hold/release",
                json={"reason": "Analyst attempting to override administrator hold"},
                headers={"Origin": ORIGIN, "X-CSRF-Token": analyst_csrf},
            ).status_code,
            403,
        )

        # Verify mandatory audit events for hold apply, blocked deletes, and hold release
        audit_actions = {
            e["action"]
            for e in asyncio.run(self.db.audit_logs.find({}).to_list(length=200))
        }
        self.assertIn("case.retention_hold_apply", audit_actions)
        self.assertIn("case.retention_hold_release", audit_actions)
        self.assertIn("retention_hold.blocked.delete_investigation", audit_actions)
        self.assertIn("retention_hold.blocked.detach_investigation", audit_actions)
        self.assertIn("retention_hold.blocked.delete_case", audit_actions)

    def test_s3_compatible_adapter_config_validation_sigv4_roundtrip_and_failure_handling(self) -> None:
        # Missing S3 configuration fails runtime validation safely without leaking secrets
        with patch.dict(
            os.environ,
            {
                "VERISHADE_VAULT_BACKEND": "s3",
                "VERISHADE_S3_ENDPOINT_URL": "",
                "VERISHADE_S3_BUCKET": "",
                "VERISHADE_S3_ACCESS_KEY_ID": "",
                "VERISHADE_S3_SECRET_ACCESS_KEY": "",
            },
            clear=False,
        ):
            with self.assertRaises(ConfigurationError):
                get_settings().validate_runtime_settings()

        # In-memory HTTP transport simulating a MinIO / S3-compatible server
        store: dict[str, bytes] = {}
        captured_headers: list[dict[str, str]] = []
        fail_mode = {"fail": False}

        def handler(request: httpx.Request) -> httpx.Response:
            captured_headers.append(dict(request.headers))
            if fail_mode["fail"]:
                return httpx.Response(503, text="Service Unavailable")
            path = request.url.path
            if request.method == "HEAD" and path == "/evidence-bucket":
                return httpx.Response(200)
            if request.method == "PUT":
                store[path] = request.content
                return httpx.Response(200)
            if request.method == "GET":
                if path not in store:
                    return httpx.Response(404)
                return httpx.Response(200, content=store[path])
            if request.method == "HEAD":
                return httpx.Response(200 if path in store else 404)
            if request.method == "DELETE":
                existed = path in store
                store.pop(path, None)
                return httpx.Response(204 if existed else 404)
            return httpx.Response(405)

        secret_access_key = "SuperSecretMinioKey!2026"
        adapter = S3CompatibleVaultStorage(
            endpoint_url="http://minio.local:9000",
            bucket="evidence-bucket",
            region="us-east-1",
            access_key_id="AKIA_TEST_MINIO_KEY",
            secret_access_key=secret_access_key,
            key_prefix="verishade-vault",
            path_style=True,
            transport=httpx.MockTransport(handler),
        )

        key = generate_opaque_storage_key()
        sample_bytes = b"s3-vault-forensic-payload"
        ref = asyncio.run(adapter.put_bytes(key, sample_bytes, content_type="image/jpeg"))
        self.assertEqual(ref.backend, "s3")
        self.assertEqual(ref.sha256, hashlib.sha256(sample_bytes).hexdigest())
        self.assertTrue(captured_headers[0]["authorization"].startswith("AWS4-HMAC-SHA256 "))
        self.assertEqual(captured_headers[0]["x-amz-content-sha256"], ref.sha256)

        self.assertTrue(asyncio.run(adapter.health_check()))
        self.assertTrue(asyncio.run(adapter.exists(key)))
        self.assertEqual(asyncio.run(adapter.get_bytes(key)), sample_bytes)
        self.assertTrue(asyncio.run(adapter.delete(key)))
        self.assertFalse(asyncio.run(adapter.exists(key)))

        with self.assertRaises(ArtifactNotFoundError):
            asyncio.run(adapter.get_bytes(key))

        # Backend failure raises StorageUnavailableError without ever leaking credentials
        fail_mode["fail"] = True
        with self.assertRaises(StorageUnavailableError) as err_ctx:
            asyncio.run(adapter.put_bytes(key, sample_bytes, content_type="image/jpeg"))
        self.assertNotIn(secret_access_key, str(err_ctx.exception))
        self.assertNotIn("AKIA_TEST_MINIO_KEY", str(err_ctx.exception))
        self.assertNotIn(secret_access_key, self.log_stream.getvalue())


if __name__ == "__main__":
    unittest.main()
