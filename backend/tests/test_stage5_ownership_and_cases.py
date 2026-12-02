"""Stage 5.3 tests: Ownership isolation, cross-user similarity isolation, legacy quarantine, elevated admin access, discovery gates, and Case Management."""

import asyncio
import copy
import io
import os
import unittest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.routers import discovery as discovery_router
from app.services.metadata import metadata_extractor
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


def _sample_jpeg(color: str = "#386b58") -> bytes:
    img = Image.new("RGB", (160, 120), color)
    draw = ImageDraw.Draw(img)
    draw.rectangle((20, 20, 110, 90), fill="#c7855c")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92)
    return buf.getvalue()


class Stage53OwnershipQuarantineAndCasesTests(unittest.TestCase):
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

    def tearDown(self):
        self.meta_patch.stop()
        dev_memory_quota_store.clear()
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis

    def _register(self, email: str, name: str = "User", bootstrap_admin: bool = False):
        client = TestClient(self.app)
        env = {"VERISHADE_INITIAL_ADMIN_EMAIL": email} if bootstrap_admin else {}
        with patch.dict(os.environ, env, clear=False):
            res = client.post(
                "/api/v1/auth/register",
                json={
                    "email": email,
                    "password": "StrongCasePassword!2026",
                    "full_name": name,
                },
                headers={"Origin": ORIGIN},
            )
        self.assertEqual(res.status_code, 201, res.text)
        data = res.json()
        return client, data["user"], data["csrf_token"]

    @staticmethod
    def _headers(csrf: str, extra: dict | None = None) -> dict[str, str]:
        base = {"Origin": ORIGIN, "X-CSRF-Token": csrf}
        if extra:
            base.update(extra)
        return base

    def test_unauthenticated_requests_denied_across_all_protected_routes(self):
        anon = TestClient(self.app)
        self.assertEqual(anon.get("/api/v1/scans").status_code, 401)
        self.assertEqual(anon.get("/api/v1/scan/any-id").status_code, 401)
        self.assertEqual(anon.get("/api/v1/scan/any-id/report").status_code, 401)
        self.assertEqual(anon.get("/api/v1/provenance/any-id").status_code, 401)
        self.assertEqual(anon.get("/api/v1/discovery/config").status_code, 401)
        self.assertEqual(anon.get("/api/v1/discovery/any-id").status_code, 401)
        self.assertEqual(anon.get("/api/v1/cases").status_code, 401)
        self.assertEqual(
            anon.post(
                "/api/v1/scan",
                files={"file": ("a.jpg", _sample_jpeg(), "image/jpeg")},
                headers={"Origin": ORIGIN},
            ).status_code,
            401,
        )

    def test_cross_user_isolation_similarity_scoping_logout_blocking_and_protected_delete(self):
        alice_client, _alice, alice_csrf = self._register("alice@verishade.test", "Alice")
        bob_client, _bob, bob_csrf = self._register("bob@verishade.test", "Bob")

        img_bytes = _sample_jpeg()
        up_alice = alice_client.post(
            "/api/v1/scan",
            files={"file": ("alice_private_evidence.jpg", img_bytes, "image/jpeg")},
            headers=self._headers(alice_csrf),
        )
        self.assertEqual(up_alice.status_code, 200, up_alice.text)
        alice_scan_id = up_alice.json()["_id"]
        self.assertTrue(up_alice.json()["ingestion"]["ela_sha256"])

        # Bob uploads the exact same image bytes -> similarity MUST NOT leak Alice's filename or ID
        up_bob = bob_client.post(
            "/api/v1/scan",
            files={"file": ("bob_copy.jpg", img_bytes, "image/jpeg")},
            headers=self._headers(bob_csrf),
        )
        self.assertEqual(up_bob.status_code, 200, up_bob.text)
        self.assertEqual(up_bob.json()["metadata"]["forensics"]["similarity_matches"], [])

        # Bob cannot view, download PDF, read provenance/discovery, or delete Alice's investigation
        self.assertEqual(bob_client.get(f"/api/v1/scan/{alice_scan_id}").status_code, 404)
        self.assertEqual(bob_client.get(f"/api/v1/scan/{alice_scan_id}/report").status_code, 404)
        self.assertEqual(bob_client.get(f"/api/v1/provenance/{alice_scan_id}").status_code, 404)
        self.assertEqual(bob_client.get(f"/api/v1/discovery/{alice_scan_id}").status_code, 404)
        self.assertEqual(
            bob_client.delete(f"/api/v1/scan/{alice_scan_id}", headers=self._headers(bob_csrf)).status_code,
            404,
        )
        self.assertEqual(len(bob_client.get("/api/v1/scans").json()), 1)

        # Owner can download PDF and delete own investigation
        self.assertEqual(alice_client.get(f"/api/v1/scan/{alice_scan_id}/report").status_code, 200)
        deleted = alice_client.delete(
            f"/api/v1/scan/{alice_scan_id}",
            headers=self._headers(alice_csrf),
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(alice_client.get(f"/api/v1/scan/{alice_scan_id}").status_code, 404)

        # After Bob logs out, Bob can no longer access his own scan
        bob_scan_id = up_bob.json()["_id"]
        bob_client.post("/api/v1/auth/logout", headers=self._headers(bob_csrf))
        self.assertEqual(bob_client.get(f"/api/v1/scan/{bob_scan_id}").status_code, 401)

    def test_legacy_unowned_quarantine_and_reason_gated_elevated_admin_access(self):
        # Insert a legacy pre-Phase-5 document without owner_id
        asyncio.run(
            self.db.analyses.insert_one(
                {
                    "_id": "legacy-unowned-1",
                    "owner_id": None,
                    "filename": "legacy_photo.jpg",
                    "file_type": "image/jpeg",
                    "upload_timestamp": datetime.now(timezone.utc),
                    "trust_score": 50.0,
                    "verdict": "Inconclusive",
                    "evidence_chain": [],
                    "transformations": [],
                    "metadata": {"hashes": {"sha256": "abc", "md5": "def"}},
                    "correlation": {},
                    "provenance": {"state": "no_manifest", "manifest_found": False},
                    "discovery": {},
                }
            )
        )

        admin1_client, _admin1, admin1_csrf = self._register("admin1@verishade.test", "Admin One", bootstrap_admin=True)
        user_client, user_pub, _user_csrf = self._register("regular@verishade.test", "Regular User")
        admin2_client, admin2_pub, _admin2_csrf = self._register("admin2@verishade.test", "Admin Two")

        # Promote admin2 to admin WITHOUT elevated_evidence_access first
        admin1_client.patch(
            f"/api/v1/admin/users/{admin2_pub['id']}/role",
            json={"role": "admin", "reason": "Promote second security administrator"},
            headers=self._headers(admin1_csrf),
        )
        login_a2 = admin2_client.post(
            "/api/v1/auth/login",
            json={"email": "admin2@verishade.test", "password": "StrongCasePassword!2026"},
            headers={"Origin": ORIGIN},
        )
        admin2_csrf = login_a2.json()["csrf_token"]

        # Neither regular user nor ordinary admin (without elevated_evidence_access) can read quarantined record
        self.assertEqual(user_client.get("/api/v1/scans").json(), [])
        self.assertEqual(user_client.get("/api/v1/scan/legacy-unowned-1").status_code, 404)
        self.assertEqual(admin2_client.get("/api/v1/scan/legacy-unowned-1").status_code, 404)
        self.assertEqual(admin2_client.get("/api/v1/admin/quarantine").status_code, 403)

        # Grant explicit elevated_evidence_access to admin2 (revokes admin2's prior session)
        grant = admin1_client.patch(
            f"/api/v1/admin/users/{admin2_pub['id']}/privileges",
            json={
                "elevated_evidence_access": True,
                "reason": "Authorized quarantine custodian ticket #108",
            },
            headers=self._headers(admin1_csrf),
        )
        self.assertEqual(grant.status_code, 200)
        relogin_a2 = admin2_client.post(
            "/api/v1/auth/login",
            json={"email": "admin2@verishade.test", "password": "StrongCasePassword!2026"},
            headers={"Origin": ORIGIN},
        )
        admin2_csrf = relogin_a2.json()["csrf_token"]

        # Even WITH elevated_evidence_access, reading without X-Audit-Reason is rejected (403)
        no_reason = admin2_client.get("/api/v1/scan/legacy-unowned-1")
        self.assertEqual(no_reason.status_code, 403)

        # With valid X-Audit-Reason, elevated admin can inspect and assign ownership with full audit trail
        with_reason = admin2_client.get(
            "/api/v1/scan/legacy-unowned-1",
            headers={"X-Audit-Reason": "Quarantine verification review for legacy archive migration"},
        )
        self.assertEqual(with_reason.status_code, 200)

        q_list = admin2_client.get("/api/v1/admin/quarantine")
        self.assertEqual(q_list.status_code, 200)
        self.assertEqual(q_list.json()["count"], 1)

        assign = admin2_client.post(
            "/api/v1/admin/quarantine/legacy-unowned-1/assign",
            json={
                "target_user_id": user_pub["id"],
                "reason": "Verified original uploader ownership from intake log",
            },
            headers=self._headers(admin2_csrf),
        )
        self.assertEqual(assign.status_code, 200)
        self.assertEqual(user_client.get("/api/v1/scan/legacy-unowned-1").status_code, 200)

    def test_paid_discovery_requires_approved_or_verified_account_and_audits_usage(self):
        admin_client, _admin, admin_csrf = self._register("disc-admin@verishade.test", "Admin", bootstrap_admin=True)
        user_client, user_pub, user_csrf = self._register("unverified@verishade.test", "Unverified User")

        up = user_client.post(
            "/api/v1/scan",
            files={"file": ("photo.jpg", _sample_jpeg(), "image/jpeg")},
            headers=self._headers(user_csrf),
        )
        scan_id = up.json()["_id"]

        fake_discovery = {
            "enabled": True,
            "provider": "google_vision",
            "provider_name": "Google Cloud Vision Web Detection",
            "state": "completed",
            "executed_at": "2026-12-02T10:00:00+00:00",
            "source_count": 0,
            "sources": [],
            "matches": {"full": [], "partial": [], "visually_similar": []},
            "web_entities": [],
            "best_guess_labels": [],
            "context_analysis": {"state": "claim_not_provided", "findings": []},
            "timeline": {"timeline": [], "earliest_discovered_appearance": None, "publication_date_count": 0, "limitations": []},
            "limitations": [],
        }

        with patch.dict(os.environ, {"VERISHADE_WEB_DISCOVERY_ENABLED": "true"}, clear=False), \
             patch.object(discovery_router, "run_external_discovery", new_callable=AsyncMock, return_value=copy.deepcopy(fake_discovery)) as mock_provider:
            # Unverified self-registered user is blocked before calling Google Cloud Vision
            denied = user_client.post(
                f"/api/v1/discovery/{scan_id}/run",
                json={"consent_to_external_processing": True},
                headers=self._headers(user_csrf),
            )
            self.assertEqual(denied.status_code, 403)
            mock_provider.assert_not_awaited()

            # Admin approves discovery access (revokes user's old session -> user signs back in)
            admin_client.patch(
                f"/api/v1/admin/users/{user_pub['id']}/privileges",
                json={"discovery_approved": True, "reason": "Approved investigator for external search"},
                headers=self._headers(admin_csrf),
            )
            relogin = user_client.post(
                "/api/v1/auth/login",
                json={"email": "unverified@verishade.test", "password": "StrongCasePassword!2026"},
                headers={"Origin": ORIGIN},
            )
            user_csrf = relogin.json()["csrf_token"]

            ok_run = user_client.post(
                f"/api/v1/discovery/{scan_id}/run",
                json={"consent_to_external_processing": True},
                headers=self._headers(user_csrf),
            )
            self.assertEqual(ok_run.status_code, 200, ok_run.text)
            self.assertTrue(ok_run.json()["billable_call"])
            mock_provider.assert_awaited_once()

    def test_case_management_lifecycle_history_and_ownership_enforcement(self):
        alice_client, _alice, alice_csrf = self._register("case-alice@verishade.test", "Alice")
        bob_client, _bob, _bob_csrf = self._register("case-bob@verishade.test", "Bob")

        created = alice_client.post(
            "/api/v1/cases",
            json={"title": "Chennai Flood Claim #12", "description": "Verify viral flood imagery."},
            headers=self._headers(alice_csrf),
        )
        self.assertEqual(created.status_code, 201, created.text)
        case_id = created.json()["_id"]

        # Upload evidence directly into the case
        up1 = alice_client.post(
            "/api/v1/scan",
            data={"case_id": case_id},
            files={"file": ("flood_frame_1.jpg", _sample_jpeg("#2d5f7a"), "image/jpeg")},
            headers=self._headers(alice_csrf),
        )
        self.assertEqual(up1.status_code, 200, up1.text)
        self.assertEqual(up1.json()["case_id"], case_id)

        # Upload standalone investigation, then attach & detach
        up2 = alice_client.post(
            "/api/v1/scan",
            files={"file": ("standalone.jpg", _sample_jpeg("#7a542d"), "image/jpeg")},
            headers=self._headers(alice_csrf),
        )
        scan2_id = up2.json()["_id"]

        attached = alice_client.post(
            f"/api/v1/cases/{case_id}/investigations/{scan2_id}",
            headers=self._headers(alice_csrf),
        )
        self.assertEqual(attached.status_code, 200)
        self.assertEqual(attached.json()["investigation_count"], 2)

        # Bob cannot view Alice's case
        self.assertEqual(bob_client.get(f"/api/v1/cases/{case_id}").status_code, 404)

        # Archive case -> hidden from default list and blocks new uploads until reopened
        archived = alice_client.patch(
            f"/api/v1/cases/{case_id}",
            json={"status": "archived"},
            headers=self._headers(alice_csrf),
        )
        self.assertEqual(archived.status_code, 200)
        self.assertEqual(alice_client.get("/api/v1/cases").json(), [])
        self.assertEqual(len(alice_client.get("/api/v1/cases?include_archived=true").json()), 1)

        blocked_upload = alice_client.post(
            "/api/v1/scan",
            data={"case_id": case_id},
            files={"file": ("extra.jpg", _sample_jpeg(), "image/jpeg")},
            headers=self._headers(alice_csrf),
        )
        self.assertEqual(blocked_upload.status_code, 400)

        # Detach second scan, then delete case -> investigations remain safely intact with case_id=None
        detached = alice_client.delete(
            f"/api/v1/cases/{case_id}/investigations/{scan2_id}",
            headers=self._headers(alice_csrf),
        )
        self.assertEqual(detached.status_code, 200)
        self.assertEqual(detached.json()["investigation_count"], 1)
        self.assertGreaterEqual(len(detached.json()["history"]), 4)

        del_case = alice_client.delete(f"/api/v1/cases/{case_id}", headers=self._headers(alice_csrf))
        self.assertEqual(del_case.status_code, 200)
        self.assertIsNone(alice_client.get(f"/api/v1/scan/{ up1.json()['_id'] }").json()["case_id"])


if __name__ == "__main__":
    unittest.main()
