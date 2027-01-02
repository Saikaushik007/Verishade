"""Phase 12.10 tests: Governed case closure, snapshot integrity, and reopening."""

import asyncio
import unittest

from fastapi.testclient import TestClient

from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


class Phase1210CaseGovernanceTests(unittest.TestCase):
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

    def _register(self, email: str, full_name: str, client: TestClient | None = None):
        c = client or self.client
        resp = c.post(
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

    def test_governed_closure_and_reopen_lifecycle(self):
        _, owner_headers = self._register("owner-1210@verishade.test", "Owner")
        other_client = TestClient(self.app)
        _, other_headers = self._register("other-1210@verishade.test", "Other", client=other_client)

        case_resp = self.client.post("/api/v1/cases", json={"title": "Governance Case"}, headers=owner_headers)
        self.assertEqual(case_resp.status_code, 201, case_resp.text)
        case_body = case_resp.json()
        case_id = case_body.get("id") or case_body.get("_id") or case_body.get("case_id")

        # Cannot close without owner sign-off (409)
        no_sign = self.client.post(f"/api/v1/cases/{case_id}/close", json={}, headers=owner_headers)
        self.assertEqual(no_sign.status_code, 409)

        # Add disputed assessment + signoff -> still blocked (409)
        dispute = self.client.post(
            f"/api/v1/cases/{case_id}/notes",
            json={"content": "[REVIEW_ASSESSMENT:disputed] Needs RAW", "category": "decision"},
            headers=owner_headers,
        )
        self.assertEqual(dispute.status_code, 201)
        dispute_body = dispute.json()
        dispute_id = dispute_body.get("id") or dispute_body.get("_id") or dispute_body.get("note_id")

        self.client.post(
            f"/api/v1/cases/{case_id}/notes",
            json={"content": "[CASE_SIGNOFF:signed_off] Signed", "category": "decision"},
            headers=owner_headers,
        )
        blocked = self.client.post(f"/api/v1/cases/{case_id}/close", json={}, headers=owner_headers)
        self.assertEqual(blocked.status_code, 409)

        # Resolve disagreement -> close succeeds with SHA-256 snapshot
        self.client.post(
            f"/api/v1/cases/{case_id}/notes",
            json={"content": f"[DISAGREEMENT_RESOLVED:{dispute_id}] Addressed", "category": "decision"},
            headers=owner_headers,
        )
        closed = self.client.post(f"/api/v1/cases/{case_id}/close", json={"rationale": "Finalized"}, headers=owner_headers)
        self.assertEqual(closed.status_code, 200, closed.text)
        self.assertEqual(closed.json()["status"], "closed")
        self.assertEqual(len(closed.json()["snapshot_sha256"]), 64)

        # Non-owner cannot reopen (404)
        non_owner = other_client.post(f"/api/v1/cases/{case_id}/reopen", json={"reason": "x"}, headers=other_headers)
        self.assertEqual(non_owner.status_code, 404)

        # Reopen without reason rejected (400)
        no_reason = self.client.post(f"/api/v1/cases/{case_id}/reopen", json={"reason": "   "}, headers=owner_headers)
        self.assertEqual(no_reason.status_code, 400)

        # Reopen with reason succeeds and preserves closure_history
        reopened = self.client.post(f"/api/v1/cases/{case_id}/reopen", json={"reason": "New evidence"}, headers=owner_headers)
        self.assertEqual(reopened.status_code, 200, reopened.text)
        self.assertEqual(reopened.json()["status"], "open")
        doc = asyncio.run(self.db.cases.find_one({"_id": case_id}))
        self.assertEqual(len(doc["closure_history"]), 1)

        # Verify closure snapshot succeeds even after reopening (historical closure preserved)
        ver_ok = self.client.get(f"/api/v1/cases/{case_id}/verify-closure")
        self.assertEqual(ver_ok.status_code, 200, ver_ok.text)
        self.assertEqual(ver_ok.json()["status"], "verified")

        # Non-owner rejected (404)
        ver_other = other_client.get(f"/api/v1/cases/{case_id}/verify-closure")
        self.assertEqual(ver_other.status_code, 404)

        # Tampered snapshot detected as mismatch
        doc["closure_history"][0]["snapshot"]["rationale"] = "Tampered rationale"
        asyncio.run(self.db.cases.update_one({"_id": case_id}, {"$set": {"closure_history": doc["closure_history"]}}))
        ver_bad = self.client.get(f"/api/v1/cases/{case_id}/verify-closure")
        self.assertEqual(ver_bad.status_code, 200)
        self.assertEqual(ver_bad.json()["status"], "mismatch")
