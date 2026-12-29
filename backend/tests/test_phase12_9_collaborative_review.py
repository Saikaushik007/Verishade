"""Phase 12.9 tests: Server-side authorization for collaborative review assessments, disagreement resolution, and sign-off."""

import asyncio
import unittest

from fastapi.testclient import TestClient

from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


class Phase129CollaborativeReviewTests(unittest.TestCase):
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

    def test_collaborative_assessments_and_owner_only_signoff_enforcement(self):
        _, owner_headers = self._register("owner-129@verishade.test", "Owner")
        inv_client = TestClient(self.app)
        _, inv_headers = self._register("inv-129@verishade.test", "Investigator", client=inv_client)
        viewer_client = TestClient(self.app)
        _, viewer_headers = self._register("viewer-129@verishade.test", "Viewer", client=viewer_client)
        outsider_client = TestClient(self.app)
        _, outsider_headers = self._register("outsider-129@verishade.test", "Outsider", client=outsider_client)

        case_resp = self.client.post("/api/v1/cases", json={"title": "Review Case 12.9"}, headers=owner_headers)
        self.assertEqual(case_resp.status_code, 201, case_resp.text)
        case_body = case_resp.json()
        case_id = case_body.get("id") or case_body.get("_id") or case_body.get("case_id")

        # Add investigator and viewer collaborators
        add_inv = self.client.post(
            f"/api/v1/cases/{case_id}/collaborators",
            json={"email": "inv-129@verishade.test", "role": "case_investigator"},
            headers=owner_headers,
        )
        self.assertEqual(add_inv.status_code, 201, add_inv.text)
        add_view = self.client.post(
            f"/api/v1/cases/{case_id}/collaborators",
            json={"email": "viewer-129@verishade.test", "role": "case_viewer"},
            headers=owner_headers,
        )
        self.assertEqual(add_view.status_code, 201, add_view.text)

        # Owner and investigator can submit independent assessments; identity comes from auth context
        r1 = self.client.post(
            f"/api/v1/cases/{case_id}/notes",
            json={"content": "[REVIEW_ASSESSMENT:supported] ELA consistent", "category": "decision"},
            headers=owner_headers,
        )
        self.assertEqual(r1.status_code, 201, r1.text)
        self.assertEqual(r1.json()["author_email"], "owner-129@verishade.test")

        r2 = inv_client.post(
            f"/api/v1/cases/{case_id}/notes",
            json={"content": "[REVIEW_ASSESSMENT:disputed] Need RAW", "category": "decision"},
            headers=inv_headers,
        )
        self.assertEqual(r2.status_code, 201, r2.text)
        self.assertEqual(r2.json()["author_email"], "inv-129@verishade.test")

        # Viewer cannot submit assessments (403)
        r_view = viewer_client.post(
            f"/api/v1/cases/{case_id}/notes",
            json={"content": "[REVIEW_ASSESSMENT:supported] Viewer attempt", "category": "decision"},
            headers=viewer_headers,
        )
        self.assertEqual(r_view.status_code, 403)

        # Investigator cannot sign off or resolve disagreements (403)
        r_inv_signoff = inv_client.post(
            f"/api/v1/cases/{case_id}/notes",
            json={"content": "[CASE_SIGNOFF:signed_off] Bypass", "category": "decision"},
            headers=inv_headers,
        )
        self.assertEqual(r_inv_signoff.status_code, 403)

        r_inv_resolve = inv_client.post(
            f"/api/v1/cases/{case_id}/notes",
            json={"content": "[DISAGREEMENT_RESOLVED:n1] Bypass", "category": "decision"},
            headers=inv_headers,
        )
        self.assertEqual(r_inv_resolve.status_code, 403)

        # Alternate casing cannot bypass owner-only sign-off/resolution
        r_inv_lower = inv_client.post(
            f"/api/v1/cases/{case_id}/notes",
            json={"content": "[case_signoff:signed_off] Lowercase bypass", "category": "decision"},
            headers=inv_headers,
        )
        self.assertEqual(r_inv_lower.status_code, 403)

        # Outsider rejected (404)
        r_out = outsider_client.post(
            f"/api/v1/cases/{case_id}/notes",
            json={"content": "[REVIEW_ASSESSMENT:supported] Outsider", "category": "decision"},
            headers=outsider_headers,
        )
        self.assertEqual(r_out.status_code, 404)

        # Owner can sign off
        r_owner_signoff = self.client.post(
            f"/api/v1/cases/{case_id}/notes",
            json={"content": "[CASE_SIGNOFF:signed_off] Reviewed with caveats", "category": "decision"},
            headers=owner_headers,
        )
        self.assertEqual(r_owner_signoff.status_code, 201, r_owner_signoff.text)
