"""Phase 12.3 tests: Direct endpoint coverage for investigation reassignment in attach_investigation_to_case."""

import asyncio
import unittest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


class Phase123CaseReassignmentTests(unittest.TestCase):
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
        headers = {
            "Origin": ORIGIN,
            "X-Requested-With": "VeriShadeWeb",
            "X-CSRF-Token": data["csrf_token"],
        }
        return data["user"]["id"], headers

    def _create_case(self, headers: dict[str, str], title: str, client: TestClient | None = None) -> str:
        active_client = client or self.client
        resp = active_client.post("/api/v1/cases", json={"title": title}, headers=headers)
        self.assertEqual(resp.status_code, 201, resp.text)
        body = resp.json()
        return body.get("id") or body.get("_id") or body.get("case_id")

    def _seed_investigation(self, inv_id: str, owner_id: str, case_id: str, hold_active: bool = False) -> None:
        doc = {
            "_id": inv_id,
            "owner_id": owner_id,
            "case_id": case_id,
            "filename": "evidence.png",
            "mime_type": "image/png",
            "created_at": datetime.now(timezone.utc),
        }
        if hold_active:
            doc["retention_hold"] = {"active": True, "reason": "Litigation hold"}
        asyncio.run(self.db.analyses.insert_one(doc))

    def test_reassign_investigation_updates_case_id_and_invalidates_both_cases(self):
        owner_id, headers = self._register_and_headers("owner@verishade.test", "Owner")
        case_a = self._create_case(headers, "Source Case A")
        case_b = self._create_case(headers, "Target Case B")
        self._seed_investigation("inv-reassign-1", owner_id, case_a)

        with (
            patch("app.routers.cases.invalidate_case_relationships_for_evidence_added", new=AsyncMock()) as mock_added,
            patch("app.routers.cases.invalidate_case_relationships_for_evidence_removed", new=AsyncMock()) as mock_removed,
        ):
            resp = self.client.post(
                f"/api/v1/cases/{case_b}/investigations/inv-reassign-1",
                json={},
                headers=headers,
            )

        self.assertEqual(resp.status_code, 200, resp.text)
        updated = asyncio.run(self.db.analyses.find_one({"_id": "inv-reassign-1"}))
        self.assertEqual(updated["case_id"], case_b)

        mock_added.assert_awaited_once()
        self.assertEqual(mock_added.await_args.args[1:], (owner_id, case_b, "inv-reassign-1"))
        self.assertEqual(mock_added.await_args.kwargs.get("reason"), "evidence_attached")

        mock_removed.assert_awaited_once()
        self.assertEqual(mock_removed.await_args.args[1:], (owner_id, case_a, "inv-reassign-1"))
        self.assertEqual(mock_removed.await_args.kwargs.get("reason"), "evidence_reassigned")

    def test_reassign_rejected_for_non_owner_archived_case_and_retention_hold(self):
        other_client = TestClient(self.app)
        owner_id, owner_headers = self._register_and_headers("owner2@verishade.test", "Owner Two")
        _, other_headers = self._register_and_headers("other@verishade.test", "Other User", client=other_client)
        case_a = self._create_case(owner_headers, "Case A")
        case_b = self._create_case(owner_headers, "Case B")
        other_case = self._create_case(other_headers, "Other Case", client=other_client)

        self._seed_investigation("inv-open", owner_id, case_a, hold_active=False)
        self._seed_investigation("inv-held", owner_id, case_a, hold_active=True)

        # Non-owner cannot attach/reassign someone else's investigation
        non_owner_resp = other_client.post(
            f"/api/v1/cases/{other_case}/investigations/inv-open",
            json={},
            headers=other_headers,
        )
        self.assertEqual(non_owner_resp.status_code, 404)

        # Retention hold on source case blocks reassignment
        asyncio.run(
            self.db.cases.update_one(
                {"_id": case_a},
                {"$set": {"retention_hold": {"active": True, "reason": "Litigation hold"}}},
            )
        )
        hold_resp = self.client.post(
            f"/api/v1/cases/{case_b}/investigations/inv-held",
            json={},
            headers=owner_headers,
        )
        self.assertEqual(hold_resp.status_code, 409)
        held_doc = asyncio.run(self.db.analyses.find_one({"_id": "inv-held"}))
        self.assertEqual(held_doc["case_id"], case_a)

        # Archived destination case blocks reassignment
        archive_resp = self.client.patch(
            f"/api/v1/cases/{case_b}",
            json={"status": "archived"},
            headers=owner_headers,
        )
        self.assertEqual(archive_resp.status_code, 200, archive_resp.text)
        archived_resp = self.client.post(
            f"/api/v1/cases/{case_b}/investigations/inv-open",
            json={},
            headers=owner_headers,
        )
        self.assertEqual(archived_resp.status_code, 400)
        open_doc = asyncio.run(self.db.analyses.find_one({"_id": "inv-open"}))
        self.assertEqual(open_doc["case_id"], case_a)
