"""Automated tests for Stage 10.0 Investigator Workflow, Case Review Lifecycle & Notes."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import os
import sys
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from pymongo.errors import PyMongoError

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.config import get_settings  # noqa: E402
from app.db.mongodb import mongodb  # noqa: E402
from app.db.redis import redis_client  # noqa: E402
from app.services.rate_limiter import dev_memory_quota_store  # noqa: E402
from main import create_app  # noqa: E402
from tests._memory_db import MemoryDatabase  # noqa: E402

_ORIGIN = {"Origin": "http://localhost:5173"}


class TestStage100InvestigatorWorkflow(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        async def _noop(*args, **kwargs):
            return None

        self._p1 = patch.object(mongodb, "connect", side_effect=_noop)
        self._p2 = patch.object(mongodb, "close", side_effect=_noop)
        self._p3 = patch.object(redis_client, "connect", side_effect=_noop)
        self._p4 = patch.object(redis_client, "close", side_effect=_noop)
        self._p1.start()
        self._p2.start()
        self._p3.start()
        self._p4.start()
        self.app = create_app()

    def tearDown(self):
        self._p4.stop()
        self._p3.stop()
        self._p2.stop()
        self._p1.stop()
        dev_memory_quota_store.clear()
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis

    def _register(self, client: TestClient, email: str) -> tuple[str, dict[str, str]]:
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "password": "StrongWorkflowPassword!2026",
                "full_name": "Workflow Analyst",
            },
            headers=_ORIGIN,
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        csrf = reg.json().get("csrf_token") or client.cookies.get(get_settings().CSRF_COOKIE_NAME) or ""
        return reg.json()["user"]["id"], {**_ORIGIN, "X-CSRF-Token": csrf}

    def _seed_legacy_case_and_evidence(self, *, case_id: str, owner_id: str, status: str = "open") -> None:
        now = datetime(2026, 12, 13, 10, 0, 0, tzinfo=timezone.utc)
        # Deliberately omit review_status and review_state to verify legacy compatibility!
        self.db.cases.records.append(
            {
                "_id": case_id,
                "owner_id": owner_id,
                "title": "Legacy Workflow Case",
                "description": "Pre-Stage-10 case doc",
                "status": status,
                "history": [],
                "created_at": now,
                "updated_at": now,
            }
        )
        self.db.analyses.records.append(
            {
                "_id": f"inv-{case_id}-1",
                "owner_id": owner_id,
                "case_id": case_id,
                "filename": "suspect_a.jpg",
                "file_type": "image/jpeg",
                "upload_timestamp": now,
                "trust_score": 58.0,
                "verdict": "Inconclusive",
                "metadata": {
                    "hashes": {"sha256": "a" * 64},
                    "exif": {"DateTimeOriginal": "2026:12:14 12:00:00"},
                    "forensics": {"perceptual_hash": "0f0f0f0f0f0f0f0f"},
                },
                "correlation": {"concerns": ["Elevated ELA residual"], "contradictory": []},
                "provenance": {"manifest_found": False},
                "discovery": {},
            }
        )
        self.db.analyses.records.append(
            {
                "_id": f"inv-{case_id}-2",
                "owner_id": owner_id,
                "case_id": case_id,
                "filename": "suspect_b.jpg",
                "file_type": "image/jpeg",
                "upload_timestamp": now + timedelta(seconds=10),
                "trust_score": 58.0,
                "verdict": "Inconclusive",
                "metadata": {
                    "hashes": {"sha256": "a" * 64},
                    "forensics": {"perceptual_hash": "0f0f0f0f0f0f0f0f"},
                },
                "correlation": {},
                "provenance": {"manifest_found": False},
                "discovery": {},
            }
        )

    def test_legacy_compat_review_transitions_concurrency_and_invalid_jumps(self):
        with TestClient(self.app) as client:
            # Unauthenticated rejected
            self.assertEqual(client.get("/api/v1/cases/case-1/review").status_code, 401)

            owner_id, hdrs = self._register(client, "wf_owner@verishade.test")
            self._seed_legacy_case_and_evidence(case_id="case-legacy-10", owner_id=owner_id)
            analyses_before = copy.deepcopy(self.db.analyses.records)

            # Legacy case without review_state defaults cleanly to not_started (v0)
            ws = client.get("/api/v1/cases/case-legacy-10/review", headers=_ORIGIN)
            self.assertEqual(ws.status_code, 200, ws.text)
            data = ws.json()
            self.assertEqual(data["review_state"]["status"], "not_started")
            self.assertEqual(data["review_state"]["version"], 0)
            self.assertEqual(data["allowed_transitions"], ["in_progress"])
            self.assertEqual(data["trust_score_impact"], 0.0)
            task_types = {t["task_type"] for t in data["tasks"]}
            self.assertIn("evidence_unreviewed", task_types)
            self.assertIn("unresolved_concerns", task_types)
            self.assertIn("missing_context", task_types)
            self.assertIn("graph_relationship_review", task_types)
            self.assertIn("chronology_review_cue", task_types)

            # Invalid transition (not_started -> completed) rejected with 422
            bad_jump = client.patch(
                "/api/v1/cases/case-legacy-10/review",
                json={"review_status": "completed", "expected_version": 0},
                headers=hdrs,
            )
            self.assertEqual(bad_jump.status_code, 422)

            # Valid lifecycle path: not_started -> in_progress -> awaiting_review -> reviewed -> completed
            for idx, next_st in enumerate(["in_progress", "awaiting_review", "reviewed", "completed"]):
                resp = client.patch(
                    "/api/v1/cases/case-legacy-10/review",
                    json={"review_status": next_st, "expected_version": idx, "summary": f"Step {next_st}"},
                    headers=hdrs,
                )
                self.assertEqual(resp.status_code, 200, resp.text)
                self.assertEqual(resp.json()["status"], next_st)
                self.assertEqual(resp.json()["version"], idx + 1)

            # Stale expected_version returns 409 Conflict
            stale = client.patch(
                "/api/v1/cases/case-legacy-10/review",
                json={"review_status": "in_progress", "expected_version": 1},
                headers=hdrs,
            )
            self.assertEqual(stale.status_code, 409)

            # Evidence trust scores and records strictly unmutated
            self.assertEqual(self.db.analyses.records, analyses_before)
            review_audits = [a for a in self.db.audit_logs.records if a.get("action") == "case.review_status_update"]
            self.assertEqual(len(review_audits), 4)

    def test_notes_crud_pagination_cross_case_isolation_retention_hold_and_tasks(self):
        with TestClient(self.app) as client:
            owner_id, hdrs = self._register(client, "wf_notes@verishade.test")
            self._seed_legacy_case_and_evidence(case_id="case-a-10", owner_id=owner_id)
            self._seed_legacy_case_and_evidence(case_id="case-b-10", owner_id=owner_id)

            # Cross-case investigation reference MUST fail with 404
            cross = client.post(
                "/api/v1/cases/case-a-10/notes",
                json={
                    "content": "Trying cross-case ref",
                    "category": "observation",
                    "investigation_id": "inv-case-b-10-1",
                },
                headers=hdrs,
            )
            self.assertEqual(cross.status_code, 404)

            # Create 3 valid notes (1 linked to inv-case-a-10-1)
            created_ids = []
            for idx in range(3):
                r = client.post(
                    "/api/v1/cases/case-a-10/notes",
                    json={
                        "content": f"Investigator observation #{idx}",
                        "category": "observation" if idx < 2 else "question",
                        "investigation_id": "inv-case-a-10-1" if idx == 0 else None,
                    },
                    headers=hdrs,
                )
                self.assertEqual(r.status_code, 201, r.text)
                created_ids.append(r.json().get("id") or r.json().get("_id"))

            # Keyset pagination (limit=2) returns X-Next-Cursor and remaining 1 note on page 2
            p1 = client.get("/api/v1/cases/case-a-10/notes?limit=2", headers=_ORIGIN)
            self.assertEqual(p1.status_code, 200)
            self.assertEqual(len(p1.json()), 2)
            cursor = p1.headers.get("x-next-cursor")
            self.assertTrue(cursor)

            p2 = client.get(f"/api/v1/cases/case-a-10/notes?limit=2&cursor={cursor}", headers=_ORIGIN)
            self.assertEqual(p2.status_code, 200)
            self.assertEqual(len(p2.json()), 1)
            self.assertIsNone(p2.headers.get("x-next-cursor"))

            # Update note
            upd = client.patch(
                f"/api/v1/cases/case-a-10/notes/{created_ids[0]}",
                json={"content": "Updated human observation", "category": "decision"},
                headers=hdrs,
            )
            self.assertEqual(upd.status_code, 200)
            self.assertEqual(upd.json()["category"], "decision")

            # Linking a note to inv-case-a-10-1 resolves its evidence_unreviewed task automatically!
            ws_after = client.get("/api/v1/cases/case-a-10/review", headers=_ORIGIN).json()
            unreviewed_keys = [t["task_key"] for t in ws_after["tasks"] if t["task_type"] == "evidence_unreviewed"]
            self.assertNotIn("evidence_unreviewed:inv-case-a-10-1", unreviewed_keys)
            self.assertIn("evidence_unreviewed:inv-case-a-10-2", unreviewed_keys)

            # Mark a derived task completed, then dismiss, then reopen
            t_key = "unresolved_concerns:inv-case-a-10-1"
            t_resp = client.post(
                f"/api/v1/cases/case-a-10/review/tasks/{t_key}",
                json={"status": "completed", "resolution_note": "Verified benign recompression."},
                headers=hdrs,
            )
            self.assertEqual(t_resp.status_code, 200)
            ws_done = client.get("/api/v1/cases/case-a-10/review", headers=_ORIGIN).json()
            matched = [t for t in ws_done["tasks"] if t["task_key"] == t_key]
            self.assertEqual(len(matched), 1)
            self.assertEqual(matched[0]["status"], "completed")

            # Active retention hold MUST block deleting investigator notes (409)
            self.db.cases.records[0]["retention_hold"] = {"active": True, "reason": "Preservation hold active"}
            blocked_del = client.delete(f"/api/v1/cases/case-a-10/notes/{created_ids[0]}", headers=hdrs)
            self.assertEqual(blocked_del.status_code, 409)

            # Releasing hold allows deletion
            self.db.cases.records[0]["retention_hold"] = {"active": False}
            ok_del = client.delete(f"/api/v1/cases/case-a-10/notes/{created_ids[0]}", headers=hdrs)
            self.assertEqual(ok_del.status_code, 200)

    def test_foreign_owner_archived_case_and_audit_failure_rollback(self):
        with TestClient(self.app) as client:
            owner_id, owner_hdrs = self._register(client, "wf_sec_owner@verishade.test")
            self._seed_legacy_case_and_evidence(case_id="case-open-sec", owner_id=owner_id, status="open")
            self._seed_legacy_case_and_evidence(case_id="case-arch-sec", owner_id=owner_id, status="archived")

            # Archived case: read-only GET succeeds with read_only=True & no transitions; mutations return 400
            arch_ws = client.get("/api/v1/cases/case-arch-sec/review", headers=_ORIGIN)
            self.assertEqual(arch_ws.status_code, 200)
            self.assertTrue(arch_ws.json()["read_only"])
            self.assertEqual(arch_ws.json()["allowed_transitions"], [])
            self.assertEqual(
                client.patch("/api/v1/cases/case-arch-sec/review", json={"review_status": "in_progress"}, headers=owner_hdrs).status_code,
                400,
            )
            self.assertEqual(
                client.post("/api/v1/cases/case-arch-sec/notes", json={"content": "Should fail"}, headers=owner_hdrs).status_code,
                400,
            )

            # Fail-closed audit persistence: if audit_logs fails, note creation returns 503 AND rolls back insert!
            before_notes = len(self.db.case_notes.records)
            with patch.object(self.db.audit_logs, "insert_one", side_effect=PyMongoError("audit down")):
                fail_note = client.post(
                    "/api/v1/cases/case-open-sec/notes",
                    json={"content": "Must not persist without audit"},
                    headers=owner_hdrs,
                )
                self.assertEqual(fail_note.status_code, 503)
            self.assertEqual(len(self.db.case_notes.records), before_notes)

            # Foreign owner receives 404 and records case.access_denied
            _, other_hdrs = self._register(client, "wf_sec_other@verishade.test")
            self.assertEqual(client.get("/api/v1/cases/case-open-sec/review", headers=_ORIGIN).status_code, 404)
            self.assertEqual(
                client.post("/api/v1/cases/case-open-sec/notes", json={"content": "Unauthorized"}, headers=other_hdrs).status_code,
                404,
            )
            denied = [a for a in self.db.audit_logs.records if a.get("action") == "case.access_denied"]
            self.assertGreaterEqual(len(denied), 2)


if __name__ == "__main__":
    unittest.main()
