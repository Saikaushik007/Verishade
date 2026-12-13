"""Regression tests for Stage 10.1 Investigator Review Reliability & Concurrency Hardening."""

from __future__ import annotations

import asyncio
import copy
from datetime import datetime, timedelta, timezone
import os
import sys
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from pymongo.errors import ConnectionFailure, DuplicateKeyError, PyMongoError
from starlette.requests import Request as StarletteRequest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.db.indexes import ensure_security_indexes  # noqa: E402
from app.db.mongodb import mongodb  # noqa: E402
from app.models.review import CaseReviewTransitionRequest, ReviewTaskDecisionRequest  # noqa: E402
from app.models.security import UserPublic  # noqa: E402
from app.services.case_review import (  # noqa: E402
    transition_case_review_status,
    update_case_review_task,
)
from tests._memory_db import MemoryDatabase  # noqa: E402


class TestStage101ReviewReliabilityAndConcurrency(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        asyncio.run(ensure_security_indexes(self.db))
        self.prev_db = mongodb.db
        mongodb.db = self.db

        now = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)
        self.owner = UserPublic(
            id="owner-101",
            email="owner101@verishade.test",
            full_name="Stage 10.1 Owner",
            role="analyst",
            is_active=True,
            email_verified=True,
            created_at=now,
            updated_at=now,
        )
        self.other = UserPublic(
            id="other-101",
            email="other101@verishade.test",
            full_name="Stage 10.1 Other",
            role="analyst",
            is_active=True,
            email_verified=True,
            created_at=now,
            updated_at=now,
        )
        self.req = StarletteRequest(
            {"type": "http", "method": "POST", "path": "/api/v1/cases/case-101/review", "headers": []}
        )

    def tearDown(self):
        mongodb.db = self.prev_db

    def _seed_legacy_case(self, case_id: str = "case-legacy-101", *, status: str = "open") -> dict:
        now = datetime(2026, 12, 13, 11, 0, 0, tzinfo=timezone.utc)
        doc = {
            "_id": case_id,
            "owner_id": self.owner.id,
            "title": "Legacy Case 10.1",
            "description": "No review_state or review_status fields",
            "status": status,
            "history": [],
            "created_at": now,
            "updated_at": now,
        }
        self.db.cases.records.append(copy.deepcopy(doc))
        return doc

    def test_task_first_creation_repeated_updates_and_isolation(self):
        self._seed_legacy_case("case-task-101")
        key = "evidence_unreviewed:inv-1"

        # First-time creation
        r1 = asyncio.run(
            update_case_review_task(
                self.db,
                "case-task-101",
                key,
                ReviewTaskDecisionRequest(status="completed", resolution_note="Checked file"),
                user=self.owner,
                request=self.req,
            )
        )
        self.assertEqual(r1["status"], "completed")
        self.assertEqual(len(self.db.case_review_tasks.records), 1)
        orig_id = self.db.case_review_tasks.records[0]["_id"]
        orig_created = self.db.case_review_tasks.records[0]["created_at"]

        # Repeated update to same task key preserves _id & created_at without duplicating
        r2 = asyncio.run(
            update_case_review_task(
                self.db,
                "case-task-101",
                key,
                ReviewTaskDecisionRequest(status="dismissed", resolution_note="Benign duplicate"),
                user=self.owner,
                request=self.req,
            )
        )
        self.assertEqual(r2["status"], "dismissed")
        self.assertEqual(len(self.db.case_review_tasks.records), 1)
        self.assertEqual(self.db.case_review_tasks.records[0]["_id"], orig_id)
        self.assertEqual(self.db.case_review_tasks.records[0]["created_at"], orig_created)

        # Foreign owner blocked with 404 and cannot mutate task
        with self.assertRaises(HTTPException) as foreign_ctx:
            asyncio.run(
                update_case_review_task(
                    self.db,
                    "case-task-101",
                    key,
                    ReviewTaskDecisionRequest(status="open"),
                    user=self.other,
                    request=self.req,
                )
            )
        self.assertEqual(foreign_ctx.exception.status_code, 404)
        self.assertEqual(self.db.case_review_tasks.records[0]["status"], "dismissed")

    def test_task_concurrent_duplicate_key_race_and_parallel_keys_and_real_db_error(self):
        self._seed_legacy_case("case-race-101")
        key = "unresolved_concerns:inv-race"

        # 1. Deterministic DuplicateKeyError race simulation on concurrent first-time upsert
        real_fau = self.db.case_review_tasks.find_one_and_update
        race_fired = {"done": False}

        async def _racing_fau(query, update, upsert=False, **kwargs):
            if upsert and not race_fired["done"]:
                race_fired["done"] = True
                # Simulate winning concurrent request inserting the unique document first
                await real_fau(
                    query,
                    {
                        "$set": {
                            "owner_id": self.owner.id,
                            "case_id": "case-race-101",
                            "task_key": key,
                            "status": "open",
                            "updated_at": datetime(2026, 12, 13, 11, 59, 0, tzinfo=timezone.utc),
                        },
                        "$setOnInsert": {
                            "_id": "winner-task-id",
                            "created_at": datetime(2026, 12, 13, 11, 59, 0, tzinfo=timezone.utc),
                        },
                    },
                    upsert=True,
                )
                raise DuplicateKeyError("E11000 duplicate key error uq_case_review_tasks_owner_case_key")
            return await real_fau(query, update, upsert=upsert, **kwargs)

        with patch.object(self.db.case_review_tasks, "find_one_and_update", side_effect=_racing_fau):
            res = asyncio.run(
                update_case_review_task(
                    self.db,
                    "case-race-101",
                    key,
                    ReviewTaskDecisionRequest(status="completed", resolution_note="Converged cleanly"),
                    user=self.owner,
                    request=self.req,
                )
            )
        self.assertTrue(race_fired["done"])
        self.assertEqual(res["status"], "completed")
        self.assertEqual(len(self.db.case_review_tasks.records), 1)
        self.assertEqual(self.db.case_review_tasks.records[0]["_id"], "winner-task-id")
        self.assertEqual(self.db.case_review_tasks.records[0]["status"], "completed")

        # 2. Parallel asyncio.gather for same task key + distinct task keys
        async def _run_parallel():
            return await asyncio.gather(
                update_case_review_task(
                    self.db,
                    "case-race-101",
                    "missing_context:inv-a",
                    ReviewTaskDecisionRequest(status="dismissed"),
                    user=self.owner,
                    request=self.req,
                ),
                update_case_review_task(
                    self.db,
                    "case-race-101",
                    "missing_context:inv-a",
                    ReviewTaskDecisionRequest(status="completed"),
                    user=self.owner,
                    request=self.req,
                ),
                update_case_review_task(
                    self.db,
                    "case-race-101",
                    "missing_context:inv-b",
                    ReviewTaskDecisionRequest(status="completed"),
                    user=self.owner,
                    request=self.req,
                ),
            )

        results = asyncio.run(_run_parallel())
        self.assertEqual(len(results), 3)
        keys_in_db = [r["task_key"] for r in self.db.case_review_tasks.records]
        self.assertEqual(keys_in_db.count("missing_context:inv-a"), 1)
        self.assertEqual(keys_in_db.count("missing_context:inv-b"), 1)

        # 3. Genuine database failure (non-DuplicateKeyError) must still return HTTP 503
        with patch.object(
            self.db.case_review_tasks,
            "find_one_and_update",
            side_effect=ConnectionFailure("db connection lost"),
        ):
            with self.assertRaises(HTTPException) as db_err:
                asyncio.run(
                    update_case_review_task(
                        self.db,
                        "case-race-101",
                        "missing_context:inv-c",
                        ReviewTaskDecisionRequest(status="completed"),
                        user=self.owner,
                        request=self.req,
                    )
                )
            self.assertEqual(db_err.exception.status_code, 503)

    def test_exact_legacy_rollback_existing_state_rollback_and_concurrent_rollback_guard(self):
        # 1. Legacy document without review_state/review_status -> audit failure restores EXACT original shape
        original_legacy = self._seed_legacy_case("case-rb-legacy")
        self.assertNotIn("review_state", self.db.cases.records[0])
        self.assertNotIn("review_status", self.db.cases.records[0])

        with patch.object(self.db.audit_logs, "insert_one", side_effect=PyMongoError("audit down")):
            with self.assertRaises(HTTPException) as audit_err:
                asyncio.run(
                    transition_case_review_status(
                        self.db,
                        "case-rb-legacy",
                        CaseReviewTransitionRequest(review_status="in_progress", expected_version=0),
                        user=self.owner,
                        request=self.req,
                    )
                )
            self.assertEqual(audit_err.exception.status_code, 503)

        restored_legacy = self.db.cases.records[0]
        self.assertNotIn("review_state", restored_legacy)
        self.assertNotIn("review_status", restored_legacy)
        self.assertEqual(restored_legacy, original_legacy)

        # 2. Successful audit commits the transition cleanly
        committed = asyncio.run(
            transition_case_review_status(
                self.db,
                "case-rb-legacy",
                CaseReviewTransitionRequest(review_status="in_progress", expected_version=0, summary="Started"),
                user=self.owner,
                request=self.req,
            )
        )
        self.assertEqual(committed.status, "in_progress")
        self.assertEqual(committed.version, 1)
        snapshot_v1 = copy.deepcopy(self.db.cases.records[0])

        # 3. Existing review_state transition fails audit -> restores EXACT v1 snapshot
        with patch.object(self.db.audit_logs, "insert_one", side_effect=PyMongoError("audit down")):
            with self.assertRaises(HTTPException) as err_v2:
                asyncio.run(
                    transition_case_review_status(
                        self.db,
                        "case-rb-legacy",
                        CaseReviewTransitionRequest(review_status="awaiting_review", expected_version=1),
                        user=self.owner,
                        request=self.req,
                    )
                )
            self.assertEqual(err_v2.exception.status_code, 503)
        self.assertEqual(self.db.cases.records[0], snapshot_v1)

        # 4. Concurrent update during failed-audit rollback MUST NOT be overwritten by rollback!
        async def _audit_fails_after_concurrent_advance(entry):
            # Simulate a newer concurrent writer advancing review_state from v2 -> v3 before rollback runs
            newer_ts = datetime(2026, 12, 13, 13, 0, 0, tzinfo=timezone.utc)
            self.db.cases.records[0]["review_status"] = "reviewed"
            self.db.cases.records[0]["review_state"] = {
                "status": "reviewed",
                "version": 3,
                "updated_at": newer_ts,
                "updated_by_id": self.owner.id,
                "updated_by_email": self.owner.email,
                "summary": "Concurrent newer review",
            }
            raise PyMongoError("audit write failed after concurrent advance")

        with patch.object(self.db.audit_logs, "insert_one", side_effect=_audit_fails_after_concurrent_advance):
            with self.assertRaises(HTTPException) as conc_err:
                asyncio.run(
                    transition_case_review_status(
                        self.db,
                        "case-rb-legacy",
                        CaseReviewTransitionRequest(review_status="awaiting_review", expected_version=1),
                        user=self.owner,
                        request=self.req,
                    )
                )
            self.assertEqual(conc_err.exception.status_code, 503)

        # Rollback was skipped because version/updated_at moved to v3!
        self.assertEqual(self.db.cases.records[0]["review_state"]["version"], 3)
        self.assertEqual(self.db.cases.records[0]["review_status"], "reviewed")

        # 5. Archived case mutation remains blocked with 400
        self._seed_legacy_case("case-arch-101", status="archived")
        with self.assertRaises(HTTPException) as arch_err:
            asyncio.run(
                transition_case_review_status(
                    self.db,
                    "case-arch-101",
                    CaseReviewTransitionRequest(review_status="in_progress"),
                    user=self.owner,
                    request=self.req,
                )
            )
        self.assertEqual(arch_err.exception.status_code, 400)


if __name__ == "__main__":
    unittest.main()
