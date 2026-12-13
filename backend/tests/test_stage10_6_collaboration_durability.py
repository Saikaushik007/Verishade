"""Concurrency, atomic BEFORE pre-image rollback, and durable revocation reconciliation tests (Stage 10.6)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import os
import sys
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from pymongo.errors import ConnectionFailure, PyMongoError
from starlette.requests import Request as StarletteRequest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.security import normalize_email  # noqa: E402
from app.db.indexes import ensure_security_indexes  # noqa: E402
from app.db.mongodb import mongodb  # noqa: E402
from app.models.review import (  # noqa: E402
    CaseCollaboratorGrantRequest,
    ReviewTaskAssignRequest,
    ReviewTaskDecisionRequest,
)
from app.models.security import UserPublic  # noqa: E402
from app.services.case_collaboration import (  # noqa: E402
    MAX_REVOCATION_CLEANUP_ATTEMPTS,
    authorize_case_access,
    grant_case_collaborator,
    reconcile_pending_revocation_cleanups,
    revoke_case_collaborator,
)
from app.services.case_review import (  # noqa: E402
    assign_case_review_task,
    update_case_review_task,
)
from app.worker import ForensicWorkerRunner  # noqa: E402
from tests._memory_db import MemoryDatabase  # noqa: E402


class TestStage106CollaborationDurability(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        asyncio.run(ensure_security_indexes(self.db))
        self.prev_db = mongodb.db
        mongodb.db = self.db

        now = datetime(2026, 12, 13, 18, 0, 0, tzinfo=timezone.utc)
        self.owner = self._seed_user("owner-106", "owner106@verishade.test", "Owner 106", "analyst", now)
        self.inv_a = self._seed_user("inva-106", "inva106@verishade.test", "Investigator A", "analyst", now)
        self.inv_b = self._seed_user("invb-106", "invb106@verishade.test", "Investigator B", "analyst", now)
        self.other_owner = self._seed_user("other-106", "other106@verishade.test", "Other Owner", "analyst", now)
        self.req = StarletteRequest(
            {"type": "http", "method": "POST", "path": "/api/v1/cases/case-106/review", "headers": []}
        )

        self.case_id = "case-106"
        self.other_case_id = "case-other-106"
        self._seed_case(self.case_id, self.owner.id, "Durability Case 106", now)
        self._seed_case(self.other_case_id, self.other_owner.id, "Other Owner Case 106", now)

        asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.inv_a.email, role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )
        asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.inv_b.email, role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )

    def tearDown(self):
        mongodb.db = self.prev_db

    def _seed_user(self, user_id: str, email: str, full_name: str, role: str, now: datetime) -> UserPublic:
        self.db.users.records.append(
            {
                "_id": user_id,
                "email": email,
                "email_normalized": normalize_email(email),
                "full_name": full_name,
                "role": role,
                "is_active": True,
                "email_verified": True,
                "created_at": now,
                "updated_at": now,
            }
        )
        return UserPublic(
            id=user_id,
            email=email,
            full_name=full_name,
            role=role,
            is_active=True,
            email_verified=True,
            created_at=now,
            updated_at=now,
        )

    def _seed_case(self, case_id: str, owner_id: str, title: str, now: datetime) -> None:
        self.db.cases.records.append(
            {
                "_id": case_id,
                "owner_id": owner_id,
                "title": title,
                "status": "open",
                "history": [],
                "created_at": now,
                "updated_at": now,
            }
        )

    def test_atomic_before_preimage_and_write_token_prevents_stale_rollback_overwrite(self):
        task_key = "unresolved_concerns:inv-106"
        # Seed a legacy task document WITHOUT revision or write_token fields
        legacy_ts = datetime(2026, 12, 13, 17, 0, 0, tzinfo=timezone.utc)
        self.db.case_review_tasks.records.append(
            {
                "_id": "legacy-task-106",
                "owner_id": self.owner.id,
                "case_id": self.case_id,
                "task_key": task_key,
                "status": "open",
                "resolution_note": None,
                "created_at": legacy_ts,
                "updated_at": legacy_ts,
            }
        )

        # 1. Audit failure restores exact legacy document shape (including unsetting new revision/write_token)
        with patch.object(self.db.audit_logs, "insert_one", side_effect=PyMongoError("audit down")):
            with self.assertRaises(HTTPException) as ctx_rb:
                asyncio.run(
                    assign_case_review_task(
                        self.db,
                        self.case_id,
                        task_key,
                        ReviewTaskAssignRequest(assigned_to_id=self.inv_a.id),
                        user=self.owner,
                        request=self.req,
                    )
                )
        self.assertEqual(ctx_rb.exception.status_code, 503)
        restored = self.db.case_review_tasks.records[0]
        self.assertEqual(restored["_id"], "legacy-task-106")
        self.assertNotIn("write_token", restored)
        self.assertNotIn("revision", restored)
        self.assertNotIn("assigned_to_id", restored)

        # 2. Same-millisecond concurrent write is NEVER clobbered when an earlier writer's audit fails!
        fixed_ts = datetime(2026, 12, 13, 18, 5, 0, tzinfo=timezone.utc)
        real_audit_insert = self.db.audit_logs.insert_one

        async def _concurrent_reassign_then_fail_audit(doc):
            if doc.get("action") == "case.review_task_assign" and doc.get("details", {}).get("assigned_to_id") == self.inv_a.id:
                # Simulate a newer concurrent writer completing within the exact same millisecond
                self.db.case_review_tasks.records[0]["assigned_to_id"] = self.inv_b.id
                self.db.case_review_tasks.records[0]["assigned_to_email"] = self.inv_b.email
                self.db.case_review_tasks.records[0]["write_token"] = "newer-concurrent-token"
                self.db.case_review_tasks.records[0]["revision"] = 99
                raise PyMongoError("simulated audit failure after newer concurrent write")
            return await real_audit_insert(doc)

        with patch("app.services.case_review.utc_now", return_value=fixed_ts):
            with patch.object(self.db.audit_logs, "insert_one", side_effect=_concurrent_reassign_then_fail_audit):
                with self.assertRaises(HTTPException) as ctx_conc:
                    asyncio.run(
                        assign_case_review_task(
                            self.db,
                            self.case_id,
                            task_key,
                            ReviewTaskAssignRequest(assigned_to_id=self.inv_a.id),
                            user=self.owner,
                            request=self.req,
                        )
                    )
        self.assertEqual(ctx_conc.exception.status_code, 503)
        # Newer concurrent write MUST survive untouched even though timestamp matched identically!
        final_doc = self.db.case_review_tasks.records[0]
        self.assertEqual(final_doc["assigned_to_id"], self.inv_b.id)
        self.assertEqual(final_doc["write_token"], "newer-concurrent-token")
        self.assertEqual(final_doc["revision"], 99)

    def test_durable_revocation_cleanup_worker_recovery_idempotency_and_isolation(self):
        # Assign two tasks to inv_a on case_106 and one task to inv_a on other_case_106 (cross-case isolation check)
        task_1 = "evidence_unreviewed:inv-1"
        task_2 = "unresolved_concerns:inv-2"
        asyncio.run(
            assign_case_review_task(
                self.db,
                self.case_id,
                task_1,
                ReviewTaskAssignRequest(assigned_to_id=self.inv_a.id),
                user=self.owner,
                request=self.req,
            )
        )
        asyncio.run(
            assign_case_review_task(
                self.db,
                self.case_id,
                task_2,
                ReviewTaskAssignRequest(assigned_to_id=self.inv_a.id),
                user=self.owner,
                request=self.req,
            )
        )
        # Unrelated case task assigned to inv_a under other_owner must NEVER be touched!
        self.db.case_review_tasks.records.append(
            {
                "_id": "other-owner-task",
                "owner_id": self.other_owner.id,
                "case_id": self.other_case_id,
                "task_key": "evidence_unreviewed:other-inv",
                "assigned_to_id": self.inv_a.id,
                "assignment_status": "assigned",
                "status": "open",
            }
        )

        # Simulate transient DB failure during initial revocation task cleanup (process/network interruption)
        with patch.object(self.db.case_review_tasks, "update_many", side_effect=ConnectionFailure("transient drop")):
            rev_res = asyncio.run(
                revoke_case_collaborator(self.db, self.case_id, self.inv_a.id, user=self.owner, request=self.req)
            )
        self.assertEqual(rev_res["status"], "revoked")
        self.assertEqual(rev_res["cleanup_status"], "pending")
        self.assertEqual(rev_res["unassigned_tasks"], 0)

        # CRITICAL: Revoked collaborator is IMMEDIATELY unauthorized even while cleanup is still pending!
        with self.assertRaises(HTTPException) as ctx_denied:
            asyncio.run(authorize_case_access(self.db, self.case_id, user=self.inv_a, request=self.req))
        self.assertEqual(ctx_denied.exception.status_code, 404)

        # Worker periodic reconciliation recovers and completes pending cleanup durably
        runner = ForensicWorkerRunner(db=self.db, worker_id="test-worker-106")
        sweep = asyncio.run(runner.run_periodic_batch_reconciliation(force=True))
        self.assertEqual(sweep["revocations_checked"], 1)
        self.assertEqual(sweep["revocations_completed"], 1)
        self.assertEqual(sweep["revocation_tasks_unassigned"], 2)

        # Repeated reconciliation is strictly idempotent (0 pending remaining)
        sweep_2 = asyncio.run(reconcile_pending_revocation_cleanups(self.db, worker_id="test-worker-106"))
        self.assertEqual(sweep_2["revocations_checked"], 0)

        # Both tasks on case_106 are cleanly unassigned; other_owner's task is untouched!
        case_tasks = [t for t in self.db.case_review_tasks.records if t["case_id"] == self.case_id]
        self.assertTrue(all(t["assigned_to_id"] is None and t["assignment_status"] == "unassigned" for t in case_tasks))
        other_task = next(t for t in self.db.case_review_tasks.records if t["_id"] == "other-owner-task")
        self.assertEqual(other_task["assigned_to_id"], self.inv_a.id)

        # Re-authorizing inv_a clears cleanup_status so future sweeps never touch active membership
        reauth = asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.inv_a.email, role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )
        self.assertEqual(reauth.status, "active")
        collab_rec = next(c for c in self.db.case_collaborators.records if c["user_id"] == self.inv_a.id)
        self.assertIsNone(collab_rec.get("cleanup_status"))

    def test_revocation_cleanup_retry_exhaustion_is_bounded_and_audited(self):
        # Revoke inv_b while DB task cleanup continuously fails
        with patch.object(self.db.case_review_tasks, "update_many", side_effect=ConnectionFailure("persistent outage")):
            rev_res = asyncio.run(
                revoke_case_collaborator(self.db, self.case_id, self.inv_b.id, user=self.owner, request=self.req)
            )
            self.assertEqual(rev_res["cleanup_status"], "pending")

            # Run remaining attempts up to MAX_REVOCATION_CLEANUP_ATTEMPTS
            for _ in range(MAX_REVOCATION_CLEANUP_ATTEMPTS - 1):
                asyncio.run(reconcile_pending_revocation_cleanups(self.db, worker_id="test-worker-106"))

        rec = next(c for c in self.db.case_collaborators.records if c["user_id"] == self.inv_b.id)
        self.assertEqual(rec["cleanup_status"], "failed_exhausted")
        self.assertEqual(rec["cleanup_attempts"], MAX_REVOCATION_CLEANUP_ATTEMPTS)
        self.assertEqual(rec["cleanup_last_error"], "ConnectionFailure")
        self.assertTrue(
            any(ev.get("action") == "case.collaborator_revoke_cleanup_exhausted" for ev in self.db.audit_logs.records)
        )

        # Exhausted record is no longer re-polled indefinitely
        next_sweep = asyncio.run(reconcile_pending_revocation_cleanups(self.db, worker_id="test-worker-106"))
        self.assertEqual(next_sweep["revocations_checked"], 0)


@unittest.skipUnless(os.getenv("TEST_LIVE_DB") == "1", "Requires live MongoDB (TEST_LIVE_DB=1)")
class TestStage106LiveMongoDurability(unittest.TestCase):
    def test_live_mongodb_atomic_task_upserts_and_durable_revocation_reconciliation(self):
        from motor.motor_asyncio import AsyncIOMotorClient

        async def _run():
            uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(uri)
            db = client["verishade_stage10_6_live_test"]
            prev_db = mongodb.db
            mongodb.db = db
            try:
                await client.drop_database("verishade_stage10_6_live_test")
                self.assertTrue(await ensure_security_indexes(db))

                now = datetime.now(timezone.utc)
                owner = UserPublic(
                    id="live-owner-106",
                    email="liveowner106@verishade.test",
                    full_name="Live Owner",
                    role="analyst",
                    is_active=True,
                    email_verified=True,
                    created_at=now,
                    updated_at=now,
                )
                collab = UserPublic(
                    id="live-collab-106",
                    email="livecollab106@verishade.test",
                    full_name="Live Collab",
                    role="analyst",
                    is_active=True,
                    email_verified=True,
                    created_at=now,
                    updated_at=now,
                )
                await db.users.insert_many(
                    [
                        {
                            "_id": owner.id,
                            "email": owner.email,
                            "email_normalized": normalize_email(owner.email),
                            "full_name": owner.full_name,
                            "role": owner.role,
                            "is_active": True,
                            "created_at": now,
                            "updated_at": now,
                        },
                        {
                            "_id": collab.id,
                            "email": collab.email,
                            "email_normalized": normalize_email(collab.email),
                            "full_name": collab.full_name,
                            "role": collab.role,
                            "is_active": True,
                            "created_at": now,
                            "updated_at": now,
                        },
                    ]
                )
                case_id = "live-case-106"
                await db.cases.insert_one(
                    {
                        "_id": case_id,
                        "owner_id": owner.id,
                        "title": "Live Durability Case",
                        "status": "open",
                        "history": [],
                        "created_at": now,
                        "updated_at": now,
                    }
                )
                req = StarletteRequest(
                    {"type": "http", "method": "POST", "path": f"/api/v1/cases/{case_id}/review", "headers": []}
                )

                await grant_case_collaborator(
                    db,
                    case_id,
                    CaseCollaboratorGrantRequest(email=collab.email, role="case_investigator"),
                    user=owner,
                    request=req,
                )

                # Concurrent multi-connection task assignment & update on live standalone MongoDB
                task_key = "unresolved_concerns:live-inv-106"
                await asyncio.gather(
                    assign_case_review_task(
                        db,
                        case_id,
                        task_key,
                        ReviewTaskAssignRequest(assigned_to_id=collab.id),
                        user=owner,
                        request=req,
                    ),
                    update_case_review_task(
                        db,
                        case_id,
                        task_key,
                        ReviewTaskDecisionRequest(status="completed", resolution_note="Live parallel"),
                        user=owner,
                        request=req,
                    ),
                )
                saved = await db.case_review_tasks.find_one(
                    {"owner_id": owner.id, "case_id": case_id, "task_key": task_key}
                )
                self.assertIsNotNone(saved)
                self.assertGreaterEqual(saved.get("revision", 0), 2)
                self.assertTrue(isinstance(saved.get("write_token"), str) and len(saved["write_token"]) > 10)

                # Simulate pending revocation cleanup on live MongoDB and reconcile via worker
                await db.case_review_tasks.update_one(
                    {"_id": saved["_id"]},
                    {"$set": {"assigned_to_id": collab.id, "assignment_status": "assigned"}},
                )
                await db.case_collaborators.update_one(
                    {"case_id": case_id, "user_id": collab.id},
                    {
                        "$set": {
                            "status": "revoked",
                            "revoked_at": now,
                            "cleanup_status": "pending",
                            "cleanup_attempts": 0,
                        }
                    },
                )
                sweep = await reconcile_pending_revocation_cleanups(db, worker_id="live-worker-106")
                self.assertEqual(sweep["revocations_completed"], 1)
                self.assertEqual(sweep["revocation_tasks_unassigned"], 1)

                after_task = await db.case_review_tasks.find_one({"_id": saved["_id"]})
                self.assertIsNone(after_task.get("assigned_to_id"))
                self.assertEqual(after_task.get("assignment_status"), "unassigned")
            finally:
                await client.drop_database("verishade_stage10_6_live_test")
                mongodb.db = prev_db
                client.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
