"""Comprehensive security, concurrency, and lifecycle tests for Stage 10.2 Multi-Investigator Case Collaboration."""

from __future__ import annotations

import asyncio
import copy
from datetime import datetime, timezone
import os
import sys
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from pymongo.errors import DuplicateKeyError
from starlette.requests import Request as StarletteRequest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.security import normalize_email  # noqa: E402
from app.db.indexes import ensure_security_indexes  # noqa: E402
from app.db.mongodb import mongodb  # noqa: E402
from app.models.review import (  # noqa: E402
    CaseCollaboratorGrantRequest,
    CaseCollaboratorUpdateRequest,
    CaseNoteCreateRequest,
    CaseNoteUpdateRequest,
    CaseReviewTransitionRequest,
    ReviewTaskAssignRequest,
    ReviewTaskDecisionRequest,
)
from app.models.security import UserPublic  # noqa: E402
from app.services.case_collaboration import (  # noqa: E402
    authorize_case_access,
    grant_case_collaborator,
    list_case_collaborators,
    revoke_case_collaborator,
    update_case_collaborator_role,
)
from app.services.case_review import (  # noqa: E402
    assign_case_review_task,
    create_case_note,
    delete_case_note,
    get_case_review_workspace,
    list_case_notes,
    transition_case_review_status,
    update_case_note,
    update_case_review_task,
)
from tests._memory_db import MemoryDatabase  # noqa: E402


class TestStage102CaseCollaboration(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        asyncio.run(ensure_security_indexes(self.db))
        self.prev_db = mongodb.db
        mongodb.db = self.db

        now = datetime(2026, 12, 13, 14, 0, 0, tzinfo=timezone.utc)
        self.owner = self._seed_user("owner-102", "owner102@verishade.test", "Case Owner", "analyst", now)
        self.investigator = self._seed_user("inv-102", "investigator102@verishade.test", "Lead Investigator", "analyst", now)
        self.investigator_b = self._seed_user("invb-102", "investigatorb102@verishade.test", "Peer Investigator", "analyst", now)
        self.viewer = self._seed_user("view-102", "viewer102@verishade.test", "Read Viewer", "user", now)
        self.outsider = self._seed_user("out-102", "outsider102@verishade.test", "Foreign User", "analyst", now)
        self.inactive_user = self._seed_user(
            "inactive-102",
            "inactive102@verishade.test",
            "Disabled Account",
            "analyst",
            now,
            is_active=False,
        )
        self.req = StarletteRequest(
            {"type": "http", "method": "POST", "path": "/api/v1/cases/case-102/review", "headers": []}
        )
        self.case_id = "case-102"
        self.inv_id = "scan-102"
        self._seed_case_and_analysis(self.case_id, self.inv_id, now)

    def tearDown(self):
        mongodb.db = self.prev_db

    def _seed_user(
        self,
        user_id: str,
        email: str,
        full_name: str,
        role: str,
        now: datetime,
        *,
        is_active: bool = True,
    ) -> UserPublic:
        self.db.users.records.append(
            {
                "_id": user_id,
                "email": email,
                "email_normalized": normalize_email(email),
                "full_name": full_name,
                "role": role,
                "is_active": is_active,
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
            is_active=is_active,
            email_verified=True,
            created_at=now,
            updated_at=now,
        )

    def _seed_case_and_analysis(self, case_id: str, inv_id: str, now: datetime, *, status: str = "open") -> None:
        self.db.cases.records.append(
            {
                "_id": case_id,
                "owner_id": self.owner.id,
                "title": "Stage 10.2 Collaborative Case",
                "description": "Multi-investigator collaboration verification",
                "status": status,
                "review_status": "not_started",
                "review_state": {
                    "status": "not_started",
                    "version": 0,
                    "updated_at": now,
                    "updated_by_id": self.owner.id,
                    "updated_by_email": self.owner.email,
                    "summary": None,
                },
                "history": [],
                "created_at": now,
                "updated_at": now,
            }
        )
        self.db.analyses.records.append(
            {
                "_id": inv_id,
                "owner_id": self.owner.id,
                "case_id": case_id,
                "filename": "evidence_sample.jpg",
                "file_type": "image/jpeg",
                "upload_timestamp": now,
                "verdict": "Inconclusive",
                "trust_score": 72.5,
                "metadata": {"hashes": {"sha256": "a" * 64}},
                "correlation": {"concerns": ["ELA variance"], "contradictory": []},
                "provenance": {"manifest_found": False},
            }
        )

    def test_authorization_matrix_and_zero_existence_leakage(self):
        # Foreign user gets 404 (not 403) on every case/review/collaborator endpoint
        with self.assertRaises(HTTPException) as ctx_ws:
            asyncio.run(get_case_review_workspace(self.db, self.case_id, user=self.outsider, request=self.req))
        self.assertEqual(ctx_ws.exception.status_code, 404)

        with self.assertRaises(HTTPException) as ctx_col:
            asyncio.run(list_case_collaborators(self.db, self.case_id, user=self.outsider, request=self.req))
        self.assertEqual(ctx_col.exception.status_code, 404)

        # Grant viewer & investigator
        asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.viewer.email, role="case_viewer"),
                user=self.owner,
                request=self.req,
            )
        )
        asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.investigator.email, role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )

        # Viewer can read workspace, notes, and collaborator list, but sees read_only=True
        viewer_ws = asyncio.run(get_case_review_workspace(self.db, self.case_id, user=self.viewer, request=self.req))
        self.assertEqual(viewer_ws.access_role, "case_viewer")
        self.assertTrue(viewer_ws.read_only)
        self.assertFalse(viewer_ws.can_write_review)
        self.assertFalse(viewer_ws.can_manage_collaborators)
        self.assertFalse(viewer_ws.can_assign_tasks)
        self.assertEqual(viewer_ws.allowed_transitions, [])

        # Viewer cannot create notes, decide tasks, transition status, or manage collaborators
        with self.assertRaises(HTTPException) as ctx_v_note:
            asyncio.run(
                create_case_note(
                    self.db,
                    self.case_id,
                    CaseNoteCreateRequest(content="Viewer attempt"),
                    user=self.viewer,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_v_note.exception.status_code, 403)

        with self.assertRaises(HTTPException) as ctx_v_trans:
            asyncio.run(
                transition_case_review_status(
                    self.db,
                    self.case_id,
                    CaseReviewTransitionRequest(review_status="in_progress", expected_version=0),
                    user=self.viewer,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_v_trans.exception.status_code, 403)

        # Investigator can read workspace, write notes, transition review status, but NOT manage collaborators or assign tasks
        inv_ws = asyncio.run(get_case_review_workspace(self.db, self.case_id, user=self.investigator, request=self.req))
        self.assertEqual(inv_ws.access_role, "case_investigator")
        self.assertTrue(inv_ws.can_write_review)
        self.assertFalse(inv_ws.can_manage_collaborators)
        self.assertFalse(inv_ws.can_assign_tasks)

        with self.assertRaises(HTTPException) as ctx_i_grant:
            asyncio.run(
                grant_case_collaborator(
                    self.db,
                    self.case_id,
                    CaseCollaboratorGrantRequest(email=self.outsider.email, role="case_viewer"),
                    user=self.investigator,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_i_grant.exception.status_code, 403)

        with self.assertRaises(HTTPException) as ctx_i_assign:
            asyncio.run(
                assign_case_review_task(
                    self.db,
                    self.case_id,
                    f"evidence_unreviewed:{self.inv_id}",
                    ReviewTaskAssignRequest(assigned_to_id=self.investigator.id),
                    user=self.investigator,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_i_assign.exception.status_code, 403)

    def test_collaborator_lifecycle_revocation_and_reauthorization(self):
        # Reject unknown, inactive, and owner-self grants
        with self.assertRaises(HTTPException) as ctx_unknown:
            asyncio.run(
                grant_case_collaborator(
                    self.db,
                    self.case_id,
                    CaseCollaboratorGrantRequest(email="nobody@verishade.test", role="case_viewer"),
                    user=self.owner,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_unknown.exception.status_code, 404)

        with self.assertRaises(HTTPException) as ctx_inactive:
            asyncio.run(
                grant_case_collaborator(
                    self.db,
                    self.case_id,
                    CaseCollaboratorGrantRequest(email=self.inactive_user.email, role="case_viewer"),
                    user=self.owner,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_inactive.exception.status_code, 404)

        with self.assertRaises(HTTPException) as ctx_self:
            asyncio.run(
                grant_case_collaborator(
                    self.db,
                    self.case_id,
                    CaseCollaboratorGrantRequest(email=self.owner.email, role="case_investigator"),
                    user=self.owner,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_self.exception.status_code, 422)

        # Grant -> upgrade role -> assign task -> revoke -> immediate access loss + task unassignment -> re-authorize
        granted = asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.investigator.email, role="case_viewer"),
                user=self.owner,
                request=self.req,
            )
        )
        self.assertEqual(granted.role, "case_viewer")

        upgraded = asyncio.run(
            update_case_collaborator_role(
                self.db,
                self.case_id,
                self.investigator.id,
                CaseCollaboratorUpdateRequest(role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )
        self.assertEqual(upgraded.role, "case_investigator")

        task_key = f"unresolved_concerns:{self.inv_id}"
        asyncio.run(
            assign_case_review_task(
                self.db,
                self.case_id,
                task_key,
                ReviewTaskAssignRequest(assigned_to_id=self.investigator.id),
                user=self.owner,
                request=self.req,
            )
        )

        revoke_res = asyncio.run(
            revoke_case_collaborator(self.db, self.case_id, self.investigator.id, user=self.owner, request=self.req)
        )
        self.assertEqual(revoke_res["status"], "revoked")
        self.assertEqual(revoke_res["unassigned_tasks"], 1)

        # Revoked collaborator loses access immediately on their existing session
        with self.assertRaises(HTTPException) as ctx_revoked:
            asyncio.run(get_case_review_workspace(self.db, self.case_id, user=self.investigator, request=self.req))
        self.assertEqual(ctx_revoked.exception.status_code, 404)

        # Task is cleanly unassigned
        owner_ws = asyncio.run(get_case_review_workspace(self.db, self.case_id, user=self.owner, request=self.req))
        target_task = next(t for t in owner_ws.tasks if t.task_key == task_key)
        self.assertIsNone(target_task.assigned_to_id)
        self.assertEqual(target_task.assignment_status, "unassigned")

        # Owner can re-authorize the revoked collaborator cleanly without duplicate records
        reauth = asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.investigator.email, role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )
        self.assertEqual(reauth.status, "active")
        self.assertEqual(len(self.db.case_collaborators.records), 1)

    def test_task_assignment_enforcement_completion_and_forensic_integrity(self):
        asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.investigator.email, role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )
        asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.investigator_b.email, role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )

        task_key = f"unresolved_concerns:{self.inv_id}"

        # Reject assignment to unauthorized user
        with self.assertRaises(HTTPException) as ctx_unauth:
            asyncio.run(
                assign_case_review_task(
                    self.db,
                    self.case_id,
                    task_key,
                    ReviewTaskAssignRequest(assigned_to_id=self.outsider.id),
                    user=self.owner,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_unauth.exception.status_code, 403)

        # Assign to investigator A
        assigned = asyncio.run(
            assign_case_review_task(
                self.db,
                self.case_id,
                task_key,
                ReviewTaskAssignRequest(assigned_to_id=self.investigator.id),
                user=self.owner,
                request=self.req,
            )
        )
        self.assertEqual(assigned.assignment_status, "assigned")
        self.assertEqual(assigned.assigned_to_id, self.investigator.id)
        self.assertEqual(assigned.assigned_by_id, self.owner.id)

        # Investigator B cannot decide a task assigned to Investigator A
        with self.assertRaises(HTTPException) as ctx_other_inv:
            asyncio.run(
                update_case_review_task(
                    self.db,
                    self.case_id,
                    task_key,
                    ReviewTaskDecisionRequest(status="completed", resolution_note="Trying to complete"),
                    user=self.investigator_b,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_other_inv.exception.status_code, 403)

        # Investigator A completes their assigned task
        completed = asyncio.run(
            update_case_review_task(
                self.db,
                self.case_id,
                task_key,
                ReviewTaskDecisionRequest(status="completed", resolution_note="Verified signal in ELA viewer"),
                user=self.investigator,
                request=self.req,
            )
        )
        self.assertEqual(completed["status"], "completed")
        self.assertEqual(completed["completed_by_email"], self.investigator.email)
        self.assertIsNotNone(completed["completed_at"])

        # Forensic evidence hash and trust score remain completely untouched
        analysis_doc = self.db.analyses.records[0]
        self.assertEqual(analysis_doc["trust_score"], 72.5)
        self.assertEqual(analysis_doc["metadata"]["hashes"]["sha256"], "a" * 64)

    def test_note_attribution_authorship_protection_and_retention_hold(self):
        asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.investigator.email, role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )
        asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.investigator_b.email, role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )

        # Assign task on inv_id so note picks up assigned_investigator attribution
        asyncio.run(
            assign_case_review_task(
                self.db,
                self.case_id,
                f"evidence_unreviewed:{self.inv_id}",
                ReviewTaskAssignRequest(assigned_to_id=self.investigator.id),
                user=self.owner,
                request=self.req,
            )
        )

        note_a = asyncio.run(
            create_case_note(
                self.db,
                self.case_id,
                CaseNoteCreateRequest(content="Investigator A observation", investigation_id=self.inv_id),
                user=self.investigator,
                request=self.req,
            )
        )
        self.assertEqual(note_a.author_id, self.investigator.id)
        self.assertEqual(note_a.author_case_role, "case_investigator")
        self.assertEqual(note_a.case_owner_id, self.owner.id)
        self.assertEqual(note_a.case_owner_email, self.owner.email)
        self.assertEqual(note_a.assigned_investigator_id, self.investigator.id)

        # Investigator B cannot edit or delete Investigator A's note
        with self.assertRaises(HTTPException) as ctx_edit:
            asyncio.run(
                update_case_note(
                    self.db,
                    self.case_id,
                    note_a.id,
                    CaseNoteUpdateRequest(content="Unauthorized edit attempt"),
                    user=self.investigator_b,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_edit.exception.status_code, 403)

        with self.assertRaises(HTTPException) as ctx_del:
            asyncio.run(delete_case_note(self.db, self.case_id, note_a.id, user=self.investigator_b, request=self.req))
        self.assertEqual(ctx_del.exception.status_code, 403)

        # Owner edit preserves original author_id/author_email and records updated_by_email
        edited = asyncio.run(
            update_case_note(
                self.db,
                self.case_id,
                note_a.id,
                CaseNoteUpdateRequest(content="Owner clarified context on observation"),
                user=self.owner,
                request=self.req,
            )
        )
        self.assertEqual(edited.author_id, self.investigator.id)
        self.assertEqual(edited.author_email, self.investigator.email)
        self.assertEqual(edited.updated_by_id, self.owner.id)
        self.assertEqual(edited.updated_by_email, self.owner.email)

        # Retention hold blocks note deletion even by author or owner
        self.db.cases.records[0]["retention_hold"] = {"active": True, "reason": "Litigation preservation hold"}
        with self.assertRaises(HTTPException) as ctx_hold:
            asyncio.run(delete_case_note(self.db, self.case_id, note_a.id, user=self.investigator, request=self.req))
        self.assertEqual(ctx_hold.exception.status_code, 409)

        # Notes listing works for authorized collaborators with pagination intact
        items, cursor = asyncio.run(list_case_notes(self.db, self.case_id, user=self.investigator_b, request=self.req))
        self.assertEqual(len(items), 1)
        self.assertIsNone(cursor)

    def test_archived_case_blocks_collaboration_and_assignment_mutations(self):
        self.db.cases.records[0]["status"] = "archived"
        with self.assertRaises(HTTPException) as ctx_g:
            asyncio.run(
                grant_case_collaborator(
                    self.db,
                    self.case_id,
                    CaseCollaboratorGrantRequest(email=self.investigator.email, role="case_viewer"),
                    user=self.owner,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_g.exception.status_code, 400)

        with self.assertRaises(HTTPException) as ctx_a:
            asyncio.run(
                assign_case_review_task(
                    self.db,
                    self.case_id,
                    f"evidence_unreviewed:{self.inv_id}",
                    ReviewTaskAssignRequest(assigned_to_id=self.owner.id),
                    user=self.owner,
                    request=self.req,
                )
            )
        self.assertEqual(ctx_a.exception.status_code, 400)

    def test_concurrent_assignment_revocation_and_audit_failure_rollbacks(self):
        asyncio.run(
            grant_case_collaborator(
                self.db,
                self.case_id,
                CaseCollaboratorGrantRequest(email=self.investigator.email, role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )

        # 1. Concurrent revocation right after task upsert aborts with 409 and rolls back task row
        orig_fau = self.db.case_review_tasks.find_one_and_update
        revoked_during_write = {"done": False}

        async def _revoke_mid_assign(query, update, upsert=False, **kwargs):
            res = await orig_fau(query, update, upsert=upsert, **kwargs)
            if not revoked_during_write["done"] and upsert:
                revoked_during_write["done"] = True
                for rec in self.db.case_collaborators.records:
                    if rec.get("user_id") == self.investigator.id:
                        rec["status"] = "revoked"
            return res

        with patch.object(self.db.case_review_tasks, "find_one_and_update", side_effect=_revoke_mid_assign):
            with self.assertRaises(HTTPException) as ctx_race:
                asyncio.run(
                    assign_case_review_task(
                        self.db,
                        self.case_id,
                        f"evidence_unreviewed:{self.inv_id}",
                        ReviewTaskAssignRequest(assigned_to_id=self.investigator.id),
                        user=self.owner,
                        request=self.req,
                    )
                )
        self.assertEqual(ctx_race.exception.status_code, 409)
        self.assertEqual(len(self.db.case_review_tasks.records), 0)

        # 2. Fail-closed audit failure rolls back collaborator grant cleanly
        async def _fail_audit(*args, **kwargs):
            raise HTTPException(status_code=503, detail="Audit log unavailable")

        with patch("app.services.case_collaboration.record_audit_event", side_effect=_fail_audit):
            with self.assertRaises(HTTPException) as ctx_audit:
                asyncio.run(
                    grant_case_collaborator(
                        self.db,
                        self.case_id,
                        CaseCollaboratorGrantRequest(email=self.viewer.email, role="case_viewer"),
                        user=self.owner,
                        request=self.req,
                    )
                )
        self.assertEqual(ctx_audit.exception.status_code, 503)
        self.assertFalse(
            any(rec.get("user_id") == self.viewer.id for rec in self.db.case_collaborators.records)
        )

        # 3. DuplicateKeyError during concurrent first-time task assignment retries cleanly without 503
        orig_fau2 = self.db.case_review_tasks.find_one_and_update
        injected = {"once": False}

        async def _dup_key_once(query, update, upsert=False, **kwargs):
            if upsert and not injected["once"]:
                injected["once"] = True
                await orig_fau2(query, update, upsert=True, **kwargs)
                raise DuplicateKeyError("simulated concurrent upsert race")
            return await orig_fau2(query, update, upsert=upsert, **kwargs)

        with patch.object(self.db.case_review_tasks, "find_one_and_update", side_effect=_dup_key_once):
            assigned = asyncio.run(
                assign_case_review_task(
                    self.db,
                    self.case_id,
                    f"evidence_unreviewed:{self.inv_id}",
                    ReviewTaskAssignRequest(assigned_to_id=self.owner.id),
                    user=self.owner,
                    request=self.req,
                )
            )
        self.assertEqual(assigned.assigned_to_id, self.owner.id)
        self.assertEqual(len(self.db.case_review_tasks.records), 1)


@unittest.skipUnless(os.getenv("TEST_LIVE_DB") == "1", "Requires live MongoDB (TEST_LIVE_DB=1)")
class TestStage102LiveMongoCollaboration(unittest.TestCase):
    def test_live_mongodb_unique_indexes_and_concurrent_upserts(self):
        from motor.motor_asyncio import AsyncIOMotorClient

        async def _run():
            uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(uri)
            db = client["verishade_stage10_2_live_test"]
            prev_db = mongodb.db
            mongodb.db = db
            try:
                await client.drop_database("verishade_stage10_2_live_test")
                ok = await ensure_security_indexes(db)
                self.assertTrue(ok)

                now = datetime.now(timezone.utc)
                owner = UserPublic(
                    id="live-owner-102",
                    email="liveowner102@verishade.test",
                    full_name="Live Owner",
                    role="analyst",
                    is_active=True,
                    email_verified=True,
                    created_at=now,
                    updated_at=now,
                )
                collab = UserPublic(
                    id="live-collab-102",
                    email="livecollab102@verishade.test",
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
                case_id = "live-case-102"
                await db.cases.insert_one(
                    {
                        "_id": case_id,
                        "owner_id": owner.id,
                        "title": "Live Mongo Collaboration Case",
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

                # Concurrent first-time task upserts on live MongoDB
                task_key = "evidence_unreviewed:live-inv-1"
                results = await asyncio.gather(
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
                        ReviewTaskDecisionRequest(status="completed", resolution_note="Live check"),
                        user=collab,
                        request=req,
                    ),
                )
                self.assertEqual(len(results), 2)
                count = await db.case_review_tasks.count_documents(
                    {"owner_id": owner.id, "case_id": case_id, "task_key": task_key}
                )
                self.assertEqual(count, 1)

                # Immediate revocation under live MongoDB
                await revoke_case_collaborator(db, case_id, collab.id, user=owner, request=req)
                with self.assertRaises(HTTPException) as ctx:
                    await authorize_case_access(db, case_id, user=collab, request=req, required_role="case_viewer")
                self.assertEqual(ctx.exception.status_code, 404)
            finally:
                await client.drop_database("verishade_stage10_2_live_test")
                mongodb.db = prev_db
                client.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
