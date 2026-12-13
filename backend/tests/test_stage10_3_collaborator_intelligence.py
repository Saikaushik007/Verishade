"""Comprehensive security, isolation, and regression tests for Stage 10.3 Collaborator Intelligence Access."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import os
import sys
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request as StarletteRequest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.security import normalize_email  # noqa: E402
from app.db.indexes import ensure_security_indexes  # noqa: E402
from app.db.mongodb import mongodb  # noqa: E402
from app.models.comparison import PairwiseComparisonRequest  # noqa: E402
from app.models.review import CaseCollaboratorGrantRequest  # noqa: E402
from app.models.security import UserPublic  # noqa: E402
from app.services.batch_service import list_case_batches  # noqa: E402
from app.services.case_collaboration import (  # noqa: E402
    grant_case_collaborator,
    revoke_case_collaborator,
)
from app.services.case_report import build_case_dossier_pdf  # noqa: E402
from app.services.case_timeline import build_case_timeline  # noqa: E402
from app.services.evidence_comparison import compare_case_evidence_pair  # noqa: E402
from app.services.evidence_graph import build_case_evidence_graph  # noqa: E402
from app.services.evidence_package import export_case_evidence_package  # noqa: E402
from tests._memory_db import MemoryDatabase  # noqa: E402


class TestStage103CollaboratorIntelligenceAccess(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        asyncio.run(ensure_security_indexes(self.db))
        self.prev_db = mongodb.db
        mongodb.db = self.db

        now = datetime(2026, 12, 13, 15, 0, 0, tzinfo=timezone.utc)
        self.owner = self._seed_user("owner-103", "owner103@verishade.test", "Case Owner", "analyst", now)
        self.investigator = self._seed_user("inv-103", "investigator103@verishade.test", "Investigator", "analyst", now)
        self.viewer = self._seed_user("view-103", "viewer103@verishade.test", "Viewer", "user", now)
        self.outsider = self._seed_user("out-103", "outsider103@verishade.test", "Outsider", "analyst", now)
        self.req = StarletteRequest(
            {"type": "http", "method": "GET", "path": "/api/v1/cases/case-103/graph", "headers": []}
        )

        self.case_id = "case-103"
        self.other_case_id = "case-other-103"
        self.inv_a = "scan-103-a"
        self.inv_b = "scan-103-b"
        self.inv_other_case = "scan-103-other-case"
        self.inv_outsider = "scan-103-outsider"

        self._seed_case(self.case_id, self.owner.id, "Shared Intel Case", now)
        self._seed_case(self.other_case_id, self.owner.id, "Unshared Owner Case", now)
        self._seed_analysis(self.inv_a, self.owner.id, self.case_id, "img_a.jpg", "a" * 64, now)
        self._seed_analysis(self.inv_b, self.owner.id, self.case_id, "img_b.jpg", "a" * 64, now + timedelta(minutes=1))
        self._seed_analysis(self.inv_other_case, self.owner.id, self.other_case_id, "secret_other.jpg", "b" * 64, now)
        self._seed_analysis(self.inv_outsider, self.outsider.id, None, "outsider.jpg", "c" * 64, now)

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
                CaseCollaboratorGrantRequest(email=self.viewer.email, role="case_viewer"),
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

    def _seed_case(self, case_id: str, owner_id: str, title: str, now: datetime, *, status: str = "open") -> None:
        self.db.cases.records.append(
            {
                "_id": case_id,
                "owner_id": owner_id,
                "title": title,
                "description": "Stage 10.3 test case",
                "status": status,
                "history": [],
                "created_at": now,
                "updated_at": now,
            }
        )

    def _seed_analysis(
        self,
        inv_id: str,
        owner_id: str,
        case_id: str | None,
        filename: str,
        sha256: str,
        ts: datetime,
    ) -> None:
        self.db.analyses.records.append(
            {
                "_id": inv_id,
                "owner_id": owner_id,
                "case_id": case_id,
                "filename": filename,
                "file_type": "image/jpeg",
                "upload_timestamp": ts,
                "verdict": "Inconclusive",
                "trust_score": 68.0,
                "metadata": {
                    "size": 10240,
                    "hashes": {"sha256": sha256},
                    "forensics": {"format": "JPEG", "width": 800, "height": 600},
                },
                "provenance": {"manifest_found": False},
            }
        )

    def test_owner_investigator_and_viewer_can_access_all_four_intelligence_features(self):
        for actor, expected_role in [
            (self.owner, "case_owner"),
            (self.investigator, "case_investigator"),
            (self.viewer, "case_viewer"),
        ]:
            # 1. Evidence Graph
            graph = asyncio.run(build_case_evidence_graph(self.db, self.case_id, user=actor, request=self.req))
            self.assertEqual(graph.case_id, self.case_id)
            self.assertEqual(graph.summary.node_count, 2)
            self.assertEqual({n.id for n in graph.nodes}, {self.inv_a, self.inv_b})
            self.assertEqual(graph.trust_score_impact, 0.0)

            # 2. Case Timeline
            timeline = asyncio.run(
                build_case_timeline(
                    self.db,
                    self.case_id,
                    user=actor,
                    request=self.req,
                    authority="system_recorded",
                )
            )
            self.assertEqual(timeline.case_id, self.case_id)
            self.assertGreaterEqual(timeline.summary.total_events, 2)
            self.assertTrue(
                all(e.investigation_id in {None, self.inv_a, self.inv_b} for e in timeline.events)
            )

            # 3. Pairwise Comparison
            comp = asyncio.run(
                compare_case_evidence_pair(
                    self.db,
                    self.case_id,
                    PairwiseComparisonRequest(
                        left_investigation_id=self.inv_a,
                        right_investigation_id=self.inv_b,
                        verify_vault_artifacts=False,
                    ),
                    user=actor,
                    request=self.req,
                )
            )
            self.assertEqual(comp.case_id, self.case_id)
            self.assertTrue(comp.summary.exact_byte_match)
            self.assertEqual(comp.trust_score_impact, 0.0)

            # 4. Case Dossier PDF
            dossier = asyncio.run(build_case_dossier_pdf(self.db, self.case_id, user=actor, request=self.req))
            self.assertTrue(dossier.pdf_bytes.startswith(b"%PDF-"))
            self.assertEqual(len(dossier.report_sha256), 64)
            self.assertEqual(dossier.investigation_count, 2)

            # Verify audit log captures actor_case_role and target_user_id
            dl_events = [
                ev for ev in self.db.audit_logs.records
                if ev.get("action") == "case.download_report" and ev.get("actor_id") == actor.id
            ]
            self.assertGreaterEqual(len(dl_events), 1)
            self.assertEqual(dl_events[-1]["details"].get("actor_case_role"), expected_role)
            self.assertEqual(dl_events[-1].get("target_user_id"), self.owner.id)

        # Forensic trust scores and hashes remain untouched
        for rec in self.db.analyses.records:
            if rec["_id"] in {self.inv_a, self.inv_b}:
                self.assertEqual(rec["trust_score"], 68.0)
                self.assertEqual(rec["metadata"]["hashes"]["sha256"], "a" * 64)

    def test_cross_case_and_mixed_case_pairwise_comparison_rejected(self):
        for actor in (self.owner, self.investigator, self.viewer):
            # Mixed-case: one item from shared case, one item from owner's other unshared case
            with self.assertRaises(HTTPException) as ctx_mixed:
                asyncio.run(
                    compare_case_evidence_pair(
                        self.db,
                        self.case_id,
                        PairwiseComparisonRequest(
                            left_investigation_id=self.inv_a,
                            right_investigation_id=self.inv_other_case,
                        ),
                        user=actor,
                        request=self.req,
                    )
                )
            self.assertEqual(ctx_mixed.exception.status_code, 404)

            # Cross-owner: one item from outsider
            with self.assertRaises(HTTPException) as ctx_cross:
                asyncio.run(
                    compare_case_evidence_pair(
                        self.db,
                        self.case_id,
                        PairwiseComparisonRequest(
                            left_investigation_id=self.inv_a,
                            right_investigation_id=self.inv_outsider,
                        ),
                        user=actor,
                        request=self.req,
                    )
                )
            self.assertEqual(ctx_cross.exception.status_code, 404)

    def test_outsider_and_revoked_collaborator_receive_404_across_all_four_services(self):
        # Revoke investigator immediately
        asyncio.run(revoke_case_collaborator(self.db, self.case_id, self.investigator.id, user=self.owner, request=self.req))

        for denied_user in (self.outsider, self.investigator):
            for fn in (
                lambda u=denied_user: build_case_evidence_graph(self.db, self.case_id, user=u, request=self.req),
                lambda u=denied_user: build_case_timeline(self.db, self.case_id, user=u, request=self.req),
                lambda u=denied_user: compare_case_evidence_pair(
                    self.db,
                    self.case_id,
                    PairwiseComparisonRequest(left_investigation_id=self.inv_a, right_investigation_id=self.inv_b),
                    user=u,
                    request=self.req,
                ),
                lambda u=denied_user: build_case_dossier_pdf(self.db, self.case_id, user=u, request=self.req),
            ):
                with self.assertRaises(HTTPException) as ctx:
                    asyncio.run(fn())
                self.assertEqual(ctx.exception.status_code, 404)

        # Unshared second case owned by same owner is also 404 to active viewer
        with self.assertRaises(HTTPException) as ctx_unshared:
            asyncio.run(build_case_evidence_graph(self.db, self.other_case_id, user=self.viewer, request=self.req))
        self.assertEqual(ctx_unshared.exception.status_code, 404)

    def test_archived_case_blocks_intelligence_endpoints_and_owner_only_endpoints_remain_protected(self):
        # Owner-only regression checks: export-package and batches remain denied to collaborators
        for collab in (self.investigator, self.viewer):
            with self.assertRaises(HTTPException) as ctx_pkg:
                asyncio.run(export_case_evidence_package(self.db, self.case_id, user=collab, request=self.req))
            self.assertEqual(ctx_pkg.exception.status_code, 404)

            with self.assertRaises(HTTPException) as ctx_batch:
                asyncio.run(list_case_batches(self.db, self.case_id, user=collab, request=self.req))
            self.assertEqual(ctx_batch.exception.status_code, 404)

        # Fail-closed audit failure on dossier download returns 503
        async def _fail_audit(*args, **kwargs):
            raise HTTPException(status_code=503, detail="Audit storage unavailable")

        with patch("app.services.case_report.record_audit_event", side_effect=_fail_audit):
            with self.assertRaises(HTTPException) as ctx_audit:
                asyncio.run(build_case_dossier_pdf(self.db, self.case_id, user=self.viewer, request=self.req))
        self.assertEqual(ctx_audit.exception.status_code, 503)

        # Archived case returns 400 across all 4 intelligence services for collaborators
        self.db.cases.records[0]["status"] = "archived"
        for fn in (
            lambda: build_case_evidence_graph(self.db, self.case_id, user=self.viewer, request=self.req),
            lambda: build_case_timeline(self.db, self.case_id, user=self.viewer, request=self.req),
            lambda: compare_case_evidence_pair(
                self.db,
                self.case_id,
                PairwiseComparisonRequest(left_investigation_id=self.inv_a, right_investigation_id=self.inv_b),
                user=self.viewer,
                request=self.req,
            ),
            lambda: build_case_dossier_pdf(self.db, self.case_id, user=self.viewer, request=self.req),
        ):
            with self.assertRaises(HTTPException) as ctx_arch:
                asyncio.run(fn())
            self.assertEqual(ctx_arch.exception.status_code, 400)


@unittest.skipUnless(os.getenv("TEST_LIVE_DB") == "1", "Requires live MongoDB (TEST_LIVE_DB=1)")
class TestStage103LiveMongoIntelligenceAccess(unittest.TestCase):
    def test_live_mongodb_collaborator_intelligence_and_immediate_revocation(self):
        from motor.motor_asyncio import AsyncIOMotorClient

        async def _run():
            uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(uri)
            db = client["verishade_stage10_3_live_test"]
            prev_db = mongodb.db
            mongodb.db = db
            try:
                await client.drop_database("verishade_stage10_3_live_test")
                self.assertTrue(await ensure_security_indexes(db))

                now = datetime.now(timezone.utc)
                owner = UserPublic(
                    id="live-owner-103",
                    email="liveowner103@verishade.test",
                    full_name="Live Owner",
                    role="analyst",
                    is_active=True,
                    email_verified=True,
                    created_at=now,
                    updated_at=now,
                )
                viewer = UserPublic(
                    id="live-viewer-103",
                    email="liveviewer103@verishade.test",
                    full_name="Live Viewer",
                    role="user",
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
                            "_id": viewer.id,
                            "email": viewer.email,
                            "email_normalized": normalize_email(viewer.email),
                            "full_name": viewer.full_name,
                            "role": viewer.role,
                            "is_active": True,
                            "created_at": now,
                            "updated_at": now,
                        },
                    ]
                )
                case_id = "live-case-103"
                await db.cases.insert_one(
                    {
                        "_id": case_id,
                        "owner_id": owner.id,
                        "title": "Live Intel Case",
                        "status": "open",
                        "history": [],
                        "created_at": now,
                        "updated_at": now,
                    }
                )
                await db.analyses.insert_many(
                    [
                        {
                            "_id": "live-inv-a",
                            "owner_id": owner.id,
                            "case_id": case_id,
                            "filename": "a.jpg",
                            "file_type": "image/jpeg",
                            "upload_timestamp": now,
                            "verdict": "Inconclusive",
                            "trust_score": 70.0,
                            "metadata": {"hashes": {"sha256": "a" * 64}, "forensics": {"format": "JPEG", "width": 100, "height": 100}},
                        },
                        {
                            "_id": "live-inv-b",
                            "owner_id": owner.id,
                            "case_id": case_id,
                            "filename": "b.jpg",
                            "file_type": "image/jpeg",
                            "upload_timestamp": now + timedelta(seconds=5),
                            "verdict": "Inconclusive",
                            "trust_score": 70.0,
                            "metadata": {"hashes": {"sha256": "a" * 64}, "forensics": {"format": "JPEG", "width": 100, "height": 100}},
                        },
                    ]
                )
                req = StarletteRequest(
                    {"type": "http", "method": "GET", "path": f"/api/v1/cases/{case_id}/graph", "headers": []}
                )

                await grant_case_collaborator(
                    db,
                    case_id,
                    CaseCollaboratorGrantRequest(email=viewer.email, role="case_viewer"),
                    user=owner,
                    request=req,
                )

                graph = await build_case_evidence_graph(db, case_id, user=viewer, request=req)
                self.assertEqual(graph.summary.node_count, 2)
                timeline = await build_case_timeline(db, case_id, user=viewer, request=req)
                self.assertGreaterEqual(timeline.summary.total_events, 2)
                comp = await compare_case_evidence_pair(
                    db,
                    case_id,
                    PairwiseComparisonRequest(left_investigation_id="live-inv-a", right_investigation_id="live-inv-b"),
                    user=viewer,
                    request=req,
                )
                self.assertTrue(comp.summary.exact_byte_match)
                dossier = await build_case_dossier_pdf(db, case_id, user=viewer, request=req)
                self.assertTrue(dossier.pdf_bytes.startswith(b"%PDF-"))

                # Owner-only package export still denied
                with self.assertRaises(HTTPException) as ctx_pkg:
                    await export_case_evidence_package(db, case_id, user=viewer, request=req)
                self.assertEqual(ctx_pkg.exception.status_code, 404)

                # Revocation immediately blocks all intelligence endpoints
                await revoke_case_collaborator(db, case_id, viewer.id, user=owner, request=req)
                with self.assertRaises(HTTPException) as ctx_rev:
                    await build_case_evidence_graph(db, case_id, user=viewer, request=req)
                self.assertEqual(ctx_rev.exception.status_code, 404)
            finally:
                await client.drop_database("verishade_stage10_3_live_test")
                mongodb.db = prev_db
                client.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
