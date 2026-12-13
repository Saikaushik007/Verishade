"""Security, isolation, and regression tests for Stage 10.4 Case-Scoped Individual Evidence Drill-Down."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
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
from app.models.review import CaseCollaboratorGrantRequest  # noqa: E402
from app.models.security import UserPublic  # noqa: E402
from app.routers.scanner import (  # noqa: E402
    delete_scan,
    generate_report,
    get_scan_result,
    list_scan_artifacts,
)
from app.services.access_control import fetch_authorized_investigation_with_context  # noqa: E402
from app.services.case_collaboration import (  # noqa: E402
    grant_case_collaborator,
    revoke_case_collaborator,
)
from tests._memory_db import MemoryDatabase  # noqa: E402


class TestStage104CaseScopedEvidenceDrilldown(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        asyncio.run(ensure_security_indexes(self.db))
        self.prev_db = mongodb.db
        mongodb.db = self.db

        now = datetime(2026, 12, 13, 16, 0, 0, tzinfo=timezone.utc)
        self.owner = self._seed_user("owner-104", "owner104@verishade.test", "Case Owner", "analyst", now)
        self.investigator = self._seed_user("inv-104", "investigator104@verishade.test", "Investigator", "analyst", now)
        self.viewer = self._seed_user("view-104", "viewer104@verishade.test", "Viewer", "user", now)
        self.outsider = self._seed_user("out-104", "outsider104@verishade.test", "Outsider", "analyst", now)
        self.req = StarletteRequest(
            {"type": "http", "method": "GET", "path": "/api/v1/scan/scan-104-shared", "headers": []}
        )

        self.shared_case_id = "case-104-shared"
        self.unshared_case_id = "case-104-private"
        self.scan_shared = "scan-104-shared"
        self.scan_private_case = "scan-104-private-case"
        self.scan_standalone = "scan-104-standalone"
        self.scan_legacy_unowned = "scan-104-legacy-unowned"
        self.scan_dangling_case = "scan-104-dangling"

        self._seed_case(self.shared_case_id, self.owner.id, "Shared Drilldown Case", now)
        self._seed_case(self.unshared_case_id, self.owner.id, "Private Owner Case", now)

        self._seed_scan(self.scan_shared, self.owner.id, self.shared_case_id, "shared.jpg", "a" * 64, now)
        self._seed_scan(self.scan_private_case, self.owner.id, self.unshared_case_id, "private.jpg", "b" * 64, now)
        self._seed_scan(self.scan_standalone, self.owner.id, None, "standalone.jpg", "c" * 64, now)
        self._seed_scan(self.scan_legacy_unowned, None, self.shared_case_id, "legacy.jpg", "d" * 64, now)
        self._seed_scan(self.scan_dangling_case, self.owner.id, "case-deleted-999", "dangling.jpg", "e" * 64, now)

        asyncio.run(
            grant_case_collaborator(
                self.db,
                self.shared_case_id,
                CaseCollaboratorGrantRequest(email=self.investigator.email, role="case_investigator"),
                user=self.owner,
                request=self.req,
            )
        )
        asyncio.run(
            grant_case_collaborator(
                self.db,
                self.shared_case_id,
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

    def _seed_scan(
        self,
        scan_id: str,
        owner_id: str | None,
        case_id: str | None,
        filename: str,
        sha256: str,
        now: datetime,
    ) -> None:
        doc = {
            "_id": scan_id,
            "owner_id": owner_id,
            "case_id": case_id,
            "filename": filename,
            "file_type": "image/jpeg",
            "upload_timestamp": now,
            "verdict": "Inconclusive",
            "trust_score": 74.0,
            "evidence_chain": [],
            "transformations": [],
            "metadata": {
                "size": 4096,
                "hashes": {"sha256": sha256},
                "forensics": {"format": "JPEG", "width": 640, "height": 480},
            },
        }
        self.db.analyses.records.append(doc)

    def test_owner_investigator_and_viewer_drilldown_scan_report_and_artifacts(self):
        for actor, expected_role in [
            (self.owner, "case_owner"),
            (self.investigator, "case_investigator"),
            (self.viewer, "case_viewer"),
        ]:
            # Scan detail with matching case_id
            detail = asyncio.run(
                get_scan_result(
                    self.scan_shared,
                    self.req,
                    case_id=self.shared_case_id,
                    user=actor,
                )
            )
            self.assertEqual(detail.id, self.scan_shared)
            self.assertEqual(detail.filename, "shared.jpg")
            self.assertEqual(detail.trust_score, 74.0)
            # Internal storage_key must never leak in sanitized response
            dumped = detail.model_dump()
            self.assertNotIn("storage_key", str(dumped.get("artifacts", {})))

            # Individual PDF report with safe headers & acknowledged audit event
            resp = asyncio.run(
                generate_report(
                    self.scan_shared,
                    self.req,
                    case_id=self.shared_case_id,
                    user=actor,
                )
            )
            self.assertTrue(resp.body.startswith(b"%PDF-"))
            self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn(f'filename="report_{self.scan_shared}.pdf"', resp.headers.get("Content-Disposition", ""))

            audit_matches = [
                ev for ev in self.db.audit_logs.records
                if ev.get("action") == "report.download" and ev.get("actor_id") == actor.id
            ]
            self.assertGreaterEqual(len(audit_matches), 1)
            self.assertEqual(audit_matches[-1].get("target_user_id"), self.owner.id)
            self.assertEqual(audit_matches[-1]["details"].get("case_id"), self.shared_case_id)
            self.assertEqual(audit_matches[-1]["details"].get("actor_case_role"), expected_role)

            # Artifact descriptor list succeeds without exposing internal storage keys
            art_list = asyncio.run(
                list_scan_artifacts(
                    self.scan_shared,
                    self.req,
                    case_id=self.shared_case_id,
                    user=actor,
                )
            )
            self.assertEqual(art_list["id"], self.scan_shared)
            self.assertNotIn("storage_key", str(art_list))

        # Evidence hash and trust score remain untouched
        shared_doc = next(d for d in self.db.analyses.records if d["_id"] == self.scan_shared)
        self.assertEqual(shared_doc["trust_score"], 74.0)
        self.assertEqual(shared_doc["metadata"]["hashes"]["sha256"], "a" * 64)

        # Invalid/corrupted vault reference fails safely without leaking storage keys
        shared_doc["artifacts"] = {
            "preview": {
                "backend": "invalid_backend",
                "storage_key": "vault/private/secret/path.jpg",
                "sha256": "a" * 64,
                "size_bytes": 4096,
                "content_type": "image/jpeg",
            }
        }
        with self.assertRaises(HTTPException) as ctx_vault:
            asyncio.run(get_scan_result(self.scan_shared, self.req, case_id=self.shared_case_id, user=self.viewer))
        self.assertEqual(ctx_vault.exception.status_code, 500)
        self.assertNotIn("vault/private/secret/path.jpg", str(ctx_vault.exception.detail))

    def test_cross_case_standalone_legacy_dangling_and_outsider_isolation(self):
        # Owner retains full access to standalone scans
        owner_standalone = asyncio.run(get_scan_result(self.scan_standalone, self.req, user=self.owner))
        self.assertEqual(owner_standalone.id, self.scan_standalone)

        # Owner passing a mismatched case_id fails closed with 404
        with self.assertRaises(HTTPException) as ctx_owner_mismatch:
            asyncio.run(
                get_scan_result(
                    self.scan_shared,
                    self.req,
                    case_id=self.unshared_case_id,
                    user=self.owner,
                )
            )
        self.assertEqual(ctx_owner_mismatch.exception.status_code, 404)

        # Collaborators CANNOT access: private-case scan, standalone scan, legacy unowned scan, dangling-case scan
        for collab in (self.investigator, self.viewer):
            for forbidden_scan in (
                self.scan_private_case,
                self.scan_standalone,
                self.scan_legacy_unowned,
                self.scan_dangling_case,
            ):
                with self.assertRaises(HTTPException) as ctx_det:
                    asyncio.run(get_scan_result(forbidden_scan, self.req, user=collab))
                self.assertEqual(ctx_det.exception.status_code, 404)

                with self.assertRaises(HTTPException) as ctx_rep:
                    asyncio.run(generate_report(forbidden_scan, self.req, user=collab))
                self.assertEqual(ctx_rep.exception.status_code, 404)

            # Collaborator passing mismatched expected_case_id on shared scan fails closed with 404
            with self.assertRaises(HTTPException) as ctx_bad_case:
                asyncio.run(
                    get_scan_result(
                        self.scan_shared,
                        self.req,
                        case_id=self.unshared_case_id,
                        user=collab,
                    )
                )
            self.assertEqual(ctx_bad_case.exception.status_code, 404)

        # Outsider gets 404 on shared scan
        with self.assertRaises(HTTPException) as ctx_out:
            asyncio.run(get_scan_result(self.scan_shared, self.req, case_id=self.shared_case_id, user=self.outsider))
        self.assertEqual(ctx_out.exception.status_code, 404)

    def test_revocation_delete_protection_and_fail_closed_report_audit(self):
        # Collaborators CANNOT delete shared evidence
        for collab in (self.investigator, self.viewer):
            with self.assertRaises(HTTPException) as ctx_del:
                asyncio.run(delete_scan(self.scan_shared, self.req, user=collab))
            self.assertEqual(ctx_del.exception.status_code, 404)

        # Fail-closed audit failure on report download returns 503
        async def _fail_audit(*args, **kwargs):
            raise HTTPException(status_code=503, detail="Audit unavailable")

        with patch("app.routers.scanner.record_audit_event", side_effect=_fail_audit):
            with self.assertRaises(HTTPException) as ctx_audit:
                asyncio.run(
                    generate_report(
                        self.scan_shared,
                        self.req,
                        case_id=self.shared_case_id,
                        user=self.viewer,
                    )
                )
        self.assertEqual(ctx_audit.exception.status_code, 503)

        # Revoking collaborator immediately blocks scan detail and report
        asyncio.run(
            revoke_case_collaborator(
                self.db,
                self.shared_case_id,
                self.investigator.id,
                user=self.owner,
                request=self.req,
            )
        )
        with self.assertRaises(HTTPException) as ctx_rev_det:
            asyncio.run(
                get_scan_result(
                    self.scan_shared,
                    self.req,
                    case_id=self.shared_case_id,
                    user=self.investigator,
                )
            )
        self.assertEqual(ctx_rev_det.exception.status_code, 404)

        with self.assertRaises(HTTPException) as ctx_rev_rep:
            asyncio.run(
                generate_report(
                    self.scan_shared,
                    self.req,
                    case_id=self.shared_case_id,
                    user=self.investigator,
                )
            )
        self.assertEqual(ctx_rev_rep.exception.status_code, 404)


@unittest.skipUnless(os.getenv("TEST_LIVE_DB") == "1", "Requires live MongoDB (TEST_LIVE_DB=1)")
class TestStage104LiveMongoEvidenceDrilldown(unittest.TestCase):
    def test_live_mongodb_case_scoped_drilldown_and_revocation(self):
        from motor.motor_asyncio import AsyncIOMotorClient

        async def _run():
            uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(uri)
            db = client["verishade_stage10_4_live_test"]
            prev_db = mongodb.db
            mongodb.db = db
            try:
                await client.drop_database("verishade_stage10_4_live_test")
                self.assertTrue(await ensure_security_indexes(db))

                now = datetime.now(timezone.utc)
                owner = UserPublic(
                    id="live-owner-104",
                    email="liveowner104@verishade.test",
                    full_name="Live Owner",
                    role="analyst",
                    is_active=True,
                    email_verified=True,
                    created_at=now,
                    updated_at=now,
                )
                viewer = UserPublic(
                    id="live-viewer-104",
                    email="liveviewer104@verishade.test",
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
                case_id = "live-case-104"
                await db.cases.insert_one(
                    {
                        "_id": case_id,
                        "owner_id": owner.id,
                        "title": "Live Drilldown Case",
                        "status": "open",
                        "history": [],
                        "created_at": now,
                        "updated_at": now,
                    }
                )
                await db.analyses.insert_many(
                    [
                        {
                            "_id": "live-scan-shared",
                            "owner_id": owner.id,
                            "case_id": case_id,
                            "filename": "shared.jpg",
                            "file_type": "image/jpeg",
                            "upload_timestamp": now,
                            "verdict": "Inconclusive",
                            "trust_score": 71.0,
                            "evidence_chain": [],
                            "metadata": {"hashes": {"sha256": "a" * 64}},
                        },
                        {
                            "_id": "live-scan-standalone",
                            "owner_id": owner.id,
                            "case_id": None,
                            "filename": "standalone.jpg",
                            "file_type": "image/jpeg",
                            "upload_timestamp": now,
                            "verdict": "Inconclusive",
                            "trust_score": 71.0,
                            "evidence_chain": [],
                            "metadata": {"hashes": {"sha256": "b" * 64}},
                        },
                    ]
                )
                req = StarletteRequest(
                    {"type": "http", "method": "GET", "path": "/api/v1/scan/live-scan-shared", "headers": []}
                )

                await grant_case_collaborator(
                    db,
                    case_id,
                    CaseCollaboratorGrantRequest(email=viewer.email, role="case_viewer"),
                    user=owner,
                    request=req,
                )

                ctx = await fetch_authorized_investigation_with_context(
                    "live-scan-shared",
                    user=viewer,
                    request=req,
                    action="read",
                    allow_case_collaborator=True,
                    expected_case_id=case_id,
                )
                self.assertEqual(ctx.access_role, "case_viewer")
                self.assertEqual(ctx.case_id, case_id)

                # Standalone scan remains inaccessible to collaborator
                with self.assertRaises(HTTPException) as ctx_stand:
                    await fetch_authorized_investigation_with_context(
                        "live-scan-standalone",
                        user=viewer,
                        request=req,
                        action="read",
                        allow_case_collaborator=True,
                    )
                self.assertEqual(ctx_stand.exception.status_code, 404)

                # Revocation immediately blocks drill-down
                await revoke_case_collaborator(db, case_id, viewer.id, user=owner, request=req)
                with self.assertRaises(HTTPException) as ctx_rev:
                    await fetch_authorized_investigation_with_context(
                        "live-scan-shared",
                        user=viewer,
                        request=req,
                        action="read",
                        allow_case_collaborator=True,
                        expected_case_id=case_id,
                    )
                self.assertEqual(ctx_rev.exception.status_code, 404)
            finally:
                await client.drop_database("verishade_stage10_4_live_test")
                mongodb.db = prev_db
                client.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
