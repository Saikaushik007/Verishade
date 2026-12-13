"""Security, similarity isolation, and provenance tests for Stage 10.5 Case-Scoped Secondary Intelligence."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import os
import sys
import unittest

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
from app.routers.discovery import get_discovery  # noqa: E402
from app.routers.scanner import (  # noqa: E402
    get_provenance,
    get_provenance_manifest,
    get_provenance_timeline,
    get_provenance_validation,
    get_scan_evidence,
    get_scan_result,
    get_scan_similarity,
    get_scan_status,
)
from app.services.case_collaboration import (  # noqa: E402
    grant_case_collaborator,
    revoke_case_collaborator,
)
from tests._memory_db import MemoryDatabase  # noqa: E402


class TestStage105SecondaryIntelligence(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        asyncio.run(ensure_security_indexes(self.db))
        self.prev_db = mongodb.db
        mongodb.db = self.db

        now = datetime(2026, 12, 13, 17, 0, 0, tzinfo=timezone.utc)
        self.owner = self._seed_user("owner-105", "owner105@verishade.test", "Case Owner", "analyst", now)
        self.investigator = self._seed_user("inv-105", "investigator105@verishade.test", "Investigator", "analyst", now)
        self.viewer = self._seed_user("view-105", "viewer105@verishade.test", "Viewer", "user", now)
        self.outsider = self._seed_user("out-105", "outsider105@verishade.test", "Outsider", "analyst", now)
        self.req = StarletteRequest(
            {"type": "http", "method": "GET", "path": "/api/v1/scan/scan-105-primary/similarity", "headers": []}
        )

        self.shared_case_id = "case-105-shared"
        self.private_case_id = "case-105-private"
        self.scan_primary = "scan-105-primary"
        self.scan_same_case_match = "scan-105-same-case"
        self.scan_other_case_match = "scan-105-other-case"
        self.scan_standalone_match = "scan-105-standalone"
        self.scan_legacy_unowned = "scan-105-legacy"

        self._seed_case(self.shared_case_id, self.owner.id, "Shared Intel Case", now)
        self._seed_case(self.private_case_id, self.owner.id, "Private Owner Case", now)

        # Seed matching scans in same case, different case, and standalone
        self._seed_scan(self.scan_same_case_match, self.owner.id, self.shared_case_id, "same_case.jpg", "a" * 64, now)
        self._seed_scan(self.scan_other_case_match, self.owner.id, self.private_case_id, "secret_private.jpg", "b" * 64, now)
        self._seed_scan(self.scan_standalone_match, self.owner.id, None, "standalone_secret.jpg", "c" * 64, now)
        self._seed_scan(self.scan_legacy_unowned, None, self.shared_case_id, "legacy.jpg", "d" * 64, now)

        # Primary scan has similarity matches pointing to ALL THREE (same case, private case, standalone)
        self._seed_scan(
            self.scan_primary,
            self.owner.id,
            self.shared_case_id,
            "primary.jpg",
            "a" * 64,
            now,
            similarity_matches=[
                {
                    "investigation_id": self.scan_same_case_match,
                    "filename": "same_case.jpg",
                    "match_type": "exact",
                    "hamming_distance": 0,
                },
                {
                    "investigation_id": self.scan_other_case_match,
                    "filename": "secret_private.jpg",
                    "match_type": "visually_similar",
                    "hamming_distance": 2,
                },
                {
                    "investigation_id": self.scan_standalone_match,
                    "filename": "standalone_secret.jpg",
                    "match_type": "visually_similar",
                    "hamming_distance": 3,
                },
            ],
        )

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
        *,
        similarity_matches: list[dict] | None = None,
    ) -> None:
        self.db.analyses.records.append(
            {
                "_id": scan_id,
                "owner_id": owner_id,
                "case_id": case_id,
                "filename": filename,
                "file_type": "image/jpeg",
                "upload_timestamp": now,
                "verdict": "Inconclusive",
                "trust_score": 73.0,
                "evidence_chain": [
                    {
                        "category": "Metadata",
                        "status": "neutral",
                        "description": "No EXIF camera metadata present.",
                        "score_impact": 0.0,
                    }
                ],
                "transformations": [],
                "correlation": {"observed_facts": ["SHA-256 recorded"], "concerns": []},
                "provenance": {
                    "state": "no_manifest",
                    "manifest_found": False,
                    "manifest_count": 0,
                    "validation_state": "no_manifest",
                    "signature_status": "not_reported",
                    "signer_trust": "unknown",
                    "timeline": [],
                    "limitations": ["Absence of C2PA manifest does not prove manipulation."],
                    "message": "No embedded Content Credentials manifest detected.",
                },
                "metadata": {
                    "size": 2048,
                    "hashes": {"sha256": sha256},
                    "forensics": {
                        "format": "JPEG",
                        "width": 640,
                        "height": 480,
                        "similarity_matches": similarity_matches or [],
                    },
                },
            }
        )

    def test_collaborator_secondary_endpoints_and_strict_similarity_isolation(self):
        # Owner without case_id filter preserves all 3 archive similarity matches
        owner_sim = asyncio.run(get_scan_similarity(self.scan_primary, self.req, user=self.owner))
        self.assertEqual(len(owner_sim["matches"]), 3)

        # Owner with explicit case_id filter gets only same-case match
        owner_sim_scoped = asyncio.run(
            get_scan_similarity(self.scan_primary, self.req, case_id=self.shared_case_id, user=self.owner)
        )
        self.assertEqual([m["investigation_id"] for m in owner_sim_scoped["matches"]], [self.scan_same_case_match])

        for collab in (self.investigator, self.viewer):
            # 1. Status & Evidence
            st = asyncio.run(get_scan_status(self.scan_primary, self.req, case_id=self.shared_case_id, user=collab))
            self.assertEqual(st["status"], "completed")

            ev = asyncio.run(get_scan_evidence(self.scan_primary, self.req, case_id=self.shared_case_id, user=collab))
            self.assertEqual(ev["id"], self.scan_primary)
            self.assertEqual(len(ev["evidence_chain"]), 1)

            # 2. Similarity endpoint strips private-case & standalone matches (zero side-channel leakage!)
            sim = asyncio.run(get_scan_similarity(self.scan_primary, self.req, case_id=self.shared_case_id, user=collab))
            self.assertEqual([m["investigation_id"] for m in sim["matches"]], [self.scan_same_case_match])
            self.assertNotIn("secret_private.jpg", str(sim))
            self.assertNotIn("standalone_secret.jpg", str(sim))

            # 3. Main scan detail ALSO strips cross-case similarity matches for collaborators
            detail = asyncio.run(get_scan_result(self.scan_primary, self.req, case_id=self.shared_case_id, user=collab))
            detail_matches = detail.metadata["forensics"]["similarity_matches"]
            self.assertEqual([m["investigation_id"] for m in detail_matches], [self.scan_same_case_match])

            # 4. Read-only offline C2PA provenance endpoints
            prov = asyncio.run(get_provenance(self.scan_primary, self.req, case_id=self.shared_case_id, user=collab))
            self.assertEqual(prov["provenance"]["state"], "no_manifest")
            man = asyncio.run(get_provenance_manifest(self.scan_primary, self.req, case_id=self.shared_case_id, user=collab))
            self.assertEqual(man["manifest_count"], 0)
            tl = asyncio.run(get_provenance_timeline(self.scan_primary, self.req, case_id=self.shared_case_id, user=collab))
            self.assertEqual(tl["timeline"], [])
            val = asyncio.run(get_provenance_validation(self.scan_primary, self.req, case_id=self.shared_case_id, user=collab))
            self.assertEqual(val["validation_state"], "no_manifest")
            self.assertTrue(len(val["limitations"]) >= 1)

    def test_cross_case_standalone_revoked_and_external_discovery_protection(self):
        # External web discovery remains strictly owner-only (404 for collaborators)
        for collab in (self.investigator, self.viewer):
            with self.assertRaises(HTTPException) as ctx_disc:
                asyncio.run(get_discovery(self.scan_primary, self.req, user=collab))
            self.assertEqual(ctx_disc.exception.status_code, 404)

            # Private-case, standalone, and legacy-unowned scans remain 404 on secondary endpoints
            for forbidden in (self.scan_other_case_match, self.scan_standalone_match, self.scan_legacy_unowned):
                for fn in (
                    lambda s=forbidden, u=collab: get_scan_evidence(s, self.req, user=u),
                    lambda s=forbidden, u=collab: get_scan_similarity(s, self.req, user=u),
                    lambda s=forbidden, u=collab: get_provenance(s, self.req, user=u),
                    lambda s=forbidden, u=collab: get_provenance_validation(s, self.req, user=u),
                ):
                    with self.assertRaises(HTTPException) as ctx:
                        asyncio.run(fn())
                    self.assertEqual(ctx.exception.status_code, 404)

            # Mismatched case_id rejected with 404
            with self.assertRaises(HTTPException) as ctx_mm:
                asyncio.run(get_scan_similarity(self.scan_primary, self.req, case_id=self.private_case_id, user=collab))
            self.assertEqual(ctx_mm.exception.status_code, 404)

        # Revoked collaborator loses access immediately on all secondary routes
        asyncio.run(
            revoke_case_collaborator(
                self.db,
                self.shared_case_id,
                self.investigator.id,
                user=self.owner,
                request=self.req,
            )
        )
        for fn in (
            lambda: get_scan_evidence(self.scan_primary, self.req, case_id=self.shared_case_id, user=self.investigator),
            lambda: get_scan_similarity(self.scan_primary, self.req, case_id=self.shared_case_id, user=self.investigator),
            lambda: get_provenance(self.scan_primary, self.req, case_id=self.shared_case_id, user=self.investigator),
        ):
            with self.assertRaises(HTTPException) as ctx_rev:
                asyncio.run(fn())
            self.assertEqual(ctx_rev.exception.status_code, 404)

        # Outsider gets 404
        with self.assertRaises(HTTPException) as ctx_out:
            asyncio.run(get_provenance(self.scan_primary, self.req, case_id=self.shared_case_id, user=self.outsider))
        self.assertEqual(ctx_out.exception.status_code, 404)


@unittest.skipUnless(os.getenv("TEST_LIVE_DB") == "1", "Requires live MongoDB (TEST_LIVE_DB=1)")
class TestStage105LiveMongoSecondaryIntelligence(unittest.TestCase):
    def test_live_mongodb_similarity_isolation_and_provenance_access(self):
        from motor.motor_asyncio import AsyncIOMotorClient

        async def _run():
            uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
            client = AsyncIOMotorClient(uri)
            db = client["verishade_stage10_5_live_test"]
            prev_db = mongodb.db
            mongodb.db = db
            try:
                await client.drop_database("verishade_stage10_5_live_test")
                self.assertTrue(await ensure_security_indexes(db))

                now = datetime.now(timezone.utc)
                owner = UserPublic(
                    id="live-owner-105",
                    email="liveowner105@verishade.test",
                    full_name="Live Owner",
                    role="analyst",
                    is_active=True,
                    email_verified=True,
                    created_at=now,
                    updated_at=now,
                )
                viewer = UserPublic(
                    id="live-viewer-105",
                    email="liveviewer105@verishade.test",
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
                shared_case = "live-case-105-shared"
                private_case = "live-case-105-private"
                await db.cases.insert_many(
                    [
                        {"_id": shared_case, "owner_id": owner.id, "title": "Shared", "status": "open", "history": [], "created_at": now, "updated_at": now},
                        {"_id": private_case, "owner_id": owner.id, "title": "Private", "status": "open", "history": [], "created_at": now, "updated_at": now},
                    ]
                )
                await db.analyses.insert_many(
                    [
                        {
                            "_id": "live-105-same",
                            "owner_id": owner.id,
                            "case_id": shared_case,
                            "filename": "same.jpg",
                            "file_type": "image/jpeg",
                            "upload_timestamp": now,
                            "verdict": "Inconclusive",
                            "trust_score": 70.0,
                            "evidence_chain": [],
                            "transformations": [],
                            "metadata": {"hashes": {"sha256": "a" * 64}},
                        },
                        {
                            "_id": "live-105-other",
                            "owner_id": owner.id,
                            "case_id": private_case,
                            "filename": "other_secret.jpg",
                            "file_type": "image/jpeg",
                            "upload_timestamp": now,
                            "verdict": "Inconclusive",
                            "trust_score": 70.0,
                            "evidence_chain": [],
                            "transformations": [],
                            "metadata": {"hashes": {"sha256": "b" * 64}},
                        },
                        {
                            "_id": "live-105-primary",
                            "owner_id": owner.id,
                            "case_id": shared_case,
                            "filename": "primary.jpg",
                            "file_type": "image/jpeg",
                            "upload_timestamp": now,
                            "verdict": "Inconclusive",
                            "trust_score": 70.0,
                            "evidence_chain": [],
                            "transformations": [],
                            "provenance": {"state": "no_manifest", "manifest_found": False, "timeline": [], "limitations": ["Offline check"]},
                            "metadata": {
                                "hashes": {"sha256": "a" * 64},
                                "forensics": {
                                    "similarity_matches": [
                                        {"investigation_id": "live-105-same", "filename": "same.jpg", "match_type": "exact", "hamming_distance": 0},
                                        {"investigation_id": "live-105-other", "filename": "other_secret.jpg", "match_type": "visually_similar", "hamming_distance": 2},
                                    ]
                                },
                            },
                        },
                    ]
                )
                req = StarletteRequest(
                    {"type": "http", "method": "GET", "path": "/api/v1/scan/live-105-primary/similarity", "headers": []}
                )
                await grant_case_collaborator(
                    db,
                    shared_case,
                    CaseCollaboratorGrantRequest(email=viewer.email, role="case_viewer"),
                    user=owner,
                    request=req,
                )

                sim = await get_scan_similarity("live-105-primary", req, case_id=shared_case, user=viewer)
                self.assertEqual([m["investigation_id"] for m in sim["matches"]], ["live-105-same"])

                prov = await get_provenance("live-105-primary", req, case_id=shared_case, user=viewer)
                self.assertEqual(prov["provenance"]["state"], "no_manifest")

                await revoke_case_collaborator(db, shared_case, viewer.id, user=owner, request=req)
                with self.assertRaises(HTTPException) as ctx_rev:
                    await get_scan_similarity("live-105-primary", req, case_id=shared_case, user=viewer)
                self.assertEqual(ctx_rev.exception.status_code, 404)
            finally:
                await client.drop_database("verishade_stage10_5_live_test")
                mongodb.db = prev_db
                client.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
