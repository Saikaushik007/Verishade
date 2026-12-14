"""Comprehensive tests for Stage 10.7 Explainable Investigation Intelligence & Evidence Relationships."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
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
from app.services.case_collaboration import (  # noqa: E402
    grant_case_collaborator,
    revoke_case_collaborator,
)
from app.services.investigation_intelligence import get_case_relationship_insights  # noqa: E402
from tests._memory_db import MemoryDatabase  # noqa: E402


class TestStage107InvestigationIntelligence(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        asyncio.run(ensure_security_indexes(self.db))
        self.prev_db = mongodb.db
        mongodb.db = self.db

        now = datetime(2026, 12, 13, 19, 0, 0, tzinfo=timezone.utc)
        self.now = now
        self.owner = self._seed_user("owner-107", "owner107@verishade.test", "Owner 107", "analyst", now)
        self.investigator = self._seed_user("inv-107", "inv107@verishade.test", "Investigator 107", "analyst", now)
        self.viewer = self._seed_user("view-107", "view107@verishade.test", "Viewer 107", "user", now)
        self.outsider = self._seed_user("out-107", "out107@verishade.test", "Outsider 107", "analyst", now)
        self.req = StarletteRequest(
            {"type": "http", "method": "GET", "path": "/api/v1/cases/case-107/intelligence/relationships", "headers": []}
        )

        self.case_id = "case-107"
        self.other_case_id = "case-other-107"
        self._seed_case(self.case_id, self.owner.id, "Intelligence Case 107", now)
        self._seed_case(self.other_case_id, self.owner.id, "Unshared Case 107", now)

        # Two rich evidence items in case-107 sharing exact SHA-256, pHash, C2PA signer/assertion, and temporal proximity
        self.db.analyses.records.extend(
            [
                {
                    "_id": "ev-a",
                    "owner_id": self.owner.id,
                    "case_id": self.case_id,
                    "filename": "photo_a.jpg",
                    "file_type": "image/jpeg",
                    "upload_timestamp": now,
                    "verdict": "Inconclusive",
                    "trust_score": 72.0,
                    "metadata": {
                        "hashes": {"sha256": "a" * 64},
                        "forensics": {"perceptual_hash": "0000000000000000"},
                    },
                    "provenance": {
                        "manifest_found": True,
                        "state": "valid_signer_untrusted",
                        "signature": {"common_name": "CameraVendor CA"},
                        "assertions": [{"label": "c2pa.actions"}],
                    },
                    "artifacts": {
                        "preview": {"storage_key": "vault/private/secret_a.jpg", "backend": "local"}
                    },
                },
                {
                    "_id": "ev-b",
                    "owner_id": self.owner.id,
                    "case_id": self.case_id,
                    "filename": "photo_b.jpg",
                    "file_type": "image/jpeg",
                    "upload_timestamp": now + timedelta(seconds=120),
                    "verdict": "Inconclusive",
                    "trust_score": 72.0,
                    "metadata": {
                        "hashes": {"sha256": "a" * 64},
                        "forensics": {"perceptual_hash": "0000000000000001"},
                    },
                    "provenance": {
                        "manifest_found": True,
                        "state": "valid_signer_untrusted",
                        "signature": {"common_name": "CameraVendor CA"},
                        "assertions": [{"label": "c2pa.actions"}],
                    },
                    "artifacts": {
                        "preview": {"storage_key": "vault/private/secret_b.jpg", "backend": "local"}
                    },
                },
                # Legacy incomplete item (no sha256, no phash, no provenance, far timestamp)
                {
                    "_id": "ev-legacy",
                    "owner_id": self.owner.id,
                    "case_id": self.case_id,
                    "filename": "legacy_scan.jpg",
                    "file_type": "image/jpeg",
                    "upload_timestamp": now - timedelta(days=5),
                    "verdict": "Inconclusive",
                    "trust_score": 50.0,
                },
                # Unshared other case item with IDENTICAL sha256 — must NEVER appear in case-107 insights!
                {
                    "_id": "ev-secret-other-case",
                    "owner_id": self.owner.id,
                    "case_id": self.other_case_id,
                    "filename": "secret_other.jpg",
                    "file_type": "image/jpeg",
                    "upload_timestamp": now + timedelta(seconds=10),
                    "metadata": {
                        "hashes": {"sha256": "a" * 64},
                        "forensics": {"perceptual_hash": "0000000000000000"},
                    },
                },
            ]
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

    def test_all_four_categories_epistemic_separation_determinism_and_sanitization(self):
        res1 = asyncio.run(
            get_case_relationship_insights(
                self.db,
                self.case_id,
                user=self.owner,
                request=self.req,
                temporal_window_seconds=3600,
            )
        )
        res2 = asyncio.run(
            get_case_relationship_insights(
                self.db,
                self.case_id,
                user=self.owner,
                request=self.req,
                temporal_window_seconds=3600,
            )
        )

        # Deterministic ordering & canonical IDs (zero duplicates)
        ids_1 = [r.id for r in res1.relationships]
        ids_2 = [r.id for r in res2.relationships]
        self.assertEqual(ids_1, ids_2)
        self.assertEqual(
            ids_1,
            [
                "exact_hash:ev-a:ev-b",
                "perceptual_similarity:ev-a:ev-b",
                "provenance_relation:ev-a:ev-b",
                "temporal_correlation:ev-a:ev-b",
            ],
        )

        # Epistemic classes strictly separated & zero trust-score impact
        self.assertEqual(res1.trust_score_impact, 0.0)
        by_cat = {r.category: r for r in res1.relationships}
        self.assertEqual(by_cat["exact_hash"].epistemic_class, "verified_fact")
        self.assertEqual(by_cat["perceptual_similarity"].epistemic_class, "analytical_observation")
        self.assertEqual(by_cat["provenance_relation"].epistemic_class, "declared_provenance")
        self.assertEqual(by_cat["temporal_correlation"].epistemic_class, "unverified_hypothesis")
        self.assertIn("identical SHA-256 hashes", by_cat["exact_hash"].explanation)
        self.assertIn("perceptual similarity", by_cat["perceptual_similarity"].explanation)
        self.assertIn("provenance assertion", by_cat["provenance_relation"].explanation)
        self.assertIn("temporal window", by_cat["temporal_correlation"].explanation)

        # Incomplete legacy document surfaced safely via warnings
        self.assertEqual(res1.summary.incomplete_evidence_count, 1)
        self.assertTrue(len(res1.summary.incomplete_warnings) >= 1)

        # Cross-case evidence & internal vault storage keys NEVER leak
        dumped = str(res1.model_dump())
        self.assertNotIn("ev-secret-other-case", dumped)
        self.assertNotIn("secret_other.jpg", dumped)
        self.assertNotIn("vault/private/secret_a.jpg", dumped)

    def test_pagination_filtering_and_temporal_window(self):
        # Pagination: limit=2, offset=0 -> has_more=True; offset=2 -> remaining 2, has_more=False
        p1 = asyncio.run(
            get_case_relationship_insights(self.db, self.case_id, user=self.viewer, request=self.req, limit=2, offset=0)
        )
        p2 = asyncio.run(
            get_case_relationship_insights(self.db, self.case_id, user=self.viewer, request=self.req, limit=2, offset=2)
        )
        self.assertEqual(len(p1.relationships), 2)
        self.assertTrue(p1.pagination.has_more)
        self.assertEqual(len(p2.relationships), 2)
        self.assertFalse(p2.pagination.has_more)
        self.assertEqual(p1.pagination.total, 4)

        # Category filter
        prov_only = asyncio.run(
            get_case_relationship_insights(
                self.db,
                self.case_id,
                user=self.investigator,
                request=self.req,
                category="provenance_relation",
            )
        )
        self.assertEqual(len(prov_only.relationships), 1)
        self.assertEqual(prov_only.relationships[0].category, "provenance_relation")

        # Narrow temporal window (60s < 120s delta) excludes temporal_correlation
        narrow = asyncio.run(
            get_case_relationship_insights(
                self.db,
                self.case_id,
                user=self.owner,
                request=self.req,
                temporal_window_seconds=60,
            )
        )
        self.assertNotIn("temporal_correlation", [r.category for r in narrow.relationships])

    def test_authorization_revocation_and_archived_case_guards(self):
        # Outsider gets 404
        with self.assertRaises(HTTPException) as ctx_out:
            asyncio.run(get_case_relationship_insights(self.db, self.case_id, user=self.outsider, request=self.req))
        self.assertEqual(ctx_out.exception.status_code, 404)

        # Revoked collaborator immediately gets 404
        asyncio.run(
            revoke_case_collaborator(self.db, self.case_id, self.viewer.id, user=self.owner, request=self.req)
        )
        with self.assertRaises(HTTPException) as ctx_rev:
            asyncio.run(get_case_relationship_insights(self.db, self.case_id, user=self.viewer, request=self.req))
        self.assertEqual(ctx_rev.exception.status_code, 404)

        # Archived case returns 400
        self.db.cases.records[0]["status"] = "archived"
        with self.assertRaises(HTTPException) as ctx_arch:
            asyncio.run(get_case_relationship_insights(self.db, self.case_id, user=self.owner, request=self.req))
        self.assertEqual(ctx_arch.exception.status_code, 400)


@unittest.skipUnless(
    os.getenv("TEST_LIVE_DB") == "1" or os.getenv("VERISHADE_REQUIRE_LIVE_MONGO") == "1",
    "Requires live MongoDB (TEST_LIVE_DB=1 or VERISHADE_REQUIRE_LIVE_MONGO=1)",
)
class TestStage107LiveMongoIntelligence(unittest.TestCase):
    def test_live_mongodb_relationship_insights_and_revocation(self):
        from motor.motor_asyncio import AsyncIOMotorClient

        async def _run():
            uri = os.getenv("MONGODB_URL") or os.getenv("MONGODB_URI") or "mongodb://127.0.0.1:27017"
            client = AsyncIOMotorClient(uri)
            db = client["verishade_stage10_7_live_test"]
            prev_db = mongodb.db
            mongodb.db = db
            try:
                await client.drop_database("verishade_stage10_7_live_test")
                self.assertTrue(await ensure_security_indexes(db))

                now = datetime.now(timezone.utc)
                owner = UserPublic(
                    id="live-owner-107",
                    email="liveowner107@verishade.test",
                    full_name="Live Owner",
                    role="analyst",
                    is_active=True,
                    email_verified=True,
                    created_at=now,
                    updated_at=now,
                )
                viewer = UserPublic(
                    id="live-viewer-107",
                    email="liveviewer107@verishade.test",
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
                case_id = "live-case-107"
                await db.cases.insert_one(
                    {"_id": case_id, "owner_id": owner.id, "title": "Live Intel 107", "status": "open", "history": [], "created_at": now, "updated_at": now}
                )
                await db.analyses.insert_many(
                    [
                        {
                            "_id": "live-ev-1",
                            "owner_id": owner.id,
                            "case_id": case_id,
                            "filename": "img1.jpg",
                            "file_type": "image/jpeg",
                            "upload_timestamp": now,
                            "metadata": {"hashes": {"sha256": "a" * 64}, "forensics": {"perceptual_hash": "0000000000000000"}},
                        },
                        {
                            "_id": "live-ev-2",
                            "owner_id": owner.id,
                            "case_id": case_id,
                            "filename": "img2.jpg",
                            "file_type": "image/jpeg",
                            "upload_timestamp": now + timedelta(seconds=30),
                            "metadata": {"hashes": {"sha256": "a" * 64}, "forensics": {"perceptual_hash": "0000000000000000"}},
                        },
                    ]
                )
                req = StarletteRequest(
                    {"type": "http", "method": "GET", "path": f"/api/v1/cases/{case_id}/intelligence/relationships", "headers": []}
                )
                await grant_case_collaborator(
                    db,
                    case_id,
                    CaseCollaboratorGrantRequest(email=viewer.email, role="case_viewer"),
                    user=owner,
                    request=req,
                )

                res = await get_case_relationship_insights(db, case_id, user=viewer, request=req)
                self.assertEqual(res.summary.total_relationships, 3)
                self.assertEqual(res.trust_score_impact, 0.0)

                await revoke_case_collaborator(db, case_id, viewer.id, user=owner, request=req)
                with self.assertRaises(HTTPException) as ctx_rev:
                    await get_case_relationship_insights(db, case_id, user=viewer, request=req)
                self.assertEqual(ctx_rev.exception.status_code, 404)
            finally:
                await client.drop_database("verishade_stage10_7_live_test")
                mongodb.db = prev_db
                client.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
