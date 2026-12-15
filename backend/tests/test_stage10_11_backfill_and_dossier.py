"""Stage 10.11 Legacy Provenance Backfill CLI & Case Forensic Dossier Lifecycle Tests."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from starlette.requests import Request as StarletteRequest

from app.db.indexes import ensure_security_indexes
from app.db.mongodb import mongodb
from app.models.intelligence import RelationshipLifecycleMetadata
from app.models.security import UserPublic
from app.services.case_report import CaseDossierData, build_case_dossier_pdf, create_case_pdf_report
from app.services.evidence_graph import build_case_evidence_graph
from app.services.case_timeline import build_case_timeline
from scripts.backfill_provenance_ref_keys import run_provenance_backfill
from tests.test_stage10_8_scalable_intelligence import _FakeDB, _make_evidence


class TestStage1011BackfillAndDossier(unittest.TestCase):
    def setUp(self) -> None:
        self.db = _FakeDB()
        self.now = datetime(2026, 12, 15, 11, 45, 0, tzinfo=timezone.utc)
        self.owner = UserPublic(
            id="owner-1011",
            email="owner1011@verishade.test",
            full_name="Owner 1011",
            role="analyst",
            is_active=True,
            email_verified=True,
            created_at=self.now,
            updated_at=self.now,
        )
        self.db.users.records.append(
            {"_id": self.owner.id, "email": self.owner.email, "full_name": self.owner.full_name, "role": "analyst", "is_active": True}
        )
        self.case_id = "case-1011"
        self.db.cases.records.append({"_id": self.case_id, "owner_id": self.owner.id, "title": "Dossier 1011", "status": "open"})
        self.req = StarletteRequest({"type": "http", "method": "GET", "path": f"/api/v1/cases/{self.case_id}/report", "headers": []})

    def test_backfill_dry_run_apply_idempotency_checkpoint_and_invariants(self):
        e1 = _make_evidence("ev-1", owner_id=self.owner.id, case_id=self.case_id, sha256="a" * 64, signer="Signer A", assertion="c2pa.actions", upload_ts=self.now)
        e1["verdict"] = "Authentic"
        e1["trust_score"] = 0.91
        e2 = _make_evidence("ev-2", owner_id=self.owner.id, case_id=self.case_id, sha256="b" * 64, signer="Signer B", upload_ts=self.now)
        e3_existing = _make_evidence("ev-3", owner_id=self.owner.id, case_id=self.case_id, sha256="c" * 64, signer="Signer C", upload_ts=self.now)
        e3_existing["provenance"]["normalized_ref_keys"] = ["custom:preserve_me"]
        e4_malformed = {
            "_id": "ev-4",
            "owner_id": self.owner.id,
            "case_id": self.case_id,
            "provenance": {"manifest_found": True},  # no signer/assertions/ingredients
        }
        self.db.analyses.records.extend([e1, e2, e3_existing, e4_malformed])

        with tempfile.TemporaryDirectory() as tmpdir:
            ckpt = Path(tmpdir) / "ckpt.json"

            # 1. Dry-run: zero mutations
            dry = asyncio.run(run_provenance_backfill(self.db, apply=False, batch_size=2, max_records=10, checkpoint_file=ckpt))
            self.assertTrue(dry.dry_run)
            self.assertEqual(dry.eligible, 2)
            self.assertEqual(dry.updated, 0)
            self.assertNotIn("normalized_ref_keys", self.db.analyses.records[0]["provenance"])
            self.assertFalse(ckpt.exists())

            # 2. Bounded apply (max_records=1 -> updates ev-1, saves checkpoint)
            r1 = asyncio.run(run_provenance_backfill(self.db, apply=True, batch_size=1, max_records=1, checkpoint_file=ckpt))
            self.assertEqual(r1.updated, 1)
            self.assertEqual(r1.last_checkpoint_id, "ev-1")
            self.assertTrue(ckpt.is_file())
            self.assertEqual(self.db.analyses.records[0]["provenance"]["normalized_ref_keys"], ["signer:signer a", "assertion:c2pa.actions"])
            # Forensic invariants preserved
            self.assertEqual(self.db.analyses.records[0]["verdict"], "Authentic")
            self.assertEqual(self.db.analyses.records[0]["trust_score"], 0.91)
            self.assertEqual(self.db.analyses.records[0]["metadata"]["hashes"]["sha256"], "a" * 64)

            # 3. Resume from checkpoint -> updates ev-2, skips ev-3, counts ev-4 malformed
            r2 = asyncio.run(run_provenance_backfill(self.db, apply=True, batch_size=2, max_records=10, checkpoint_file=ckpt))
            self.assertEqual(r2.updated, 1)
            self.assertEqual(r2.malformed, 1)
            self.assertEqual(self.db.analyses.records[2]["provenance"]["normalized_ref_keys"], ["custom:preserve_me"])

            # 4. Idempotent re-run without checkpoint
            r3 = asyncio.run(run_provenance_backfill(self.db, apply=True, batch_size=10, max_records=10))
            self.assertEqual(r3.updated, 0)
            self.assertEqual(r3.eligible, 0)

    def test_dossier_pdf_renders_all_lifecycle_states_and_escapes_dynamic_strings(self):
        graph = asyncio.run(build_case_evidence_graph(self.db, self.case_id, user=self.owner, request=self.req))
        timeline = asyncio.run(build_case_timeline(self.db, self.case_id, user=self.owner, request=self.req))

        for lc in (
            None,
            RelationshipLifecycleMetadata(status="complete", job_status="idle", last_computed_at=self.now, is_persistent=True, previous_results_available=True),
            RelationshipLifecycleMetadata(status="stale", job_status="queued", stale_relationship_count=3, pending_evidence_count=2, is_persistent=True, previous_results_available=True),
            RelationshipLifecycleMetadata(status="pending", job_status="processing", pending_evidence_count=1, is_persistent=True),
            RelationshipLifecycleMetadata(
                status="failed",
                job_status="failed",
                retries_exhausted=True,
                previous_results_available=True,
                last_error_message="DB <error> & timeout",
                is_persistent=True,
            ),
        ):
            pdf_bytes = create_case_pdf_report(
                CaseDossierData(
                    case_id=self.case_id,
                    case_title="Dossier 1011",
                    case_status="open",
                    case_description=None,
                    created_at=self.now,
                    updated_at=self.now,
                    generated_at=self.now,
                    retention_hold_active=False,
                    retention_hold={},
                    total_investigations=0,
                    included_investigations=0,
                    evidence_items=[],
                    graph=graph,
                    timeline=timeline,
                    validation_summary=None,
                    signing_status=None,
                    relationship_lifecycle=lc,
                    relationship_truncation_disclosure="Truncated <2000> items.",
                )
            )
            self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
            self.assertGreater(len(pdf_bytes), 1000)


@unittest.skipUnless(
    os.getenv("TEST_LIVE_DB") == "1" or os.getenv("VERISHADE_REQUIRE_LIVE_MONGO") == "1",
    "Requires live MongoDB (TEST_LIVE_DB=1 or VERISHADE_REQUIRE_LIVE_MONGO=1)",
)
class TestStage1011LiveMongoBackfillAndDossier(unittest.TestCase):
    def test_live_mongodb_backfill_and_dossier(self):
        from motor.motor_asyncio import AsyncIOMotorClient

        uri = os.getenv("MONGODB_URL") or os.getenv("MONGODB_URI") or "mongodb://127.0.0.1:27017"

        async def _run():
            client = AsyncIOMotorClient(uri)
            db = client["verishade_stage10_11_live_test"]
            prev_db = mongodb.db
            mongodb.db = db
            try:
                await client.drop_database("verishade_stage10_11_live_test")
                self.assertTrue(await ensure_security_indexes(db))

                now = datetime.now(timezone.utc)
                owner = UserPublic(
                    id="live-owner-1011",
                    email="liveowner1011@verishade.test",
                    full_name="Live Owner 1011",
                    role="analyst",
                    is_active=True,
                    email_verified=True,
                    created_at=now,
                    updated_at=now,
                )
                await db.users.insert_one({"_id": owner.id, "email": owner.email, "full_name": owner.full_name, "role": "analyst", "is_active": True})
                case_id = "live-case-1011"
                await db.cases.insert_one({"_id": case_id, "owner_id": owner.id, "title": "Live 1011", "status": "open", "history": [], "created_at": now, "updated_at": now})
                await db.analyses.insert_one(
                    _make_evidence("live-leg-1", owner_id=owner.id, case_id=case_id, sha256="e" * 64, signer="Live CA", upload_ts=now)
                )

                res = await run_provenance_backfill(db, apply=True, batch_size=10, max_records=100)
                self.assertEqual(res.updated, 1)
                self.assertEqual(res.remaining, 0)
                doc = await db.analyses.find_one({"_id": "live-leg-1"})
                self.assertEqual(doc["provenance"]["normalized_ref_keys"], ["signer:live ca"])

                req = StarletteRequest({"type": "http", "method": "GET", "path": f"/api/v1/cases/{case_id}/report", "headers": []})
                dossier = await build_case_dossier_pdf(db, case_id, user=owner, request=req)
                self.assertTrue(dossier.pdf_bytes.startswith(b"%PDF-"))
            finally:
                await client.drop_database("verishade_stage10_11_live_test")
                mongodb.db = prev_db
                client.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
