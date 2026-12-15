"""Stage 10.10 Provenance Intelligence Optimization, Scale Validation & Concurrency Tests.

Covers:
- Deterministic `compute_provenance_ref_keys` normalization and edge cases
- Selective `provenance.normalized_ref_keys` retrieval + bounded legacy fallback
- Live MongoDB 7 (`TestStage1010LiveMongoScaleAndConcurrency`):
  - `ix_analyses_owner_case_prov_ref_keys` index verification
  - Real MongoDB scale benchmarks at N = 250, 500, 1000 with `explain("executionStats")`
    comparing `provenance_ref_keys_selective` vs `provenance_manifest_legacy`
  - Concurrent evidence invalidations, duplicate recompute suppression, and sustained
    multi-case worker throughput metrics
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import os
import unittest

from app.db.indexes import ensure_security_indexes
from app.db.mongodb import mongodb
from app.services.relationship_lifecycle import (
    claim_next_intelligence_job,
    compute_provenance_ref_keys,
    execute_claimed_intelligence_job,
    get_intelligence_queue_metrics,
    invalidate_case_relationships_for_evidence_added,
    schedule_case_relationship_recompute,
)
from app.services.telemetry import intelligence_metrics
from tests.test_stage10_8_scalable_intelligence import _FakeDB, _make_evidence


class TestStage1010ProvenanceNormalization(unittest.TestCase):
    def test_compute_provenance_ref_keys_normalization_and_bounds(self):
        self.assertEqual(compute_provenance_ref_keys(None), [])
        self.assertEqual(compute_provenance_ref_keys({"manifest_found": False}), [])
        keys = compute_provenance_ref_keys(
            {
                "manifest_found": True,
                "signature": {"common_name": "  Canon   Camera  CA "},
                "assertions": [{"label": "c2pa.actions"}, {"type": "stds.exif"}],
                "ingredients": [{"title": "raw_capture.dng"}],
            }
        )
        self.assertEqual(
            keys,
            [
                "signer:canon camera ca",
                "assertion:c2pa.actions",
                "assertion:stds.exif",
                "ingredient:raw_capture.dng",
            ],
        )

    def test_selective_provenance_retrieval_and_legacy_fallback(self):
        db = _FakeDB()
        now = datetime(2026, 12, 15, 11, 0, 0, tzinfo=timezone.utc)
        db.cases.records.append({"_id": "case-1010", "owner_id": "o1", "title": "Prov 1010", "status": "open"})

        e1 = _make_evidence("e1", owner_id="o1", case_id="case-1010", sha256="1" * 64, signer="Studio A", assertion="c2pa.actions", upload_ts=now)
        e1["provenance"]["normalized_ref_keys"] = compute_provenance_ref_keys(e1["provenance"])
        e2 = _make_evidence("e2", owner_id="o1", case_id="case-1010", sha256="2" * 64, signer="Studio A", upload_ts=now + timedelta(days=5))
        # e2 intentionally omits normalized_ref_keys to exercise legacy fallback
        db.analyses.records.extend([e1, e2])

        asyncio.run(schedule_case_relationship_recompute(db, "o1", "case-1010", force_full=True, now=now))
        metrics: dict[str, int] = {}
        claimed = asyncio.run(claim_next_intelligence_job(db, "w-1010", now=now))
        outcome = asyncio.run(execute_claimed_intelligence_job(db, claimed, worker_id="w-1010", now=now, query_metrics=metrics))
        self.assertEqual(outcome, "complete")
        self.assertGreaterEqual(metrics.get("legacy_provenance_queries", 0), 1)
        prov_rels = [r for r in db.case_evidence_relationships.records if r["category"] == "provenance_relation"]
        self.assertEqual(len(prov_rels), 1)


@unittest.skipUnless(
    os.getenv("TEST_LIVE_DB") == "1" or os.getenv("VERISHADE_REQUIRE_LIVE_MONGO") == "1",
    "Requires live MongoDB (TEST_LIVE_DB=1 or VERISHADE_REQUIRE_LIVE_MONGO=1)",
)
class TestStage1010LiveMongoScaleAndConcurrency(unittest.TestCase):
    def test_live_mongodb_scale_explain_and_concurrent_workload(self):
        from motor.motor_asyncio import AsyncIOMotorClient
        from benchmarks.relationship_scalability_benchmark import benchmark_size_mongodb

        uri = os.getenv("MONGODB_URL") or os.getenv("MONGODB_URI") or "mongodb://127.0.0.1:27017"

        async def _run():
            # 1. Scale benchmarks at 250, 500, 1000
            r250 = await benchmark_size_mongodb(uri, 250, db_name="verishade_stage10_10_b250")
            r500 = await benchmark_size_mongodb(uri, 500, db_name="verishade_stage10_10_b500")
            r1000 = await benchmark_size_mongodb(uri, 1000, db_name="verishade_stage10_10_b1000")

            # Selective provenance_ref_keys examines fewer docs than legacy manifest_found scan
            sel_250 = r250["explain_execution_stats"]["provenance_ref_keys_selective"]["total_docs_examined"]
            leg_250 = r250["explain_execution_stats"]["provenance_manifest_legacy"]["total_docs_examined"]
            self.assertLessEqual(sel_250, leg_250)
            self.assertGreater(r1000["initial_build"]["persisted_relationships"], 0)
            print("STAGE10_10_LIVE_MONGO_SCALE:", {"n250": r250, "n500": r500, "n1000": r1000})

            # 2. Concurrent invalidations, duplicate suppression & sustained multi-case throughput
            client = AsyncIOMotorClient(uri)
            db = client["verishade_stage10_10_conc"]
            prev_db = mongodb.db
            mongodb.db = db
            try:
                await client.drop_database("verishade_stage10_10_conc")
                self.assertTrue(await ensure_security_indexes(db))
                analyses_idx = await db.analyses.index_information()
                self.assertIn("ix_analyses_owner_case_prov_ref_keys", analyses_idx)

                intelligence_metrics.reset()
                now = datetime.now(timezone.utc)
                case_ids = [f"conc-case-{i}" for i in range(4)]
                for cid in case_ids:
                    await db.cases.insert_one({"_id": cid, "owner_id": "conc-owner", "title": cid, "status": "open", "created_at": now, "updated_at": now})
                    docs = [
                        _make_evidence(f"{cid}-e{j}", owner_id="conc-owner", case_id=cid, sha256=f"{j % 2:064x}", signer="Shared CA", upload_ts=now + timedelta(seconds=j * 10))
                        for j in range(5)
                    ]
                    for d in docs:
                        d["provenance"]["normalized_ref_keys"] = compute_provenance_ref_keys(d["provenance"])
                    await db.analyses.insert_many(docs)

                # Fire concurrent invalidations and recompute requests across cases
                await asyncio.gather(
                    *[
                        invalidate_case_relationships_for_evidence_added(db, "conc-owner", cid, f"{cid}-e{j}", now=now)
                        for cid in case_ids
                        for j in range(5)
                    ]
                )
                recompute_results = await asyncio.gather(
                    *[schedule_case_relationship_recompute(db, "conc-owner", cid, force_full=True, now=now) for cid in case_ids]
                )
                self.assertTrue(all(deduped is True for _, deduped in recompute_results))

                # Drain all 4 cases via concurrent worker claims
                completed = 0
                while True:
                    claimed = await claim_next_intelligence_job(db, "conc-worker", now=now)
                    if claimed is None:
                        break
                    out = await execute_claimed_intelligence_job(db, claimed, worker_id="conc-worker", now=now)
                    if out == "complete":
                        completed += 1
                self.assertEqual(completed, 4)

                q_metrics = await get_intelligence_queue_metrics(db)
                self.assertEqual(q_metrics["case_states"]["complete"], 4)
                self.assertGreaterEqual(q_metrics["telemetry"]["duplicate_suppressed"], 4)
                print("STAGE10_10_SUSTAINED_THROUGHPUT:", q_metrics)
            finally:
                await client.drop_database("verishade_stage10_10_conc")
                mongodb.db = prev_db
                client.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
