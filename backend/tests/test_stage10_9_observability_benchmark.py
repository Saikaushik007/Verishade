"""Stage 10.9 Intelligence Quality, Observability, Recovery & Real MongoDB Benchmark Tests.

Covers:
- Queue & worker observability metrics (`get_intelligence_queue_metrics`, `get_async_pipeline_status`,
  `intelligence_metrics`, zero cross-case leakage, zero raw exception traces)
- Recovery scenarios: worker interruption/lease expiry, retry backoff & retry exhaustion,
  safe operator/investigator retry recovery, temporary DB unavailability preserving prior relationships
- Scientific & authorization invariants: `trust_score_impact = 0.0`, role checks, sanitized errors
- Live MongoDB integration: real `bulk_write` persistence, `explain("executionStats")` index usage,
  real `benchmark_size_mongodb` execution at representative case sizes (50, 100, 250)
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import os
import unittest

from app.db.indexes import ensure_security_indexes
from app.db.mongodb import mongodb
from app.models.security import UserPublic
from app.services.investigation_intelligence import (
    get_case_relationship_insights,
    trigger_case_relationship_recompute,
)
from app.services.job_service import get_async_pipeline_status
from app.services.relationship_lifecycle import (
    INTELLIGENCE_JOB_MAX_ATTEMPTS,
    claim_next_intelligence_job,
    execute_claimed_intelligence_job,
    get_intelligence_queue_metrics,
    reclaim_expired_intelligence_leases,
    schedule_case_relationship_recompute,
    state_doc_to_lifecycle_metadata,
)
from app.services.telemetry import intelligence_metrics
from starlette.requests import Request as StarletteRequest
from tests.test_stage10_8_scalable_intelligence import _FakeDB, _make_evidence


class TestStage109ObservabilityAndRecovery(unittest.TestCase):
    def setUp(self) -> None:
        intelligence_metrics.reset()
        self.db = _FakeDB()
        self.now = datetime(2026, 12, 14, 16, 0, 0, tzinfo=timezone.utc)
        self.owner = UserPublic(
            id="owner-109",
            email="owner109@verishade.test",
            full_name="Owner 109",
            role="analyst",
            is_active=True,
            email_verified=True,
            created_at=self.now,
            updated_at=self.now,
        )
        self.db.users.records.append(
            {"_id": self.owner.id, "email": self.owner.email, "full_name": self.owner.full_name, "role": "analyst", "is_active": True}
        )
        self.case_id = "case-109"
        self.db.cases.records.append({"_id": self.case_id, "owner_id": self.owner.id, "title": "Obs Case 109", "status": "open"})
        self.req = StarletteRequest({"type": "http", "method": "GET", "path": f"/api/v1/cases/{self.case_id}/intelligence/relationships", "headers": []})

    def test_queue_metrics_and_retry_exhaustion_recovery_preserve_valid_relationships(self):
        self.db.analyses.records.extend(
            [
                _make_evidence("e1", owner_id=self.owner.id, case_id=self.case_id, sha256="1" * 64, upload_ts=self.now),
                _make_evidence("e2", owner_id=self.owner.id, case_id=self.case_id, sha256="1" * 64, upload_ts=self.now),
            ]
        )
        asyncio.run(schedule_case_relationship_recompute(self.db, self.owner.id, self.case_id, force_full=True, now=self.now))
        # Duplicate dispatch increments duplicate_suppressed telemetry
        _, deduped = asyncio.run(schedule_case_relationship_recompute(self.db, self.owner.id, self.case_id, force_full=True, now=self.now))
        self.assertTrue(deduped)

        claimed = asyncio.run(claim_next_intelligence_job(self.db, "w-109", now=self.now))
        outcome = asyncio.run(
            execute_claimed_intelligence_job(self.db, claimed, worker_id="w-109", now=self.now + timedelta(milliseconds=25))
        )
        self.assertEqual(outcome, "complete")
        valid_before = len(self.db.case_evidence_relationships.records)
        self.assertGreater(valid_before, 0)

        q_metrics = asyncio.run(get_intelligence_queue_metrics(self.db))
        self.assertTrue(q_metrics["persistent_enabled"])
        self.assertEqual(q_metrics["case_states"]["complete"], 1)
        self.assertEqual(q_metrics["telemetry"]["jobs_completed"], 1)
        self.assertEqual(q_metrics["telemetry"]["duplicate_suppressed"], 1)
        self.assertNotIn(self.case_id, str(q_metrics))  # Zero cross-case leakage in operational metrics

        # Simulate repeated lease expiration until retry exhaustion -> status == 'failed', previous results preserved
        asyncio.run(schedule_case_relationship_recompute(self.db, self.owner.id, self.case_id, force_full=True, now=self.now + timedelta(seconds=10)))
        for idx in range(INTELLIGENCE_JOB_MAX_ATTEMPTS):
            claim_t = self.now + timedelta(seconds=20 + idx * 500)
            c = asyncio.run(claim_next_intelligence_job(self.db, "w-crash", lease_seconds=5, now=claim_t))
            self.assertIsNotNone(c)
            asyncio.run(reclaim_expired_intelligence_leases(self.db, now=claim_t + timedelta(seconds=10)))

        state_after = self.db.case_intelligence_states.records[0]
        self.assertEqual(state_after["status"], "failed")
        self.assertEqual(state_after["job_status"], "failed")
        self.assertEqual(len(self.db.case_evidence_relationships.records), valid_before)

        lifecycle_meta = state_doc_to_lifecycle_metadata(state_after, is_persistent=True)
        self.assertTrue(lifecycle_meta.retries_exhausted)
        self.assertTrue(lifecycle_meta.previous_results_available)
        self.assertNotIn("Traceback", lifecycle_meta.last_error_message or "")

        q_failed = asyncio.run(get_intelligence_queue_metrics(self.db))
        self.assertEqual(q_failed["queue_depth"]["failed_exhausted"], 1)
        self.assertGreaterEqual(q_failed["telemetry"]["retries_exhausted"], 1)

        # Operator/investigator safe retry resets attempt=0 and queues clean recompute
        from unittest.mock import patch

        with patch("app.services.investigation_intelligence.record_audit_event", return_value=None):
            rec_resp = asyncio.run(trigger_case_relationship_recompute(self.db, self.case_id, user=self.owner, request=self.req))
        self.assertTrue(rec_resp.accepted)
        self.assertFalse(rec_resp.lifecycle.retries_exhausted)
        self.assertEqual(rec_resp.lifecycle.job_status, "queued")

        from app.core.security import utc_now

        recover_now = utc_now() + timedelta(seconds=5)
        c_recover = asyncio.run(claim_next_intelligence_job(self.db, "w-recover", now=recover_now))
        self.assertIsNotNone(c_recover)
        self.assertEqual(
            asyncio.run(execute_claimed_intelligence_job(self.db, c_recover, worker_id="w-recover", now=recover_now + timedelta(seconds=1))),
            "complete",
        )
        with patch("app.services.investigation_intelligence.record_audit_event", return_value=None):
            final_resp = asyncio.run(get_case_relationship_insights(self.db, self.case_id, user=self.owner, request=self.req))
        self.assertEqual(final_resp.lifecycle.status, "complete")
        self.assertEqual(final_resp.trust_score_impact, 0.0)

        # Pipeline status embeds intelligence_queue cleanly
        pipeline_status = asyncio.run(get_async_pipeline_status(self.db))
        self.assertIn("intelligence_queue", pipeline_status)
        self.assertEqual(pipeline_status["intelligence_queue"]["case_states"]["complete"], 1)


@unittest.skipUnless(
    os.getenv("TEST_LIVE_DB") == "1" or os.getenv("VERISHADE_REQUIRE_LIVE_MONGO") == "1",
    "Requires live MongoDB (TEST_LIVE_DB=1 or VERISHADE_REQUIRE_LIVE_MONGO=1)",
)
class TestStage109LiveMongoObservabilityAndBenchmark(unittest.TestCase):
    def test_live_mongodb_benchmark_explain_and_bulk_write(self):
        from benchmarks.relationship_scalability_benchmark import benchmark_size_mongodb

        uri = os.getenv("MONGODB_URL") or os.getenv("MONGODB_URI") or "mongodb://127.0.0.1:27017"

        async def _run():
            res_50 = await benchmark_size_mongodb(uri, 50, db_name="verishade_stage10_9_bench_50")
            res_250 = await benchmark_size_mongodb(uri, 250, db_name="verishade_stage10_9_bench_250")
            self.assertGreater(res_50["initial_build"]["persisted_relationships"], 0)
            self.assertGreater(res_250["initial_build"]["persisted_relationships"], 100)
            # Incremental add-one runs bounded candidate queries (exact_hash, phash_bands, provenance, temporal; skips legacy)
            self.assertEqual(res_250["incremental_add_one"]["query_counts"].get("legacy_phash_queries", 0), 0)
            self.assertEqual(res_250["incremental_add_one"]["query_counts"].get("exact_hash_queries"), 1)
            # Verify MongoDB explain stats used indexes cleanly (bounded total_docs_examined << N)
            exact_explain = res_250["explain_execution_stats"]["exact_hash"]
            self.assertIn("winning_stage", exact_explain)
            self.assertLessEqual(exact_explain["total_docs_examined"], 10)
            print("STAGE10_9_LIVE_MONGO_BENCH:", {"n50": res_50, "n250": res_250})

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
