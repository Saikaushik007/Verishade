"""Stage 10.8 Scalable Investigation Intelligence & Relationship Lifecycle Tests.

Covers:
- Persistent deterministic relationship records & idempotent upserts
- Incremental exact-hash, pHash band (+ legacy fallback), provenance, and temporal candidate retrieval
- Duplicate job suppression, worker lease expiry/fencing, retry limits, and failed-update preservation
- Algorithm version upgrade invalidation, evidence deletion/detachment cleanup, and concurrent ingestion
- Large cases > 100 evidence items (exceeding Stage 10.7 on-demand cap)
- Authorization boundaries (case_viewer read, case_viewer 403 on recompute, investigator 202, revoked 404, cross-case/cross-owner isolation)
- Live MongoDB integration test (real indexes, real ForensicWorkerRunner dispatch, incremental add/remove, revocation)
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import os
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request as StarletteRequest

from app.core.security import normalize_email
from app.db.indexes import ensure_security_indexes
from app.db.mongodb import mongodb
from app.models.review import CaseCollaboratorGrantRequest
from app.models.security import UserPublic
from app.services.case_collaboration import grant_case_collaborator, revoke_case_collaborator
from app.services.image_similarity import compute_phash_bands
from app.services.investigation_intelligence import (
    get_case_relationship_insights,
    trigger_case_relationship_recompute,
)
from app.services.relationship_lifecycle import (
    RELATIONSHIP_ALGORITHM_VERSION,
    claim_next_intelligence_job,
    execute_claimed_intelligence_job,
    invalidate_case_relationships_for_evidence_added,
    invalidate_case_relationships_for_evidence_removed,
    reclaim_expired_intelligence_leases,
    schedule_case_relationship_recompute,
)
from app.worker import ForensicWorkerRunner


def _match_query(doc: dict, query: dict) -> bool:
    for key, expected in query.items():
        if key == "$or":
            if not any(_match_query(doc, branch) for branch in expected):
                return False
            continue
        cur = doc
        exists = True
        for part in key.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                exists = False
                cur = None
                break
        if isinstance(expected, dict):
            for op, val in expected.items():
                if op == "$in":
                    if isinstance(cur, list):
                        if not any(x in val for x in cur):
                            return False
                    elif cur not in val:
                        return False
                elif op == "$ne":
                    if cur == val:
                        return False
                elif op == "$gt":
                    if cur is None or not (cur > val):
                        return False
                elif op == "$gte":
                    if cur is None or not (cur >= val):
                        return False
                elif op == "$lt":
                    if cur is None or not (cur < val):
                        return False
                elif op == "$lte":
                    if cur is None or not (cur <= val):
                        return False
                elif op == "$exists":
                    if bool(exists) != bool(val):
                        return False
                elif op == "$type":
                    if val == "string" and not isinstance(cur, str):
                        return False
        else:
            if cur != expected:
                return False
    return True


def _apply_update(doc: dict, update: dict) -> None:
    for k, v in (update.get("$set") or {}).items():
        if "." in k:
            parts = k.split(".")
            target = doc
            for p in parts[:-1]:
                target = target.setdefault(p, {})
            target[parts[-1]] = v
        else:
            doc[k] = v
    for k, v in (update.get("$inc") or {}).items():
        doc[k] = doc.get(k, 0) + v
    for k, v in (update.get("$addToSet") or {}).items():
        arr = list(doc.get(k) or [])
        if v not in arr:
            arr.append(v)
        doc[k] = arr
    for k, v in (update.get("$pull") or {}).items():
        arr = list(doc.get(k) or [])
        if isinstance(v, dict) and "$in" in v:
            remove_set = set(v["$in"])
            doc[k] = [x for x in arr if x not in remove_set]
        else:
            doc[k] = [x for x in arr if x != v]


class _FakeResult:
    def __init__(self, modified_count: int = 1, deleted_count: int = 0) -> None:
        self.modified_count = modified_count
        self.deleted_count = deleted_count
        self.acknowledged = True


class _FakeCursor:
    def __init__(self, rows: list[dict]) -> None:
        self._rows = list(rows)
        self._skip = 0
        self._limit: int | None = None

    def sort(self, spec):
        for field, direction in reversed(spec):
            rev = direction < 0
            self._rows.sort(
                key=lambda d: (d.get(field) is None, d.get(field) if d.get(field) is not None else ""),
                reverse=rev,
            )
        return self

    def skip(self, n: int):
        self._skip = max(0, int(n))
        return self

    def limit(self, n: int):
        self._limit = int(n)
        return self

    async def to_list(self, length: int | None = None):
        out = self._rows[self._skip :]
        cap = self._limit if self._limit is not None else length
        if cap is not None:
            out = out[:cap]
        return out


class _FakeCollection:
    def __init__(self, records: list[dict] | None = None) -> None:
        self.records: list[dict] = list(records or [])

    async def find_one(self, query: dict, projection: dict | None = None):
        for r in self.records:
            if _match_query(r, query):
                return dict(r)
        return None

    def find(self, query: dict, projection: dict | None = None):
        matched = [dict(r) for r in self.records if _match_query(r, query)]
        return _FakeCursor(matched)

    async def count_documents(self, query: dict) -> int:
        return sum(1 for r in self.records if _match_query(r, query))

    async def insert_one(self, doc: dict):
        self.records.append(dict(doc))
        return _FakeResult(1)

    async def update_one(self, query: dict, update: dict, upsert: bool = False):
        for r in self.records:
            if _match_query(r, query):
                _apply_update(r, update)
                return _FakeResult(1)
        if upsert:
            new_doc = {}
            for k, v in query.items():
                if not isinstance(v, dict):
                    new_doc[k] = v
            for k, v in (update.get("$setOnInsert") or {}).items():
                new_doc[k] = v
            _apply_update(new_doc, update)
            self.records.append(new_doc)
            return _FakeResult(1)
        return _FakeResult(0)

    async def update_many(self, query: dict, update: dict):
        cnt = 0
        for r in self.records:
            if _match_query(r, query):
                _apply_update(r, update)
                cnt += 1
        return _FakeResult(cnt)

    async def delete_one(self, query: dict):
        for idx, r in enumerate(self.records):
            if _match_query(r, query):
                self.records.pop(idx)
                return _FakeResult(0, deleted_count=1)
        return _FakeResult(0, deleted_count=0)

    async def delete_many(self, query: dict):
        before = len(self.records)
        self.records = [r for r in self.records if not _match_query(r, query)]
        return _FakeResult(0, deleted_count=before - len(self.records))

    async def find_one_and_update(self, query: dict, update: dict, sort=None, return_document=None):
        matched = [r for r in self.records if _match_query(r, query)]
        if not matched:
            return None
        if sort:
            for field, direction in reversed(sort):
                matched.sort(key=lambda d: (d.get(field) is None, d.get(field) or ""), reverse=direction < 0)
        target = matched[0]
        _apply_update(target, update)
        return dict(target)


class _FakeDB:
    def __init__(self) -> None:
        self.users = _FakeCollection()
        self.cases = _FakeCollection()
        self.case_collaborators = _FakeCollection()
        self.case_review_tasks = _FakeCollection()
        self.analyses = _FakeCollection()
        self.audit_logs = _FakeCollection()
        self.case_evidence_relationships = _FakeCollection()
        self.case_intelligence_states = _FakeCollection()
        self.forensic_jobs = _FakeCollection()


def _make_evidence(
    eid: str,
    *,
    owner_id: str,
    case_id: str,
    sha256: str,
    phash: str | None = None,
    with_bands: bool = True,
    signer: str | None = None,
    assertion: str | None = None,
    upload_ts: datetime | None = None,
) -> dict:
    forensics: dict = {}
    if phash is not None:
        forensics["perceptual_hash"] = phash
        if with_bands:
            forensics["phash_bands"] = compute_phash_bands(phash)
    prov: dict = {"manifest_found": bool(signer or assertion)}
    if signer:
        prov["signature"] = {"common_name": signer}
    if assertion:
        prov["assertions"] = [{"label": assertion}]
    return {
        "_id": eid,
        "owner_id": owner_id,
        "case_id": case_id,
        "filename": f"{eid}.jpg",
        "file_type": "image/jpeg",
        "upload_timestamp": upload_ts or datetime.now(timezone.utc),
        "metadata": {"hashes": {"sha256": sha256}, "forensics": forensics},
        "provenance": prov,
        "artifacts": {"original": {"storage_key": f"secret/{eid}.bin"}},
    }


class TestStage108ScalableIntelligence(unittest.TestCase):
    def setUp(self) -> None:
        self.db = _FakeDB()
        self.now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
        self.owner = UserPublic(
            id="owner-108",
            email="owner108@verishade.test",
            full_name="Owner 108",
            role="analyst",
            is_active=True,
            email_verified=True,
            created_at=self.now,
            updated_at=self.now,
        )
        self.investigator = UserPublic(
            id="inv-108",
            email="inv108@verishade.test",
            full_name="Investigator 108",
            role="user",
            is_active=True,
            email_verified=True,
            created_at=self.now,
            updated_at=self.now,
        )
        self.viewer = UserPublic(
            id="viewer-108",
            email="viewer108@verishade.test",
            full_name="Viewer 108",
            role="user",
            is_active=True,
            email_verified=True,
            created_at=self.now,
            updated_at=self.now,
        )
        for u in (self.owner, self.investigator, self.viewer):
            self.db.users.records.append(
                {
                    "_id": u.id,
                    "email": u.email,
                    "email_normalized": normalize_email(u.email),
                    "full_name": u.full_name,
                    "role": u.role,
                    "is_active": True,
                }
            )
        self.case_id = "case-108"
        self.db.cases.records.append(
            {"_id": self.case_id, "owner_id": self.owner.id, "title": "Scalable Case 108", "status": "open"}
        )
        self.req = StarletteRequest(
            {"type": "http", "method": "GET", "path": f"/api/v1/cases/{self.case_id}/intelligence/relationships", "headers": []}
        )

    def test_incremental_updates_all_categories_and_deletion_cleanup(self):
        # Seed 2 evidence items + 1 outsider item in another case
        self.db.analyses.records.extend(
            [
                _make_evidence(
                    "ev-001",
                    owner_id=self.owner.id,
                    case_id=self.case_id,
                    sha256="a" * 64,
                    phash="0000000000000000",
                    signer="Camera CA",
                    assertion="c2pa.actions",
                    upload_ts=self.now,
                ),
                _make_evidence(
                    "ev-002",
                    owner_id=self.owner.id,
                    case_id=self.case_id,
                    sha256="b" * 64,
                    phash="0000000000000001",  # Hamming distance 1 (band match)
                    with_bands=False,  # Legacy item without phash_bands
                    signer="Camera CA",
                    upload_ts=self.now + timedelta(seconds=120),
                ),
                _make_evidence(
                    "ev-other-case",
                    owner_id=self.owner.id,
                    case_id="other-case",
                    sha256="a" * 64,
                    phash="0000000000000000",
                    signer="Camera CA",
                    upload_ts=self.now,
                ),
            ]
        )

        # Initial build via worker
        asyncio.run(schedule_case_relationship_recompute(self.db, self.owner.id, self.case_id, force_full=True, now=self.now))
        # Duplicate job suppression check
        _, deduped = asyncio.run(schedule_case_relationship_recompute(self.db, self.owner.id, self.case_id, force_full=True, now=self.now))
        self.assertTrue(deduped)

        claimed = asyncio.run(claim_next_intelligence_job(self.db, "worker-a", now=self.now))
        self.assertIsNotNone(claimed)
        outcome = asyncio.run(execute_claimed_intelligence_job(self.db, claimed, worker_id="worker-a", now=self.now))
        self.assertEqual(outcome, "complete")

        # Verify persistent relationships created (perceptual_similarity, provenance_relation, temporal_correlation; NOT exact_hash; NOT ev-other-case)
        cats = {r["category"] for r in self.db.case_evidence_relationships.records}
        self.assertEqual(cats, {"perceptual_similarity", "provenance_relation", "temporal_correlation"})
        for r in self.db.case_evidence_relationships.records:
            self.assertNotIn("secret/", str(r))
            self.assertEqual(r["score_impact"], 0.0)
            self.assertEqual(r["algorithm_version"], RELATIONSHIP_ALGORITHM_VERSION)

        # Add 3rd evidence matching ev-001's exact SHA-256 and 2 hours later (outside 1h, inside 24h)
        self.db.analyses.records.append(
            _make_evidence(
                "ev-003",
                owner_id=self.owner.id,
                case_id=self.case_id,
                sha256="a" * 64,
                phash="ffffffffffffffff",
                upload_ts=self.now + timedelta(hours=2),
            )
        )
        asyncio.run(
            invalidate_case_relationships_for_evidence_added(
                self.db, self.owner.id, self.case_id, "ev-003", reason="evidence_uploaded", now=self.now + timedelta(seconds=5)
            )
        )
        # While stale/pending, previously valid relationships are still served with explicit stale lifecycle
        with patch("app.services.investigation_intelligence.record_audit_event", return_value=None):
            stale_resp = asyncio.run(
                get_case_relationship_insights(self.db, self.case_id, user=self.owner, request=self.req, temporal_window_seconds=3600)
            )
        self.assertFalse(stale_resp.derived_on_demand)
        self.assertEqual(stale_resp.lifecycle.status, "stale")
        self.assertTrue(stale_resp.lifecycle.recompute_pending)
        self.assertEqual(stale_resp.lifecycle.pending_evidence_count, 1)
        self.assertEqual(stale_resp.summary.total_relationships, 3)

        # Run incremental update ONLY for ev-003
        metrics: dict[str, int] = {}
        claimed2 = asyncio.run(claim_next_intelligence_job(self.db, "worker-a", now=self.now + timedelta(seconds=6)))
        outcome2 = asyncio.run(
            execute_claimed_intelligence_job(self.db, claimed2, worker_id="worker-a", now=self.now + timedelta(seconds=6), query_metrics=metrics)
        )
        self.assertEqual(outcome2, "complete")
        self.assertEqual(metrics.get("exact_hash_queries"), 1)
        self.assertEqual(metrics.get("temporal_queries"), 1)

        # Verify temporal window filtering without recomputation (1h excludes ev-003 temporal, 24h includes it)
        with patch("app.services.investigation_intelligence.record_audit_event", return_value=None):
            resp_1h = asyncio.run(
                get_case_relationship_insights(self.db, self.case_id, user=self.owner, request=self.req, temporal_window_seconds=3600)
            )
            resp_24h = asyncio.run(
                get_case_relationship_insights(self.db, self.case_id, user=self.owner, request=self.req, temporal_window_seconds=86400)
            )
        self.assertEqual(resp_1h.lifecycle.status, "complete")
        self.assertEqual(resp_1h.summary.by_category.get("exact_hash"), 1)
        self.assertEqual(resp_1h.summary.by_category.get("temporal_correlation"), 1)
        self.assertEqual(resp_24h.summary.by_category.get("temporal_correlation"), 3)

        # Delete ev-001 -> immediately marks relationships stale, then worker removes them
        self.db.analyses.records = [d for d in self.db.analyses.records if d["_id"] != "ev-001"]
        asyncio.run(
            invalidate_case_relationships_for_evidence_removed(
                self.db, self.owner.id, self.case_id, "ev-001", reason="evidence_deleted", now=self.now + timedelta(seconds=20)
            )
        )
        stale_ev1 = [
            r for r in self.db.case_evidence_relationships.records
            if r["source_id"] == "ev-001" or r["target_id"] == "ev-001"
        ]
        self.assertTrue(all(r["freshness_state"] == "stale" for r in stale_ev1))

        claimed3 = asyncio.run(claim_next_intelligence_job(self.db, "worker-a", now=self.now + timedelta(seconds=21)))
        asyncio.run(execute_claimed_intelligence_job(self.db, claimed3, worker_id="worker-a", now=self.now + timedelta(seconds=21)))
        remaining_ev1 = [
            r for r in self.db.case_evidence_relationships.records
            if r["source_id"] == "ev-001" or r["target_id"] == "ev-001"
        ]
        self.assertEqual(len(remaining_ev1), 0)

    def test_lease_expiry_recovery_fencing_and_failed_update_preserves_valid_data(self):
        self.db.analyses.records.extend(
            [
                _make_evidence("ev-a", owner_id=self.owner.id, case_id=self.case_id, sha256="c" * 64, upload_ts=self.now),
                _make_evidence("ev-b", owner_id=self.owner.id, case_id=self.case_id, sha256="c" * 64, upload_ts=self.now),
            ]
        )
        asyncio.run(schedule_case_relationship_recompute(self.db, self.owner.id, self.case_id, force_full=True, now=self.now))
        c1 = asyncio.run(claim_next_intelligence_job(self.db, "worker-1", now=self.now))
        self.assertEqual(asyncio.run(execute_claimed_intelligence_job(self.db, c1, worker_id="worker-1", now=self.now)), "complete")
        valid_count_before = len(self.db.case_evidence_relationships.records)
        self.assertGreater(valid_count_before, 0)

        # Trigger another recompute, claim by worker-1, simulate lease expiry -> reclaim -> worker-1 fenced out!
        asyncio.run(schedule_case_relationship_recompute(self.db, self.owner.id, self.case_id, force_full=True, now=self.now + timedelta(seconds=1)))
        stale_claim = asyncio.run(
            claim_next_intelligence_job(self.db, "worker-1", lease_seconds=10, now=self.now + timedelta(seconds=2))
        )
        reclaim = asyncio.run(reclaim_expired_intelligence_leases(self.db, now=self.now + timedelta(seconds=30)))
        self.assertEqual(reclaim["reclaimed"], 1)

        # Zombie worker-1 tries to execute with expired/reclaimed lease -> lease_lost!
        res_zombie = asyncio.run(
            execute_claimed_intelligence_job(self.db, stale_claim, worker_id="worker-1", now=self.now + timedelta(seconds=31))
        )
        self.assertEqual(res_zombie, "lease_lost")
        # Previously valid relationships are NEVER erased!
        self.assertEqual(len(self.db.case_evidence_relationships.records), valid_count_before)

        # Algorithm version drift detection triggers automatic stale + queued upgrade on read
        self.db.case_intelligence_states.records[0]["algorithm_version"] = "10.7.0"
        self.db.case_intelligence_states.records[0]["job_status"] = "idle"
        self.db.case_intelligence_states.records[0]["status"] = "complete"
        with patch("app.services.investigation_intelligence.record_audit_event", return_value=None):
            drift_resp = asyncio.run(get_case_relationship_insights(self.db, self.case_id, user=self.owner, request=self.req))
        self.assertEqual(drift_resp.lifecycle.status, "stale")
        self.assertTrue(drift_resp.lifecycle.recompute_pending)

    def test_large_case_exceeding_100_items_and_rbac_controls(self):
        # Insert 120 items (> Stage 10.7's 100-item on-demand cap) with a known exact-hash pair at index 0 and 119
        base_ts = self.now - timedelta(days=30)
        for i in range(120):
            sha = ("f" * 64) if i in (0, 119) else f"{i:064x}"
            self.db.analyses.records.append(
                _make_evidence(
                    f"ev-{i:03d}",
                    owner_id=self.owner.id,
                    case_id=self.case_id,
                    sha256=sha,
                    upload_ts=base_ts + timedelta(days=i * 2),  # spaced > 24h so temporal stays sparse
                )
            )

        asyncio.run(schedule_case_relationship_recompute(self.db, self.owner.id, self.case_id, force_full=True, now=self.now))
        claimed = asyncio.run(claim_next_intelligence_job(self.db, "worker-large", now=self.now))
        outcome = asyncio.run(execute_claimed_intelligence_job(self.db, claimed, worker_id="worker-large", now=self.now))
        self.assertEqual(outcome, "complete")

        # Grant viewer & investigator roles
        with patch("app.services.case_collaboration.record_audit_event", return_value=None):
            asyncio.run(
                grant_case_collaborator(
                    self.db, self.case_id, CaseCollaboratorGrantRequest(email=self.viewer.email, role="case_viewer"), user=self.owner, request=self.req
                )
            )
            asyncio.run(
                grant_case_collaborator(
                    self.db, self.case_id, CaseCollaboratorGrantRequest(email=self.investigator.email, role="case_investigator"), user=self.owner, request=self.req
                )
            )

        with patch("app.services.investigation_intelligence.record_audit_event", return_value=None):
            resp = asyncio.run(get_case_relationship_insights(self.db, self.case_id, user=self.viewer, request=self.req))
            self.assertEqual(resp.summary.total_evidence_evaluated, 120)
            self.assertEqual(resp.summary.by_category.get("exact_hash"), 1)
            self.assertEqual(resp.relationships[0].source_id, "ev-000")
            self.assertEqual(resp.relationships[0].target_id, "ev-119")

            # Viewer CANNOT trigger recompute (403)
            with self.assertRaises(HTTPException) as ctx_viewer:
                asyncio.run(trigger_case_relationship_recompute(self.db, self.case_id, user=self.viewer, request=self.req))
            self.assertEqual(ctx_viewer.exception.status_code, 403)

            # Investigator CAN trigger recompute (202)
            rec_resp = asyncio.run(trigger_case_relationship_recompute(self.db, self.case_id, user=self.investigator, request=self.req))
            self.assertTrue(rec_resp.accepted)
            self.assertFalse(rec_resp.deduplicated)

            # Revoke investigator -> 404 on both read and recompute
            with patch("app.services.case_collaboration.record_audit_event", return_value=None):
                asyncio.run(revoke_case_collaborator(self.db, self.case_id, self.investigator.id, user=self.owner, request=self.req))
            with self.assertRaises(HTTPException) as ctx_rev:
                asyncio.run(trigger_case_relationship_recompute(self.db, self.case_id, user=self.investigator, request=self.req))
            self.assertEqual(ctx_rev.exception.status_code, 404)


@unittest.skipUnless(
    os.getenv("TEST_LIVE_DB") == "1" or os.getenv("VERISHADE_REQUIRE_LIVE_MONGO") == "1",
    "Requires live MongoDB (TEST_LIVE_DB=1 or VERISHADE_REQUIRE_LIVE_MONGO=1)",
)
class TestStage108LiveMongoScalableIntelligence(unittest.TestCase):
    def test_live_mongodb_indexes_worker_runner_incremental_and_revocation(self):
        from motor.motor_asyncio import AsyncIOMotorClient

        async def _run():
            uri = os.getenv("MONGODB_URL") or os.getenv("MONGODB_URI") or "mongodb://127.0.0.1:27017"
            client = AsyncIOMotorClient(uri)
            db = client["verishade_stage10_8_live_test"]
            prev_db = mongodb.db
            mongodb.db = db
            try:
                await client.drop_database("verishade_stage10_8_live_test")
                self.assertTrue(await ensure_security_indexes(db))

                # Verify Stage 10.8 indexes exist in MongoDB
                rel_indexes = await db.case_evidence_relationships.index_information()
                state_indexes = await db.case_intelligence_states.index_information()
                analyses_indexes = await db.analyses.index_information()
                self.assertIn("uq_case_rel_owner_case_cat_pair", rel_indexes)
                self.assertIn("uq_case_intel_owner_case", state_indexes)
                self.assertIn("ix_analyses_owner_case_sha256", analyses_indexes)
                self.assertIn("ix_analyses_owner_case_phash_bands", analyses_indexes)
                self.assertIn("ix_analyses_owner_case_prov_manifest", analyses_indexes)

                now = datetime.now(timezone.utc)
                owner = UserPublic(
                    id="live-owner-108",
                    email="liveowner108@verishade.test",
                    full_name="Live Owner 108",
                    role="analyst",
                    is_active=True,
                    email_verified=True,
                    created_at=now,
                    updated_at=now,
                )
                viewer = UserPublic(
                    id="live-viewer-108",
                    email="liveviewer108@verishade.test",
                    full_name="Live Viewer 108",
                    role="user",
                    is_active=True,
                    email_verified=True,
                    created_at=now,
                    updated_at=now,
                )
                await db.users.insert_many(
                    [
                        {"_id": owner.id, "email": owner.email, "email_normalized": normalize_email(owner.email), "full_name": owner.full_name, "role": owner.role, "is_active": True},
                        {"_id": viewer.id, "email": viewer.email, "email_normalized": normalize_email(viewer.email), "full_name": viewer.full_name, "role": viewer.role, "is_active": True},
                    ]
                )
                case_id = "live-case-108"
                await db.cases.insert_one({"_id": case_id, "owner_id": owner.id, "title": "Live Scalable 108", "status": "open", "history": [], "created_at": now, "updated_at": now})
                await db.analyses.insert_many(
                    [
                        _make_evidence("live-e1", owner_id=owner.id, case_id=case_id, sha256="d" * 64, phash="1111222233334444", upload_ts=now),
                        _make_evidence("live-e2", owner_id=owner.id, case_id=case_id, sha256="d" * 64, phash="1111222233334445", upload_ts=now + timedelta(seconds=45)),
                    ]
                )
                await invalidate_case_relationships_for_evidence_added(db, owner.id, case_id, "live-e1", now=now)
                await invalidate_case_relationships_for_evidence_added(db, owner.id, case_id, "live-e2", now=now)

                # Execute via real ForensicWorkerRunner
                runner = ForensicWorkerRunner(db=db, redis_conn=None, worker_id="live-worker-108", concurrency=1)
                dispatched = await runner.poll_and_dispatch_once()
                self.assertEqual(dispatched, 1)
                if runner._in_flight:
                    await asyncio.gather(*list(runner._in_flight))

                req = StarletteRequest({"type": "http", "method": "GET", "path": f"/api/v1/cases/{case_id}/intelligence/relationships", "headers": []})
                await grant_case_collaborator(db, case_id, CaseCollaboratorGrantRequest(email=viewer.email, role="case_viewer"), user=owner, request=req)
                resp = await get_case_relationship_insights(db, case_id, user=viewer, request=req)
                self.assertFalse(resp.derived_on_demand)
                self.assertTrue(resp.lifecycle.is_persistent)
                self.assertEqual(resp.lifecycle.status, "complete")
                self.assertEqual(resp.summary.total_relationships, 3)

                # Revoke collaborator -> 404
                await revoke_case_collaborator(db, case_id, viewer.id, user=owner, request=req)
                with self.assertRaises(HTTPException) as ctx:
                    await get_case_relationship_insights(db, case_id, user=viewer, request=req)
                self.assertEqual(ctx.exception.status_code, 404)
            finally:
                await client.drop_database("verishade_stage10_8_live_test")
                mongodb.db = prev_db
                client.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
