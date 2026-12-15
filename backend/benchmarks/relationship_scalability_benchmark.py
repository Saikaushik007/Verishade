"""Stage 10.8 & Stage 10.9 Reproducible Relationship Intelligence Scalability Benchmark.

Supports two clearly separated benchmark modes:
1. `in_memory_synthetic`: Deterministic synthetic metadata documents in an in-memory indexed store
   (measures Python CPU/memory and algorithmic scaling; NOT production MongoDB performance).
2. `real_mongodb`: Actual MongoDB (`AsyncIOMotorClient` + `ensure_security_indexes`) measuring
   initial build, incremental one-item update, worker processing latency, relationship persistence
   volume, `tracemalloc` peak memory, and MongoDB `explain("executionStats")` (`totalDocsExamined`,
   `nReturned`, index stage).

Run in-memory synthetic benchmark:
    PYTHONPATH=backend python backend/benchmarks/relationship_scalability_benchmark.py

Run real MongoDB benchmark:
    PYTHONPATH=backend python backend/benchmarks/relationship_scalability_benchmark.py --mongodb-url mongodb://127.0.0.1:27017
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timedelta, timezone
import json
import time
import tracemalloc
from typing import Any

from app.db.indexes import ensure_security_indexes
from app.services.image_similarity import compute_phash_bands
from app.services.investigation_intelligence import (
    MAX_INTELLIGENCE_EVIDENCE,
    derive_case_relationship_insights_from_documents,
)
from app.services.relationship_lifecycle import (
    claim_next_intelligence_job,
    compute_provenance_ref_keys,
    execute_claimed_intelligence_job,
    invalidate_case_relationships_for_evidence_added,
    schedule_case_relationship_recompute,
)


class _IndexedBenchDB:
    """In-memory store modeling Stage 10.8 MongoDB indexes for algorithmic scaling measurement."""

    def __init__(self, analyses: list[dict[str, Any]]) -> None:
        from tests.test_stage10_8_scalable_intelligence import _FakeCollection

        self.analyses = _IndexedAnalysesCollection(analyses)
        self.case_evidence_relationships = _FakeCollection()
        self.case_intelligence_states = _FakeCollection()


class _IndexedAnalysesCollection:
    """Simulates indexed MongoDB lookups on sha256, phash_bands, provenance.manifest_found, and upload_timestamp."""

    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self.docs = list(docs)
        self._by_id: dict[str, dict[str, Any]] = {}
        self._by_sha: dict[str, list[dict[str, Any]]] = {}
        self._by_band: dict[str, list[dict[str, Any]]] = {}
        self._with_prov: list[dict[str, Any]] = []
        self._legacy_no_bands: list[dict[str, Any]] = []
        for d in self.docs:
            self._index_doc(d)

    def _index_doc(self, d: dict[str, Any]) -> None:
        self._by_id[d["_id"]] = d
        sha = ((d.get("metadata") or {}).get("hashes") or {}).get("sha256")
        if sha:
            self._by_sha.setdefault(sha, []).append(d)
        forensics = (d.get("metadata") or {}).get("forensics") or {}
        bands = forensics.get("phash_bands")
        if isinstance(bands, list):
            for b in bands:
                self._by_band.setdefault(b, []).append(d)
        elif forensics.get("perceptual_hash"):
            self._legacy_no_bands.append(d)
        if (d.get("provenance") or {}).get("manifest_found"):
            self._with_prov.append(d)

    def add_doc(self, d: dict[str, Any]) -> None:
        self.docs.append(d)
        self._index_doc(d)

    async def find_one(self, query: dict[str, Any], projection: dict[str, Any] | None = None) -> dict[str, Any] | None:
        rows = await self.find(query, projection).limit(1).to_list(length=1)
        return rows[0] if rows else None

    async def count_documents(self, query: dict[str, Any]) -> int:
        rows = await self.find(query).to_list(length=len(self.docs) + 1)
        return len(rows)

    def find(self, query: dict[str, Any], projection: dict[str, Any] | None = None):
        from tests.test_stage10_8_scalable_intelligence import _FakeCursor

        exclude_id = (query.get("_id") or {}).get("$ne") if isinstance(query.get("_id"), dict) else None
        if isinstance(query.get("_id"), dict) and "$in" in query["_id"]:
            rows = [self._by_id[i] for i in query["_id"]["$in"] if i in self._by_id]
        elif "metadata.hashes.sha256" in query:
            rows = [d for d in self._by_sha.get(query["metadata.hashes.sha256"], []) if d["_id"] != exclude_id]
        elif "metadata.forensics.phash_bands" in query:
            cond = query["metadata.forensics.phash_bands"]
            if isinstance(cond, dict) and "$in" in cond:
                seen: set[str] = set()
                rows = []
                for b in cond["$in"]:
                    for d in self._by_band.get(b, []):
                        if d["_id"] != exclude_id and d["_id"] not in seen:
                            seen.add(d["_id"])
                            rows.append(d)
            elif isinstance(cond, dict) and cond.get("$exists") is False:
                rows = [d for d in self._legacy_no_bands if d["_id"] != exclude_id]
            else:
                rows = []
        elif query.get("provenance.manifest_found") is True:
            rows = [d for d in self._with_prov if d["_id"] != exclude_id]
        elif "upload_timestamp" in query and isinstance(query["upload_timestamp"], dict):
            lo = query["upload_timestamp"].get("$gte")
            hi = query["upload_timestamp"].get("$lte")
            rows = [
                d for d in self.docs
                if d["_id"] != exclude_id and lo <= d["upload_timestamp"] <= hi
            ]
        else:
            rows = [d for d in self.docs if d["_id"] != exclude_id]
        return _FakeCursor(rows)


def _generate_synthetic_case(n: int, *, owner_id: str = "bench-owner", case_id: str = "bench-case") -> list[dict[str, Any]]:
    base_ts = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    docs: list[dict[str, Any]] = []
    for i in range(n):
        # 5% exact hash clusters, 5% pHash near-duplicates, 10% C2PA manifests, spaced timestamps with occasional bursts
        sha = f"{(i // 20) if (i % 20 == 0 or i % 20 == 1) else i:064x}"
        phash_val = (0x1000200030004000 ^ (i // 20)) if (i % 20 < 2) else (0xabcdef0123456789 ^ (i * 0x9e3779b9))
        phash = f"{phash_val & ((1 << 64) - 1):016x}"
        has_prov = (i % 10 == 0)
        ts = base_ts + timedelta(hours=(i * 12) if (i % 15 != 0) else (i * 12 - 11))
        prov = (
            {
                "manifest_found": True,
                "signature": {"common_name": f"Studio-{i % 3}"},
                "assertions": [{"label": "c2pa.actions"}],
            }
            if has_prov
            else {"manifest_found": False}
        )
        if has_prov:
            prov["normalized_ref_keys"] = compute_provenance_ref_keys(prov)
        docs.append(
            {
                "_id": f"ev-{i:05d}",
                "owner_id": owner_id,
                "case_id": case_id,
                "filename": f"evidence_{i:05d}.jpg",
                "file_type": "image/jpeg",
                "upload_timestamp": ts,
                "metadata": {
                    "hashes": {"sha256": sha},
                    "forensics": {
                        "perceptual_hash": phash,
                        "phash_bands": compute_phash_bands(phash),
                    },
                },
                "provenance": prov,
            }
        )
    return docs


async def benchmark_size(n: int) -> dict[str, Any]:
    docs = _generate_synthetic_case(n)
    case_doc = {"_id": "bench-case", "owner_id": "bench-owner", "title": f"Bench {n}", "status": "open"}
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)

    # 1. Stage 10.7 bounded on-demand derivation (capped at MAX_INTELLIGENCE_EVIDENCE = 100)
    tracemalloc.start()
    t0 = time.perf_counter()
    s107_resp = derive_case_relationship_insights_from_documents(
        case_doc=case_doc,
        analysis_docs=docs[:MAX_INTELLIGENCE_EVIDENCE],
        analyses_truncated=len(docs) > MAX_INTELLIGENCE_EVIDENCE,
    )
    s107_ms = (time.perf_counter() - t0) * 1000.0
    _, s107_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # 2. Stage 10.8 initial persistent build (evaluates ALL N items up to 2000)
    db = _IndexedBenchDB(docs)
    init_metrics: dict[str, int] = {}
    tracemalloc.start()
    t1 = time.perf_counter()
    await schedule_case_relationship_recompute(db, "bench-owner", "bench-case", force_full=True, now=now)
    claimed = await claim_next_intelligence_job(db, "bench-worker", now=now)
    await execute_claimed_intelligence_job(db, claimed, worker_id="bench-worker", now=now, query_metrics=init_metrics)
    init_ms = (time.perf_counter() - t1) * 1000.0
    _, init_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    initial_rel_count = len(db.case_evidence_relationships.records)

    # 3. Stage 10.8 single-evidence incremental update (add 1 new evidence item to case of size N)
    new_doc = _generate_synthetic_case(1)[0]
    new_doc["_id"] = f"ev-{n:05d}"
    new_doc["filename"] = f"evidence_{n:05d}.jpg"
    db.analyses.add_doc(new_doc)
    inc_metrics: dict[str, int] = {}
    tracemalloc.start()
    t2 = time.perf_counter()
    await invalidate_case_relationships_for_evidence_added(
        db, "bench-owner", "bench-case", new_doc["_id"], now=now + timedelta(seconds=1)
    )
    claimed_inc = await claim_next_intelligence_job(db, "bench-worker", now=now + timedelta(seconds=2))
    await execute_claimed_intelligence_job(
        db, claimed_inc, worker_id="bench-worker", now=now + timedelta(seconds=2), query_metrics=inc_metrics
    )
    inc_ms = (time.perf_counter() - t2) * 1000.0
    _, inc_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return {
        "case_size": n,
        "stage10_7_on_demand": {
            "evidence_evaluated": s107_resp.summary.total_evidence_evaluated,
            "truncated": s107_resp.truncation_disclosure is not None,
            "relationships_found": s107_resp.summary.total_relationships,
            "duration_ms": round(s107_ms, 2),
            "peak_memory_kb": round(s107_peak_bytes / 1024.0, 1),
        },
        "stage10_8_initial_build": {
            "evidence_evaluated": n,
            "persisted_relationships": initial_rel_count,
            "duration_ms": round(init_ms, 2),
            "peak_memory_kb": round(init_peak_bytes / 1024.0, 1),
            "candidate_queries": init_metrics,
        },
        "stage10_8_incremental_add_one": {
            "duration_ms": round(inc_ms, 2),
            "peak_memory_kb": round(inc_peak_bytes / 1024.0, 1),
            "candidate_queries": inc_metrics,
            "persisted_relationships_after": len(db.case_evidence_relationships.records),
        },
    }


async def _explain_query(db: Any, query: dict[str, Any]) -> dict[str, Any]:
    """Run MongoDB `explain('executionStats')` on a candidate query and extract bounded stats."""
    try:
        raw = await db.command(
            {
                "explain": {"find": "analyses", "filter": query},
                "verbosity": "executionStats",
            }
        )
        stats = raw.get("executionStats") or {}
        plan = (raw.get("queryPlanner") or {}).get("winningPlan") or {}
        return {
            "n_returned": int(stats.get("nReturned", 0)),
            "total_docs_examined": int(stats.get("totalDocsExamined", 0)),
            "total_keys_examined": int(stats.get("totalKeysExamined", 0)),
            "execution_time_ms": int(stats.get("executionTimeMillis", 0)),
            "winning_stage": str(plan.get("stage") or "unknown"),
        }
    except Exception as exc:
        return {"error_type": type(exc).__name__}


async def benchmark_size_mongodb(
    mongodb_url: str,
    n: int,
    *,
    db_name: str = "verishade_stage10_9_bench",
) -> dict[str, Any]:
    """Run reproducible Stage 10.9 benchmark against a real MongoDB instance with explain stats."""
    from motor.motor_asyncio import AsyncIOMotorClient

    client = AsyncIOMotorClient(mongodb_url)
    db = client[db_name]
    try:
        await client.drop_database(db_name)
        await ensure_security_indexes(db)
        owner_id = "bench-owner-mongo"
        case_id = f"bench-case-{n}"
        now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
        docs = _generate_synthetic_case(n, owner_id=owner_id, case_id=case_id)
        await db.cases.insert_one(
            {"_id": case_id, "owner_id": owner_id, "title": f"Mongo Bench {n}", "status": "open", "created_at": now, "updated_at": now}
        )
        if docs:
            await db.analyses.insert_many(docs)

        # 1. Real MongoDB initial persistent build
        init_metrics: dict[str, int] = {}
        tracemalloc.start()
        t0 = time.perf_counter()
        await schedule_case_relationship_recompute(db, owner_id, case_id, force_full=True, now=now)
        claimed = await claim_next_intelligence_job(db, "mongo-bench-worker", now=now)
        await execute_claimed_intelligence_job(
            db, claimed, worker_id="mongo-bench-worker", now=now, query_metrics=init_metrics
        )
        init_ms = (time.perf_counter() - t0) * 1000.0
        _, init_peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        persisted_initial = await db.case_evidence_relationships.count_documents({"owner_id": owner_id, "case_id": case_id})

        # 2. Real MongoDB incremental add-one
        new_doc = _generate_synthetic_case(1, owner_id=owner_id, case_id=case_id)[0]
        new_doc["_id"] = f"ev-{n:05d}"
        new_doc["filename"] = f"evidence_{n:05d}.jpg"
        await db.analyses.insert_one(new_doc)

        inc_metrics: dict[str, int] = {}
        tracemalloc.start()
        t1 = time.perf_counter()
        await invalidate_case_relationships_for_evidence_added(
            db, owner_id, case_id, new_doc["_id"], now=now + timedelta(seconds=1)
        )
        claimed_inc = await claim_next_intelligence_job(db, "mongo-bench-worker", now=now + timedelta(seconds=2))
        await execute_claimed_intelligence_job(
            db, claimed_inc, worker_id="mongo-bench-worker", now=now + timedelta(seconds=2), query_metrics=inc_metrics
        )
        inc_ms = (time.perf_counter() - t1) * 1000.0
        _, inc_peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        persisted_after = await db.case_evidence_relationships.count_documents({"owner_id": owner_id, "case_id": case_id})

        # 3. Real MongoDB explain("executionStats") for each indexed candidate query
        sha_val = new_doc["metadata"]["hashes"]["sha256"]
        bands_val = new_doc["metadata"]["forensics"]["phash_bands"]
        prov_keys = (new_doc.get("provenance") or {}).get("normalized_ref_keys") or ["signer:studio-0"]
        win = timedelta(seconds=86400)
        explain_stats = {
            "exact_hash": await _explain_query(
                db, {"owner_id": owner_id, "case_id": case_id, "metadata.hashes.sha256": sha_val, "_id": {"$ne": new_doc["_id"]}}
            ),
            "phash_bands": await _explain_query(
                db, {"owner_id": owner_id, "case_id": case_id, "metadata.forensics.phash_bands": {"$in": bands_val}, "_id": {"$ne": new_doc["_id"]}}
            ),
            "provenance_ref_keys_selective": await _explain_query(
                db, {"owner_id": owner_id, "case_id": case_id, "provenance.normalized_ref_keys": {"$in": prov_keys}, "_id": {"$ne": new_doc["_id"]}}
            ),
            "provenance_manifest_legacy": await _explain_query(
                db, {"owner_id": owner_id, "case_id": case_id, "provenance.manifest_found": True, "_id": {"$ne": new_doc["_id"]}}
            ),
            "temporal_window": await _explain_query(
                db,
                {
                    "owner_id": owner_id,
                    "case_id": case_id,
                    "upload_timestamp": {"$gte": new_doc["upload_timestamp"] - win, "$lte": new_doc["upload_timestamp"] + win},
                    "_id": {"$ne": new_doc["_id"]},
                },
            ),
        }

        return {
            "case_size": n,
            "initial_build": {
                "duration_ms": round(init_ms, 2),
                "peak_memory_kb": round(init_peak_bytes / 1024.0, 1),
                "persisted_relationships": int(persisted_initial),
                "query_counts": init_metrics,
            },
            "incremental_add_one": {
                "duration_ms": round(inc_ms, 2),
                "peak_memory_kb": round(inc_peak_bytes / 1024.0, 1),
                "persisted_relationships_after": int(persisted_after),
                "query_counts": inc_metrics,
            },
            "explain_execution_stats": explain_stats,
        }
    finally:
        await client.drop_database(db_name)
        client.close()


async def run_all(sizes: tuple[int, ...] = (50, 100, 250, 500)) -> dict[str, Any]:
    results = []
    for n in sizes:
        results.append(await benchmark_size(n))
    return {
        "benchmark": "stage10_8_in_memory_synthetic",
        "mode": "in_memory_synthetic",
        "methodology": "Deterministic synthetic cases comparing Stage 10.7 bounded O(N^2) on-demand derivation vs Stage 10.9-optimized indexed persistent initial build and single-item incremental update (in-memory indexed store).",
        "results": results,
    }


async def run_mongodb_all(mongodb_url: str, sizes: tuple[int, ...] = (50, 100, 250, 500)) -> dict[str, Any]:
    results = []
    for n in sizes:
        results.append(await benchmark_size_mongodb(mongodb_url, n))
    return {
        "benchmark": "stage10_9_real_mongodb",
        "mode": "real_mongodb",
        "methodology": "Deterministic synthetic cases executed against live MongoDB with ensure_security_indexes(), bulk_write persistence, and explain('executionStats') query plan verification.",
        "results": results,
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="VeriShade Stage 10.8/10.9 Relationship Scalability Benchmark")
    parser.add_argument("--mongodb-url", default=None, help="Run against a real MongoDB instance instead of in-memory store.")
    parser.add_argument("--sizes", default="50,100,250,500", help="Comma-separated synthetic case sizes.")
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = _parse_args()
    sizes_tuple = tuple(int(s.strip()) for s in args.sizes.split(",") if s.strip())
    if args.mongodb_url:
        print(json.dumps(asyncio.run(run_mongodb_all(args.mongodb_url, sizes_tuple)), indent=2))
    else:
        print(json.dumps(asyncio.run(run_all(sizes_tuple)), indent=2))
