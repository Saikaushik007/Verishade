"""Stage 8.0 unit and integration tests for 4x16-bit pHash band indexing, fallback, and backfill."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import io
import random
import sys
from pathlib import Path
import unittest

from PIL import Image

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.services.image_forensics import analyze_image, apply_similarity_results
from app.services.image_similarity import (
    LEGACY_PHASH_FALLBACK_LIMIT,
    MAX_PHASH_CANDIDATES,
    compare_with_records,
    compute_phash_bands,
    fetch_similarity_candidates,
    hamming_distance,
    is_valid_phash,
    safe_phash_bands,
)
from benchmarks.benchmark_phash_indexing import run_scale_benchmark
from scripts.backfill_phash_bands import backfill_phash_bands
from tests._memory_db import MemoryCollection, MemoryDatabase


def _make_doc(
    doc_id: str,
    owner_id: str,
    *,
    sha256: str,
    phash: str | None = None,
    bands: list[str] | None = None,
    include_bands_key: bool = True,
    uploaded_at: datetime | None = None,
    file_type: str = "image/jpeg",
    filename: str = "sample.jpg",
) -> dict:
    forensics: dict = {}
    if phash is not None:
        forensics["perceptual_hash"] = phash
    if include_bands_key and bands is not None:
        forensics["phash_bands"] = bands
    return {
        "_id": doc_id,
        "owner_id": owner_id,
        "filename": filename,
        "file_type": file_type,
        "upload_timestamp": uploaded_at or datetime.now(timezone.utc),
        "metadata": {
            "hashes": {"sha256": sha256},
            "forensics": forensics,
        },
    }


class _FailingBatchCollection(MemoryCollection):
    """Test double that fails a specific bulk_write/update_one call to test batch error isolation."""

    def __init__(self, fail_on_call: int) -> None:
        super().__init__()
        self._fail_on_call = fail_on_call
        self._write_calls = 0

    async def bulk_write(self, ops, ordered=False):
        self._write_calls += 1
        if self._write_calls == self._fail_on_call:
            raise RuntimeError("Simulated transient MongoDB batch write error")
        modified = 0
        for op in ops:
            res = await self.update_one(op._filter, op._doc)
            modified += res.modified_count
        return type("_BulkRes", (), {"modified_count": modified})()


class Stage80PhashBandsTests(unittest.TestCase):
    def test_band_splitting_and_invalid_phash_handling(self):
        bands = compute_phash_bands("A1B2c3d4E5f60718")
        self.assertEqual(bands, ["b0:a1b2", "b1:c3d4", "b2:e5f6", "b3:0718"])
        self.assertTrue(is_valid_phash("0123456789abcdef"))
        for bad in (None, "", "1234", "zzzzzzzzzzzzzzzz", "0123456789abcdef0", 1234567890123456):
            self.assertFalse(is_valid_phash(bad))
            self.assertIsNone(safe_phash_bands(bad))
            with self.assertRaises(ValueError):
                compute_phash_bands(bad)  # type: ignore[arg-type]

    def test_pigeonhole_guarantee_for_d_le_3_and_empirical_d_4_to_8(self):
        rng = random.Random(202608)
        base_hash = "0f1e2d3c4b5a6978"
        base_bands = set(compute_phash_bands(base_hash))

        # Mathematical pigeonhole guarantee: every 64-bit hash at d <= 3 MUST share >= 1 band
        for d in (0, 1, 2, 3):
            for _ in range(150):
                val = int(base_hash, 16)
                for pos in rng.sample(range(64), d):
                    val ^= 1 << pos
                cand = f"{val:016x}"
                self.assertEqual(hamming_distance(base_hash, cand), d)
                self.assertTrue(base_bands.intersection(compute_phash_bands(cand)))

        # Construct a d=4 hash flipping 1 bit in each of the 4 bands -> guaranteed 0 shared bands!
        # Proves mathematically that d=4 is NOT 100% guaranteed by 4x16-bit bands.
        val = int(base_hash, 16) ^ (1 << 0) ^ (1 << 16) ^ (1 << 32) ^ (1 << 48)
        four_band_flip = f"{val:016x}"
        self.assertEqual(hamming_distance(base_hash, four_band_flip), 4)
        self.assertFalse(base_bands.intersection(compute_phash_bands(four_band_flip)))

    def test_exact_sha256_independence_and_owner_isolation(self):
        db = MemoryDatabase()
        t0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
        target_sha = "a" * 64
        target_phash = "1111222233334444"
        target_bands = compute_phash_bands(target_phash)

        # User A exact SHA-256 doc WITH NO pHash at all (must still match via independent SHA-256 path!)
        asyncio.run(db.analyses.insert_one(_make_doc(
            "a-exact-no-phash", "user-a", sha256=target_sha, phash=None, include_bands_key=False, uploaded_at=t0
        )))
        # User B exact SHA-256 + identical bands (must NEVER leak to user-a!)
        asyncio.run(db.analyses.insert_one(_make_doc(
            "b-secret", "user-b", sha256=target_sha, phash=target_phash, bands=target_bands, uploaded_at=t0
        )))
        # User A banded doc at d=2
        d2_hash = "1111222233334447"  # 0x4 ^ 0x7 = 0x3 (2 bits)
        asyncio.run(db.analyses.insert_one(_make_doc(
            "a-banded-d2", "user-a", sha256="b" * 64, phash=d2_hash, bands=compute_phash_bands(d2_hash),
            uploaded_at=t0 + timedelta(seconds=10), filename="d2.jpg"
        )))

        candidates, truncated = asyncio.run(
            fetch_similarity_candidates(
                db, "user-a", sha256=target_sha, image_hash=target_phash, image_mime_types=("image/jpeg",)
            )
        )
        self.assertFalse(truncated)
        ids = [c["_id"] for c in candidates]
        self.assertIn("a-exact-no-phash", ids)
        self.assertIn("a-banded-d2", ids)
        self.assertNotIn("b-secret", ids)

        matches = compare_with_records(target_phash, target_sha, candidates)
        self.assertEqual([m["investigation_id"] for m in matches], ["a-exact-no-phash", "a-banded-d2"])
        self.assertEqual(matches[0]["match_type"], "exact")
        self.assertEqual(matches[1]["hamming_distance"], 2)

    def test_limit_plus_one_truncation_deduplication_and_deterministic_order(self):
        db = MemoryDatabase()
        base_time = datetime(2026, 12, 1, tzinfo=timezone.utc)
        target_phash = "aaaa111122223333"
        bands = compute_phash_bands(target_phash)
        cap = 5

        # Insert exactly `cap` matching banded docs -> truncated MUST be False
        for i in range(cap):
            asyncio.run(db.analyses.insert_one(_make_doc(
                f"doc-{i:02d}", "user-a", sha256=f"{i:064x}", phash=target_phash, bands=bands,
                uploaded_at=base_time + timedelta(seconds=i),
            )))
        cands_exact, trunc_exact = asyncio.run(
            fetch_similarity_candidates(
                db, "user-a", sha256="f" * 64, image_hash=target_phash,
                image_mime_types=("image/jpeg",), max_candidates=cap, legacy_fallback_limit=0,
            )
        )
        self.assertFalse(trunc_exact)
        self.assertEqual(len(cands_exact), cap)
        # Deterministic newest-first ordering
        self.assertEqual([c["_id"] for c in cands_exact], ["doc-04", "doc-03", "doc-02", "doc-01", "doc-00"])

        # Add 1 more matching doc (total = cap + 1) -> truncated MUST be True, retained == cap
        asyncio.run(db.analyses.insert_one(_make_doc(
            "doc-05", "user-a", sha256=f"{5:064x}", phash=target_phash, bands=bands,
            uploaded_at=base_time + timedelta(seconds=5),
        )))
        # Also verify exact SHA-256 match on oldest doc-00 is STILL found even though band query truncates!
        cands_trunc, trunc_flag = asyncio.run(
            fetch_similarity_candidates(
                db, "user-a", sha256=f"{0:064x}", image_hash=target_phash,
                image_mime_types=("image/jpeg",), max_candidates=cap, legacy_fallback_limit=0,
            )
        )
        self.assertTrue(trunc_flag)
        ids = [c["_id"] for c in cands_trunc]
        self.assertEqual(len(ids), len(set(ids)))  # strictly deduplicated
        self.assertIn("doc-00", ids)  # exact SHA-256 preserved despite truncation!
        self.assertIn("doc-05", ids)

    def test_bounded_legacy_fallback_without_phash_bands(self):
        db = MemoryDatabase()
        t0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
        target_phash = "0000111122223333"
        # Legacy record with perceptual_hash but NO phash_bands field
        asyncio.run(db.analyses.insert_one(_make_doc(
            "legacy-1", "user-a", sha256="c" * 64, phash=target_phash, include_bands_key=False, uploaded_at=t0
        )))
        candidates, truncated = asyncio.run(
            fetch_similarity_candidates(
                db, "user-a", sha256="d" * 64, image_hash=target_phash,
                image_mime_types=("image/jpeg",), legacy_fallback_limit=LEGACY_PHASH_FALLBACK_LIMIT,
            )
        )
        self.assertFalse(truncated)
        self.assertEqual([c["_id"] for c in candidates], ["legacy-1"])

    def test_backfill_dry_run_idempotence_resume_and_partial_batch_failure(self):
        db = MemoryDatabase()
        db.analyses = _FailingBatchCollection(fail_on_call=2)
        h1 = "0123456789abcdef"
        h2 = "fedcba9876543210"
        asyncio.run(db.analyses.insert_one(_make_doc("id-01", "u1", sha256="1" * 64, phash=h1, include_bands_key=False)))
        asyncio.run(db.analyses.insert_one(_make_doc("id-02", "u1", sha256="2" * 64, phash=h2, bands=compute_phash_bands(h2))))
        asyncio.run(db.analyses.insert_one(_make_doc("id-03", "u1", sha256="3" * 64, phash="not-hex", include_bands_key=False)))
        asyncio.run(db.analyses.insert_one(_make_doc("id-04", "u1", sha256="4" * 64, phash=h2, include_bands_key=False)))
        asyncio.run(db.analyses.insert_one(_make_doc("id-05", "u1", sha256="5" * 64, phash=h1, include_bands_key=False)))

        # 1. Dry run: reports 3 updates, writes 0
        dry = asyncio.run(backfill_phash_bands(db, batch_size=2, dry_run=True))
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["scanned"], 5)
        self.assertEqual(dry["updated"], 3)
        self.assertEqual(dry["skipped"], 1)  # id-02 already correct
        self.assertEqual(dry["invalid"], 1)  # id-03 invalid
        self.assertEqual(dry["failed"], 0)
        doc1_after_dry = asyncio.run(db.analyses.find_one({"_id": "id-01"}))
        self.assertNotIn("phash_bands", doc1_after_dry["metadata"]["forensics"])

        # 2. Live run with batch_size=2 where 2nd bulk_write fails (id-04) and 3rd succeeds (id-05)
        live = asyncio.run(backfill_phash_bands(db, batch_size=2, dry_run=False))
        self.assertEqual(live["scanned"], 5)
        self.assertEqual(live["updated"], 2)  # id-01 + id-05 succeeded
        self.assertEqual(live["failed"], 1)   # id-04 isolated failure
        self.assertEqual(live["invalid"], 1)
        self.assertEqual(len(live["errors"]), 1)

        # 3. Resume / re-run idempotence: repairs id-04, skips id-01/02/05
        rerun = asyncio.run(backfill_phash_bands(db, batch_size=2, dry_run=False))
        self.assertEqual(rerun["updated"], 1)  # only id-04 updated
        self.assertEqual(rerun["failed"], 0)
        self.assertEqual(rerun["skipped"], 3)  # id-01, id-02, id-05 untouched

        # 4. Second re-run is 100% no-op idempotent
        noop = asyncio.run(backfill_phash_bands(db, batch_size=2, dry_run=False))
        self.assertEqual(noop["updated"], 0)
        self.assertEqual(noop["skipped"], 4)
        self.assertEqual(noop["invalid"], 1)

    def test_analyze_image_persists_phash_bands_and_preserves_legacy_contract(self):
        buf = io.BytesIO()
        Image.new("RGB", (128, 128), color=(40, 110, 180)).save(buf, format="JPEG", quality=85)
        raw = buf.getvalue()
        sha = hashlib.sha256(raw).hexdigest()

        res = analyze_image(raw, sha, [], include_data_uris=False)
        self.assertIn("perceptual_hash", res)
        self.assertIn("phash_bands", res)
        self.assertEqual(res["phash_bands"], compute_phash_bands(res["perceptual_hash"]))
        self.assertFalse(res["similarity_search_truncated"])
        self.assertEqual(res["similarity_matches"], [])

        findings = res["findings"]
        apply_similarity_results(res, findings, sha256=sha, candidates=[], similarity_search_truncated=True)
        self.assertTrue(res["similarity_search_truncated"])
        sim_findings = [f for f in findings if f.get("category") == "Image similarity"]
        self.assertEqual(len(sim_findings), 1)
        self.assertIn("1,000-record indexed cap", sim_findings[0]["limitations"])

    def test_benchmark_harness_smoke_and_adversarial_cluster(self):
        out = run_scale_benchmark(100, queries_per_distance=5, seed=202608, adversarial_cluster_size=20)
        self.assertEqual(out["n_records"], 100)
        for d in range(4):
            self.assertEqual(out["by_distance"][f"d={d}"]["indexed_recall"], 1.0)
            self.assertEqual(out["by_distance"][f"d={d}"]["guarantee"], "mathematical_100pct")
        self.assertEqual(out["adversarial_identical_cluster"]["cluster_size"], 20)
        self.assertEqual(MAX_PHASH_CANDIDATES, 1000)


if __name__ == "__main__":
    unittest.main()
