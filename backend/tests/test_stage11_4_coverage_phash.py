"""Offline regression tests for the evaluation-only Stage 11.4 runner."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

from PIL import Image, ImageDraw

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

from benchmarks.run_coverage_phash import StudyInputError, run_study


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Stage114CoveragePhashTests(unittest.TestCase):
    def _fixture(self, root: Path, *, exact_cross_pair_duplicate: bool = False) -> Path:
        pairs = []
        archive = root / "coverage-authorized-release.zip"
        archive.write_bytes(b"small synthetic test archive placeholder")
        for index in range(100):
            original_name = f"images/original-{index:03}.png"
            forged_name = f"images/forged-{index:03}.png"
            duplicate_mask_name = f"masks/duplicated-{index:03}.png"
            forged_mask_name = f"masks/forged-{index:03}.png"
            for name in (original_name, forged_name, duplicate_mask_name, forged_mask_name):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
            color = ((index * 71) % 256, (index * 131) % 256, (index * 191) % 256)
            original = Image.new("RGB", (32, 32), color)
            draw = ImageDraw.Draw(original)
            draw.rectangle((index % 12, index % 9, 20, 24), outline=(255, 255, 255), width=2)
            if exact_cross_pair_duplicate and index == 1:
                original.close()
                with Image.open(root / "images/original-000.png") as duplicate_source:
                    original = duplicate_source.copy()
            forged = original.copy()
            ImageDraw.Draw(forged).rectangle((2, 2, 5, 5), fill=(index, 255 - index, 50))
            duplicate_mask = Image.new("L", (32, 32), 0)
            ImageDraw.Draw(duplicate_mask).rectangle((8, 8, 11, 11), fill=255)
            forged_mask = Image.new("L", (32, 32), 0)
            ImageDraw.Draw(forged_mask).rectangle((2, 2, 5, 5), fill=255)
            original.save(root / original_name)
            forged.save(root / forged_name)
            duplicate_mask.save(root / duplicate_mask_name)
            forged_mask.save(root / forged_mask_name)
            pairs.append({
                "pair_id": f"pair-{index:03}",
                "original_path": original_name, "original_sha256": _sha(root / original_name), "original_label": "authentic",
                "forged_path": forged_name, "forged_sha256": _sha(root / forged_name), "forged_label": "manipulated",
                "mask_files": [
                    {"role": "duplicated_region", "path": duplicate_mask_name, "sha256": _sha(root / duplicate_mask_name)},
                    {"role": "forged_region", "path": forged_mask_name, "sha256": _sha(root / forged_mask_name)},
                ],
            })
            original.close()
            forged.close()
            duplicate_mask.close()
            forged_mask.close()
        pair_map = {
            "schema_version": "11.4.0", "dataset_id": "coverage-copy-move",
            "version": "synthetic-test-fixture-not-COVERAGE", "corrected_release_confirmed": True,
            "archive_path": archive.name, "archive_sha256": _sha(archive),
            "acquisition_date": "2026-12-18", "acquisition_method": "offline synthetic unit fixture",
            "terms_reviewed_at": "2026-12-18", "citation": "synthetic test fixture", "pairs": pairs,
        }
        mapping = root / "pair-map.json"
        mapping.write_text(json.dumps(pair_map), encoding="utf-8")
        return mapping

    def test_synthetic_fixture_exercises_reproducible_report_without_external_claim(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pair_map = self._fixture(root)
            first = run_study(root, pair_map, seed=42)
            second = run_study(root, pair_map, seed=42)
            self.assertEqual(first["dataset"]["pair_count"], 100)
            self.assertEqual(first["dataset"]["image_count"], 200)
            self.assertEqual(first["dataset"]["mask_count"], 200)
            self.assertEqual(first["results"]["evaluated_queries"], 80)
            self.assertEqual(first["development_results"]["evaluated_queries"], 20)
            self.assertEqual(
                {query["pair_id"] for query in first["development_results"]["per_query"]}
                & {query["pair_id"] for query in first["results"]["per_query"]},
                set(),
            )
            self.assertEqual(first["development_results"], second["development_results"])
            self.assertEqual(first["experiment"]["configuration_sha256"], second["experiment"]["configuration_sha256"])
            self.assertNotEqual(first["experiment"]["generated_at"], "")
            self.assertTrue(first["split"]["source_groups_disjoint"])
            self.assertEqual(first["trust_score_impact"], 0.0)
            self.assertIn("not manipulation-classification accuracy", first["limitations"][0])

    def test_file_tampering_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pair_map = self._fixture(root)
            (root / "images/original-000.png").write_bytes(b"tampered")
            with self.assertRaisesRegex(StudyInputError, "SHA-256 mismatch"):
                run_study(root, pair_map)

    def test_exact_hash_duplicate_pairs_are_joined_before_partitioning(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pair_map = self._fixture(root, exact_cross_pair_duplicate=True)
            report = run_study(root, pair_map, seed=42)
            self.assertEqual(report["split"]["cross_partition_exact_hash_components"], 0)
            self.assertTrue(report["split"]["source_groups_disjoint"])
            self.assertEqual(
                report["split"]["development_exact_hash_components"] + report["split"]["held_out_exact_hash_components"],
                99,
            )

    def test_unexpected_labels_and_incomplete_pair_map_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pair_map_path = self._fixture(root)
            payload = json.loads(pair_map_path.read_text(encoding="utf-8"))
            payload["pairs"][0]["forged_label"] = "ai_generated"
            pair_map_path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaisesRegex(StudyInputError, "unsupported or ambiguous labels"):
                run_study(root, pair_map_path)


if __name__ == "__main__":
    unittest.main()
