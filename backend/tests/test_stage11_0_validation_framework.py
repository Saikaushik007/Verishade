"""Phase 11, Stage 11.0 Independent Forensic Validation Framework Tests."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
import tempfile
import unittest

from PIL import Image

from benchmarks.validation_framework import (
    DatasetRegistryEntry,
    compute_binary_metrics,
    evaluate_dataset_split,
    generate_dataset_manifest,
    generate_leakage_resistant_splits,
    verify_dataset_manifest,
    wilson_ci,
)


def _make_jpeg_bytes(color: tuple[int, int, int], size: tuple[int, int] = (64, 64), quality: int = 90) -> bytes:
    buf = BytesIO()
    img = Image.new("RGB", size, color)
    img.save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


class TestStage110ValidationFramework(unittest.TestCase):
    def _registry(self, source_kind: str = "internal_synthetic") -> DatasetRegistryEntry:
        return DatasetRegistryEntry(
            dataset_id="test-corpus-110",
            version="1.0.0",
            source_kind=source_kind,  # type: ignore[arg-type]
            source_url="local://synthetic-test-fixture",
            citation="VeriShade Internal Test Fixture",
            license_id="MIT",
            usage_restrictions="Internal unit testing only; non-authoritative.",
            acquisition_date="2026-12-15",
            acquisition_method="deterministic_pillow_fixture",
            documentation_url="docs/FORENSIC_VALIDATION_FRAMEWORK.md",
            inclusion_criteria="Valid JPEG test images",
            exclusion_criteria="Ambiguous or missing labels",
            known_limitations=["Synthetic uniform-color images are not representative of real-world camera captures."],
        )

    def test_manifest_generation_verification_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "auth_1.jpg").write_bytes(_make_jpeg_bytes((20, 40, 60)))
            (root / "manip_1.jpg").write_bytes(_make_jpeg_bytes((200, 10, 10)))

            manifest = generate_dataset_manifest(
                root,
                self._registry(),
                labels_by_relpath={
                    "auth_1.jpg": {"label": "authentic", "source_group_id": "g1"},
                    "manip_1.jpg": {"label": "manipulated", "source_group_id": "g2"},
                },
            )
            self.assertEqual(manifest.file_count, 2)
            self.assertTrue(verify_dataset_manifest(root, manifest)["valid"])

            # Tamper with file -> detected without modifying manifest
            (root / "auth_1.jpg").write_bytes(_make_jpeg_bytes((99, 99, 99)))
            check = verify_dataset_manifest(root, manifest)
            self.assertFalse(check["valid"])
            self.assertEqual(check["mismatches"], ["auth_1.jpg"])

    def test_leakage_resistant_grouping_duplicates_and_exclusions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw_a = _make_jpeg_bytes((10, 20, 30), quality=92)
            raw_a_recomp = _make_jpeg_bytes((10, 20, 30), quality=60)
            (root / "g1_orig.jpg").write_bytes(raw_a)
            (root / "g1_recomp.jpg").write_bytes(raw_a_recomp)
            (root / "g1_dup.jpg").write_bytes(raw_a)
            (root / "g2.jpg").write_bytes(_make_jpeg_bytes((120, 180, 40)))
            (root / "g3.jpg").write_bytes(_make_jpeg_bytes((220, 40, 180)))
            (root / "ambig.jpg").write_bytes(_make_jpeg_bytes((0, 0, 0)))

            manifest = generate_dataset_manifest(
                root,
                self._registry(),
                labels_by_relpath={
                    "g1_orig.jpg": {"label": "authentic", "source_group_id": "grp-1"},
                    "g1_recomp.jpg": {"label": "recompressed", "source_group_id": "grp-1"},
                    "g1_dup.jpg": {"label": "authentic", "source_group_id": "grp-1"},
                    "g2.jpg": {"label": "manipulated", "source_group_id": "grp-2"},
                    "g3.jpg": {"label": "ai_generated", "source_group_id": "grp-3"},
                    "ambig.jpg": {"label": "ambiguous", "source_group_id": "grp-4"},
                },
            )
            split1 = generate_leakage_resistant_splits(manifest, seed=7)
            split2 = generate_leakage_resistant_splits(manifest, seed=7)
            self.assertEqual(split1.split_manifest_sha256, split2.split_manifest_sha256)
            self.assertEqual(len(split1.excluded), 1)
            self.assertEqual(len(split1.exact_duplicates), 1)

            # All grp-1 items must land in the exact same partition
            for part_name in ("train", "validation", "test"):
                part_groups = {i.source_group_id for i in getattr(split1, part_name)}
                if "grp-1" in part_groups:
                    grp1_items = [i for i in getattr(split1, part_name) if i.source_group_id == "grp-1"]
                    self.assertEqual(len(grp1_items), 3)

    def test_hand_calculated_metrics_and_zero_denominator_safety(self):
        # TP=2, FP=1, TN=2, FN=1 -> P=2/3, R=2/3, Spec=2/3, F1=2/3, BalAcc=2/3
        m = compute_binary_metrics([1, 1, 1, 0, 0, 0], [1, 1, 0, 1, 0, 0], [0.9, 0.8, 0.2, 0.7, 0.3, 0.1])
        self.assertEqual(m["tp"], 2)
        self.assertEqual(m["fp"], 1)
        self.assertEqual(m["tn"], 2)
        self.assertEqual(m["fn"], 1)
        self.assertAlmostEqual(m["precision"], 0.6667, places=4)
        self.assertAlmostEqual(m["recall"], 0.6667, places=4)
        self.assertAlmostEqual(m["specificity"], 0.6667, places=4)
        self.assertAlmostEqual(m["f1"], 0.6667, places=4)
        self.assertAlmostEqual(m["balanced_accuracy"], 0.6667, places=4)
        self.assertIsNotNone(m["roc_auc"])
        self.assertIsNotNone(m["pr_auc"])
        self.assertIsNotNone(wilson_ci(2, 3))

        # Empty / single-class -> None (never fabricated 0.0)
        empty_m = compute_binary_metrics([], [], [])
        self.assertIsNone(empty_m["precision"])
        self.assertIsNone(empty_m["roc_auc"])
        self.assertIsNone(wilson_ci(0, 0))

    def test_evaluation_harness_reproducibility_and_zero_trust_impact(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for idx in range(5):
                (root / f"img_{idx}.jpg").write_bytes(_make_jpeg_bytes((idx * 40, 50, 80)))
            labels = {
                f"img_{idx}.jpg": {
                    "label": "authentic" if idx % 2 == 0 else "manipulated",
                    "source_group_id": f"grp-{idx}",
                }
                for idx in range(5)
            }
            manifest = generate_dataset_manifest(root, self._registry("internal_synthetic"), labels_by_relpath=labels)
            split = generate_leakage_resistant_splits(manifest, seed=42)
            exp1 = evaluate_dataset_split(root, manifest, split, partition="train", ela_threshold=0.5)
            exp2 = evaluate_dataset_split(root, manifest, split, partition="train", ela_threshold=0.5)
            self.assertEqual(exp1["experiment_sha256"], exp2["experiment_sha256"])
            self.assertEqual(exp1["trust_score_impact"], 0.0)
            self.assertEqual(exp1["source_kind"], "internal_synthetic")
            self.assertIn("jpeg", exp1["stratified_by_format"])


if __name__ == "__main__":
    unittest.main()
