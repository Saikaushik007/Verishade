import json
from argparse import Namespace
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

from benchmarks.run_validation import _link_exact_duplicate_groups, _normalize_labels, run
from benchmarks.validation_framework import (
    DatasetItemRecord,
    DatasetManifest,
    DatasetRegistryEntry,
    _cluster_bootstrap_mean_ci,
    evaluate_multi_signal_split,
    generate_dataset_manifest,
    generate_leakage_resistant_splits,
)


class Stage113ExternalDatasetWorkflowTests(unittest.TestCase):
    def test_multisignal_keeps_distinct_ground_truth_categories(self):
        raw = {
            "a.jpg": {"label": " Au ", "source_group_id": "pair-a"},
            "b.jpg": {"label": "Sp", "source_group_id": "pair-b"},
            "c.jpg": {"label": "ai_generated", "source_group_id": "pair-c"},
            "d.jpg": {"label": "recompressed", "source_group_id": "pair-d"},
            "e.jpg": {"label": "unknown-value", "source_group_id": "pair-e"},
        }
        binary = _normalize_labels(raw)
        multi = _normalize_labels(raw, preserve_multiclass=True)
        self.assertEqual(binary["c.jpg"]["label"], "ambiguous")
        self.assertEqual(
            [multi[f"{name}.jpg"]["label"] for name in "abcd"],
            ["authentic", "manipulated", "ai_generated", "recompressed"],
        )
        self.assertEqual(multi["e.jpg"]["label"], "ambiguous")

    def test_multisignal_report_identity_is_stable_and_inventory_is_explicit(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "images"
            root.mkdir()
            labels = {}
            for index, (name, label) in enumerate((
                ("auth.jpg", "authentic"), ("splice.jpg", "manipulated"),
                ("generated.jpg", "ai_generated"), ("recompressed.jpg", "recompressed"),
            )):
                Image.new("RGB", (20, 20), (index * 40, 30, 90)).save(root / name, format="JPEG")
                labels[name] = {"label": label, "source_group_id": f"group-{index}"}
            registry = {
                "dataset_id": "external-fixture", "version": "fixture-v1", "source_kind": "independent_external",
                "source_url": "https://example.invalid/dataset", "citation": "test fixture",
                "license_id": "test-only", "usage_restrictions": "fixture only",
                "acquisition_date": "2026-12-17", "acquisition_method": "temporary test fixture",
                "documentation_url": "https://example.invalid/docs", "inclusion_criteria": "fixture images",
                "exclusion_criteria": "none", "known_limitations": [],
            }
            registry_path, labels_path = base / "registry.json", base / "labels.json"
            registry_path.write_text(json.dumps(registry), encoding="utf-8")
            labels_path.write_text(json.dumps(labels), encoding="utf-8")

            def make_args(analyzers):
                return Namespace(
                    dataset_root=root, manifest=None, registry=registry_path, labels=labels_path,
                    allow_synthetic=False, multi_signal=True, seed=42, partition="all",
                    ela_threshold=0.5, analyzers=analyzers,
                )

            seen_labels = []

            def fake_evaluate(_root, manifest, _splits, *, partition, ela_threshold):
                seen_labels.extend(item.label for item in manifest.items)
                return {"experiment_sha256": "a" * 64, "software_version": "test", "signals": {"ela": {"threshold": ela_threshold}}}

            with patch("benchmarks.run_validation.evaluate_multi_signal_split", side_effect=fake_evaluate):
                first = run(make_args(["ela", "metadata"]))
                second = run(make_args(["metadata", "ela"]))

            self.assertEqual(first["experiment_config_sha256"], second["experiment_config_sha256"])
            self.assertNotEqual(first["generated_at"], second["generated_at"])
            self.assertTrue({"authentic", "manipulated", "ai_generated", "recompressed"}.issubset(set(seen_labels)))
            self.assertEqual(first["dataset"]["source_kind"], "independent_external")
            self.assertEqual(first["dataset"]["verification_status"], "sha256_verified")
            self.assertEqual(first["dataset"]["inventory"]["invalid_label_input_count"], 0)
            self.assertEqual(first["dataset"]["inventory"]["missing_source_group_count"], 0)
            self.assertEqual(first["dataset"]["inventory"]["split_leakage_guarantee"], "declared_source_groups_plus_exact_sha256_connected_components")
            self.assertEqual(first["trust_score_impact"], 0.0)

    def test_phash_cluster_bootstrap_is_seed_reproducible_and_requires_groups(self):
        values = [0.0, 0.5, 1.0, 0.75]
        self.assertEqual(_cluster_bootstrap_mean_ci(values, seed=42), _cluster_bootstrap_mean_ci(values, seed=42))
        self.assertIsNone(_cluster_bootstrap_mean_ci([1.0], seed=42))

    def test_exact_duplicate_source_links_form_transitive_split_components(self):
        registry = DatasetRegistryEntry(
            dataset_id="transitive", version="1", source_kind="independent_external",
            source_url="local", citation="test", license_id="test", usage_restrictions="test",
            acquisition_date="2026-12-17", acquisition_method="fixture", documentation_url="local",
            inclusion_criteria="fixture", exclusion_criteria="none",
        )
        items = []
        links = [("h1", "source-a"), ("h2", "source-a"), ("h2", "source-b"), ("h3", "source-b")]
        links.extend((f"unique-{i}", f"independent-{i}") for i in range(12))
        for index, (sha, group) in enumerate(links):
            items.append(DatasetItemRecord(
                item_id=str(index), relative_path=f"{index}.jpg", sha256=sha,
                size_bytes=1, image_format="jpeg", width=8, height=8, phash=None,
                label="authentic" if index % 2 == 0 else "manipulated", source_group_id=group,
            ))
        manifest = DatasetManifest(registry, items, len(items), "fixture-hash", "fixed")
        _link_exact_duplicate_groups(manifest)
        split = generate_leakage_resistant_splits(manifest, seed=3)
        partition = {item.item_id: name for name in ("train", "validation", "test") for item in getattr(split, name)}
        self.assertEqual(len({partition[str(index)] for index in range(4)}), 1)

    def test_tiff_is_reported_as_analyzer_unsupported_observation_not_ela_negative(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            image_path = root / "sample.tif"
            Image.new("RGB", (16, 16), "white").save(image_path, format="TIFF")
            (root / "exact-copy.tif").write_bytes(image_path.read_bytes())
            registry = DatasetRegistryEntry(
                dataset_id="unsupported-format", version="1", source_kind="independent_external",
                source_url="local", citation="test", license_id="test", usage_restrictions="test",
                acquisition_date="2026-12-17", acquisition_method="fixture", documentation_url="local",
                inclusion_criteria="fixture", exclusion_criteria="none",
            )
            manifest = generate_dataset_manifest(root, registry, {
                "sample.tif": {"label": "authentic", "source_group_id": "g1"},
                "exact-copy.tif": {"label": "authentic", "source_group_id": "g1"},
            })
            split = generate_leakage_resistant_splits(manifest, seed=1)

            async def no_manifest(_content, _mime):
                return {"state": "unsupported", "manifest_found": False, "signature_status": "not_applicable", "signer_trust": "unestablished", "assertions": []}

            with patch("benchmarks.validation_framework.verify_provenance", side_effect=no_manifest):
                result = None
                for partition in ("train", "validation", "test"):
                    candidate = evaluate_multi_signal_split(root, manifest, split, partition=partition)
                    if candidate["sample_counts"]["partition_samples"]:
                        result = candidate
                        break
            self.assertIsNotNone(result)
            assert result is not None
            self.assertEqual(result["signals"]["ela"]["binary_metrics"]["sample_count"], 0)
            self.assertGreaterEqual(result["observation_counts"]["analyzer_unsupported_samples"], 1)
            self.assertEqual(result["signals"]["phash_similarity"]["same_group_pairs"], 0)
            self.assertEqual(result["signals"]["phash_similarity"]["exact_sha256_pairs_excluded"], 1)
            self.assertTrue(result["sample_counts"]["split_accounting_reconciles"])
            self.assertEqual(result["trust_score_impact"], 0.0)

    def test_research_catalog_and_templates_reflect_stage_11_5_acquisition(self):
        catalog = json.loads((BACKEND / "benchmarks" / "external_dataset_catalog.json").read_text(encoding="utf-8"))
        self.assertEqual(catalog["selected_candidate"], "coverage-copy-move")
        self.assertEqual(catalog["benchmark_status"], "acquired_locally_and_evaluated_stage_11_5")
        coverage = next(item for item in catalog["datasets"] if item["dataset_id"] == "coverage-copy-move")
        self.assertIn("provides no general redistribution permission", coverage["terms"].lower())
        self.assertIn("copyrighted data remains outside the repository", coverage["acquisition_state"])
        self.assertIn("does not independently prove upstream provenance", " ".join(coverage["limitations"]).lower())
        json.loads((BACKEND / "benchmarks" / "external_datasets" / "coverage_registry.example.json").read_text(encoding="utf-8"))
        json.loads((BACKEND / "benchmarks" / "external_datasets" / "coverage_labels.example.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
