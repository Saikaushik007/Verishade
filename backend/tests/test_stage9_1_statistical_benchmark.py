"""Automated tests for Stage 9.1 Reproducible Statistical Benchmarking & Dataset Governance."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.config import get_settings
from benchmarks.statistical_benchmark import (
    DEFAULT_SEED,
    DatasetEntry,
    build_dataset_manifest,
    compare_benchmark_runs,
    compute_binary_metrics,
    detect_dataset_leakage,
    format_markdown,
    main as benchmark_cli_main,
    run_statistical_benchmark,
    wilson_ci,
)


def _entry(sample_id: str, sha256: str, split: str = "evaluation") -> DatasetEntry:
    return DatasetEntry(
        sample_id=sample_id,
        sha256=sha256,
        split=split,
        provenance="synthetic",
        label_source="test",
        license="MIT",
        category="authentic_standard",
        is_manipulated=False,
        is_hard_negative=False,
        transform="none",
        image_format="JPEG",
        size_bytes=1024,
    )


class TestStage91StatisticalBenchmark(unittest.TestCase):
    def test_wilson_ci_boundaries_and_zero_total(self):
        self.assertIsNone(wilson_ci(0, 0))
        with self.assertRaises(ValueError):
            wilson_ci(5, 4)

        ci_zero = wilson_ci(0, 10)
        self.assertEqual(ci_zero["point_estimate"], 0.0)
        self.assertEqual(ci_zero["ci95_low"], 0.0)
        self.assertGreater(ci_zero["ci95_high"], 0.2)
        self.assertFalse(ci_zero["low_sample_warning"])

        ci_full = wilson_ci(8, 8)
        self.assertEqual(ci_full["point_estimate"], 1.0)
        self.assertLess(ci_full["ci95_low"], 0.8)
        self.assertEqual(ci_full["ci95_high"], 1.0)
        self.assertTrue(ci_full["low_sample_warning"])

    def test_binary_metrics_exact_calculations_and_zero_denominators(self):
        m = compute_binary_metrics(tp=8, fp=2, tn=18, fn=2)
        self.assertEqual(m["precision"], 0.8)
        self.assertEqual(m["recall_tpr"], 0.8)
        self.assertEqual(m["specificity_tnr"], 0.9)
        self.assertEqual(m["fpr"], 0.1)
        self.assertEqual(m["fnr"], 0.2)
        self.assertEqual(m["f1"], 0.8)
        self.assertEqual(m["balanced_accuracy"], 0.85)
        self.assertEqual(m["sample_warnings"], [])

        # Zero positives -> recall/fnr/f1 are None (never ZeroDivisionError)
        neg_only = compute_binary_metrics(tp=0, fp=1, tn=4, fn=0)
        self.assertIsNone(neg_only["recall_tpr"])
        self.assertIsNone(neg_only["f1"])
        self.assertEqual(neg_only["fpr"], 0.2)
        self.assertEqual(neg_only["specificity_tnr"], 0.8)
        self.assertTrue(neg_only["sample_warnings"])

    def test_dataset_manifest_and_leakage_detection(self):
        clean = [
            _entry("cal-1", "a" * 64, "calibration"),
            _entry("eval-1", "b" * 64, "evaluation"),
        ]
        m = build_dataset_manifest(clean, dataset_id="ds-clean")
        self.assertTrue(m["leakage_check"]["leakage_free"])
        self.assertEqual(len(m["manifest_sha256"]), 64)

        # Cross-split leakage caught
        leaked = [
            _entry("cal-1", "a" * 64, "calibration"),
            _entry("eval-1", "a" * 64, "evaluation"),
        ]
        leak_res = detect_dataset_leakage(leaked)
        self.assertFalse(leak_res["leakage_free"])
        self.assertEqual(leak_res["cross_split_sha256_leakage"], ["a" * 64])

        # Duplicate sample_id and within-split duplicate caught
        dup_id = [_entry("s-1", "c" * 64, "evaluation"), _entry("s-1", "c" * 64, "evaluation")]
        dup_res = detect_dataset_leakage(dup_id)
        self.assertFalse(dup_res["leakage_free"])
        self.assertEqual(dup_res["duplicate_sample_ids"], ["s-1"])
        self.assertIn("evaluation", dup_res["within_split_sha256_duplicates"])

    def test_end_to_end_benchmark_determinism_and_version_comparison(self):
        report = run_statistical_benchmark(seed=DEFAULT_SEED)
        self.assertEqual(report["experiment_metadata"]["evaluation_status"], "exploratory_synthetic")
        self.assertTrue(report["dataset_governance"]["leakage_check"]["leakage_free"])
        self.assertEqual(report["dataset_governance"]["independent_external_samples"], 0)
        self.assertFalse(get_settings().VERISHADE_ANALYZER_COPY_MOVE_ENABLED)

        # Pigeonhole candidate recall for d <= 3 must be 1.0 when pairs exist
        cg = report["phash_retrieval_vs_classification"]["candidate_generation"]
        if cg["d_le_3_total"] > 0:
            self.assertEqual(cg["d_le_3_candidate_recall"], 1.0)

        # Identical run diff -> zero deltas, no FPR regression
        same_diff = compare_benchmark_runs(report, report)
        self.assertFalse(same_diff["fpr_regression_detected"])
        for delta in same_diff["analyzer_deltas"].values():
            self.assertEqual(delta["delta_fpr"], 0.0)

        # Simulated FPR increase -> fpr_regression_detected = True
        regressed = copy.deepcopy(report)
        regressed["splits"]["evaluation"]["noise_residual"]["overall"]["fpr"] = 0.25
        reg_diff = compare_benchmark_runs(report, regressed)
        self.assertTrue(reg_diff["fpr_regression_detected"])
        self.assertEqual(reg_diff["analyzer_deltas"]["noise_residual"]["delta_fpr"], 0.25)

        md = format_markdown(report)
        self.assertIn("Stage 9.1 Reproducible Statistical Benchmark Report", md)
        self.assertIn("Wilson", md)


def _sample_report(**meta_overrides) -> dict:
    meta = {
        "experiment_id": "exp_baseline_0001",
        "schema_version": "9.1.0",
        "evaluation_status": "exploratory_synthetic",
        "dataset_id": "verishade-synthetic-v9.1-seed-20260409",
        "manifest_sha256": "a" * 64,
    }
    meta.update(meta_overrides)
    return {
        "experiment_metadata": meta,
        "splits": {
            "evaluation": {
                "noise_residual": {
                    "overall": {
                        "recall_tpr": 0.75,
                        "fpr": 0.05,
                        "specificity_tnr": 0.95,
                        "precision": 0.9,
                        "f1": 0.8182,
                    }
                }
            }
        },
    }


class TestStage91ComparisonCompatibilityGuard(unittest.TestCase):
    def test_rejects_mismatched_manifest_sha256(self):
        base = _sample_report()
        cand = _sample_report(manifest_sha256="b" * 64)
        with self.assertRaises(ValueError) as ctx:
            compare_benchmark_runs(base, cand)
        self.assertIn("manifest_sha256", str(ctx.exception))

    def test_rejects_mismatched_schema_version(self):
        base = _sample_report()
        cand = _sample_report(schema_version="9.2.0")
        with self.assertRaises(ValueError) as ctx:
            compare_benchmark_runs(base, cand)
        self.assertIn("schema_version", str(ctx.exception))

    def test_rejects_mismatched_dataset_id(self):
        base = _sample_report()
        cand = _sample_report(dataset_id="verishade-external-v1")
        with self.assertRaises(ValueError) as ctx:
            compare_benchmark_runs(base, cand)
        self.assertIn("dataset_id", str(ctx.exception))

    def test_rejects_mismatched_evaluation_status(self):
        base = _sample_report()
        cand = _sample_report(evaluation_status="independent_external")
        with self.assertRaises(ValueError) as ctx:
            compare_benchmark_runs(base, cand)
        self.assertIn("evaluation_status", str(ctx.exception))

    def test_reports_all_simultaneous_mismatches_in_single_error(self):
        base = _sample_report()
        cand = _sample_report(
            schema_version="9.2.0",
            manifest_sha256="f" * 64,
            dataset_id="other-dataset",
            evaluation_status="independent_external",
        )
        with self.assertRaises(ValueError) as ctx:
            compare_benchmark_runs(base, cand)
        msg = str(ctx.exception)
        for field in ("schema_version", "manifest_sha256", "dataset_id", "evaluation_status"):
            self.assertIn(field, msg)

    def test_fails_closed_on_missing_or_malformed_metadata(self):
        base = _sample_report()

        # Non-dict top-level report
        with self.assertRaises(ValueError):
            compare_benchmark_runs([], base)  # type: ignore[arg-type]

        # Missing or non-dict experiment_metadata
        no_meta = copy.deepcopy(base)
        del no_meta["experiment_metadata"]
        with self.assertRaises(ValueError) as ctx:
            compare_benchmark_runs(no_meta, base)
        self.assertIn("experiment_metadata", str(ctx.exception))

        bad_meta = copy.deepcopy(base)
        bad_meta["experiment_metadata"] = "not-a-dict"
        with self.assertRaises(ValueError) as ctx:
            compare_benchmark_runs(base, bad_meta)
        self.assertIn("experiment_metadata", str(ctx.exception))

        # Both reports missing the same required field must NOT match via None == None
        missing_both_a = _sample_report()
        missing_both_b = _sample_report()
        del missing_both_a["experiment_metadata"]["manifest_sha256"]
        del missing_both_b["experiment_metadata"]["manifest_sha256"]
        with self.assertRaises(ValueError) as ctx:
            compare_benchmark_runs(missing_both_a, missing_both_b)
        self.assertIn("manifest_sha256", str(ctx.exception))

        # Empty/whitespace string must fail closed
        blank_cand = _sample_report(dataset_id="   ")
        with self.assertRaises(ValueError) as ctx:
            compare_benchmark_runs(base, blank_cand)
        self.assertIn("dataset_id", str(ctx.exception))

    def test_compatible_reports_produce_deterministic_deltas(self):
        base = _sample_report(experiment_id="exp_base")
        cand = _sample_report(experiment_id="exp_cand")
        cand["splits"]["evaluation"]["noise_residual"]["overall"]["recall_tpr"] = 0.85
        cand["splits"]["evaluation"]["noise_residual"]["overall"]["fpr"] = 0.02

        diff1 = compare_benchmark_runs(base, cand)
        diff2 = compare_benchmark_runs(base, cand)
        self.assertEqual(diff1, diff2)
        self.assertEqual(diff1["baseline_experiment_id"], "exp_base")
        self.assertEqual(diff1["candidate_experiment_id"], "exp_cand")
        self.assertFalse(diff1["fpr_regression_detected"])
        self.assertEqual(diff1["analyzer_deltas"]["noise_residual"]["delta_recall_tpr"], 0.1)
        self.assertEqual(diff1["analyzer_deltas"]["noise_residual"]["delta_fpr"], -0.03)

    def test_cli_compare_exits_nonzero_without_partial_output_on_incompatibility(self):
        base = _sample_report(experiment_id="exp_base")
        incompat = _sample_report(
            experiment_id="exp_other",
            manifest_sha256="c" * 64,
            dataset_id="different-dataset",
        )
        compat = _sample_report(experiment_id="exp_compat")
        compat["splits"]["evaluation"]["noise_residual"]["overall"]["fpr"] = 0.10

        with tempfile.TemporaryDirectory() as tmpdir:
            base_path = os.path.join(tmpdir, "base.json")
            incompat_path = os.path.join(tmpdir, "incompat.json")
            compat_path = os.path.join(tmpdir, "compat.json")
            for path, payload in (
                (base_path, base),
                (incompat_path, incompat),
                (compat_path, compat),
            ):
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh)

            # Incompatible -> exit code 1, empty stdout, clear stderr naming mismatched fields
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = benchmark_cli_main(["--compare", base_path, incompat_path])
            self.assertEqual(rc, 1)
            self.assertEqual(stdout_buf.getvalue(), "")
            err = stderr_buf.getvalue()
            self.assertIn("manifest_sha256", err)
            self.assertIn("dataset_id", err)

            # Compatible -> exit code 0, valid JSON on stdout, empty stderr
            stdout_ok = io.StringIO()
            stderr_ok = io.StringIO()
            with contextlib.redirect_stdout(stdout_ok), contextlib.redirect_stderr(stderr_ok):
                rc_ok = benchmark_cli_main(["--compare", base_path, compat_path])
            self.assertEqual(rc_ok, 0)
            self.assertEqual(stderr_ok.getvalue(), "")
            parsed = json.loads(stdout_ok.getvalue())
            self.assertTrue(parsed["fpr_regression_detected"])
            self.assertEqual(parsed["analyzer_deltas"]["noise_residual"]["delta_fpr"], 0.05)


if __name__ == "__main__":
    unittest.main()
