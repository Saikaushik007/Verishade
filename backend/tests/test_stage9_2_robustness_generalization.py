"""Automated tests for Stage 9.2 Forensic Robustness & Real-World Generalization."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

import numpy as np
from PIL import Image

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.config import get_settings
from benchmarks.image_transforms import (
    CONTENT_PRESERVING,
    GEOMETRIC_CONTENT_ALTERING,
    MAX_INPUT_BYTES,
    PERCEPTUAL_LOSSY,
    TransformStep,
    apply_transform_chain,
    validate_transform_step,
)
from benchmarks.robustness_benchmark import (
    EVALUATION_STATUS_CURATED,
    EVALUATION_STATUS_EXTERNAL,
    EVALUATION_STATUS_SYNTHETIC,
    LineageDatasetEntry,
    build_lineage_manifest,
    classify_evaluation_status,
    compare_robustness_runs,
    detect_lineage_leakage,
    evaluate_phash_robustness_by_condition,
    format_markdown,
    main as robustness_cli_main,
    run_robustness_benchmark,
    validate_lineage_entry,
)
from benchmarks.scientific_validation import _base_scene, _encode_jpeg


def _make_source_jpeg(seed: int = 1234, width: int = 256, height: int = 192) -> bytes:
    rng = np.random.default_rng(seed)
    arr = _base_scene(rng, width, height, noise_sigma=4.0)
    im = Image.fromarray(arr, mode="RGB")
    try:
        return _encode_jpeg(im, quality=94)
    finally:
        im.close()


def _lineage_entry(
    sample_id: str,
    sha256: str,
    *,
    split: str = "evaluation",
    provenance: str = "synthetic",
    parent_sample_id: str | None = None,
    root_original_id: str | None = None,
    transform_condition: str = "original",
) -> LineageDatasetEntry:
    return LineageDatasetEntry(
        sample_id=sample_id,
        sha256=sha256,
        split=split,
        provenance=provenance,
        source_origin="unit_test_source",
        acquisition_method="unit_test",
        label_source="unit_test_truth",
        license="MIT",
        permitted_use="internal_benchmark",
        category="authentic_standard",
        is_manipulated=False,
        is_hard_negative=False,
        parent_sample_id=parent_sample_id,
        root_original_id=root_original_id or sample_id,
        transform_condition=transform_condition,
        transform_chain=[],
        content_alteration_class=CONTENT_PRESERVING,
        image_format="JPEG",
        width=256,
        height=192,
        size_bytes=4096,
    )


class TestStage92ImageTransforms(unittest.TestCase):
    def test_deterministic_output_and_source_immutability(self):
        src = _make_source_jpeg()
        src_snapshot = bytes(src)
        steps = [
            TransformStep("resize", {"scale": 0.75, "resampling": "LANCZOS"}),
            TransformStep("color_adjust", {"brightness": 1.1, "contrast": 1.05, "color": 1.0}),
            TransformStep("jpeg_recompress", {"quality": 75, "subsampling": 2}),
        ]

        out_a = apply_transform_chain(src, steps, source_id="src-01")
        out_b = apply_transform_chain(src, steps, source_id="src-01")

        # Source bytes never mutated
        self.assertEqual(src, src_snapshot)
        # Byte-for-byte deterministic output and hashes
        self.assertEqual(out_a.output_bytes, out_b.output_bytes)
        self.assertEqual(out_a.output_sha256, out_b.output_sha256)
        self.assertEqual(out_a.chain_signature, out_b.chain_signature)
        self.assertNotEqual(out_a.source_sha256, out_a.output_sha256)
        self.assertEqual(out_a.width, 192)
        self.assertEqual(out_a.height, 144)
        self.assertEqual(out_a.output_format, "JPEG")
        self.assertEqual(out_a.content_alteration_class, PERCEPTUAL_LOSSY)
        self.assertEqual(len(out_a.transform_chain), 3)

    def test_alteration_classes_metadata_and_crop_lineage(self):
        src = _make_source_jpeg()

        # Metadata preserve injects synthetic EXIF when missing and keeps content_preserving at Q92
        preserved = apply_transform_chain(
            src,
            [TransformStep("metadata_preserve", {"quality": 92, "inject_synthetic_exif_if_missing": True})],
            source_id="src-meta",
        )
        self.assertTrue(preserved.metadata_preserved)
        self.assertEqual(preserved.content_alteration_class, CONTENT_PRESERVING)
        with Image.open(io.BytesIO(preserved.output_bytes)) as pim:
            self.assertIn("exif", pim.info)

        # Metadata strip removes EXIF from the preserved derivative
        stripped = apply_transform_chain(
            preserved.output_bytes,
            [TransformStep("metadata_strip", {"target_format": "JPEG", "quality": 92})],
            source_id="src-meta",
        )
        self.assertFalse(stripped.metadata_preserved)
        with Image.open(io.BytesIO(stripped.output_bytes)) as sim:
            self.assertNotIn("exif", sim.info)

        # Crop is classified as geometric_content_altering
        cropped = apply_transform_chain(
            src,
            [TransformStep("crop", {"fraction": 0.10})],
            source_id="src-crop",
        )
        self.assertEqual(cropped.content_alteration_class, GEOMETRIC_CONTENT_ALTERING)
        self.assertLess(cropped.width, cropped.source_width)
        self.assertLess(cropped.height, cropped.source_height)

        # Screenshot-like converts to PNG, strips metadata, rescales
        shot = apply_transform_chain(
            src,
            [TransformStep("screenshot_like", {"target_format": "PNG", "scale": 0.8, "strip_metadata": True})],
            source_id="src-shot",
        )
        self.assertEqual(shot.output_format, "PNG")
        self.assertFalse(shot.metadata_preserved)
        self.assertEqual(shot.content_alteration_class, PERCEPTUAL_LOSSY)

        # Repeated JPEG chain
        rep = apply_transform_chain(
            src,
            [TransformStep("repeated_jpeg", {"qualities": [85, 70, 60], "subsampling": 0})],
            source_id="src-rep",
        )
        self.assertEqual(rep.output_format, "JPEG")
        self.assertEqual(rep.content_alteration_class, PERCEPTUAL_LOSSY)

    def test_parameter_validation_and_invalid_or_oversized_inputs(self):
        # Parameter validation
        with self.assertRaises(ValueError):
            validate_transform_step(TransformStep("unknown_op", {}))
        with self.assertRaises(ValueError):
            validate_transform_step(TransformStep("jpeg_recompress", {"quality": 0}))
        with self.assertRaises(ValueError):
            validate_transform_step(TransformStep("crop", {"fraction": 0.6}))
        with self.assertRaises(ValueError):
            validate_transform_step(TransformStep("repeated_jpeg", {"qualities": [80]}))
        with self.assertRaises(ValueError):
            validate_transform_step(TransformStep("resize", {"scale": 5.0}))

        # Empty / corrupt bytes
        with self.assertRaises(ValueError):
            apply_transform_chain(b"", [], source_id="bad-1")
        with self.assertRaises(ValueError):
            apply_transform_chain(b"not-an-image-at-all", [], source_id="bad-2")

        # Oversized byte payload fails closed before decode
        oversized = b"\xff" * (MAX_INPUT_BYTES + 1)
        with self.assertRaises(ValueError) as ctx:
            apply_transform_chain(oversized, [], source_id="too-big")
        self.assertIn("MAX_INPUT_BYTES", str(ctx.exception))

        # Unsupported format (GIF) rejected
        gif_buf = io.BytesIO()
        Image.new("RGB", (64, 64), (10, 20, 30)).save(gif_buf, format="GIF")
        with self.assertRaises(ValueError) as ctx_gif:
            apply_transform_chain(gif_buf.getvalue(), [], source_id="gif-1")
        self.assertIn("Unsupported", str(ctx_gif.exception))


class TestStage92ProvenanceAndLineageIntegrity(unittest.TestCase):
    def test_provenance_validation_and_status_classification(self):
        valid_ext = [
            _lineage_entry("ext-1", "a" * 64, split="calibration", provenance="independent_external"),
            _lineage_entry("ext-2", "b" * 64, split="evaluation", provenance="independent_external"),
        ]
        self.assertEqual(classify_evaluation_status(valid_ext, leakage_free=True), EVALUATION_STATUS_EXTERNAL)

        curated = [
            _lineage_entry("cur-1", "a" * 64, split="calibration", provenance="curated"),
            _lineage_entry("cur-2", "b" * 64, split="evaluation", provenance="curated"),
        ]
        self.assertEqual(classify_evaluation_status(curated, leakage_free=True), EVALUATION_STATUS_CURATED)

        # Any synthetic sample forces exploratory_synthetic
        mixed = [
            _lineage_entry("ext-1", "a" * 64, split="calibration", provenance="independent_external"),
            _lineage_entry("syn-1", "b" * 64, split="evaluation", provenance="synthetic"),
        ]
        self.assertEqual(classify_evaluation_status(mixed, leakage_free=True), EVALUATION_STATUS_SYNTHETIC)

        # Missing license fails validation
        bad = LineageDatasetEntry(
            **{**valid_ext[0].__dict__, "license": "   "}
        )
        with self.assertRaises(ValueError):
            validate_lineage_entry(bad)

    def test_cross_split_lineage_leakage_and_orphan_detection(self):
        # Original in calibration, its JPEG-recompressed child (different SHA-256!) in evaluation -> MUST FAIL
        cal_orig = _lineage_entry("orig-1", "1" * 64, split="calibration")
        eval_child = _lineage_entry(
            "orig-1__jpeg_q60",
            "2" * 64,
            split="evaluation",
            parent_sample_id="orig-1",
            root_original_id="orig-1",
            transform_condition="jpeg_q60",
        )
        leak = detect_lineage_leakage([cal_orig, eval_child])
        self.assertFalse(leak["leakage_free"])
        self.assertEqual(leak["cross_split_lineage_leakage"], ["orig-1"])

        # Orphaned parent reference caught
        orphan = _lineage_entry(
            "child-1",
            "3" * 64,
            split="evaluation",
            parent_sample_id="missing-parent",
            root_original_id="missing-parent",
            transform_condition="jpeg_q85",
        )
        orphan_leak = detect_lineage_leakage([orphan])
        self.assertFalse(orphan_leak["leakage_free"])
        self.assertEqual(orphan_leak["orphaned_parent_references"], ["child-1"])

        # Clean manifest tracks independent originals separately from total samples
        clean_orig = _lineage_entry("eval-1", "4" * 64, split="evaluation")
        clean_child = _lineage_entry(
            "eval-1__jpeg_q85",
            "5" * 64,
            split="evaluation",
            parent_sample_id="eval-1",
            root_original_id="eval-1",
            transform_condition="jpeg_q85",
        )
        manifest = build_lineage_manifest([clean_orig, clean_child], dataset_id="ds-lineage")
        self.assertTrue(manifest["leakage_check"]["leakage_free"])
        self.assertEqual(manifest["total_samples"], 2)
        self.assertEqual(manifest["independent_original_count"], 1)
        self.assertEqual(manifest["original_sample_count"], 1)
        self.assertEqual(manifest["transformed_derivative_count"], 1)


class TestStage92RobustnessBenchmarkAndCompatibility(unittest.TestCase):
    def test_phash_candidate_retrieval_vs_classification_per_condition(self):
        ph = evaluate_phash_robustness_by_condition(
            seed=9202,
            conditions={
                "original": [],
                "jpeg_q60": [TransformStep("jpeg_recompress", {"quality": 60, "subsampling": 2})],
                "crop_10pct": [TransformStep("crop", {"fraction": 0.05})],
            },
            gallery_size=12,
            n_positive_queries=6,
            n_negative_queries=6,
        )
        self.assertEqual(ph["gallery_size"], 12)
        self.assertEqual(ph["by_condition"]["original"]["positive_hamming_distance"]["max"], 0)
        for cond_name, pdata in ph["by_condition"].items():
            cg = pdata["candidate_generation"]
            ic = pdata["indexed_classification_metrics"]
            self.assertIn("mean_candidates_retrieved", cg)
            self.assertIn("recall_tpr", ic)
            self.assertIn("fpr", ic)
            # Pigeonhole guarantee for d <= 3 must hold on every condition
            if cg["d_le_3_total"] > 0:
                self.assertEqual(cg["d_le_3_candidate_recall"], 1.0, msg=f"Failed d<=3 recall on {cond_name}")

    def test_end_to_end_subset_benchmark_reproducibility_and_isolation(self):
        subset_conditions = {
            "original": [],
            "jpeg_q60": [TransformStep("jpeg_recompress", {"quality": 60, "subsampling": 2})],
            "screenshot_like_png": [
                TransformStep("screenshot_like", {"target_format": "PNG", "scale": 0.85, "strip_metadata": True})
            ],
        }
        report_a = run_robustness_benchmark(
            seed=9201,
            conditions=subset_conditions,
            n_standard_auth=1,
            n_noise_splice=1,
            gallery_size=8,
            n_phash_queries=4,
        )
        report_b = run_robustness_benchmark(
            seed=9201,
            conditions=subset_conditions,
            n_standard_auth=1,
            n_noise_splice=1,
            gallery_size=8,
            n_phash_queries=4,
        )

        # Deterministic report metadata and manifest hash
        self.assertEqual(report_a["experiment_metadata"], report_b["experiment_metadata"])
        self.assertEqual(report_a["robustness_by_condition"], report_b["robustness_by_condition"])
        self.assertEqual(report_a["experiment_metadata"]["evaluation_status"], EVALUATION_STATUS_SYNTHETIC)
        self.assertTrue(report_a["dataset_governance"]["leakage_check"]["leakage_free"])
        self.assertEqual(report_a["dataset_governance"]["independent_external_samples"], 0)

        # Non-JPEG screenshot_like_png marks JPEG-only analyzers as not_applicable (not false TN)
        png_analyzers = report_a["robustness_by_condition"]["screenshot_like_png"]["analyzers"]
        self.assertGreater(png_analyzers["ela_core_jpeg"]["not_applicable_count"], 0)
        self.assertEqual(png_analyzers["ela_core_jpeg"]["overall"]["positives"], 0)
        self.assertEqual(png_analyzers["ela_core_jpeg"]["overall"]["negatives"], 0)
        self.assertGreater(png_analyzers["jpeg_dqt_ghost"]["not_applicable_count"], 0)

        # Production defaults and experimental trust-score isolation remain strictly preserved
        self.assertFalse(get_settings().VERISHADE_ANALYZER_COPY_MOVE_ENABLED)
        for cond_data in report_a["robustness_by_condition"].values():
            for name, adata in cond_data["analyzers"].items():
                if name == "ela_core_jpeg":
                    self.assertEqual(adata["trust_score_impact"], -0.08)
                else:
                    self.assertEqual(adata["trust_score_impact"], 0.0)

        # pHash d <= 3 band recall must be 1.0 whenever d <= 3 pairs exist
        for pdata in report_a["phash_robustness_by_condition"]["by_condition"].values():
            cg = pdata["candidate_generation"]
            if cg["d_le_3_total"] > 0:
                self.assertEqual(cg["d_le_3_candidate_recall"], 1.0)

        # Compatible comparison succeeds deterministically
        same_diff = compare_robustness_runs(report_a, report_b)
        self.assertFalse(same_diff["fpr_regression_detected"])

        # Incompatible manifest_sha256 fails closed via Stage 9.1 guard
        incompat = copy.deepcopy(report_b)
        incompat["experiment_metadata"]["manifest_sha256"] = "0" * 64
        with self.assertRaises(ValueError) as ctx:
            compare_robustness_runs(report_a, incompat)
        self.assertIn("manifest_sha256", str(ctx.exception))

        # CLI --compare exits 1 with empty stdout on incompatibility
        with tempfile.TemporaryDirectory() as tmpdir:
            p_base = os.path.join(tmpdir, "base.json")
            p_bad = os.path.join(tmpdir, "bad.json")
            with open(p_base, "w", encoding="utf-8") as f1:
                json.dump(report_a, f1)
            with open(p_bad, "w", encoding="utf-8") as f2:
                json.dump(incompat, f2)
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = robustness_cli_main(["--compare", p_base, p_bad])
            self.assertEqual(rc, 1)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertIn("manifest_sha256", err_buf.getvalue())

        # Markdown formatting includes per-condition tables and limitations
        md = format_markdown(report_a)
        self.assertIn("Stage 9.2 Forensic Robustness & Generalization Report", md)
        self.assertIn("screenshot_like_png", md)


if __name__ == "__main__":
    unittest.main()
