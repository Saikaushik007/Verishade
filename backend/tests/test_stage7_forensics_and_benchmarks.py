"""Phase 7 verification tests: pluggable forensic registry, experimental analyzers, vault hydration, and benchmark harness."""

from __future__ import annotations

from io import BytesIO
import os
import unittest
from unittest.mock import patch

import numpy as np
from PIL import Image

from app.core.config import Settings
from app.services.forensics import (
    AnalyzerResult,
    ForensicAnalyzerRegistry,
    ImageAnalysisContext,
)
from app.services.image_forensics import analyze_image
from app.services.storage import compute_sha256_hex
from app.services.trust_engine import trust_engine
from benchmarks.evaluate_forensics import _compute_classification_metrics, run_benchmark


def _make_textured_image(fmt: str = "JPEG", width: int = 256, height: int = 192, clone: bool = False) -> bytes:
    rng = np.random.default_rng(77)
    y, x = np.mgrid[0:height, 0:width].astype(np.float32)
    r = 120 + 40 * np.sin(x / 23.0) + 25 * np.cos(y / 19.0)
    g = 125 + 35 * np.cos(x / 29.0) + 20 * np.sin(y / 21.0)
    b = 130 + 30 * np.sin((x + y) / 25.0)
    arr = np.clip(np.stack([r, g, b], axis=-1) + rng.normal(0.0, 5.0, (height, width, 3)), 0, 255).astype(np.uint8)
    if clone:
        py, px = np.mgrid[0:64, 0:64].astype(np.float32)
        detail = (35.0 * np.sin(px / 3.5) * np.cos(py / 4.0))[:, :, None]
        patch = np.clip(arr[20:84, 20:84].astype(np.float32) + detail, 0, 255).astype(np.uint8)
        arr[20:84, 20:84] = patch
        arr[100:164, 140:204] = patch
    buf = BytesIO()
    img = Image.fromarray(arr, mode="RGB")
    if fmt == "JPEG":
        img.save(buf, format="JPEG", quality=92, subsampling=0)
    elif fmt == "WEBP":
        img.save(buf, format="WEBP", quality=90)
    else:
        img.save(buf, format="PNG")
    return buf.getvalue()


class Stage7ForensicsAndBenchmarkTests(unittest.TestCase):
    """Verify Phase 7.0-7.3 & 7.5 analyzer registry, epistemic safety, and compatibility."""

    def test_registry_isolates_analyzer_errors_and_enforces_zero_experimental_score_impact(self) -> None:
        class _ExplodingAnalyzer:
            name = "exploding"
            version = "0.1.0"
            supported_formats = frozenset({"PNG"})
            is_experimental = True

            def is_enabled(self) -> bool:
                return True

            def analyze(self, ctx: ImageAnalysisContext) -> AnalyzerResult:
                raise RuntimeError("simulated analyzer crash")

        class _OverclaimingExperimentalAnalyzer:
            name = "overclaiming"
            version = "0.1.0"
            supported_formats = frozenset({"PNG"})
            is_experimental = True

            def is_enabled(self) -> bool:
                return True

            def analyze(self, ctx: ImageAnalysisContext) -> AnalyzerResult:
                return AnalyzerResult(
                    analyzer_name=self.name,
                    version=self.version,
                    status="ok",
                    experimental=True,
                    observations=[
                        {
                            "category": "Experimental test",
                            "status": "suspicious",
                            "evidence_type": "algorithmic_indicator",
                            "description": "Attempted non-zero score impact",
                            "score_impact": -0.9,
                        }
                    ],
                )

        raw = _make_textured_image("PNG")
        with Image.open(BytesIO(raw)) as img:
            rgb = img.convert("RGB")
            ctx = ImageAnalysisContext(
                raw_bytes=raw,
                sha256=compute_sha256_hex(raw),
                image_format="PNG",
                width=rgb.width,
                height=rgb.height,
                rgb_image=rgb,
            )
            reg = ForensicAnalyzerRegistry([_ExplodingAnalyzer(), _OverclaimingExperimentalAnalyzer()])
            results = reg.run_all(ctx)

        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].status, "error")
        self.assertEqual(results[0].observations[0]["score_impact"], 0.0)
        # Registry MUST clamp experimental analyzer score_impact to 0.0 and evidence_type to experimental_indicator
        self.assertEqual(results[1].status, "ok")
        self.assertEqual(results[1].observations[0]["score_impact"], 0.0)
        self.assertEqual(results[1].observations[0]["evidence_type"], "experimental_indicator")

    def test_experimental_analyzers_preserve_exact_legacy_trust_score_and_feature_flags(self) -> None:
        raw_jpeg = _make_textured_image("JPEG")
        sha = compute_sha256_hex(raw_jpeg)

        with patch.dict(
            os.environ,
            {
                "VERISHADE_ANALYZER_NOISE_RESIDUAL_ENABLED": "false",
                "VERISHADE_ANALYZER_JPEG_GHOST_ENABLED": "false",
                "VERISHADE_ANALYZER_COPY_MOVE_ENABLED": "false",
            },
            clear=False,
        ):
            disabled_out = analyze_image(raw_jpeg, sha, [])
            base_score, base_verdict, _ = trust_engine.evaluate(
                {"mime_type": "image/jpeg", "hashes": {"sha256": sha}},
                disabled_out["findings"],
            )
            self.assertEqual(disabled_out["analyzers"]["noise_residual"]["status"], "skipped")
            self.assertEqual(disabled_out["analyzers"]["jpeg_dqt_ghost"]["status"], "skipped")
            self.assertEqual(disabled_out["analyzers"]["copy_move"]["status"], "skipped")

        with patch.dict(
            os.environ,
            {
                "VERISHADE_ANALYZER_NOISE_RESIDUAL_ENABLED": "true",
                "VERISHADE_ANALYZER_JPEG_GHOST_ENABLED": "true",
                "VERISHADE_ANALYZER_COPY_MOVE_ENABLED": "true",
            },
            clear=False,
        ):
            enabled_out = analyze_image(raw_jpeg, sha, [])
            exp_score, exp_verdict, _ = trust_engine.evaluate(
                {"mime_type": "image/jpeg", "hashes": {"sha256": sha}},
                enabled_out["findings"],
            )

        # Legacy trust score & verdict MUST remain strictly identical!
        self.assertEqual(exp_score, base_score)
        self.assertEqual(exp_verdict, base_verdict)
        self.assertEqual(enabled_out["analyzers"]["noise_residual"]["status"], "ok")
        self.assertEqual(enabled_out["analyzers"]["jpeg_dqt_ghost"]["status"], "ok")
        self.assertGreaterEqual(enabled_out["analyzers"]["jpeg_dqt_ghost"]["metrics"]["dqt_table_count"], 1)
        self.assertIn("noise_residual_heatmap", enabled_out["visualizations"])

    def test_copy_move_is_disabled_by_default_and_opt_in_enforces_zero_impact(self) -> None:
        # Fresh Settings default MUST disable copy-move while keeping noise_residual and jpeg_dqt_ghost enabled
        fresh_cfg = Settings(_env_file=None)
        self.assertTrue(fresh_cfg.VERISHADE_ANALYZER_NOISE_RESIDUAL_ENABLED)
        self.assertTrue(fresh_cfg.VERISHADE_ANALYZER_JPEG_GHOST_ENABLED)
        self.assertFalse(fresh_cfg.VERISHADE_ANALYZER_COPY_MOVE_ENABLED)

        raw_png_clone = _make_textured_image("PNG", clone=True)
        sha = compute_sha256_hex(raw_png_clone)

        # With default config (copy_move disabled), analyzer is skipped and produces no overlay
        with patch.dict(os.environ, {"VERISHADE_ANALYZER_COPY_MOVE_ENABLED": "false"}, clear=False):
            out_default = analyze_image(raw_png_clone, sha, [])
        self.assertEqual(out_default["analyzers"]["copy_move"]["status"], "skipped")
        self.assertIsNone(out_default["artifact_bytes"].get("copy_move_overlay"))
        self.assertNotIn("copy_move_overlay", out_default["visualizations"])

        # Explicit opt-in runs copy_move, produces overlay, and enforces score_impact == 0.0
        with patch.dict(os.environ, {"VERISHADE_ANALYZER_COPY_MOVE_ENABLED": "true"}, clear=False):
            out = analyze_image(raw_png_clone, sha, [])

        self.assertEqual(out["analyzers"]["noise_residual"]["status"], "ok")
        self.assertEqual(out["analyzers"]["jpeg_dqt_ghost"]["status"], "unavailable")
        self.assertIsNotNone(out["artifact_bytes"].get("noise_residual"))

        cm = out["analyzers"]["copy_move"]
        self.assertEqual(cm["status"], "ok")
        self.assertTrue(cm["experimental"])
        self.assertTrue(cm["metrics"]["flagged"])
        self.assertGreaterEqual(cm["metrics"]["matched_clusters"], 1)
        self.assertIsNotNone(out["artifact_bytes"].get("copy_move_overlay"))
        self.assertIn("copy_move_overlay", out["visualizations"])
        for finding in out["findings"]:
            if finding.get("evidence_type") == "experimental_indicator":
                self.assertEqual(finding["score_impact"], 0.0)

        # WebP also runs noise residual cleanly
        raw_webp = _make_textured_image("WEBP")
        out_webp = analyze_image(raw_webp, compute_sha256_hex(raw_webp), [])
        self.assertEqual(out_webp["analyzers"]["noise_residual"]["status"], "ok")

    def test_benchmark_harness_metrics_edge_cases_and_rss_reporting(self) -> None:
        # Zero-positive and zero-negative edge cases return None cleanly without division errors
        empty_m = _compute_classification_metrics(0, 0, 0, 0)
        self.assertIsNone(empty_m["precision"])
        self.assertIsNone(empty_m["recall_tpr"])
        self.assertIsNone(empty_m["f1"])
        self.assertIsNone(empty_m["fpr"])

        report = run_benchmark(seed=202607)
        self.assertEqual(report["benchmark_version"], "7.1.1")
        self.assertGreaterEqual(report["sample_count"], 40)
        mem = report["memory_measurement"]
        self.assertGreater(mem["peak_traced_python_memory_mb"], 0.0)
        self.assertIsNotNone(mem["process_peak_rss_after_mb"])
        self.assertGreater(mem["process_peak_rss_after_mb"], 0.0)
        self.assertIn("tracemalloc", mem["limitation_note"])
        self.assertIn("scope_disclosure", report)
        for name in ("noise_residual", "jpeg_dqt_ghost", "copy_move"):
            self.assertIn(name, report["analyzers"])
            self.assertIn("baseline_metrics", report["analyzers"][name])
            self.assertIn("robustness_metrics", report["analyzers"][name])
            self.assertGreater(report["analyzers"][name]["recall_tpr"], 0.5)


if __name__ == "__main__":
    unittest.main()
