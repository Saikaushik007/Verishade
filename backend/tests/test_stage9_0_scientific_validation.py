"""Automated regression tests for Stage 9.0 Scientific Validation & Calibration Suite."""

from __future__ import annotations

import os
import sys
import unittest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.config import get_settings
from benchmarks.scientific_validation import (
    DEFAULT_SEED,
    PHASH_SWEEP_THRESHOLDS,
    format_markdown_report,
    generate_hard_negative_controls,
    run_scientific_validation,
)


class TestStage90ScientificValidation(unittest.TestCase):
    def test_hard_negative_controls_cover_all_five_adversarial_classes(self):
        controls = generate_hard_negative_controls(seed=DEFAULT_SEED)
        self.assertEqual(len(controls), 5)
        self.assertEqual(
            {c.control_type for c in controls},
            {"mixed_texture", "periodic_grid", "high_contrast_edges", "social_resave", "high_iso_noise"},
        )
        for ctrl in controls:
            self.assertEqual(ctrl.image_format, "JPEG")
            self.assertGreater(len(ctrl.image_bytes), 500)

    def test_scientific_validation_is_deterministic_and_preserves_safe_defaults(self):
        r1 = run_scientific_validation(seed=DEFAULT_SEED)
        r2 = run_scientific_validation(seed=DEFAULT_SEED)

        # Strip timing-only field before strict determinism comparison
        r1_cmp = {**r1, "ela_calibration": {k: v for k, v in r1["ela_calibration"].items() if k != "median_latency_ms"}}
        r2_cmp = {**r2, "ela_calibration": {k: v for k, v in r2["ela_calibration"].items() if k != "median_latency_ms"}}
        self.assertEqual(r1_cmp, r2_cmp)

        # Verify production copy-move default remains False (no env leakage)
        self.assertFalse(get_settings().VERISHADE_ANALYZER_COPY_MOVE_ENABLED)

        # Verify pigeonhole 4x16-bit band recall invariant for d <= 3
        band_recall = r1["phash_calibration"]["band_recall"]
        self.assertGreater(band_recall["d_le_3_pairs"], 0)
        self.assertEqual(band_recall["d_le_3_band_recall"], 1.0)

        # Verify threshold sweep covers all configured thresholds
        swept = tuple(row["threshold_d"] for row in r1["phash_calibration"]["threshold_sweep"])
        self.assertEqual(swept, PHASH_SWEEP_THRESHOLDS)

        # Verify all experimental analyzers retain 0.0 trust-score impact and copy_move exposes periodic FP
        exp = r1["experimental_hard_negatives"]
        for name in ("noise_residual", "jpeg_dqt_ghost", "copy_move"):
            self.assertEqual(exp[name]["trust_score_impact"], 0.0)
            self.assertEqual(exp[name]["total_controls"], 5)
        self.assertTrue(exp["copy_move"]["by_control"]["periodic_grid"]["flagged"])
        self.assertGreater(exp["copy_move"]["hard_negative_fpr"], 0.0)

        # Markdown report renders cleanly with limitations
        md = format_markdown_report(r1)
        self.assertIn("Scientific Validation & Calibration Report", md)
        self.assertIn("Scientific Limitations", md)


if __name__ == "__main__":
    unittest.main()
