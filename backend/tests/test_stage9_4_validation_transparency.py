"""Automated tests for Stage 9.4 Forensic Validation Cards, Drift Gate & Transparency API."""

from __future__ import annotations

import contextlib
import copy
from datetime import datetime, timezone
import io
import json
import os
import sys
import tempfile
import unittest

from fastapi.testclient import TestClient

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.config import get_settings
from app.models.security import UserPublic
from app.routers.auth import get_current_user
from app.services.validation_summary import get_forensic_validation_summary
from benchmarks.validation_registry import (
    build_validation_cards,
    evaluate_calibration_drift,
    main as validation_cli_main,
)
from main import create_app


def _stat_report(**meta_overrides) -> dict:
    meta = {
        "experiment_id": "exp_91_base",
        "schema_version": "9.1.0",
        "evaluation_status": "exploratory_synthetic",
        "dataset_id": "verishade-synthetic-v9.1",
        "manifest_sha256": "a" * 64,
    }
    meta.update(meta_overrides)
    return {
        "experiment_metadata": meta,
        "splits": {
            "evaluation": {
                "ela_core_jpeg": {
                    "overall": {
                        "positives": 8,
                        "negatives": 13,
                        "recall_tpr": 1.0,
                        "fpr": 0.0,
                        "specificity_tnr": 1.0,
                        "precision": 1.0,
                        "f1": 1.0,
                        "confidence_intervals_95": {
                            "recall_tpr": {"point_estimate": 1.0, "ci95_low": 0.6756, "ci95_high": 1.0, "n": 8},
                            "fpr": {"point_estimate": 0.0, "ci95_low": 0.0, "ci95_high": 0.2281, "n": 13},
                        },
                        "sample_warnings": ["Low positive sample count (n=8 < 10); wide CI."],
                    }
                },
                "noise_residual": {
                    "overall": {
                        "positives": 8,
                        "negatives": 13,
                        "recall_tpr": 1.0,
                        "fpr": 0.0,
                        "specificity_tnr": 1.0,
                        "precision": 1.0,
                        "f1": 1.0,
                        "confidence_intervals_95": {
                            "recall_tpr": {"point_estimate": 1.0, "ci95_low": 0.6756, "ci95_high": 1.0, "n": 8},
                            "fpr": {"point_estimate": 0.0, "ci95_low": 0.0, "ci95_high": 0.2281, "n": 13},
                        },
                        "sample_warnings": [],
                    }
                },
            }
        },
    }


def _rob_report(**meta_overrides) -> dict:
    meta = {
        "experiment_id": "exp_92_base",
        "schema_version": "9.2.0",
        "evaluation_status": "exploratory_synthetic",
        "dataset_id": "verishade-robustness-v9.2",
        "manifest_sha256": "b" * 64,
    }
    meta.update(meta_overrides)
    return {
        "experiment_metadata": meta,
        "robustness_by_condition": {
            "original": {
                "analyzers": {
                    "ela_core_jpeg": {
                        "overall": {"positives": 5, "negatives": 10, "recall_tpr": 1.0, "fpr": 0.0},
                        "not_applicable_count": 0,
                    }
                }
            },
            "screenshot_like_png": {
                "analyzers": {
                    "ela_core_jpeg": {
                        "overall": {"positives": 0, "negatives": 0, "recall_tpr": None, "fpr": None},
                        "not_applicable_count": 15,
                    }
                }
            },
        },
    }


class TestStage94ValidationCards(unittest.TestCase):
    def test_missing_reports_produce_explicit_unavailable_state_not_fabricated_metrics(self):
        cards = build_validation_cards()
        self.assertEqual(cards["overall_evaluation_status"], "unavailable")
        self.assertEqual(cards["external_evaluation_eligibility"], "unavailable")
        self.assertEqual(len(cards["analyzers"]), 4)
        for card in cards["analyzers"]:
            self.assertEqual(card["evidence_state"], "unavailable")
            self.assertEqual(card["measured_results"], [])
            self.assertFalse(card["runtime_configuration"]["enabled_implies_validated"])
            self.assertTrue(card["documented_limitations"])

        # Copy-move remains disabled by default; experimental score_impact remains 0.0
        by_id = {c["analyzer_id"]: c for c in cards["analyzers"]}
        self.assertFalse(by_id["copy_move"]["runtime_configuration"]["enabled"])
        self.assertEqual(by_id["copy_move"]["runtime_configuration"]["trust_score_impact"], 0.0)
        self.assertEqual(by_id["noise_residual"]["runtime_configuration"]["trust_score_impact"], 0.0)
        self.assertEqual(by_id["jpeg_dqt_ghost"]["runtime_configuration"]["trust_score_impact"], 0.0)
        self.assertEqual(by_id["ela_core_jpeg"]["runtime_configuration"]["trust_score_impact"], -0.08)

    def test_cards_preserve_experiment_provenance_and_wilson_cis(self):
        stat = _stat_report()
        cards = build_validation_cards(statistical_report=stat)
        self.assertEqual(cards["overall_evaluation_status"], "exploratory_synthetic")
        self.assertEqual(cards["external_evaluation_eligibility"], "not_evaluated_externally")
        by_id = {c["analyzer_id"]: c for c in cards["analyzers"]}
        ela = by_id["ela_core_jpeg"]
        self.assertEqual(ela["evidence_state"], "measured")
        self.assertEqual(ela["measured_results"][0]["experiment_id"], "exp_91_base")
        self.assertEqual(ela["measured_results"][0]["manifest_sha256"], "a" * 64)
        self.assertIn("recall_tpr", ela["measured_results"][0]["confidence_intervals_95"])
        # Analyzers absent from stat report remain explicitly unavailable
        self.assertEqual(by_id["copy_move"]["evidence_state"], "unavailable")


class TestStage94CalibrationDriftGate(unittest.TestCase):
    def test_passes_on_compatible_reports_and_handles_not_applicable_conditions(self):
        base = _rob_report()
        cand = copy.deepcopy(base)
        res = evaluate_calibration_drift(base, cand)
        self.assertTrue(res["passed"])
        self.assertEqual(res["status"], "passed")
        self.assertEqual(res["regression_count"], 0)
        self.assertEqual(res["unavailable_metric_count"], 0)
        # Non-JPEG screenshot_like_png recorded as not_applicable rather than missing metric
        na_entries = [d for d in res["diagnostics"] if d["status"] == "not_applicable"]
        self.assertEqual(len(na_entries), 1)
        self.assertEqual(na_entries[0]["condition"], "screenshot_like_png")

    def test_detects_fpr_regression_and_tpr_degradation_with_full_diagnostics(self):
        base = _stat_report()
        cand = copy.deepcopy(base)
        cand["splits"]["evaluation"]["noise_residual"]["overall"]["fpr"] = 0.08
        cand["splits"]["evaluation"]["ela_core_jpeg"]["overall"]["recall_tpr"] = 0.80

        res = evaluate_calibration_drift(base, cand, max_fpr_increase=0.0, max_tpr_drop=0.05)
        self.assertFalse(res["passed"])
        self.assertEqual(res["status"], "regression_detected")
        self.assertEqual(res["regression_count"], 2)
        statuses = {(r["analyzer"], r["metric"]): r["status"] for r in res["regressions"]}
        self.assertEqual(statuses[("noise_residual", "fpr")], "fpr_regression")
        self.assertEqual(statuses[("ela_core_jpeg", "recall_tpr")], "tpr_degradation")
        for r in res["regressions"]:
            self.assertIn("baseline_value", r)
            self.assertIn("candidate_value", r)
            self.assertIn("delta", r)
            self.assertIn("tolerance", r)
            self.assertIn("sample_count", r)
            self.assertIn("baseline_ci95", r)

    def test_missing_metric_or_zero_denominator_never_silently_passes(self):
        base = _stat_report()
        cand = copy.deepcopy(base)
        cand["splits"]["evaluation"]["noise_residual"]["overall"]["recall_tpr"] = None
        cand["splits"]["evaluation"]["noise_residual"]["overall"]["positives"] = 0

        res = evaluate_calibration_drift(base, cand)
        self.assertFalse(res["passed"])
        self.assertEqual(res["status"], "incomplete_metrics")
        self.assertEqual(res["unavailable_metric_count"], 1)
        self.assertEqual(res["unavailable_metrics"][0]["metric"], "recall_tpr")

        # NaN / inf metric must also fail closed (never silently pass)
        nan_cand = copy.deepcopy(base)
        nan_cand["splits"]["evaluation"]["noise_residual"]["overall"]["fpr"] = float("nan")
        nan_res = evaluate_calibration_drift(base, nan_cand)
        self.assertFalse(nan_res["passed"])
        self.assertEqual(nan_res["status"], "incomplete_metrics")
        self.assertEqual(nan_res["unavailable_metrics"][0]["metric"], "fpr")

    def test_exact_tolerance_boundaries(self):
        base = _stat_report()
        at_bound = copy.deepcopy(base)
        at_bound["splits"]["evaluation"]["noise_residual"]["overall"]["fpr"] = 0.02
        at_bound["splits"]["evaluation"]["ela_core_jpeg"]["overall"]["recall_tpr"] = 0.95
        ok_res = evaluate_calibration_drift(base, at_bound, max_fpr_increase=0.02, max_tpr_drop=0.05)
        self.assertTrue(ok_res["passed"])

        over_bound = copy.deepcopy(base)
        over_bound["splits"]["evaluation"]["noise_residual"]["overall"]["fpr"] = 0.0201
        over_bound["splits"]["evaluation"]["ela_core_jpeg"]["overall"]["recall_tpr"] = 0.9499
        fail_res = evaluate_calibration_drift(base, over_bound, max_fpr_increase=0.02, max_tpr_drop=0.05)
        self.assertFalse(fail_res["passed"])
        self.assertEqual(fail_res["regression_count"], 2)

    def test_incompatible_manifests_statuses_and_malformed_reports_fail_closed(self):
        base = _stat_report()
        # Manifest mismatch
        with self.assertRaises(ValueError):
            evaluate_calibration_drift(base, _stat_report(manifest_sha256="f" * 64))
        # Evaluation status mismatch
        with self.assertRaises(ValueError):
            evaluate_calibration_drift(base, _stat_report(evaluation_status="external_evaluation_eligible"))
        # Malformed report missing splits/robustness
        bad = {"experiment_metadata": base["experiment_metadata"]}
        with self.assertRaises(ValueError):
            evaluate_calibration_drift(base, bad)

    def test_cli_exit_codes_0_pass_1_error_2_regression(self):
        base = _stat_report()
        regressed = copy.deepcopy(base)
        regressed["splits"]["evaluation"]["noise_residual"]["overall"]["fpr"] = 0.25
        incompat = _stat_report(manifest_sha256="9" * 64)

        with tempfile.TemporaryDirectory() as tmpdir:
            p_base = os.path.join(tmpdir, "base.json")
            p_reg = os.path.join(tmpdir, "reg.json")
            p_bad = os.path.join(tmpdir, "bad.json")
            for p, doc in ((p_base, base), (p_reg, regressed), (p_bad, incompat)):
                with open(p, "w", encoding="utf-8") as fh:
                    json.dump(doc, fh)

            # Pass -> exit 0
            out0, err0 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out0), contextlib.redirect_stderr(err0):
                rc0 = validation_cli_main(["--check-drift", p_base, p_base])
            self.assertEqual(rc0, 0)
            self.assertEqual(err0.getvalue(), "")
            self.assertTrue(json.loads(out0.getvalue())["passed"])

            # Regression -> exit 2
            out2, err2 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
                rc2 = validation_cli_main(["--check-drift", p_base, p_reg])
            self.assertEqual(rc2, 2)
            self.assertFalse(json.loads(out2.getvalue())["passed"])

            # Incompatible -> exit 1, empty stdout
            out1, err1 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out1), contextlib.redirect_stderr(err1):
                rc1 = validation_cli_main(["--check-drift", p_base, p_bad])
            self.assertEqual(rc1, 1)
            self.assertEqual(out1.getvalue(), "")
            self.assertIn("manifest_sha256", err1.getvalue())


class TestStage94ValidationSummaryAPI(unittest.TestCase):
    def test_unauthenticated_rejected_and_authenticated_returns_clean_schema(self):
        app = create_app()
        client = TestClient(app)

        # Unauthenticated request must fail closed with 401
        unauth = client.get("/api/v1/forensics/validation-summary")
        self.assertEqual(unauth.status_code, 401)

        # Authenticated investigator request succeeds
        now = datetime.now(timezone.utc)
        fake_user = UserPublic(
            id="user-stage94",
            email="investigator@verishade.local",
            full_name="Stage 9.4 Investigator",
            role="user",
            is_active=True,
            created_at=now,
            updated_at=now,
        )
        app.dependency_overrides[get_current_user] = lambda: fake_user
        try:
            resp = client.get("/api/v1/forensics/validation-summary")
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertEqual(body["overall_evaluation_status"], "exploratory_synthetic")
            self.assertEqual(body["external_evaluation_eligibility"], "not_evaluated_externally")
            self.assertEqual(body["independent_external_samples"], 0)
            self.assertEqual(len(body["analyzers"]), 4)

            # Verify no local filesystem paths or secrets leaked
            serialized = json.dumps(body)
            self.assertNotIn("C:\\", serialized)
            self.assertNotIn("/Users/", serialized)
            self.assertNotIn("VERISHADE_SECRET_KEY", serialized)

            # Verify production defaults & experimental score_impact isolation
            self.assertFalse(get_settings().VERISHADE_ANALYZER_COPY_MOVE_ENABLED)
            by_id = {a["analyzer_id"]: a for a in body["analyzers"]}
            self.assertFalse(by_id["copy_move"]["runtime_configuration"]["enabled"])
            self.assertEqual(by_id["copy_move"]["runtime_configuration"]["trust_score_impact"], 0.0)
            self.assertEqual(by_id["ela_core_jpeg"]["runtime_configuration"]["trust_score_impact"], -0.08)
        finally:
            app.dependency_overrides.clear()

    def test_service_summary_is_deterministic_and_pure(self):
        s1 = get_forensic_validation_summary().model_dump()
        s2 = get_forensic_validation_summary().model_dump()
        self.assertEqual(s1, s2)


if __name__ == "__main__":
    unittest.main()
