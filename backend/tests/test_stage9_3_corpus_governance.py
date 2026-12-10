"""Automated tests for Stage 9.3 Independent Evaluation Corpus Governance & Ingestion."""

from __future__ import annotations

import contextlib
from dataclasses import replace
from datetime import date
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
from PIL import Image

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.config import get_settings
import benchmarks.corpus_governance as corpus_governance_mod
from benchmarks.corpus_governance import (
    ELIGIBILITY_EXPLORATORY_SYNTHETIC,
    ELIGIBILITY_EXTERNAL_ELIGIBLE,
    ELIGIBILITY_EXTERNAL_PENDING,
    CorpusRegistration,
    CorpusSampleRecord,
    ingest_governed_corpus,
    load_corpus_from_manifest_file,
    validate_corpus_registration,
)
import benchmarks.image_transforms as image_transforms_mod
from benchmarks.image_transforms import TransformStep, apply_transform_chain
from benchmarks.robustness_benchmark import (
    compare_robustness_runs,
    main as robustness_cli_main,
    run_governed_robustness_benchmark,
)
from benchmarks.scientific_validation import _base_scene, _encode_jpeg


def _fixture_jpeg(seed: int, *, manipulated: bool = False) -> bytes:
    rng = np.random.default_rng(seed)
    arr = _base_scene(rng, 256, 192, noise_sigma=3.5)
    if manipulated:
        patch_arr = arr[48:128, 64:160].astype(np.float32)
        arr[48:128, 64:160] = np.clip(
            patch_arr + rng.normal(0.0, 22.0, size=patch_arr.shape).astype(np.float32),
            0,
            255,
        ).astype(np.uint8)
    im = Image.fromarray(arr, mode="RGB")
    try:
        return _encode_jpeg(im, quality=92)
    finally:
        im.close()


def _valid_external_registration(**overrides) -> CorpusRegistration:
    base = CorpusRegistration(
        dataset_id="fixture-ext-corpus-v1",
        dataset_version="1.0.0",
        dataset_name="Test Fixture External Forensics Corpus",
        source_organization="VeriShade Test Fixture Authority",
        source_reference="fixture://local/test-corpus-v1",
        acquisition_date="2026-04-01",
        license_id="CC-BY-4.0",
        license_reference="https://creativecommons.org/licenses/by/4.0/legalcode",
        permitted_uses=("research", "evaluation"),
        redistribution_allowed=False,
        attribution_required=True,
        attribution_text="Test Fixture Authority (2026), CC-BY-4.0",
        access_restrictions="Internal evaluation only; no public redistribution.",
        access_expires_at="2027-12-31",
        consent_required=False,
        consent_evidence_reference=None,
        maintainer="forensics-governance@example.org",
        description="Offline test fixture simulating an independently sourced licensed corpus.",
        intended_evaluation_scope="JPEG recompression and splice robustness",
        registered_at="2026-04-02T00:00:00Z",
        source_origin_type="independent_external",
    )
    return replace(base, **overrides)


def _sample_record(
    sample_id: str,
    image_bytes: bytes | None,
    *,
    split: str = "evaluation",
    is_manipulated: bool = False,
    parent_sample_id: str | None = None,
    root_original_id: str | None = None,
    expected_sha256: str | None = None,
    exclude_reason: str | None = None,
) -> CorpusSampleRecord:
    return CorpusSampleRecord(
        sample_id=sample_id,
        source_record_id=f"src-{sample_id}",
        split=split,
        category="splice" if is_manipulated else "authentic",
        is_manipulated=is_manipulated,
        is_hard_negative=False,
        label_source="fixture_audit_ground_truth",
        image_bytes=image_bytes,
        parent_sample_id=parent_sample_id,
        root_original_id=root_original_id,
        expected_sha256=expected_sha256,
        exclude_reason=exclude_reason,
    )


class TestStage93CorpusRegistrationGovernance(unittest.TestCase):
    def test_valid_external_registration_and_determinism(self):
        reg = _valid_external_registration()
        d1 = validate_corpus_registration(reg, as_of_date=date(2026, 12, 10))
        d2 = validate_corpus_registration(reg, as_of_date=date(2026, 12, 10))
        self.assertEqual(d1, d2)
        self.assertTrue(d1["eligible_for_external_evaluation"])
        self.assertEqual(d1["status"], "eligible")
        self.assertEqual(len(d1["governance_sha256"]), 64)

    def test_missing_ambiguous_or_incompatible_license_and_usage_fail_closed(self):
        # Ambiguous / scraped / unlicensed values rejected
        for bad_lic in ("", "unknown", "publicly-accessible", "all-rights-reserved", "scraped"):
            res = validate_corpus_registration(_valid_external_registration(license_id=bad_lic))
            self.assertFalse(res["eligible_for_external_evaluation"])
            self.assertEqual(res["status"], "rejected")

        # Research-only without 'evaluation' fails closed
        res_only = validate_corpus_registration(_valid_external_registration(permitted_uses=("research",)))
        self.assertFalse(res_only["eligible_for_external_evaluation"])
        self.assertTrue(any("evaluation" in r for r in res_only["reasons"]))

        # redistribution_allowed=True without 'redistribution' in permitted_uses fails closed
        bad_redist = validate_corpus_registration(
            _valid_external_registration(redistribution_allowed=True, permitted_uses=("research", "evaluation"))
        )
        self.assertFalse(bad_redist["eligible_for_external_evaluation"])
        self.assertTrue(any("redistribution" in r for r in bad_redist["reasons"]))

        # Missing attribution_text when attribution_required=True fails closed
        no_attr = validate_corpus_registration(_valid_external_registration(attribution_required=True, attribution_text=" "))
        self.assertFalse(no_attr["eligible_for_external_evaluation"])

        # Missing consent evidence when consent_required=True fails closed
        no_consent = validate_corpus_registration(
            _valid_external_registration(consent_required=True, consent_evidence_reference=None)
        )
        self.assertFalse(no_consent["eligible_for_external_evaluation"])

        # Expired access authorization fails closed
        expired = validate_corpus_registration(
            _valid_external_registration(access_expires_at="2026-01-01"),
            as_of_date=date(2026, 12, 10),
        )
        self.assertFalse(expired["eligible_for_external_evaluation"])
        self.assertTrue(any("expired" in r.lower() for r in expired["reasons"]))

        # Secret/credential pattern in metadata fails closed
        leaked_secret = validate_corpus_registration(
            _valid_external_registration(source_reference="https://example.org?token=ghp_1234567890abcdefghij123456")
        )
        self.assertFalse(leaked_secret["eligible_for_external_evaluation"])
        self.assertTrue(any("secret" in r.lower() for r in leaked_secret["reasons"]))

    def test_synthetic_corpus_never_becomes_externally_eligible(self):
        syn_reg = _valid_external_registration(source_origin_type="synthetic")
        decision = validate_corpus_registration(syn_reg, as_of_date=date(2026, 12, 10))
        self.assertFalse(decision["eligible_for_external_evaluation"])
        self.assertEqual(decision["status"], "ineligible_synthetic")


class TestStage93ControlledIngestionAndLineage(unittest.TestCase):
    def test_hashing_safety_limits_rejected_vs_excluded_accounting(self):
        reg = _valid_external_registration()
        good_auth = _fixture_jpeg(101, manipulated=False)
        good_splice = _fixture_jpeg(102, manipulated=True)

        gif_buf = io.BytesIO()
        Image.new("RGB", (64, 64), (10, 20, 30)).save(gif_buf, format="GIF")

        records = [
            _sample_record("eval-auth-1", good_auth, split="evaluation", is_manipulated=False),
            _sample_record("eval-splice-1", good_splice, split="evaluation", is_manipulated=True),
            _sample_record("eval-excluded", None, split="evaluation", exclude_reason="corrupted_upstream_source"),
            _sample_record("eval-bad-hash", good_auth, split="evaluation", expected_sha256="0" * 64),
            _sample_record("eval-bad-format", gif_buf.getvalue(), split="evaluation"),
            _sample_record("eval-bad-split", good_auth, split="test_unapproved"),
        ]
        report = ingest_governed_corpus(reg, records, as_of_date=date(2026, 12, 10))

        # Rejected samples block external eligibility (fail closed) and are never silently dropped
        self.assertEqual(report["benchmark_eligibility_status"], ELIGIBILITY_EXTERNAL_PENDING)
        self.assertEqual(report["counts"]["submitted"], 6)
        self.assertEqual(report["counts"]["imported"], 2)
        self.assertEqual(report["counts"]["eligible"], 0)
        self.assertEqual(report["eligible_items"], [])
        self.assertEqual(report["counts"]["excluded"], 1)
        self.assertEqual(report["counts"]["rejected"], 3)
        rejected_ids = {r["sample_id"] for r in report["rejected_samples"]}
        self.assertEqual(rejected_ids, {"eval-bad-hash", "eval-bad-format", "eval-bad-split"})
        self.assertEqual(report["excluded_samples"][0]["sample_id"], "eval-excluded")

        # Pixel limit enforced during ingestion
        with patch.object(image_transforms_mod, "MAX_IMAGE_PIXELS", 1000):
            bomb_rep = ingest_governed_corpus(
                reg,
                [_sample_record("bomb-1", good_auth, split="evaluation")],
                as_of_date=date(2026, 12, 10),
            )
            self.assertEqual(bomb_rep["counts"]["rejected"], 1)
            self.assertEqual(bomb_rep["benchmark_eligibility_status"], ELIGIBILITY_EXTERNAL_PENDING)

    def test_cross_split_derivative_leakage_and_duplicate_originals_fail_closed(self):
        reg = _valid_external_registration()
        orig_bytes = _fixture_jpeg(201, manipulated=False)
        deriv = apply_transform_chain(
            orig_bytes,
            [TransformStep("jpeg_recompress", {"quality": 70, "subsampling": 2})],
            source_id="cal-orig-1",
        )

        # Cross-split derivative leakage: original in calibration, recompressed child in evaluation
        leaked_rep = ingest_governed_corpus(
            reg,
            [
                _sample_record("cal-orig-1", orig_bytes, split="calibration"),
                _sample_record(
                    "eval-child-1",
                    deriv.output_bytes,
                    split="evaluation",
                    parent_sample_id="cal-orig-1",
                    root_original_id="cal-orig-1",
                ),
            ],
            as_of_date=date(2026, 12, 10),
        )
        self.assertFalse(leaked_rep["leakage_check"]["leakage_free"])
        self.assertEqual(leaked_rep["leakage_check"]["cross_split_lineage_leakage"], ["cal-orig-1"])
        self.assertEqual(leaked_rep["benchmark_eligibility_status"], ELIGIBILITY_EXTERNAL_PENDING)
        self.assertEqual(leaked_rep["counts"]["eligible"], 0)

        # Duplicate original content under two different sample IDs fails closed
        dup_rep = ingest_governed_corpus(
            reg,
            [
                _sample_record("eval-a", orig_bytes, split="evaluation"),
                _sample_record("eval-b", orig_bytes, split="evaluation"),
            ],
            as_of_date=date(2026, 12, 10),
        )
        self.assertFalse(dup_rep["leakage_check"]["leakage_free"])
        self.assertEqual(dup_rep["benchmark_eligibility_status"], ELIGIBILITY_EXTERNAL_PENDING)

    def test_offline_manifest_loader_rejects_urls_traversal_and_malformed_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            # Malformed JSON
            bad_json = base / "bad.json"
            bad_json.write_text("{broken", encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                load_corpus_from_manifest_file(bad_json)

            # Remote URL forbidden
            url_manifest = base / "url.json"
            url_manifest.write_text(
                json.dumps(
                    {
                        "registration": _valid_external_registration().__dict__,
                        "samples": [
                            {
                                "sample_id": "s1",
                                "source_record_id": "r1",
                                "split": "evaluation",
                                "category": "authentic",
                                "is_manipulated": False,
                                "label_source": "test",
                                "file_path": "https://example.com/image.jpg",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_url:
                load_corpus_from_manifest_file(url_manifest)
            self.assertIn("URI", str(ctx_url.exception))

            # Path traversal forbidden
            trav_manifest = base / "trav.json"
            trav_manifest.write_text(
                json.dumps(
                    {
                        "registration": _valid_external_registration().__dict__,
                        "samples": [
                            {
                                "sample_id": "s1",
                                "source_record_id": "r1",
                                "split": "evaluation",
                                "category": "authentic",
                                "is_manipulated": False,
                                "label_source": "test",
                                "file_path": "../outside.jpg",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_trav:
                load_corpus_from_manifest_file(trav_manifest)
            self.assertIn("escapes", str(ctx_trav.exception))

            # file:// URI scheme and absolute path forbidden
            file_uri_manifest = base / "file_uri.json"
            file_uri_manifest.write_text(
                json.dumps(
                    {
                        "registration": _valid_external_registration().__dict__,
                        "samples": [
                            {
                                "sample_id": "s1",
                                "source_record_id": "r1",
                                "split": "evaluation",
                                "category": "authentic",
                                "is_manipulated": False,
                                "label_source": "test",
                                "file_path": "file:///etc/passwd",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_uri:
                load_corpus_from_manifest_file(file_uri_manifest)
            self.assertIn("URI", str(ctx_uri.exception))

            abs_manifest = base / "abs.json"
            abs_manifest.write_text(
                json.dumps(
                    {
                        "registration": _valid_external_registration().__dict__,
                        "samples": [
                            {
                                "sample_id": "s1",
                                "source_record_id": "r1",
                                "split": "evaluation",
                                "category": "authentic",
                                "is_manipulated": False,
                                "label_source": "test",
                                "file_path": str(base / "img.jpg"),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_abs:
                load_corpus_from_manifest_file(abs_manifest)
            self.assertIn("Absolute", str(ctx_abs.exception))

            # Oversized local file rejected BEFORE read_bytes via MAX_INPUT_BYTES
            local_img = base / "small.jpg"
            local_img.write_bytes(_fixture_jpeg(404))
            size_manifest = base / "size.json"
            size_manifest.write_text(
                json.dumps(
                    {
                        "registration": _valid_external_registration().__dict__,
                        "samples": [
                            {
                                "sample_id": "s1",
                                "source_record_id": "r1",
                                "split": "evaluation",
                                "category": "authentic",
                                "is_manipulated": False,
                                "label_source": "test",
                                "file_path": "small.jpg",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with patch.object(corpus_governance_mod, "MAX_INPUT_BYTES", 64):
                with self.assertRaises(ValueError) as ctx_sz:
                    load_corpus_from_manifest_file(size_manifest)
                self.assertIn("MAX_INPUT_BYTES", str(ctx_sz.exception))

            # Unexpected JSON types (string for boolean or permitted_uses) fail closed
            bad_types_manifest = base / "bad_types.json"
            bad_reg = dict(_valid_external_registration().__dict__)
            bad_reg["redistribution_allowed"] = "false"
            bad_types_manifest.write_text(
                json.dumps({"registration": bad_reg, "samples": []}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_bool:
                load_corpus_from_manifest_file(bad_types_manifest)
            self.assertIn("boolean", str(ctx_bool.exception))

            bad_uses_reg = dict(_valid_external_registration().__dict__)
            bad_uses_reg["permitted_uses"] = "evaluation"
            bad_uses_manifest = base / "bad_uses.json"
            bad_uses_manifest.write_text(
                json.dumps({"registration": bad_uses_reg, "samples": []}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_uses:
                load_corpus_from_manifest_file(bad_uses_manifest)
            self.assertIn("permitted_uses", str(ctx_uses.exception))


class TestStage93GovernedBenchmarkIntegration(unittest.TestCase):
    def test_eligible_fixture_corpus_runs_deterministically_and_preserves_production_defaults(self):
        reg = _valid_external_registration()
        records = [
            _sample_record("cal-auth-1", _fixture_jpeg(301, manipulated=False), split="calibration", is_manipulated=False),
            _sample_record("eval-auth-1", _fixture_jpeg(302, manipulated=False), split="evaluation", is_manipulated=False),
            _sample_record("eval-splice-1", _fixture_jpeg(303, manipulated=True), split="evaluation", is_manipulated=True),
            _sample_record("eval-excluded-1", None, split="evaluation", exclude_reason="duplicate_in_source_archive"),
        ]
        conds = {
            "original": [],
            "jpeg_q60": [TransformStep("jpeg_recompress", {"quality": 60, "subsampling": 2})],
        }

        rep_a = run_governed_robustness_benchmark(reg, records, conditions=conds, as_of_date=date(2026, 12, 10))
        rep_b = run_governed_robustness_benchmark(reg, records, conditions=conds, as_of_date=date(2026, 12, 10))

        self.assertEqual(rep_a["experiment_metadata"], rep_b["experiment_metadata"])
        self.assertEqual(rep_a["experiment_metadata"]["evaluation_status"], ELIGIBILITY_EXTERNAL_ELIGIBLE)
        self.assertEqual(rep_a["corpus_governance"]["counts"]["eligible"], 3)
        self.assertEqual(rep_a["corpus_governance"]["counts"]["excluded"], 1)
        self.assertEqual(rep_a["corpus_governance"]["counts"]["rejected"], 0)
        self.assertEqual(rep_a["corpus_governance"]["counts"]["independent_originals"], 3)

        # Sample-level vs query-level separation preserved
        self.assertEqual(rep_a["robustness_by_condition"]["original"]["measurement_unit"], "sample_level")
        self.assertEqual(
            rep_a["phash_robustness_by_condition"]["by_condition"]["original"]["measurement_unit"],
            "query_level",
        )

        # Stage 9.1/9.2 fail-closed comparison compatibility works on governed reports
        diff = compare_robustness_runs(rep_a, rep_b)
        self.assertFalse(diff["fpr_regression_detected"])

        # Synthetic registration stays exploratory_synthetic even when all metadata is valid
        syn_rep = run_governed_robustness_benchmark(
            _valid_external_registration(source_origin_type="synthetic"),
            records,
            conditions=conds,
            as_of_date=date(2026, 12, 10),
        )
        self.assertEqual(syn_rep["experiment_metadata"]["evaluation_status"], ELIGIBILITY_EXPLORATORY_SYNTHETIC)

        # Comparing exploratory_synthetic against external_evaluation_eligible fails closed!
        with self.assertRaises(ValueError) as ctx:
            compare_robustness_runs(rep_a, syn_rep)
        self.assertIn("evaluation_status", str(ctx.exception))

        # Pending/unlicensed external corpus fails closed without computing misleading external metrics
        unlicensed_rep = run_governed_robustness_benchmark(
            _valid_external_registration(license_id="unknown"),
            records,
            conditions=conds,
            as_of_date=date(2026, 12, 10),
        )
        self.assertEqual(unlicensed_rep["experiment_metadata"]["evaluation_status"], ELIGIBILITY_EXTERNAL_PENDING)
        self.assertEqual(unlicensed_rep["corpus_governance"]["counts"]["eligible"], 0)
        self.assertEqual(unlicensed_rep["robustness_by_condition"], {})

        # Production defaults & experimental trust-score isolation remain untouched
        self.assertFalse(get_settings().VERISHADE_ANALYZER_COPY_MOVE_ENABLED)
        for cond_data in rep_a["robustness_by_condition"].values():
            for name, adata in cond_data["analyzers"].items():
                self.assertEqual(adata["trust_score_impact"], -0.08 if name == "ela_core_jpeg" else 0.0)

    def test_cli_corpus_manifest_fails_closed_on_invalid_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_path = os.path.join(tmpdir, "missing.json")
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = robustness_cli_main(["--corpus-manifest", bad_path])
            self.assertEqual(rc, 1)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertTrue(err_buf.getvalue().strip())


if __name__ == "__main__":
    unittest.main()
