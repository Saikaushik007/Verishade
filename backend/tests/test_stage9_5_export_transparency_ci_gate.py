"""Automated tests for Stage 9.5 Export Transparency Alignment & CI Calibration Drift Gate."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import copy
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

from starlette.requests import Request as StarletteRequest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO_ROOT = os.path.abspath(os.path.join(BACKEND_DIR, ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
for p in (BACKEND_DIR, SCRIPTS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import verify_evidence_package as verifier  # noqa: E402
from app.models.analysis import AnalysisResult, EvidenceItem  # noqa: E402
from app.models.security import UserPublic  # noqa: E402
from app.services.artifact_vault import store_artifact  # noqa: E402
from app.services.evidence_package import (  # noqa: E402
    VALIDATION_DISCLOSURE_FILENAME,
    cleanup_temp_file,
    export_case_evidence_package,
)
from app.services.report import create_pdf_report  # noqa: E402
from app.services.validation_summary import get_forensic_validation_summary  # noqa: E402
from benchmarks.statistical_benchmark import run_statistical_benchmark  # noqa: E402
from benchmarks.validation_registry import (  # noqa: E402
    evaluate_calibration_drift,
    main as validation_cli_main,
)
from tests._memory_db import MemoryDatabase  # noqa: E402

BASELINE_PATH = os.path.join(
    BACKEND_DIR, "benchmarks", "baselines", "stage9_1_synthetic_baseline.json"
)


def _sample_analysis_result() -> AnalysisResult:
    return AnalysisResult(
        id="inv-stage95-pdf",
        filename="sample.jpg",
        file_type="image/jpeg",
        upload_timestamp=datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc),
        trust_score=62.0,
        verdict="Inconclusive",
        evidence_chain=[
            EvidenceItem(
                category="Image structure",
                status="verified",
                description="Valid JPEG container",
                score_impact=0.0,
            )
        ],
        transformations=[],
        metadata={"hashes": {"sha256": "a" * 64, "md5": "b" * 32}},
        processed_time=0.1234,
    )


def _extract_pdf_text_streams(pdf_bytes: bytes) -> str:
    """Decompress FlateDecode PDF streams via stdlib zlib to verify rendered text content."""
    chunks: list[str] = []
    pos = 0
    while True:
        start = pdf_bytes.find(b"stream", pos)
        if start == -1:
            break
        stream_start = start + len(b"stream")
        if pdf_bytes[stream_start : stream_start + 2] == b"\r\n":
            stream_start += 2
        elif pdf_bytes[stream_start : stream_start + 1] == b"\n":
            stream_start += 1
        end = pdf_bytes.find(b"endstream", stream_start)
        if end == -1:
            break
        raw_stream = pdf_bytes[stream_start:end].strip()
        decoded = raw_stream
        if decoded.endswith(b"~>"):
            try:
                decoded = base64.a85decode(decoded, adobe=True)
            except ValueError:
                pass
        try:
            chunks.append(zlib.decompress(decoded).decode("latin-1", errors="ignore"))
        except zlib.error:
            chunks.append(decoded.decode("latin-1", errors="ignore"))
        pos = end + len(b"endstream")
    return "\n".join(chunks)


class TestStage95PdfDisclosure(unittest.TestCase):
    def test_pdf_includes_validation_disclosure_and_preserves_trust_score(self):
        result = _sample_analysis_result()
        orig_score = result.trust_score
        orig_verdict = result.verdict

        pdf_bytes = create_pdf_report(result)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 1500)
        rendered = _extract_pdf_text_streams(pdf_bytes)
        self.assertIn("Scientific Validation", rendered)
        self.assertIn("exploratory_synthetic", rendered)
        self.assertIn("independent_external_samples = 0", rendered)
        self.assertIn("JPEG Error Level Analysis", rendered)
        self.assertIn("Copy-Move Region Similarity Analyzer", rendered)
        # Trust score and verdict untouched
        self.assertEqual(result.trust_score, orig_score)
        self.assertEqual(result.verdict, orig_verdict)

    def test_pdf_handles_unavailable_disclosure_and_escapes_dynamic_text(self):
        result = _sample_analysis_result()
        # Unavailable disclosure path must not fail PDF generation and must render explicit unavailable text
        with patch("app.services.report.get_forensic_validation_summary", side_effect=RuntimeError("unavailable")):
            fallback_pdf = create_pdf_report(result)
            self.assertTrue(fallback_pdf.startswith(b"%PDF-"))
            self.assertIn("Scientific validation disclosure is currently unavailable", _extract_pdf_text_streams(fallback_pdf))

        # Special XML characters in dynamic disclosure strings must be safely escaped
        summary = get_forensic_validation_summary()
        summary_with_xml = summary.model_copy(
            update={
                "scientific_disclosures": ["Risk <high> & 'quotes' > check"],
            }
        )
        with patch("app.services.report.get_forensic_validation_summary", return_value=summary_with_xml):
            escaped_pdf = create_pdf_report(result)
            self.assertTrue(escaped_pdf.startswith(b"%PDF-"))


class TestStage95PortablePackageDisclosure(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        self.tmp_vault = tempfile.TemporaryDirectory()
        self._prev_vault = os.environ.get("VERISHADE_VAULT_LOCAL_DIR")
        os.environ["VERISHADE_VAULT_LOCAL_DIR"] = self.tmp_vault.name

    def tearDown(self):
        if self._prev_vault is None:
            os.environ.pop("VERISHADE_VAULT_LOCAL_DIR", None)
        else:
            os.environ["VERISHADE_VAULT_LOCAL_DIR"] = self._prev_vault
        self.tmp_vault.cleanup()

    def test_portable_package_contains_hashed_disclosure_and_detects_tampering(self):
        now = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
        owner = UserPublic(
            id="owner-s95",
            email="s95@verishade.test",
            full_name="Stage 9.5 Analyst",
            role="analyst",
            is_active=True,
            email_verified=True,
            created_at=now,
            updated_at=now,
        )
        self.db.cases.records.append(
            {
                "_id": "case-s95",
                "owner_id": owner.id,
                "title": "Stage 9.5 Export Case",
                "status": "open",
                "created_at": now,
                "updated_at": now,
            }
        )
        preview_bytes = b"\xff\xd8\xff\xe0stage95-preview\xff\xd9"
        preview_ref = asyncio.run(store_artifact(preview_bytes, content_type="image/jpeg", artifact_kind="preview"))
        self.db.analyses.records.append(
            {
                "_id": "inv-s95-1",
                "owner_id": owner.id,
                "case_id": "case-s95",
                "filename": "photo.jpg",
                "file_type": "image/jpeg",
                "upload_timestamp": now,
                "trust_score": 58.0,
                "verdict": "Inconclusive",
                "evidence_chain": [],
                "transformations": [],
                "metadata": {"hashes": {"sha256": hashlib.sha256(preview_bytes).hexdigest()}},
                "artifacts": {"preview": preview_ref},
                "correlation": {},
                "provenance": {"manifest_found": False},
                "discovery": {},
            }
        )
        req = StarletteRequest(
            {"type": "http", "method": "POST", "path": "/api/v1/cases/case-s95/export-package", "headers": []}
        )
        exported = asyncio.run(
            export_case_evidence_package(
                self.db,
                "case-s95",
                user=owner,
                request=req,
                package_id="pkg-s95-001",
                exported_at=now,
            )
        )
        try:
            # 1. Offline Level-1 verifier passes cleanly
            ver = verifier.verify_evidence_package(exported.temp_path)
            self.assertTrue(ver["valid"], ver)

            # 2. validation_disclosure.json exists, matches manifest SHA-256, and leaks no local paths
            with zipfile.ZipFile(exported.temp_path, "r") as zf:
                self.assertIn(VALIDATION_DISCLOSURE_FILENAME, zf.namelist())
                disc_bytes = zf.read(VALIDATION_DISCLOSURE_FILENAME)
                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))

            disc_entry = next(f for f in manifest["files"] if f["path"] == VALIDATION_DISCLOSURE_FILENAME)
            self.assertEqual(disc_entry["role"], "validation_disclosure")
            self.assertEqual(disc_entry["content_type"], "application/json")
            self.assertEqual(disc_entry["sha256"], hashlib.sha256(disc_bytes).hexdigest())

            disc_doc = json.loads(disc_bytes.decode("utf-8"))
            self.assertEqual(disc_doc["overall_evaluation_status"], "exploratory_synthetic")
            self.assertEqual(disc_doc["independent_external_samples"], 0)
            self.assertNotIn("C:\\", disc_bytes.decode("utf-8"))
            self.assertNotIn("/Users/", disc_bytes.decode("utf-8"))

            # 3. Tampering with validation_disclosure.json causes offline verifier to fail
            with tempfile.TemporaryDirectory() as tmpdir:
                tampered_zip = os.path.join(tmpdir, "tampered.zip")
                with zipfile.ZipFile(exported.temp_path, "r") as zin, zipfile.ZipFile(tampered_zip, "w") as zout:
                    for info in zin.infolist():
                        data = zin.read(info.filename)
                        if info.filename == VALIDATION_DISCLOSURE_FILENAME:
                            data = data.replace(b"exploratory_synthetic", b"external_validated___")
                        zout.writestr(info, data)
                tamper_res = verifier.verify_evidence_package(tampered_zip)
                self.assertFalse(tamper_res["valid"])
                self.assertEqual(len(tamper_res["modified_files"]), 1)
                self.assertEqual(tamper_res["modified_files"][0]["path"], VALIDATION_DISCLOSURE_FILENAME)
        finally:
            cleanup_temp_file(exported.temp_path)


class TestStage95CiCalibrationBaselineAndDriftGate(unittest.TestCase):
    def test_committed_baseline_exists_and_drift_gate_enforces_exit_codes(self):
        self.assertTrue(os.path.isfile(BASELINE_PATH), f"Missing baseline: {BASELINE_PATH}")
        baseline = json.loads(Path(BASELINE_PATH).read_text(encoding="utf-8"))
        self.assertEqual(baseline["experiment_metadata"]["evaluation_status"], "exploratory_synthetic")
        self.assertEqual(baseline["dataset_governance"]["independent_external_samples"], 0)

        # Fresh Stage 9.1 run matches committed baseline cleanly (exit 0)
        candidate = run_statistical_benchmark()
        drift_ok = evaluate_calibration_drift(baseline, candidate)
        self.assertTrue(drift_ok["passed"], drift_ok)
        self.assertEqual(drift_ok["status"], "passed")

        # Simulated FPR regression exits 2; incompatible manifest exits 1; NaN fails closed (exit 2)
        regressed = copy.deepcopy(candidate)
        regressed["splits"]["evaluation"]["noise_residual"]["overall"]["fpr"] = 0.25
        incompat = copy.deepcopy(candidate)
        incompat["experiment_metadata"]["manifest_sha256"] = "0" * 64
        nan_cand = copy.deepcopy(candidate)
        nan_cand["splits"]["evaluation"]["ela_core_jpeg"]["overall"]["recall_tpr"] = None

        with tempfile.TemporaryDirectory() as tmpdir:
            p_cand = os.path.join(tmpdir, "cand.json")
            p_reg = os.path.join(tmpdir, "reg.json")
            p_bad = os.path.join(tmpdir, "bad.json")
            p_nan = os.path.join(tmpdir, "nan.json")
            for path, payload in (
                (p_cand, candidate),
                (p_reg, regressed),
                (p_bad, incompat),
                (p_nan, nan_cand),
            ):
                Path(path).write_text(json.dumps(payload), encoding="utf-8")

            out0, err0 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out0), contextlib.redirect_stderr(err0):
                rc0 = validation_cli_main(["--check-drift", BASELINE_PATH, p_cand])
            self.assertEqual(rc0, 0, err0.getvalue())

            out2, err2 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
                rc2 = validation_cli_main(["--check-drift", BASELINE_PATH, p_reg])
            self.assertEqual(rc2, 2)
            self.assertEqual(json.loads(out2.getvalue())["status"], "regression_detected")

            out1, err1 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out1), contextlib.redirect_stderr(err1):
                rc1 = validation_cli_main(["--check-drift", BASELINE_PATH, p_bad])
            self.assertEqual(rc1, 1)
            self.assertEqual(out1.getvalue(), "")

            out_nan, err_nan = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_nan), contextlib.redirect_stderr(err_nan):
                rc_nan = validation_cli_main(["--check-drift", BASELINE_PATH, p_nan])
            self.assertEqual(rc_nan, 2)
            self.assertEqual(json.loads(out_nan.getvalue())["status"], "incomplete_metrics")


if __name__ == "__main__":
    unittest.main()
