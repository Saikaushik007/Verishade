"""Comprehensive unit, symmetry, concurrency, vault, and API tests for Stage 8.5 Pairwise Evidence Comparison."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.config import get_settings
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services import evidence_comparison as cmp_svc
from app.services.artifact_vault import store_artifact
from app.services.evidence_comparison import build_pairwise_comparison_from_documents
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase

_ORIGIN = {"Origin": "http://localhost:5173"}


def _make_doc(
    inv_id: str,
    *,
    owner_id: str = "user-1",
    case_id: str | None = "case-cmp",
    filename: str | None = None,
    file_type: str = "image/jpeg",
    image_format: str | None = "JPEG",
    width: int | None = 800,
    height: int | None = 600,
    size: int = 4096,
    uploaded_at: datetime | None = None,
    sha256: str | None = None,
    phash: str | None = None,
    exif: dict | None = None,
    ela: dict | None = None,
    dqt_tables: dict | None = None,
    provenance: dict | None = None,
    discovery: dict | None = None,
    artifacts: dict | None = None,
    trust_score: float = 55.0,
) -> dict:
    ts = uploaded_at or datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)
    forensics: dict = {}
    if file_type.startswith("image/"):
        if image_format is not None:
            forensics["format"] = image_format
        if width is not None:
            forensics["width"] = width
        if height is not None:
            forensics["height"] = height
        if phash is not None:
            forensics["perceptual_hash"] = phash
        if exif is not None:
            forensics["exif"] = exif
        if ela is not None:
            forensics["ela"] = ela
        if dqt_tables is not None:
            forensics["analyzers"] = {
                "jpeg_dqt_ghost": {
                    "status": "ok",
                    "metrics": {
                        "dqt_table_count": len(dqt_tables),
                        "dqt_tables": dqt_tables,
                        "luma_mean_q_step": 8.0,
                        "estimated_quality_profile": "high_quality",
                    },
                }
            }
    return {
        "_id": inv_id,
        "owner_id": owner_id,
        "case_id": case_id,
        "filename": filename or f"{inv_id}.jpg",
        "file_type": file_type,
        "upload_timestamp": ts,
        "trust_score": trust_score,
        "verdict": "Inconclusive",
        "metadata": {
            "mime_type": file_type,
            "size": size,
            "hashes": {"sha256": sha256} if sha256 is not None else {},
            "forensics": forensics,
        },
        "provenance": provenance or {"manifest_found": False},
        "discovery": discovery or {},
        "artifacts": artifacts or {},
    }


class TestStage85PairwiseComparisonUnit(unittest.TestCase):
    def setUp(self):
        self.case_doc = {"_id": "case-cmp", "owner_id": "user-1", "title": "Comparison Case", "status": "open"}
        self.base_ts = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)

    def _by_analyzer(self, report) -> dict:
        return {s.analyzer: s for s in report.sections}

    def test_identical_sha_exif_ela_c2pa_and_reverse_order_symmetry(self):
        dqt = {"0": {"min": 1.0, "max": 20.0, "mean": 8.0}}
        ela = {"available": True, "quality": 90, "tile_count": 25, "outlier_tiles": 1, "outlier_ratio": 0.04}
        prov = {
            "manifest_found": True,
            "state": "trusted_signer",
            "signature_status": "validated",
            "signer_trust": "trusted",
            "signature": {"common_name": "Agency A", "issuer": "Root CA", "time": "2026-12-04T09:00:00Z"},
        }
        left = _make_doc(
            "inv-a",
            sha256="a" * 64,
            phash="0000000000000000",
            exif={"Make": "Canon", "Model": "R5", "Software": "Camera", "DateTimeOriginal": "2026:12:04 08:00:00"},
            ela=ela,
            dqt_tables=dqt,
            provenance=prov,
            uploaded_at=self.base_ts,
        )
        right = _make_doc(
            "inv-b",
            sha256="a" * 64,
            phash="0000000000000000",
            exif={"Make": "Canon", "Model": "R5", "Software": "Photoshop", "DateTimeOriginal": "2026:12:04 08:05:00"},
            ela={**ela, "outlier_tiles": 4, "outlier_ratio": 0.16},
            dqt_tables=dqt,
            provenance=prov,
            uploaded_at=self.base_ts + timedelta(seconds=120),
        )

        r_ab = build_pairwise_comparison_from_documents(case_doc=self.case_doc, left_doc=left, right_doc=right)
        r_ba = build_pairwise_comparison_from_documents(case_doc=self.case_doc, left_doc=right, right_doc=left)

        # Symmetry guarantees
        self.assertEqual(r_ab.comparison_id, r_ba.comparison_id)
        self.assertEqual(r_ab.canonical_pair, ("inv-a", "inv-b"))
        self.assertEqual(r_ba.canonical_pair, ("inv-a", "inv-b"))
        self.assertEqual(r_ab.summary.by_status, r_ba.summary.by_status)
        self.assertEqual([s.status for s in r_ab.sections], [s.status for s in r_ba.sections])
        self.assertEqual(r_ab.trust_score_impact, 0.0)

        secs = self._by_analyzer(r_ab)
        self.assertEqual(secs["cryptographic_identity"].status, "match")
        self.assertEqual(secs["perceptual_similarity"].status, "match")
        self.assertEqual(secs["image_metadata"].status, "partial_match")
        self.assertEqual(secs["image_structure"].status, "match")
        self.assertEqual(secs["error_level_analysis"].status, "difference")
        self.assertEqual(secs["error_level_analysis"].details["delta_outlier_ratio"], 0.12)
        self.assertEqual(secs["provenance"].status, "match")
        self.assertEqual(secs["temporal_context"].details["system_recorded"]["delta_seconds"], 120.0)
        self.assertEqual(secs["temporal_context"].details["unauthenticated_metadata"]["delta_seconds"], 300.0)

    def test_different_sha_phash_distance_unverified_c2pa_and_missing_exif(self):
        left = _make_doc(
            "inv-1",
            sha256="1" * 64,
            phash="0000000000000000",
            exif={},
            ela={"available": True, "quality": 90, "tile_count": 20, "outlier_tiles": 0, "outlier_ratio": 0.0},
            provenance={
                "manifest_found": True,
                "signature_status": "valid",  # NOT "validated" -> must not be treated as validated!
                "signature": {"common_name": "Agency A", "issuer": "Root CA"},
            },
        )
        right = _make_doc(
            "inv-2",
            sha256="2" * 64,
            phash="000000000000001f",  # d=5 -> partial_match
            exif={},
            ela={"available": False},
            provenance={"manifest_found": False},
        )
        report = build_pairwise_comparison_from_documents(case_doc=self.case_doc, left_doc=left, right_doc=right)
        secs = self._by_analyzer(report)
        self.assertEqual(secs["cryptographic_identity"].status, "difference")
        self.assertEqual(secs["perceptual_similarity"].status, "partial_match")
        self.assertEqual(secs["perceptual_similarity"].details["hamming_distance"], 5)
        self.assertEqual(secs["image_metadata"].status, "unavailable")  # missing != match
        self.assertEqual(secs["error_level_analysis"].status, "unavailable")
        self.assertEqual(secs["provenance"].status, "difference")
        self.assertIsNone(secs["provenance"].details["left"]["validated_signer"])

    def test_non_image_and_mixed_formats_return_not_comparable(self):
        pdf = _make_doc("inv-pdf", file_type="application/pdf", filename="doc.pdf", sha256="3" * 64)
        png = _make_doc("inv-png", file_type="image/png", image_format="PNG", filename="img.png", sha256="4" * 64, phash="0000000000000000")
        jpeg = _make_doc("inv-jpg", file_type="image/jpeg", image_format="JPEG", filename="img.jpg", sha256="5" * 64, phash="0000000000000000")

        r_pdf_png = build_pairwise_comparison_from_documents(case_doc=self.case_doc, left_doc=pdf, right_doc=png)
        s1 = self._by_analyzer(r_pdf_png)
        self.assertEqual(s1["perceptual_similarity"].status, "not_comparable")
        self.assertEqual(s1["image_metadata"].status, "not_comparable")
        self.assertEqual(s1["image_structure"].status, "not_comparable")
        self.assertEqual(s1["error_level_analysis"].status, "not_comparable")

        r_png_jpg = build_pairwise_comparison_from_documents(case_doc=self.case_doc, left_doc=png, right_doc=jpeg)
        s2 = self._by_analyzer(r_png_jpg)
        self.assertEqual(s2["error_level_analysis"].status, "not_comparable")


class TestStage85PairwiseComparisonAPI(unittest.TestCase):
    def setUp(self):
        self.tmp_vault = tempfile.TemporaryDirectory()
        self._prev_vault_dir = os.environ.get("VERISHADE_VAULT_LOCAL_DIR")
        os.environ["VERISHADE_VAULT_LOCAL_DIR"] = self.tmp_vault.name

        self.db = MemoryDatabase()
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        async def _noop():
            return None

        self._p1 = patch.object(mongodb, "connect", side_effect=_noop)
        self._p2 = patch.object(mongodb, "close", side_effect=_noop)
        self._p3 = patch.object(redis_client, "connect", side_effect=_noop)
        self._p4 = patch.object(redis_client, "close", side_effect=_noop)
        self._p1.start()
        self._p2.start()
        self._p3.start()
        self._p4.start()
        self.app = create_app()

    def tearDown(self):
        self._p4.stop()
        self._p3.stop()
        self._p2.stop()
        self._p1.stop()
        dev_memory_quota_store.clear()
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis
        if self._prev_vault_dir is None:
            os.environ.pop("VERISHADE_VAULT_LOCAL_DIR", None)
        else:
            os.environ["VERISHADE_VAULT_LOCAL_DIR"] = self._prev_vault_dir
        self.tmp_vault.cleanup()

    def _register(self, client: TestClient, email: str, name: str) -> tuple[str, str]:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "StrongComparePassword!2026", "full_name": name},
            headers=_ORIGIN,
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        data = reg.json()
        csrf = data.get("csrf_token") or client.cookies.get(get_settings().CSRF_COOKIE_NAME) or ""
        return data["user"]["id"], csrf

    def test_auth_csrf_isolation_vault_tamper_concurrency_and_trust_score_regression(self):
        with TestClient(self.app) as client_a, TestClient(self.app) as client_b:
            # Unauthenticated -> 401
            self.assertEqual(
                client_a.post(
                    "/api/v1/cases/case-x/compare",
                    json={"left_investigation_id": "inv-1", "right_investigation_id": "inv-2"},
                    headers=_ORIGIN,
                ).status_code,
                401,
            )

            user_a, csrf_a = self._register(client_a, "cmp_a@verishade.test", "Compare A")
            user_b, csrf_b = self._register(client_b, "cmp_b@verishade.test", "Compare B")

            # Missing CSRF -> 403
            self.assertEqual(
                client_a.post(
                    "/api/v1/cases/case-x/compare",
                    json={"left_investigation_id": "inv-1", "right_investigation_id": "inv-2"},
                    headers=_ORIGIN,
                ).status_code,
                403,
            )

            c1 = client_a.post("/api/v1/cases", json={"title": "Cmp Case 1"}, headers={**_ORIGIN, "X-CSRF-Token": csrf_a})
            case_1 = c1.json().get("_id") or c1.json().get("id")
            c2 = client_a.post("/api/v1/cases", json={"title": "Cmp Case 2"}, headers={**_ORIGIN, "X-CSRF-Token": csrf_a})
            case_2 = c2.json().get("_id") or c2.json().get("id")

            # Seed vault-backed artifacts for inv-1 and inv-2
            p1 = asyncio.run(store_artifact(b"\xff\xd8\xff\xe0img1\xff\xd9", content_type="image/jpeg", artifact_kind="preview"))
            p2 = asyncio.run(store_artifact(b"\xff\xd8\xff\xe0img2\xff\xd9", content_type="image/jpeg", artifact_kind="preview"))

            doc1 = _make_doc("inv-1", owner_id=user_a, case_id=case_1, sha256="a" * 64, phash="0000000000000000", artifacts={"preview": p1}, trust_score=64.0)
            doc2 = _make_doc("inv-2", owner_id=user_a, case_id=case_1, sha256="b" * 64, phash="0000000000000003", artifacts={"preview": p2}, trust_score=48.0)
            doc_other_case = _make_doc("inv-c2", owner_id=user_a, case_id=case_2, sha256="c" * 64)
            doc_other_owner = _make_doc("inv-b", owner_id=user_b, case_id=case_1, sha256="d" * 64)
            self.db.analyses.records.extend([doc1, doc2, doc_other_case, doc_other_owner])

            hdr_a = {**_ORIGIN, "X-CSRF-Token": csrf_a}
            hdr_b = {**_ORIGIN, "X-CSRF-Token": csrf_b}

            # Self-comparison -> 422; malformed ID -> 422
            self.assertEqual(
                client_a.post(f"/api/v1/cases/{case_1}/compare", json={"left_investigation_id": "inv-1", "right_investigation_id": "inv-1"}, headers=hdr_a).status_code,
                422,
            )
            self.assertEqual(
                client_a.post(f"/api/v1/cases/{case_1}/compare", json={"left_investigation_id": "bad$id", "right_investigation_id": "inv-2"}, headers=hdr_a).status_code,
                422,
            )

            # Owner isolation -> 404; cross-case -> 404; cross-owner item -> 404
            self.assertEqual(
                client_b.post(f"/api/v1/cases/{case_1}/compare", json={"left_investigation_id": "inv-1", "right_investigation_id": "inv-2"}, headers=hdr_b).status_code,
                404,
            )
            self.assertEqual(
                client_a.post(f"/api/v1/cases/{case_1}/compare", json={"left_investigation_id": "inv-1", "right_investigation_id": "inv-c2"}, headers=hdr_a).status_code,
                404,
            )
            self.assertEqual(
                client_a.post(f"/api/v1/cases/{case_1}/compare", json={"left_investigation_id": "inv-1", "right_investigation_id": "inv-b"}, headers=hdr_a).status_code,
                404,
            )

            # Valid comparison with vault verification succeeds and leaks zero storage keys
            resp = client_a.post(
                f"/api/v1/cases/{case_1}/compare",
                json={"left_investigation_id": "inv-1", "right_investigation_id": "inv-2", "verify_vault_artifacts": True},
                headers=hdr_a,
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            body = resp.json()
            self.assertTrue(body["summary"]["vault_artifacts_verified"])
            self.assertEqual(body["trust_score_impact"], 0.0)
            self.assertNotIn("storage_key", resp.text)
            self.assertTrue(any(a.get("action") == "case.compare_evidence" for a in self.db.audit_logs.records))

            # Trust scores untouched in DB
            self.assertEqual(doc1["trust_score"], 64.0)
            self.assertEqual(doc2["trust_score"], 48.0)

            # Concurrency saturation -> 503 when semaphore exhausted
            saturated = asyncio.Semaphore(0)
            with patch.object(cmp_svc, "_COMPARISON_SEMAPHORE", saturated), patch.object(cmp_svc, "COMPARISON_ACQUIRE_TIMEOUT_SECONDS", 0.05):
                sat_resp = client_a.post(
                    f"/api/v1/cases/{case_1}/compare",
                    json={"left_investigation_id": "inv-1", "right_investigation_id": "inv-2"},
                    headers=hdr_a,
                )
                self.assertEqual(sat_resp.status_code, 503)

            # Tamper with vault file -> verify_vault_artifacts=True fails closed with 500
            sk = p1["storage_key"]
            tampered_path = None
            for root, _dirs, files in os.walk(self.tmp_vault.name):
                for fn in files:
                    if sk in fn or sk.replace("/", os.sep) in os.path.join(root, fn):
                        tampered_path = os.path.join(root, fn)
                        break
            self.assertIsNotNone(tampered_path)
            with open(tampered_path, "wb") as fh:
                fh.write(b"tampered-bytes")

            fail_resp = client_a.post(
                f"/api/v1/cases/{case_1}/compare",
                json={"left_investigation_id": "inv-1", "right_investigation_id": "inv-2", "verify_vault_artifacts": True},
                headers=hdr_a,
            )
            self.assertEqual(fail_resp.status_code, 500)

            # Archived case -> 400
            client_a.patch(f"/api/v1/cases/{case_1}", json={"status": "archived"}, headers=hdr_a)
            self.assertEqual(
                client_a.post(
                    f"/api/v1/cases/{case_1}/compare",
                    json={"left_investigation_id": "inv-1", "right_investigation_id": "inv-2"},
                    headers=hdr_a,
                ).status_code,
                400,
            )


if __name__ == "__main__":
    unittest.main()
