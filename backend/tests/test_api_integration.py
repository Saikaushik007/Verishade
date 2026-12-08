import copy
import io
import os
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from PIL import Image

from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.routers import discovery as discovery_router
from app.services.metadata import metadata_extractor
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


def png_bytes(color="navy"):
    image = Image.new("RGB", (128, 96), color)
    stream = io.BytesIO()
    image.save(stream, format="PNG")
    return stream.getvalue()


class ScannerApiIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        self.collection = self.db.analyses
        self.previous_db = mongodb.db
        self.previous_redis = redis_client.client
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        app = create_app()
        app.router.lifespan_context = None
        self.client = TestClient(app)

        # Register a bootstrap-verified test investigator session
        with patch.dict(
            os.environ,
            {"VERISHADE_INITIAL_ADMIN_EMAIL": "investigator@verishade.test"},
            clear=False,
        ):
            reg = self.client.post(
                "/api/v1/auth/register",
                json={
                    "email": "investigator@verishade.test",
                    "password": "InvestigatorTestPass!2026",
                    "full_name": "Test Investigator",
                },
                headers={"Origin": ORIGIN},
            )
            assert reg.status_code == 201, reg.text
            self.csrf_token = reg.json()["csrf_token"]

        self.metadata_patch = patch.object(metadata_extractor, "extract", side_effect=self.fake_metadata)
        self.metadata_patch.start()

    def tearDown(self):
        self.metadata_patch.stop()
        dev_memory_quota_store.clear()
        mongodb.db = self.previous_db
        redis_client.client = self.previous_redis

    @property
    def unsafe_headers(self) -> dict[str, str]:
        return {"Origin": ORIGIN, "X-CSRF-Token": self.csrf_token}

    @staticmethod
    def fake_metadata(content, filename):
        with Image.open(io.BytesIO(content)) as image:
            detected = {"JPEG": "image/jpeg", "PNG": "image/png"}.get(image.format, "application/octet-stream")
        return {"mime_type": detected, "filename": filename, "size": len(content), "exif": {}}

    def upload(self, content=None, filename="sample.png"):
        return self.client.post(
            "/api/v1/scan",
            files={"file": (filename, content or png_bytes(), "image/png")},
            headers=self.unsafe_headers,
        )

    def test_upload_similarity_visuals_history_and_pdf_flow(self):
        first = self.upload()
        self.assertEqual(first.status_code, 200, first.text)
        first_result = first.json()
        self.assertEqual(first_result["verdict"], "Inconclusive")
        self.assertTrue(first_result["metadata"]["forensics"]["visualizations"]["image_preview"].startswith("data:image/jpeg;base64,"))
        self.assertFalse(first_result["ingestion"]["original_retained"])
        self.assertTrue(first_result["ingestion"]["preview_sha256"])

        second = self.upload()
        self.assertEqual(second.status_code, 200, second.text)
        second_result = second.json()
        self.assertTrue(any(match["match_type"] == "exact" for match in second_result["metadata"]["forensics"]["similarity_matches"]))

        scan_id = first_result["_id"]
        self.assertIn(first_result["provenance"]["state"], {"no_manifest", "verification_unavailable"})
        self.assertEqual(self.client.get(f"/api/v1/provenance/{scan_id}").json()["provenance"]["state"], first_result["provenance"]["state"])
        self.assertEqual(self.client.get(f"/api/v1/provenance/{scan_id}/timeline").json()["timeline"], [])
        self.assertEqual(self.client.get(f"/api/v1/scan/{scan_id}/status").json()["status"], "completed")
        self.assertTrue(self.client.get(f"/api/v1/scan/{scan_id}/evidence").json()["evidence_chain"])
        self.assertTrue(self.client.get(f"/api/v1/scan/{scan_id}/similarity").is_success)
        self.assertTrue(self.client.get(f"/api/v1/scan/{scan_id}/visualizations").json()["image_preview"])
        history = self.client.get("/api/v1/scans").json()
        self.assertEqual(len(history), 2)
        self.assertNotIn("visualizations", history[0]["metadata"]["forensics"])

        report = self.client.get(f"/api/v1/scan/{scan_id}/report")
        self.assertEqual(report.status_code, 200)
        self.assertEqual(report.headers["content-type"], "application/pdf")
        self.assertTrue(report.content.startswith(b"%PDF"))
        from pypdf import PdfReader
        pdf_text = " ".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(report.content)).pages)
        self.assertIn("Digital Provenance", pdf_text)
        self.assertIn("Evidence Ingestion", pdf_text)

    def test_unsupported_and_corrupt_image_uploads_fail_with_client_errors(self):
        unsupported = self.upload(b"text", "payload.txt")
        self.assertEqual(unsupported.status_code, 415)
        corrupt = self.upload(b"not a real png", "broken.png")
        self.assertEqual(corrupt.status_code, 422)

    def test_official_c2pa_asset_uploads_through_provenance_and_pdf_report(self):
        fixture = Path(__file__).parent / "fixtures" / "c2pa" / "sdk-signed-untrusted.jpg"
        response = self.upload(fixture.read_bytes(), "credential.jpg")
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result["provenance"]["state"], "valid_signer_untrusted")
        self.assertEqual(result["provenance"]["signature"]["common_name"], "C2PA Signer")
        self.assertEqual(result["evidence_chain"][-1]["score_impact"], 0.0)
        validation = self.client.get(f"/api/v1/provenance/{result['_id']}/validation").json()
        self.assertEqual(validation["binding_status"], "passed")
        report = self.client.get(f"/api/v1/scan/{result['_id']}/report")
        from pypdf import PdfReader
        text = " ".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(report.content)).pages)
        self.assertIn("Digital Provenance", text)
        self.assertIn("valid_signer_untrusted", text)

    def test_external_discovery_requires_consent_caches_results_correlates_and_deletes(self):
        discovery_data = {
            "enabled": True, "provider": "google_vision", "provider_name": "Google Cloud Vision Web Detection",
            "state": "completed", "executed_at": "2026-12-02T10:00:00+00:00", "source_count": 1,
            "sources": [{"page_url": "https://www.intrepidtravel.com/us/brazil/rio-carnival-122873",
                         "title": "Rio Carnival | Intrepid Travel US", "domain": "www.intrepidtravel.com",
                         "match_types": ["partial"], "matching_image_urls": [], "description": None,
                         "published_at": None, "modified_at": None, "retrieved_at": "2026-12-02T10:00:00+00:00",
                         "provider": "google_vision", "provider_data": {}}],
            "matches": {"full": [{"image_url": "https://images.example.org/a.jpg", "match_type": "full", "provider_match_type": "full_matching_images"}],
                        "partial": [], "visually_similar": []},
            "web_entities": [], "best_guess_labels": [], "context_analysis": {"state": "claim_not_provided", "findings": []},
            "timeline": {"timeline": [{"kind": "investigation_retrieval", "date": "2026-12-02T10:00:00+00:00", "label": "VeriShade retrieved provider results", "source_url": None}],
                         "earliest_discovered_appearance": None, "publication_date_count": 0, "limitations": ["No publication date was returned."]},
            "limitations": ["Provider index is incomplete."],
        }
        with patch.dict(os.environ, {"VERISHADE_WEB_DISCOVERY_ENABLED": "true", "VERISHADE_WEB_DISCOVERY_PROVIDER": "google_vision"}, clear=False):
            uploaded = self.upload()
            self.assertEqual(uploaded.status_code, 200, uploaded.text)
            scan_id = uploaded.json()["_id"]
            no_consent = self.client.post(
                f"/api/v1/discovery/{scan_id}/run",
                json={"consent_to_external_processing": False},
                headers=self.unsafe_headers,
            )
            self.assertEqual(no_consent.status_code, 400)
            with patch.object(discovery_router, "run_external_discovery", new_callable=AsyncMock,
                              return_value=copy.deepcopy(discovery_data)) as provider:
                first = self.client.post(
                    f"/api/v1/discovery/{scan_id}/run",
                    json={
                        "consent_to_external_processing": True,
                        "investigator_claim": "This image shows an event in Rio",
                    },
                    headers=self.unsafe_headers,
                )
                self.assertEqual(first.status_code, 200, first.text)
                self.assertFalse(first.json()["cached"])
                self.assertTrue(first.json()["billable_call"])
                self.assertEqual(first.json()["discovery"]["consent_given"], True)
                self.assertTrue(first.json()["discovery"]["cross_source_correlation"]["supporting_evidence"])
                cached = self.client.post(
                    f"/api/v1/discovery/{scan_id}/run",
                    json={
                        "consent_to_external_processing": True,
                        "investigator_claim": "An archival photograph from Rio",
                    },
                    headers=self.unsafe_headers,
                )
                self.assertTrue(cached.json()["cached"])
                self.assertFalse(cached.json()["billable_call"])
                self.assertEqual(cached.json()["discovery"]["investigator_claim"], "An archival photograph from Rio")
                provider.assert_awaited_once()

            self.assertEqual(self.client.get(f"/api/v1/discovery/{scan_id}/sources").json()["sources"][0]["domain"], "www.intrepidtravel.com")
            self.assertEqual(self.client.get(f"/api/v1/discovery/{scan_id}/timeline").json()["earliest_discovered_appearance"], None)
            report = self.client.get(f"/api/v1/scan/{scan_id}/report")
            from pypdf import PdfReader
            report_text = " ".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(report.content)).pages)
            self.assertIn("Cross-Source Intelligence", report_text)
            self.assertIn("Rio Carnival", report_text)
            deleted = self.client.delete(f"/api/v1/discovery/{scan_id}", headers=self.unsafe_headers)
            self.assertEqual(deleted.status_code, 200)
            record = self.collection.records[0]
            self.assertNotIn("discovery", record)
            self.assertNotIn("cross_source", record["correlation"])


if __name__ == "__main__":
    unittest.main()
