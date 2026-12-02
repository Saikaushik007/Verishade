import copy
import io
import os
import types
import unittest
from pathlib import Path
from unittest.mock import patch, AsyncMock

from fastapi import FastAPI
from fastapi.testclient import TestClient
from PIL import Image

from app.routers import scanner, discovery as discovery_router
from app.services.metadata import metadata_extractor


class Cursor:
    def __init__(self, records, projection):
        self.records = records
        self.projection = projection or {}

    def sort(self, *_args):
        return self

    def limit(self, count):
        self.records = self.records[:count]
        return self

    async def to_list(self, length=None):
        records = copy.deepcopy(self.records[:length])
        if self.projection.get("metadata.forensics.visualizations") == 0:
            for record in records:
                record.get("metadata", {}).get("forensics", {}).pop("visualizations", None)
        return records


class Collection:
    def __init__(self):
        self.records = []

    def find(self, query=None, projection=None):
        query = query or {}
        matches = self.records
        if "file_type" in query:
            prefix = query["file_type"]["$regex"].removeprefix("^")
            matches = [item for item in matches if item.get("file_type", "").startswith(prefix)]
        return Cursor(matches, projection)

    async def find_one(self, query, _projection=None):
        return copy.deepcopy(next((item for item in self.records if item.get("_id") == query.get("_id")), None))

    async def insert_one(self, document):
        self.records.append(copy.deepcopy(document))

    async def update_one(self, query, update):
        record = next((item for item in self.records if item.get("_id") == query.get("_id")), None)
        if record is None:
            return types.SimpleNamespace(matched_count=0, modified_count=0)
        expected = query.get("discovery.state", {}).get("$ne")
        if expected is not None and record.get("discovery", {}).get("state") == expected:
            return types.SimpleNamespace(matched_count=0, modified_count=0)
        for path, value in update.get("$set", {}).items():
            parts = path.split(".")
            target = record
            for part in parts[:-1]:
                target = target.setdefault(part, {})
            target[parts[-1]] = copy.deepcopy(value)
        for path in update.get("$unset", {}):
            parts = path.split(".")
            target = record
            for part in parts[:-1]:
                target = target.get(part, {})
            if isinstance(target, dict):
                target.pop(parts[-1], None)
        return types.SimpleNamespace(matched_count=1, modified_count=1)


def png_bytes(color="navy"):
    image = Image.new("RGB", (128, 96), color)
    stream = io.BytesIO()
    image.save(stream, format="PNG")
    return stream.getvalue()


class ScannerApiIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.collection = Collection()
        self.previous_db = scanner.mongodb.db
        scanner.mongodb.db = types.SimpleNamespace(analyses=self.collection)
        app = FastAPI()
        app.include_router(scanner.router, prefix="/api/v1")
        app.include_router(discovery_router.router, prefix="/api/v1/discovery")
        self.client = TestClient(app)
        self.metadata_patch = patch.object(metadata_extractor, "extract", side_effect=self.fake_metadata)
        self.metadata_patch.start()

    def tearDown(self):
        self.metadata_patch.stop()
        scanner.mongodb.db = self.previous_db

    @staticmethod
    def fake_metadata(content, filename):
        with Image.open(io.BytesIO(content)) as image:
            detected = {"JPEG": "image/jpeg", "PNG": "image/png"}.get(image.format, "application/octet-stream")
        return {"mime_type": detected, "filename": filename, "size": len(content), "exif": {}}

    def upload(self, content=None, filename="sample.png"):
        return self.client.post("/api/v1/scan", files={"file": (filename, content or png_bytes(), "image/png")})

    def test_upload_similarity_visuals_history_and_pdf_flow(self):
        first = self.upload()
        self.assertEqual(first.status_code, 200, first.text)
        first_result = first.json()
        self.assertEqual(first_result["verdict"], "Inconclusive")
        self.assertTrue(first_result["metadata"]["forensics"]["visualizations"]["image_preview"].startswith("data:image/jpeg;base64,"))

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
            no_consent = self.client.post(f"/api/v1/discovery/{scan_id}/run", json={"consent_to_external_processing": False})
            self.assertEqual(no_consent.status_code, 400)
            with patch.object(discovery_router, "run_external_discovery", new_callable=AsyncMock,
                              return_value=copy.deepcopy(discovery_data)) as provider:
                first = self.client.post(f"/api/v1/discovery/{scan_id}/run", json={
                    "consent_to_external_processing": True,
                    "investigator_claim": "This image shows an event in Rio",
                })
                self.assertEqual(first.status_code, 200, first.text)
                self.assertFalse(first.json()["cached"])
                self.assertEqual(first.json()["discovery"]["consent_given"], True)
                self.assertTrue(first.json()["discovery"]["cross_source_correlation"]["supporting_evidence"])
                cached = self.client.post(f"/api/v1/discovery/{scan_id}/run", json={
                    "consent_to_external_processing": True,
                    "investigator_claim": "An archival photograph from Rio",
                })
                self.assertTrue(cached.json()["cached"])
                self.assertEqual(cached.json()["discovery"]["investigator_claim"], "An archival photograph from Rio")
                provider.assert_awaited_once()

            self.assertEqual(self.client.get(f"/api/v1/discovery/{scan_id}/sources").json()["sources"][0]["domain"], "www.intrepidtravel.com")
            self.assertEqual(self.client.get(f"/api/v1/discovery/{scan_id}/timeline").json()["earliest_discovered_appearance"], None)
            report = self.client.get(f"/api/v1/scan/{scan_id}/report")
            from pypdf import PdfReader
            report_text = " ".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(report.content)).pages)
            self.assertIn("Cross-Source Intelligence", report_text)
            self.assertIn("Rio Carnival", report_text)
            deleted = self.client.delete(f"/api/v1/discovery/{scan_id}")
            self.assertEqual(deleted.status_code, 200)
            record = self.collection.records[0]
            self.assertNotIn("discovery", record)
            self.assertNotIn("cross_source", record["correlation"])


if __name__ == "__main__":
    unittest.main()
