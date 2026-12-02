"""Provider unit tests use the documented Google response fixture; no web calls."""

import asyncio
import copy
import json
import os
import time
import types
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from app.services import web_image_discovery as web
from app.services.cross_source_correlation import correlate_cross_source
from app.services.evidence_correlation import correlate_evidence
from app.services.source_context_analyzer import analyze_source_context
from app.services.source_metadata_extractor import safe_source_url
from app.services.temporal_context_analyzer import analyze_temporal_context

FIXTURE = Path(__file__).parent / "fixtures" / "discovery" / "google_web_detection.json"
DOCUMENTED_WEB_DETECTION = json.loads(FIXTURE.read_text(encoding="utf-8"))


class ProviderUnitTests(unittest.TestCase):
    def test_disabled_is_explicit_and_makes_no_provider_call(self):
        with patch.dict(os.environ, {"VERISHADE_WEB_DISCOVERY_ENABLED": "false"}, clear=False), \
             patch.object(web, "_provider_for") as provider:
            result = asyncio.run(web.run_external_discovery(b"private-image"))
        self.assertEqual(result["state"], "disabled")
        self.assertFalse(result["enabled"])
        provider.assert_not_called()

    def test_missing_google_credentials_is_an_unavailable_provider(self):
        class DefaultCredentialsError(Exception):
            pass

        def no_credentials():
            raise DefaultCredentialsError("application default credentials not found")

        provider = web.GoogleVisionWebDetectionProvider(client_factory=no_credentials, image_factory=lambda **kw: kw)
        with self.assertRaises(web.ProviderUnavailable) as error:
            provider.search(b"jpeg")
        self.assertEqual(str(error.exception), "provider_credentials_unavailable")

    def test_missing_provider_credentials_return_unavailable_discovery_state(self):
        with patch.dict(os.environ, {"VERISHADE_WEB_DISCOVERY_ENABLED": "true", "VERISHADE_WEB_DISCOVERY_PROVIDER": "google_vision"}, clear=False), \
             patch.object(web, "_provider_for", side_effect=web.ProviderUnavailable("provider_credentials_unavailable")):
            result = asyncio.run(web.run_external_discovery(b"private-image"))
        self.assertEqual(result["state"], "unavailable")
        self.assertEqual(result["error_code"], "provider_credentials_unavailable")

    def test_documented_google_response_preserves_match_categories_and_deduplicates_pages(self):
        page = copy.deepcopy(DOCUMENTED_WEB_DETECTION["pagesWithMatchingImages"][0])
        duplicate = copy.deepcopy(page)
        duplicate["pageTitle"] = "Alternate provider title"
        duplicate["fullMatchingImages"] = [{"url": "https://example.org/image.jpg"}]
        response = {"webDetection": {**copy.deepcopy(DOCUMENTED_WEB_DETECTION),
                                     "pagesWithMatchingImages": [page, duplicate]}}
        normalized = web.normalize_google_response(response, "2026-12-02T10:00:00+00:00")
        self.assertEqual(len(normalized["sources"]), 1)
        self.assertEqual(set(normalized["sources"][0]["match_types"]), {"partial", "full"})
        self.assertEqual(len(normalized["matches"]["full"]), 1)
        self.assertEqual(len(normalized["matches"]["partial"]), 1)
        self.assertEqual(len(normalized["matches"]["visually_similar"]), 1)
        self.assertIsNone(normalized["sources"][0]["published_at"])
        self.assertEqual(normalized["sources"][0]["provider"], "google_vision")

    def test_empty_provider_response_is_a_valid_empty_search(self):
        normalized = web.normalize_google_response({"webDetection": {}})
        self.assertEqual(normalized["sources"], [])
        self.assertEqual(normalized["matches"], {"full": [], "partial": [], "visually_similar": []})

    def test_missing_dates_remain_unknown_and_only_retrieval_is_timed(self):
        sources = [{"title": "A result", "page_url": "https://example.org/a", "published_at": None, "modified_at": None}]
        analysis = analyze_temporal_context(sources, "2026-12-02T10:00:00+00:00")
        self.assertIsNone(analysis["earliest_discovered_appearance"])
        self.assertEqual(len(analysis["timeline"]), 1)
        self.assertEqual(analysis["timeline"][0]["kind"], "investigation_retrieval")

    def test_context_review_cue_does_not_claim_a_factual_contradiction(self):
        sources = [{"page_url": "https://example.org/a", "title": "Flooding reported in Bangladesh", "description": None}]
        result = analyze_source_context("This photograph shows flooding in Chennai", sources)
        self.assertEqual(result["state"], "review_indicators_found")
        self.assertEqual(result["findings"][0]["type"], "context_mismatch_indicator")
        self.assertIn("does not establish a factual contradiction", result["findings"][0]["explanation"])

    def test_source_description_can_supply_a_review_cue_without_being_promoted_to_contradiction(self):
        result = analyze_source_context("This photo shows a flood in Chennai", [{
            "page_url": "https://example.org/a", "title": "Archived flood coverage",
            "description": "Flood event photographed in Bangladesh during 2022.",
        }])
        self.assertEqual(result["state"], "review_indicators_found")
        self.assertEqual(result["findings"][0]["evidence_type"], "uncertain")

    def test_source_urls_reject_local_and_non_web_targets(self):
        self.assertIsNone(safe_source_url("https://127.0.0.1/private"))
        self.assertIsNone(safe_source_url("https://internal.local/path"))
        self.assertIsNone(safe_source_url("file:///etc/passwd"))
        self.assertEqual(safe_source_url("https://example.org/article"), "https://example.org/article")

    def test_google_provider_uses_binary_image_input_and_maps_rate_limit(self):
        class ResourceExhausted(Exception):
            pass

        class Client:
            def web_detection(self, *, image, timeout):
                self.image = image
                self.timeout = timeout
                raise ResourceExhausted("quota")

            def close(self):
                self.closed = True

        client = Client()
        provider = web.GoogleVisionWebDetectionProvider(lambda: client, lambda **kwargs: kwargs)
        with self.assertRaises(web.ProviderFailure) as error:
            provider.search(b"binary-preview")
        self.assertEqual(error.exception.code, "provider_rate_limited")
        self.assertEqual(client.image["content"], b"binary-preview")
        self.assertEqual(client.timeout, web.PROVIDER_TIMEOUT_SECONDS)
        self.assertTrue(client.closed)

    def test_invalid_provider_response_is_not_treated_as_empty_success(self):
        class Client:
            def web_detection(self, **_kwargs):
                return {"error": {"message": "malformed response"}}

            def close(self):
                pass

        provider = web.GoogleVisionWebDetectionProvider(lambda: Client(), lambda **kwargs: kwargs)
        with self.assertRaises(web.ProviderFailure) as error:
            provider.search(b"binary")
        self.assertEqual(error.exception.code, "provider_invalid_response")

    def test_timeout_returns_failed_status_without_leaking_worker_slot(self):
        class SlowProvider:
            def search(self, _image):
                time.sleep(0.04)
                return web.normalize_google_response({"webDetection": {}})

        async def run_and_wait_for_worker():
            result = await web.run_external_discovery(b"image")
            await asyncio.sleep(0.06)
            return result

        with patch.dict(os.environ, {"VERISHADE_WEB_DISCOVERY_ENABLED": "true", "VERISHADE_WEB_DISCOVERY_PROVIDER": "google_vision"}, clear=False), \
             patch.object(web, "PROVIDER_TIMEOUT_SECONDS", 0.01), \
             patch.object(web, "_provider_for", return_value=SlowProvider()):
            result = asyncio.run(run_and_wait_for_worker())
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["error_code"], "provider_timeout")

    def test_cross_source_correlation_keeps_external_and_phase2_phase3_signals_separate(self):
        normalized = web.normalize_google_response({"webDetection": DOCUMENTED_WEB_DETECTION})
        discovery = {**normalized, "state": "completed", "provider": "google_vision",
                     "executed_at": "2026-12-02T10:00:00+00:00", "timeline": {"publication_date_count": 0}}
        result = correlate_cross_source(discovery=discovery,
                                        local_matches=[{"match_type": "visually_similar", "filename": "case.jpg"}],
                                        provenance={"state": "valid_signer_untrusted"},
                                        phase_evidence=[{"category": "ELA", "evidence_type": "algorithmic_indicator",
                                                         "description": "An ELA tile deviation is present."}])
        self.assertTrue(any(item["evidence_type"] == "full_match" for item in result["supporting_evidence"]))
        self.assertTrue(any(item["evidence_type"] == "visually_similar" for item in result["uncertain_findings"]))
        self.assertTrue(any(item["source"] == "c2pa_provenance" for item in result["supporting_evidence"]))
        self.assertTrue(any(item["source"] == "phase2_forensics" for item in result["uncertain_findings"]))
        self.assertTrue(result["missing_information"])

    def test_existing_evidence_correlation_exposes_phase4_groups(self):
        result = correlate_evidence([], {"state": "no_manifest"}, {"state": "completed", "matches": {}, "sources": []})
        self.assertIn("cross_source", result)
        self.assertTrue(result["cross_source"]["missing_information"])

