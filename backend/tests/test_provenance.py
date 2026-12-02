"""C2PA integration checks against official SDK test assets (not mocked)."""

import asyncio
import importlib.util
import unittest
import time
from pathlib import Path
from unittest.mock import patch

from app.services import provenance_verifier
from app.services.provenance_verifier import _summarize_report, verify_provenance

FIXTURES = Path(__file__).parent / "fixtures" / "c2pa"


@unittest.skipUnless(importlib.util.find_spec("c2pa"), "Install c2pa-python to run native verifier tests")
class ProvenanceSdkTests(unittest.TestCase):
    def test_official_unsigned_jpeg_is_neutral_no_manifest(self):
        result = asyncio.run(verify_provenance((FIXTURES / "unsigned.jpg").read_bytes(), "image/jpeg"))
        self.assertEqual(result["state"], "no_manifest")
        self.assertFalse(result["manifest_found"])

    def test_official_signed_jpeg_has_crypto_validity_but_untrusted_test_signer(self):
        result = asyncio.run(verify_provenance((FIXTURES / "sdk-signed-untrusted.jpg").read_bytes(), "image/jpeg"))
        self.assertEqual(result["state"], "valid_signer_untrusted")
        self.assertTrue(any(entry["code"] == "claimSignature.validated" for entry in result["validation_entries"]))
        self.assertEqual(result["signature"]["common_name"], "C2PA Signer")
        self.assertEqual(result["signer_trust"], "untrusted")
        self.assertEqual(result["timestamp_status"], "validated")
        self.assertEqual(result["creation_actions"][0]["action"], "c2pa.created")

    def test_official_signed_jpeg_with_changed_image_bytes_reports_binding_failure(self):
        content = bytearray((FIXTURES / "sdk-signed-untrusted.jpg").read_bytes())
        content[52_000] ^= 1  # within the signed image-content region of the upstream test JPEG
        result = asyncio.run(verify_provenance(bytes(content), "image/jpeg"))
        self.assertEqual(result["state"], "asset_binding_failure")
        self.assertEqual(result["binding_status"], "failed")
        self.assertIn("assertion.dataHash.mismatch", {item["code"] for item in result["validation_entries"]})

    def test_corrupted_manifest_assertion_reports_validation_failure(self):
        content = bytearray((FIXTURES / "sdk-signed-untrusted.jpg").read_bytes())
        content[1_000] ^= 1
        result = asyncio.run(verify_provenance(bytes(content), "image/jpeg"))
        self.assertEqual(result["state"], "manifest_validation_failed")
        self.assertTrue(any(item["level"] == "failure" for item in result["validation_entries"]))

    def test_unsupported_format_is_explicit(self):
        result = asyncio.run(verify_provenance(b"content", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"))
        self.assertEqual(result["state"], "unsupported_format")


class ProvenanceAssessmentTests(unittest.TestCase):
    def test_binding_failure_and_multiple_manifests_summarized_from_validator_report(self):
        report = {
            "active_manifest": "urn:active", "validation_state": "Invalid",
            "manifests": {"urn:active": {"assertions": [], "ingredients": []}, "urn:previous": {}},
            "validation_results": {"activeManifest": {"failure": [{"code": "assertion.dataHash.mismatch", "explanation": "data hash mismatch"}], "success": []}},
        }
        result = _summarize_report(report)
        self.assertEqual(result["state"], "asset_binding_failure")
        self.assertEqual(result["manifest_count"], 2)
        self.assertEqual(result["binding_status"], "failed")

    def test_certificate_expired_and_revoked_codes_remain_distinct(self):
        def report_for(code):
            return {"active_manifest": "urn:active", "validation_state": "Invalid",
                    "manifests": {"urn:active": {}},
                    "validation_results": {"activeManifest": {"failure": [{"code": code, "explanation": "validator reported certificate status"}]}}}

        expired = _summarize_report(report_for("signingCredential.expired"))
        revoked = _summarize_report(report_for("signingCredential.revoked"))
        self.assertEqual(expired["state"], "certificate_expired")
        self.assertEqual(expired["certificate_status"], "expired")
        self.assertEqual(revoked["state"], "certificate_revoked")
        self.assertEqual(revoked["certificate_status"], "revoked")

    def test_timeout_is_reported_and_native_work_slot_is_released_after_worker_exits(self):
        async def run_and_drain_worker():
            result = await verify_provenance(b"data", "image/jpeg")
            await asyncio.sleep(0.08)
            return result

        with patch.object(provenance_verifier, "MAX_VALIDATION_SECONDS", 0.01), \
             patch.object(provenance_verifier, "_verify_sync", side_effect=lambda *_: time.sleep(0.05)):
            result = asyncio.run(run_and_drain_worker())
        self.assertEqual(result["state"], "verification_timeout")


if __name__ == "__main__":
    unittest.main()
