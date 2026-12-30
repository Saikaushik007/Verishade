import asyncio
import json
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from app.routers.auth import get_current_user
from main import app
from app.models.security import UserPublic
from app.services.closure_certificate import (
    MAX_CERTIFICATE_BYTES,
    build_closure_certificate,
    verify_closure_certificate,
)
from app.services.package_signing import PackageSigningContext
from tests.test_stage5_ownership_and_cases import MemoryDatabase


class Phase1212ClosureCertificateTests(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        self.owner = UserPublic(
            id="user-owner",
            email="owner@example.com",
            full_name="Owner",
            created_at="2026-12-30T00:00:00Z",
            updated_at="2026-12-30T00:00:00Z",
        )
        self.other = UserPublic(
            id="user-other",
            email="other@example.com",
            full_name="Other",
            created_at="2026-12-30T00:00:00Z",
            updated_at="2026-12-30T00:00:00Z",
        )
        self.current_user = self.owner

        app.dependency_overrides[get_current_user] = lambda: self.current_user
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()

    def _seed_closed_case(self, case_id="case-cert-1", *, with_evidence=True):
        async def _seed():
            await self.db.cases.insert_one({
                "_id": case_id,
                "owner_id": self.owner.id,
                "title": "Certificate Test Case",
                "status": "open",
            })
            await self.db.case_notes.insert_one({
                "_id": "note-signoff-1",
                "case_id": case_id,
                "author_id": self.owner.id,
                "content": "[CASE_SIGNOFF:SIGNED_OFF] Ready for closure.",
                "created_at": "2026-12-30T09:00:00Z",
            })
            if with_evidence:
                await self.db.analyses.insert_one({
                    "_id": "ev-1",
                    "case_id": case_id,
                    "sha256": "a" * 64,
                })
        asyncio.run(_seed())

    def test_unsigned_certificate_export_and_verification(self):
        self._seed_closed_case("case-unsigned-1")
        with patch("app.routers.cases.mongodb.require_db", return_value=self.db), \
             patch("app.services.closure_certificate.load_configured_signing_context", return_value=None):
            close_res = self.client.post("/api/v1/cases/case-unsigned-1/close", json={"rationale": "Finalized."})
            self.assertEqual(close_res.status_code, 200)

            cert_res = self.client.get("/api/v1/cases/case-unsigned-1/closure-certificate")
            self.assertEqual(cert_res.status_code, 200)
            cert = cert_res.json()
            self.assertIsNone(cert["signature"])
            self.assertEqual(cert["payload"]["certificate_version"], 1)
            self.assertEqual(cert["payload"]["evidence_references"][0]["integrity_state"], "recorded")

            verify_res = self.client.post(
                "/api/v1/cases/verify-closure-certificate",
                files={"certificate": ("cert.json", json.dumps(cert).encode("utf-8"), "application/json")},
            )
            self.assertEqual(verify_res.status_code, 200)
            self.assertEqual(verify_res.json()["status"], "verified_integrity_unsigned")
            self.assertFalse(verify_res.json()["signed"])

            # Unauthorized user cannot export
            self.current_user = self.other
            unauth_res = self.client.get("/api/v1/cases/case-unsigned-1/closure-certificate")
            self.assertEqual(unauth_res.status_code, 404)

    def test_signed_certificate_cryptographic_verification_and_tamper_detection(self):
        priv = Ed25519PrivateKey.generate()
        pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        ctx = PackageSigningContext(
            private_key=priv,
            public_key_raw=priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            public_key_sha256="b" * 64,
            key_id="ed25519-testkey1",
        )

        self._seed_closed_case("case-signed-1")
        with patch("app.routers.cases.mongodb.require_db", return_value=self.db), \
             patch("app.services.closure_certificate.load_configured_signing_context", return_value=ctx):
            self.client.post("/api/v1/cases/case-signed-1/close", json={"rationale": "Signed closure."})
            cert = self.client.get("/api/v1/cases/case-signed-1/closure-certificate").json()
            self.assertEqual(cert["signature"]["algorithm"], "Ed25519")
            self.assertEqual(cert["signature"]["key_id"], "ed25519-testkey1")

        # Verify with explicit (untrusted) public key PEM
        res_ok = verify_closure_certificate(json.dumps(cert).encode("utf-8"), public_key_pem=pub_pem)
        self.assertEqual(res_ok["status"], "signature_valid_untrusted_key")
        self.assertTrue(res_ok["signed"])

        # Missing public key -> verification_unavailable
        with patch("app.services.closure_certificate.load_configured_signing_context", return_value=None):
            res_missing_key = verify_closure_certificate(json.dumps(cert).encode("utf-8"))
            self.assertEqual(res_missing_key["status"], "verification_unavailable")

        # Tampered snapshot -> snapshot_mismatch
        tampered = json.loads(json.dumps(cert))
        tampered["payload"]["snapshot"]["rationale"] = "Tampered!"
        res_tampered = verify_closure_certificate(json.dumps(tampered).encode("utf-8"), public_key_pem=pub_pem)
        self.assertEqual(res_tampered["status"], "snapshot_mismatch")

        # Invalid signature -> signature_invalid
        bad_sig = json.loads(json.dumps(cert))
        bad_sig["signature"]["signature_b64"] = "AAAA" + bad_sig["signature"]["signature_b64"][4:]
        res_bad_sig = verify_closure_certificate(json.dumps(bad_sig).encode("utf-8"), public_key_pem=pub_pem)
        self.assertEqual(res_bad_sig["status"], "signature_invalid")

        # Unsupported version -> unsupported_version
        bad_ver = json.loads(json.dumps(cert))
        bad_ver["payload"]["certificate_version"] = 99
        res_bad_ver = verify_closure_certificate(json.dumps(bad_ver).encode("utf-8"))
        self.assertEqual(res_bad_ver["status"], "unsupported_version")

    def test_incomplete_evidence_reopen_history_and_malformed_imports(self):
        self._seed_closed_case("case-multi-1", with_evidence=False)
        asyncio.run(self.db.analyses.insert_one({"_id": "ev-nohash", "case_id": "case-multi-1"}))
        with patch("app.routers.cases.mongodb.require_db", return_value=self.db), \
             patch("app.services.closure_certificate.load_configured_signing_context", return_value=None):
            self.client.post("/api/v1/cases/case-multi-1/close", json={"rationale": "First closure."})
            cert0 = self.client.get("/api/v1/cases/case-multi-1/closure-certificate?closure_index=0").json()
            res_inc = verify_closure_certificate(json.dumps(cert0).encode("utf-8"))
            self.assertEqual(res_inc["status"], "incomplete_evidence_references")

            # Reopen and close again -> multiple historical closure records
            self.client.post("/api/v1/cases/case-multi-1/reopen", json={"reason": "New evidence."})
            self.client.post("/api/v1/cases/case-multi-1/close", json={"rationale": "Second closure."})
            cert1 = self.client.get("/api/v1/cases/case-multi-1/closure-certificate?closure_index=1").json()
            self.assertEqual(cert1["payload"]["closure_index"], 1)
            self.assertNotEqual(cert0["payload"]["certificate_id"], cert1["payload"]["certificate_id"])

        # Malformed & oversized imports
        self.assertEqual(verify_closure_certificate(b"{not-json")["status"], "verification_unavailable")
        self.assertEqual(verify_closure_certificate(b"x" * (MAX_CERTIFICATE_BYTES + 1))["status"], "verification_unavailable")


if __name__ == "__main__":
    unittest.main()
