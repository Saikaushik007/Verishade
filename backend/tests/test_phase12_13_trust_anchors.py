import asyncio
import json
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from app.models.security import UserPublic
from app.routers.auth import get_current_user
from app.services.package_signing import PackageSigningContext
from main import app
from tests.test_stage5_ownership_and_cases import MemoryDatabase


class Phase1213TrustAnchorTests(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        self.db.trust_anchors = type(self.db.cases)()
        self.owner = UserPublic(
            id="user-owner",
            email="owner@example.com",
            full_name="Owner",
            role="admin",
            created_at="2026-12-30T00:00:00Z",
            updated_at="2026-12-30T00:00:00Z",
        )
        app.dependency_overrides[get_current_user] = lambda: self.owner
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()

    def _seed_case(self, case_id="case-trust-1"):
        async def _seed():
            await self.db.cases.insert_one({
                "_id": case_id,
                "owner_id": self.owner.id,
                "title": "Trust Anchor Case",
                "status": "open",
            })
            await self.db.case_notes.insert_one({
                "_id": "note-signoff-1",
                "case_id": case_id,
                "author_id": self.owner.id,
                "content": "[CASE_SIGNOFF:SIGNED_OFF] Approved.",
                "created_at": "2026-12-30T09:00:00Z",
            })
            await self.db.analyses.insert_one({
                "_id": "ev-1",
                "case_id": case_id,
                "sha256": "a" * 64,
            })
        asyncio.run(_seed())

    def test_trust_anchor_lifecycle_and_certificate_trust_states(self):
        priv1 = Ed25519PrivateKey.generate()
        pub1_pem = priv1.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
        ctx1 = PackageSigningContext(
            private_key=priv1,
            public_key_raw=priv1.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            public_key_sha256="c" * 64,
            key_id="ed25519-key-v1",
        )

        priv2 = Ed25519PrivateKey.generate()
        pub2_pem = priv2.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("utf-8")

        self._seed_case("case-trust-1")
        with patch("app.routers.cases.mongodb.require_db", return_value=self.db), \
             patch("app.services.closure_certificate.load_configured_signing_context", return_value=ctx1):
            self.client.post("/api/v1/cases/case-trust-1/close", json={"rationale": "Signed."})
            cert = self.client.get("/api/v1/cases/case-trust-1/closure-certificate").json()

        with patch("app.routers.cases.mongodb.require_db", return_value=self.db), \
             patch("app.services.closure_certificate.load_configured_signing_context", return_value=None):
            # 1. Unknown key -> verification_unavailable
            r_unknown = self.client.post(
                "/api/v1/cases/verify-closure-certificate",
                files={"certificate": ("cert.json", json.dumps(cert).encode("utf-8"), "application/json")},
            )
            self.assertEqual(r_unknown.json()["status"], "verification_unavailable")
            self.assertEqual(r_unknown.json()["trust_status"], "unknown_key")

            # 2. Self-supplied untrusted key -> signature_valid_untrusted_key
            r_untrusted = self.client.post(
                "/api/v1/cases/verify-closure-certificate",
                files={
                    "certificate": ("cert.json", json.dumps(cert).encode("utf-8"), "application/json"),
                    "public_key_pem": ("pub.pem", pub1_pem.encode("utf-8"), "application/x-pem-file"),
                },
            )
            self.assertEqual(r_untrusted.json()["status"], "signature_valid_untrusted_key")
            self.assertEqual(r_untrusted.json()["trust_status"], "untrusted_supplied_key")

            # 3. Malformed key registration -> 400
            r_bad_key = self.client.post(
                "/api/v1/cases/trust-anchors",
                json={"key_id": "bad", "public_key_pem": "not-a-pem", "issuer_name": "Test"},
            )
            self.assertEqual(r_bad_key.status_code, 400)

            # 4. Register trusted active key -> verified + trusted_active
            r_reg = self.client.post(
                "/api/v1/cases/trust-anchors",
                json={"key_id": "ed25519-key-v1", "public_key_pem": pub1_pem, "issuer_name": "VeriShade Lab"},
            )
            self.assertEqual(r_reg.status_code, 200)
            r_trusted = self.client.post(
                "/api/v1/cases/verify-closure-certificate",
                files={"certificate": ("cert.json", json.dumps(cert).encode("utf-8"), "application/json")},
            )
            self.assertEqual(r_trusted.json()["status"], "verified")
            self.assertEqual(r_trusted.json()["trust_status"], "trusted_active")

            # 5. Rotate key -> historical cert verifies as signature_valid_retired_key
            r_rot = self.client.post(
                "/api/v1/cases/trust-anchors/rotate",
                json={
                    "retire_key_id": "ed25519-key-v1",
                    "new_key_id": "ed25519-key-v2",
                    "new_public_key_pem": pub2_pem,
                    "issuer_name": "VeriShade Lab",
                },
            )
            self.assertEqual(r_rot.status_code, 200)
            r_retired = self.client.post(
                "/api/v1/cases/verify-closure-certificate",
                files={"certificate": ("cert.json", json.dumps(cert).encode("utf-8"), "application/json")},
            )
            self.assertEqual(r_retired.json()["status"], "signature_valid_retired_key")
            self.assertEqual(r_retired.json()["trust_status"], "trusted_retired")

            # 6. Revoke key -> signature_revoked_key
            r_rev = self.client.post(
                "/api/v1/cases/trust-anchors/ed25519-key-v1/revoke",
                json={"reason": "Key compromised in test."},
            )
            self.assertEqual(r_rev.status_code, 200)
            r_revoked = self.client.post(
                "/api/v1/cases/verify-closure-certificate",
                files={"certificate": ("cert.json", json.dumps(cert).encode("utf-8"), "application/json")},
            )
            self.assertEqual(r_revoked.json()["status"], "signature_revoked_key")
            self.assertEqual(r_revoked.json()["trust_status"], "revoked")


if __name__ == "__main__":
    unittest.main()
