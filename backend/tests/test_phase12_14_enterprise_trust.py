import asyncio
import hashlib
import json
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from app.models.security import UserPublic
from app.routers.auth import get_current_user
from app.services.package_signing import PackageSigningContext
from app.services.trust_bundle import build_trust_bundle, verify_certificate_offline, verify_trust_bundle
from main import app
from tests.test_stage5_ownership_and_cases import MemoryDatabase


class Phase1214EnterpriseTrustTests(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        self.db.trust_anchors = type(self.db.cases)()
        self.admin = UserPublic(
            id="user-admin",
            email="admin@example.com",
            full_name="Admin",
            role="admin",
            created_at="2026-12-30T00:00:00Z",
            updated_at="2026-12-30T00:00:00Z",
        )
        self.non_admin = UserPublic(
            id="user-analyst",
            email="analyst@example.com",
            full_name="Analyst",
            role="analyst",
            created_at="2026-12-30T00:00:00Z",
            updated_at="2026-12-30T00:00:00Z",
        )
        self.current_user = self.admin
        app.dependency_overrides[get_current_user] = lambda: self.current_user
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()

    def test_admin_only_trust_anchor_authorization(self):
        priv = Ed25519PrivateKey.generate()
        pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("utf-8")

        with patch("app.routers.cases.mongodb.require_db", return_value=self.db):
            # Non-admin rejected with 403 on register, rotate, revoke
            self.current_user = self.non_admin
            r1 = self.client.post(
                "/api/v1/cases/trust-anchors",
                json={"key_id": "k1", "public_key_pem": pub_pem, "issuer_name": "Lab"},
            )
            self.assertEqual(r1.status_code, 403)
            r2 = self.client.post(
                "/api/v1/cases/trust-anchors/rotate",
                json={"retire_key_id": "k1", "new_key_id": "k2", "new_public_key_pem": pub_pem, "issuer_name": "Lab"},
            )
            self.assertEqual(r2.status_code, 403)
            r3 = self.client.post(
                "/api/v1/cases/trust-anchors/k1/revoke",
                json={"reason": "Unauthorized attempt."},
            )
            self.assertEqual(r3.status_code, 403)

            # Admin succeeds
            self.current_user = self.admin
            r_ok = self.client.post(
                "/api/v1/cases/trust-anchors",
                json={"key_id": "k1", "public_key_pem": pub_pem, "issuer_name": "Lab"},
            )
            self.assertEqual(r_ok.status_code, 200)

    def test_signed_trust_bundle_and_offline_certificate_verification(self):
        priv = Ed25519PrivateKey.generate()
        pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        pub_fp = hashlib.sha256(pub_raw).hexdigest()
        pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
        ctx = PackageSigningContext(
            private_key=priv,
            public_key_raw=pub_raw,
            public_key_sha256=pub_fp,
            key_id="ed25519-root-1",
        )

        async def _seed():
            await self.db.cases.insert_one({
                "_id": "case-off-1",
                "owner_id": self.admin.id,
                "title": "Offline Verification Case",
                "status": "open",
            })
            await self.db.case_notes.insert_one({
                "_id": "note-1",
                "case_id": "case-off-1",
                "author_id": self.admin.id,
                "content": "[CASE_SIGNOFF:SIGNED_OFF] Approved.",
                "created_at": "2026-12-30T09:00:00Z",
            })
            await self.db.analyses.insert_one({"_id": "ev-1", "case_id": "case-off-1", "sha256": "a" * 64})
        asyncio.run(_seed())

        with patch("app.routers.cases.mongodb.require_db", return_value=self.db), \
             patch("app.services.closure_certificate.load_configured_signing_context", return_value=ctx), \
             patch("app.services.trust_bundle.load_configured_signing_context", return_value=ctx):
            self.client.post(
                "/api/v1/cases/trust-anchors",
                json={"key_id": "ed25519-root-1", "public_key_pem": pub_pem, "issuer_name": "VeriShade Root"},
            )
            self.client.post("/api/v1/cases/case-off-1/close", json={"rationale": "Final."})
            cert = self.client.get("/api/v1/cases/case-off-1/closure-certificate").json()
            bundle = asyncio.run(build_trust_bundle(self.db))

        bundle_bytes = json.dumps(bundle).encode("utf-8")
        cert_bytes = json.dumps(cert).encode("utf-8")

        # 1. Offline verification with out-of-band root fingerprint
        with patch("app.services.trust_bundle.load_configured_signing_context", return_value=None):
            res_ok = verify_certificate_offline(cert_bytes, bundle_bytes, expected_root_fingerprint=pub_fp)
            self.assertEqual(res_ok["status"], "verified")
            self.assertEqual(res_ok["bundle_verification"]["status"], "bundle_verified_trusted")
            self.assertEqual(res_ok["evidence_byte_verification"], "not_supplied")

            # 2. Tampered bundle -> verification_unavailable
            tampered_bundle = json.loads(bundle_bytes)
            tampered_bundle["manifest"]["issuer_id"] = "attacker"
            res_tampered = verify_certificate_offline(
                cert_bytes,
                json.dumps(tampered_bundle).encode("utf-8"),
                expected_root_fingerprint=pub_fp,
            )
            self.assertEqual(res_tampered["status"], "verification_unavailable")
            self.assertEqual(res_tampered["bundle_verification"]["status"], "bundle_signature_invalid")

            # 3. Unsupported bundle version -> unsupported_bundle_version
            bad_ver = json.loads(bundle_bytes)
            bad_ver["manifest"]["bundle_version"] = 99
            self.assertEqual(verify_trust_bundle(json.dumps(bad_ver).encode("utf-8"))["status"], "unsupported_bundle_version")


if __name__ == "__main__":
    unittest.main()
