import asyncio
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from app.models.security import UserPublic
from app.routers.auth import get_current_user
from app.services.package_signing import PackageSigningContext
from app.services.trust_bundle import build_trust_bundle
from main import app
from tests.test_phase12_15_offline_cli import _CLI_PATH
from tests.test_stage5_ownership_and_cases import MemoryDatabase


class Phase1217E2EHandoffTests(unittest.TestCase):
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
        app.dependency_overrides[get_current_user] = lambda: self.admin
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()

    def test_complete_end_to_end_handoff_and_offline_verification(self):
        priv = Ed25519PrivateKey.generate()
        pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        pub_fp = hashlib.sha256(pub_raw).hexdigest()
        pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
        ctx = PackageSigningContext(
            private_key=priv,
            public_key_raw=pub_raw,
            public_key_sha256=pub_fp,
            key_id="ed25519-e2e-1",
        )

        ev1_bytes = b"evidence-item-1-bytes"
        ev2_bytes = b"evidence-item-2-bytes"
        ev1_sha = hashlib.sha256(ev1_bytes).hexdigest()
        ev2_sha = hashlib.sha256(ev2_bytes).hexdigest()

        async def _seed():
            await self.db.cases.insert_one({
                "_id": "case-e2e-1",
                "owner_id": self.admin.id,
                "title": "E2E Handoff Case",
                "status": "open",
            })
            await self.db.case_notes.insert_one({
                "_id": "note-signoff",
                "case_id": "case-e2e-1",
                "author_id": self.admin.id,
                "content": "[CASE_SIGNOFF:SIGNED_OFF] Ready for handoff.",
                "created_at": "2026-12-30T09:00:00Z",
            })
            await self.db.analyses.insert_one({"_id": "ev-1", "case_id": "case-e2e-1", "sha256": ev1_sha})
            await self.db.analyses.insert_one({"_id": "ev-2", "case_id": "case-e2e-1", "sha256": ev2_sha})
        asyncio.run(_seed())

        with patch("app.routers.cases.mongodb.require_db", return_value=self.db), \
             patch("app.services.closure_certificate.load_configured_signing_context", return_value=ctx), \
             patch("app.services.trust_bundle.load_configured_signing_context", return_value=ctx):
            self.client.post(
                "/api/v1/cases/trust-anchors",
                json={"key_id": "ed25519-e2e-1", "public_key_pem": pub_pem, "issuer_name": "VeriShade E2E"},
            )
            self.client.post("/api/v1/cases/case-e2e-1/close", json={"rationale": "E2E finalized."})
            cert = self.client.get("/api/v1/cases/case-e2e-1/closure-certificate").json()
            bundle = asyncio.run(build_trust_bundle(self.db))

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            ev_dir = tdir / "handoff_evidence"
            ev_dir.mkdir()
            (ev_dir / "ev1.bin").write_bytes(ev1_bytes)
            (ev_dir / "ev2.bin").write_bytes(ev2_bytes)
            (ev_dir / "evidence_manifest.json").write_text(
                json.dumps({
                    "mappings": [
                        {"evidence_id": "ev-1", "path": "ev1.bin"},
                        {"evidence_id": "ev-2", "path": "ev2.bin"},
                    ]
                }),
                encoding="utf-8",
            )
            cert_path = tdir / "cert.json"
            bundle_path = tdir / "bundle.json"
            cert_path.write_text(json.dumps(cert), encoding="utf-8")
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

            # 1. Complete verified handoff -> exit 0
            res_ok = subprocess.run(
                [
                    sys.executable,
                    str(_CLI_PATH),
                    "--certificate", str(cert_path),
                    "--trust-bundle", str(bundle_path),
                    "--expected-root-fingerprint", pub_fp,
                    "--evidence-dir", str(ev_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_ok.returncode, 0)
            data_ok = json.loads(res_ok.stdout)
            self.assertEqual(data_ok["status"], "verified")
            self.assertEqual(data_ok["certificate_verification"]["trust_status"], "trusted_active")
            self.assertEqual(data_ok["evidence_byte_verification"], "verified")

            # 2. Tamper one evidence file -> exit 2
            (ev_dir / "ev2.bin").write_bytes(b"corrupted")
            res_tamper = subprocess.run(
                [
                    sys.executable,
                    str(_CLI_PATH),
                    "--certificate", str(cert_path),
                    "--trust-bundle", str(bundle_path),
                    "--expected-root-fingerprint", pub_fp,
                    "--evidence-dir", str(ev_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_tamper.returncode, 2)
            self.assertEqual(json.loads(res_tamper.stdout)["evidence_byte_verification"], "mismatch")


if __name__ == "__main__":
    unittest.main()
