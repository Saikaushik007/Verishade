"""Automated tests for Stage 9.7 Level 2 Signing Investigator UX & Public Key Discovery."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as generate_rsa_key
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO_ROOT = os.path.abspath(os.path.join(BACKEND_DIR, ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
VERIFIER_SCRIPT = os.path.join(SCRIPTS_DIR, "verify_evidence_package.py")

for path in (BACKEND_DIR, SCRIPTS_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

import verify_evidence_package as verifier  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.db.mongodb import mongodb  # noqa: E402
from app.db.redis import redis_client  # noqa: E402
from app.services.artifact_vault import store_artifact  # noqa: E402
from app.services.package_signing import (  # noqa: E402
    PackageSigningConfigError,
    PackageSigningContext,
    get_active_public_key_download,
    get_package_signing_status,
    sanitize_header_value,
    sanitize_key_id_for_filename,
)
from app.services.rate_limiter import dev_memory_quota_store  # noqa: E402
from main import create_app  # noqa: E402
from tests._memory_db import MemoryDatabase  # noqa: E402

_ORIGIN = {"Origin": "http://localhost:5173"}


def _generate_ed25519_keypair_pems() -> tuple[bytes, bytes, str]:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_sha = hashlib.sha256(pub_raw).hexdigest()
    return priv_pem, pub_pem, pub_sha


class TestStage97SigningStatusAndPublicKeyDiscovery(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        self.tmp_vault = tempfile.TemporaryDirectory()
        self.env_backup = {
            key: os.environ.get(key)
            for key in (
                "VERISHADE_VAULT_LOCAL_DIR",
                "VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM",
                "VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE",
                "VERISHADE_PACKAGE_SIGNING_KEY_ID",
            )
        }
        os.environ["VERISHADE_VAULT_LOCAL_DIR"] = self.tmp_vault.name
        for key in (
            "VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM",
            "VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE",
            "VERISHADE_PACKAGE_SIGNING_KEY_ID",
        ):
            os.environ.pop(key, None)

        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        async def _noop(*args, **kwargs):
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
        for key, prev in self.env_backup.items():
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev
        self.tmp_vault.cleanup()

    def _register_and_login(self, client: TestClient, email: str = "s97@verishade.test") -> str:
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "password": "StrongStage97Password!2026",
                "full_name": "Stage 9.7 Analyst",
            },
            headers=_ORIGIN,
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        return reg.json().get("csrf_token") or client.cookies.get(get_settings().CSRF_COOKIE_NAME) or ""

    def test_unauthenticated_requests_rejected_401(self):
        with TestClient(self.app) as client:
            r_status = client.get("/api/v1/forensics/package-signing")
            r_pub = client.get("/api/v1/forensics/package-signing/public-key")
            self.assertEqual(r_status.status_code, 401)
            self.assertEqual(r_pub.status_code, 401)

    def test_disabled_default_and_cors_expose_headers(self):
        with TestClient(self.app) as client:
            self._register_and_login(client, "s97_disabled@verishade.test")

            resp = client.get("/api/v1/forensics/package-signing", headers=_ORIGIN)
            self.assertEqual(resp.status_code, 200)
            data = resp.json()
            self.assertEqual(data["status"], "disabled")
            self.assertFalse(data["enabled"])
            self.assertEqual(data["integrity_level"], "level_1_sha256")
            self.assertIsNone(data["algorithm"])
            self.assertIsNone(data["key_id"])
            self.assertIsNone(data["public_key_sha256"])
            self.assertFalse(data["public_key_pem_available"])
            self.assertTrue(data["limitations"])

            pub_resp = client.get("/api/v1/forensics/package-signing/public-key", headers=_ORIGIN)
            self.assertEqual(pub_resp.status_code, 404)

            exposed = {
                h.strip().lower()
                for h in (resp.headers.get("access-control-expose-headers") or "").split(",")
                if h.strip()
            }
            for expected in (
                "x-verishade-package-id",
                "x-verishade-manifest-sha256",
                "x-verishade-integrity-level",
                "x-verishade-signing-key-sha256",
                "x-verishade-signing-key-id",
            ):
                self.assertIn(expected, exposed)

    def test_misconfigured_status_and_public_key_fail_closed_without_secret_leak(self):
        bad_secret = "-----BEGIN PRIVATE KEY-----\nSECRET-MATERIAL-SHOULD-NEVER-LEAK\n-----END PRIVATE KEY-----"
        os.environ["VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM"] = bad_secret

        with TestClient(self.app) as client:
            self._register_and_login(client, "s97_bad@verishade.test")

            s_resp = client.get("/api/v1/forensics/package-signing")
            self.assertEqual(s_resp.status_code, 200)
            s_data = s_resp.json()
            self.assertEqual(s_data["status"], "misconfigured")
            self.assertFalse(s_data["enabled"])
            self.assertEqual(s_data["integrity_level"], "unavailable")
            self.assertFalse(s_data["public_key_pem_available"])
            self.assertTrue(s_data["diagnostic"])
            self.assertNotIn("SECRET-MATERIAL", s_resp.text)
            self.assertNotIn("PRIVATE KEY", s_resp.text)

            pk_resp = client.get("/api/v1/forensics/package-signing/public-key")
            self.assertEqual(pk_resp.status_code, 500)
            self.assertNotIn("SECRET-MATERIAL", pk_resp.text)
            self.assertNotIn("PRIVATE KEY", pk_resp.text)

        # Also check nonexistent key file path never leaks in response
        os.environ.pop("VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM", None)
        missing_path = os.path.join(self.tmp_vault.name, "secret_dir", "missing_signing_key.pem")
        os.environ["VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE"] = missing_path
        with TestClient(self.app) as client:
            self._register_and_login(client, "s97_badfile@verishade.test")
            s_resp = client.get("/api/v1/forensics/package-signing")
            self.assertEqual(s_resp.status_code, 200)
            self.assertEqual(s_resp.json()["status"], "misconfigured")
            self.assertNotIn("secret_dir", s_resp.text)
            self.assertNotIn("missing_signing_key", s_resp.text)
            self.assertEqual(client.get("/api/v1/forensics/package-signing/public-key").status_code, 500)

        # Wrong key type (RSA) must also fail safely
        rsa_pem = (
            generate_rsa_key(public_exponent=65537, key_size=2048)
            .private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
            .decode("utf-8")
        )
        os.environ.pop("VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE", None)
        os.environ["VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM"] = rsa_pem
        self.assertEqual(get_package_signing_status().status, "misconfigured")

    def test_filename_and_header_sanitization_and_single_snapshot_consistency(self):
        self.assertEqual(sanitize_key_id_for_filename("../../bad\r\nkey/id:1*"), "bad-key-id-1")
        self.assertEqual(sanitize_key_id_for_filename("...///..."), "key")
        self.assertEqual(sanitize_key_id_for_filename("prod:org/key_2026.01"), "prod-org-key_2026.01")
        self.assertEqual(sanitize_header_value("release-key-01"), "release-key-01")
        with self.assertRaises(PackageSigningConfigError):
            sanitize_header_value("bad\r\nX-Injected: yes")
        with self.assertRaises(PackageSigningConfigError):
            sanitize_header_value("bad\x7fkey")

        # Simulate changing configuration between calls: a single status or key download call must read snapshot once!
        priv_a = Ed25519PrivateKey.generate()
        priv_b = Ed25519PrivateKey.generate()
        pub_a = priv_a.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        pub_b = priv_b.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ctx_a = PackageSigningContext(priv_a, pub_a, hashlib.sha256(pub_a).hexdigest(), "key-snapshot-a")
        ctx_b = PackageSigningContext(priv_b, pub_b, hashlib.sha256(pub_b).hexdigest(), "key-snapshot-b")

        with patch("app.services.package_signing.load_configured_signing_context", side_effect=[ctx_a, ctx_b]) as mock_load:
            status = get_package_signing_status()
            self.assertEqual(mock_load.call_count, 1)
            self.assertEqual(status.key_id, "key-snapshot-a")
            self.assertEqual(status.public_key_sha256, ctx_a.public_key_sha256)

            dl = get_active_public_key_download()
            self.assertEqual(mock_load.call_count, 2)
            self.assertIsNotNone(dl)
            pem_bytes, fname, hdr_key_id, hdr_sha = dl
            self.assertEqual(hdr_key_id, "key-snapshot-b")
            self.assertEqual(hdr_sha, ctx_b.public_key_sha256)
            self.assertEqual(fname, "verishade-signing-pubkey-key-snapshot-b.pem")
            self.assertIn(b"BEGIN PUBLIC KEY", pem_bytes)

    def test_end_to_end_level2_export_public_key_download_and_isolated_python_s_verification(self):
        priv_pem, expected_pub_pem, pub_sha = _generate_ed25519_keypair_pems()
        os.environ["VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM"] = priv_pem.decode("utf-8")
        os.environ["VERISHADE_PACKAGE_SIGNING_KEY_ID"] = "prod:verishade/2026-12"

        with TestClient(self.app) as client:
            csrf = self._register_and_login(client, "s97_e2e@verishade.test")

            # 1. Verify status endpoint
            s_resp = client.get("/api/v1/forensics/package-signing", headers=_ORIGIN)
            self.assertEqual(s_resp.status_code, 200)
            s_data = s_resp.json()
            self.assertEqual(s_data["status"], "enabled")
            self.assertTrue(s_data["enabled"])
            self.assertEqual(s_data["integrity_level"], "level_2_ed25519")
            self.assertEqual(s_data["algorithm"], "Ed25519")
            self.assertEqual(s_data["key_id"], "prod:verishade/2026-12")
            self.assertEqual(s_data["public_key_sha256"], pub_sha)
            self.assertTrue(s_data["public_key_pem_available"])
            self.assertNotIn("PRIVATE KEY", s_resp.text)

            # 2. Download public key via authenticated endpoint
            pk_resp = client.get("/api/v1/forensics/package-signing/public-key", headers=_ORIGIN)
            self.assertEqual(pk_resp.status_code, 200)
            self.assertIn("application/x-pem-file", pk_resp.headers.get("content-type", ""))
            self.assertEqual(pk_resp.headers.get("cache-control"), "no-store")
            self.assertEqual(pk_resp.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(pk_resp.headers.get("x-verishade-signing-key-id"), "prod:verishade/2026-12")
            self.assertEqual(pk_resp.headers.get("x-verishade-signing-key-sha256"), pub_sha)
            self.assertEqual(
                pk_resp.headers.get("content-disposition"),
                'attachment; filename="verishade-signing-pubkey-prod-verishade-2026-12.pem"',
            )
            self.assertEqual(pk_resp.content, expected_pub_pem)
            self.assertNotIn(b"PRIVATE KEY", pk_resp.content)

            # 3. Create case + attach vault-backed evidence + export Level 2 ZIP package
            case_resp = client.post(
                "/api/v1/cases",
                json={"title": "Stage 9.7 E2E Case"},
                headers={**_ORIGIN, "X-CSRF-Token": csrf},
            )
            self.assertEqual(case_resp.status_code, 201)
            case_id = case_resp.json().get("_id") or case_resp.json().get("id")
            owner_id = case_resp.json()["owner_id"]

            preview_bytes = b"\xff\xd8\xff\xe0stage97-e2e-preview\xff\xd9"
            preview_ref = asyncio.run(
                store_artifact(preview_bytes, content_type="image/jpeg", artifact_kind="preview")
            )
            now = datetime(2026, 12, 11, 11, 30, 0, tzinfo=timezone.utc)
            self.db.analyses.records.append(
                {
                    "_id": "inv-s97-1",
                    "owner_id": owner_id,
                    "case_id": case_id,
                    "filename": "e2e-evidence.jpg",
                    "file_type": "image/jpeg",
                    "upload_timestamp": now,
                    "trust_score": 68.0,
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

            exp_resp = client.post(
                f"/api/v1/cases/{case_id}/export-package",
                headers={**_ORIGIN, "X-CSRF-Token": csrf},
            )
            self.assertEqual(exp_resp.status_code, 200)
            self.assertEqual(exp_resp.headers.get("x-verishade-integrity-level"), "level_2_ed25519")
            self.assertEqual(exp_resp.headers.get("x-verishade-signing-key-sha256"), pub_sha)

            # 4. Save ZIP and downloaded public PEM to temp files and verify in isolated python -S subprocess
            with tempfile.TemporaryDirectory() as tmp:
                zip_path = os.path.join(tmp, "exported-package.zip")
                pem_path = os.path.join(tmp, "downloaded-public-key.pem")
                with open(zip_path, "wb") as fzip:
                    fzip.write(exp_resp.content)
                with open(pem_path, "wb") as fpem:
                    fpem.write(pk_resp.content)

                clean_env = {k: v for k, v in os.environ.items() if k not in {"PYTHONPATH", "PYTHONHOME"}}
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-S",
                        VERIFIER_SCRIPT,
                        zip_path,
                        "--public-key",
                        pem_path,
                        "--require-signature",
                        "--json",
                    ],
                    cwd=tmp,
                    env=clean_env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                report = json.loads(proc.stdout)
                self.assertTrue(report["valid"])
                self.assertTrue(report["sha256_integrity_valid"])
                self.assertEqual(report["integrity_level"], "level_2_ed25519")
                self.assertEqual(report["signature_verification"]["status"], "verified")
                self.assertEqual(report["signature_verification"]["key_id"], "prod:verishade/2026-12")
                self.assertEqual(report["signature_verification"]["public_key_sha256"], pub_sha)
                self.assertEqual(
                    hashlib.sha256(verifier.load_ed25519_public_key_pem(pem_path)).hexdigest(),
                    pub_sha,
                )


if __name__ == "__main__":
    unittest.main()
