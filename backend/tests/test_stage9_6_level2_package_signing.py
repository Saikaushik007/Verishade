"""Automated tests for Stage 9.6 Level 2 Ed25519 Portable Evidence Package Signing & Verification."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import glob
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as generate_rsa_key
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.requests import Request as StarletteRequest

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
from app.models.security import UserPublic  # noqa: E402
from app.services.artifact_vault import store_artifact  # noqa: E402
from app.services.evidence_package import (  # noqa: E402
    SIGNATURE_FILENAME,
    VALIDATION_DISCLOSURE_FILENAME,
    cleanup_temp_file,
    export_case_evidence_package,
)
from app.services.package_signing import (  # noqa: E402
    PackageSigningConfigError,
    load_configured_signing_context,
    sign_manifest_bytes,
)
from app.services.rate_limiter import dev_memory_quota_store  # noqa: E402
from main import create_app  # noqa: E402
from tests._memory_db import MemoryDatabase  # noqa: E402

_ORIGIN = {"Origin": "http://localhost:5173"}

# Official IETF RFC 8032 Section 7.1 Ed25519 Test Vectors (1, 2, 3)
RFC8032_VECTORS: list[tuple[str, str, str, str]] = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


def _generate_ed25519_keypair_pems() -> tuple[bytes, bytes, str]:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_sha = hashlib.sha256(pub_raw).hexdigest()
    return priv_pem, pub_pem, pub_sha


class TestStage96StdlibEd25519Crypto(unittest.TestCase):
    def test_official_rfc8032_vectors_and_adversarial_encodings(self):
        for _, pub_hex, msg_hex, sig_hex in RFC8032_VECTORS:
            pub = bytes.fromhex(pub_hex)
            msg = bytes.fromhex(msg_hex)
            sig = bytes.fromhex(sig_hex)
            self.assertTrue(verifier.ed25519_verify(pub, msg, sig))
            # Altered message fails
            self.assertFalse(verifier.ed25519_verify(pub, msg + b"\x00", sig))
            # Altered signature bit fails
            bad_sig = bytearray(sig)
            bad_sig[10] ^= 0x01
            self.assertFalse(verifier.ed25519_verify(pub, msg, bytes(bad_sig)))
            # Wrong key fails
            wrong_pub = bytearray(pub)
            wrong_pub[0] ^= 0x01
            self.assertFalse(verifier.ed25519_verify(bytes(wrong_pub), msg, sig))
            # Truncated / oversized / non-canonical S >= L fail safely
            self.assertFalse(verifier.ed25519_verify(pub, msg, sig[:63]))
            self.assertFalse(verifier.ed25519_verify(pub, msg, sig + b"\x00"))
            non_canon_s = sig[:32] + verifier._ED25519_L.to_bytes(32, "little")
            self.assertFalse(verifier.ed25519_verify(pub, msg, non_canon_s))

        # Non-canonical y >= p and invalid curve point fail safely
        pub0 = bytes.fromhex(RFC8032_VECTORS[0][1])
        msg0 = bytes.fromhex(RFC8032_VECTORS[0][2])
        sig0 = bytes.fromhex(RFC8032_VECTORS[0][3])
        non_canon_y_sig = (2**255 - 1).to_bytes(32, "little") + sig0[32:]
        self.assertFalse(verifier.ed25519_verify(pub0, msg0, non_canon_y_sig))

        # Invalid curve point (x^2 = u/v does not exist for y=2)
        invalid_pt = (2).to_bytes(32, "little")
        self.assertFalse(verifier.ed25519_verify(invalid_pt, msg0, sig0))

        # Small-order / identity public key forgery defense:
        # With A = identity (0x01 || 0x00*31), R = identity, S = 0, [0]B == O + [h]O would pass without subgroup check!
        identity_pt = (1).to_bytes(32, "little")
        zero_forged_sig = identity_pt + (0).to_bytes(32, "little")
        self.assertFalse(verifier.ed25519_verify(identity_pt, b"any message", zero_forged_sig))

        # Identity point SPKI PEM is also rejected by load_ed25519_public_key_pem
        identity_spki = verifier._ED25519_SPKI_PREFIX + identity_pt
        identity_pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(identity_spki).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            id_pem_path = os.path.join(tmp, "identity.pem")
            with open(id_pem_path, "w", encoding="utf-8") as fh:
                fh.write(identity_pem)
            with self.assertRaises(ValueError):
                verifier.load_ed25519_public_key_pem(id_pem_path)

    def test_pem_loader_rejects_malformed_and_non_ed25519_keys(self):
        _, valid_pub_pem, _ = _generate_ed25519_keypair_pems()
        rsa_pub_pem = (
            generate_rsa_key(public_exponent=65537, key_size=2048)
            .public_key()
            .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        )
        with tempfile.TemporaryDirectory() as tmp:
            ok_path = os.path.join(tmp, "ok.pem")
            rsa_path = os.path.join(tmp, "rsa.pem")
            bad_path = os.path.join(tmp, "bad.pem")
            with open(ok_path, "wb") as f1:
                f1.write(valid_pub_pem)
            with open(rsa_path, "wb") as f2:
                f2.write(rsa_pub_pem)
            with open(bad_path, "w", encoding="utf-8") as f3:
                f3.write("NOT A PEM KEY")

            self.assertEqual(len(verifier.load_ed25519_public_key_pem(ok_path)), 32)
            with self.assertRaises(ValueError):
                verifier.load_ed25519_public_key_pem(rsa_path)
            with self.assertRaises(ValueError):
                verifier.load_ed25519_public_key_pem(bad_path)
            with self.assertRaises(ValueError):
                verifier.load_ed25519_public_key_pem(os.path.join(tmp, "missing.pem"))


class TestStage96Level2SigningAndExport(unittest.TestCase):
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

    def _seed_case_and_evidence(self, case_id: str = "case-s96") -> UserPublic:
        now = datetime(2026, 12, 11, 8, 0, 0, tzinfo=timezone.utc)
        owner = UserPublic(
            id="owner-s96",
            email="s96@verishade.test",
            full_name="Stage 9.6 Analyst",
            role="analyst",
            is_active=True,
            email_verified=True,
            created_at=now,
            updated_at=now,
        )
        self.db.cases.records.append(
            {
                "_id": case_id,
                "owner_id": owner.id,
                "title": "Stage 9.6 Signing Case",
                "status": "open",
                "created_at": now,
                "updated_at": now,
            }
        )
        preview_bytes = b"\xff\xd8\xff\xe0stage96-preview\xff\xd9"
        preview_ref = asyncio.run(store_artifact(preview_bytes, content_type="image/jpeg", artifact_kind="preview"))
        self.db.analyses.records.append(
            {
                "_id": "inv-s96-1",
                "owner_id": owner.id,
                "case_id": case_id,
                "filename": "signed-photo.jpg",
                "file_type": "image/jpeg",
                "upload_timestamp": now,
                "trust_score": 61.0,
                "verdict": "Inconclusive",
                "evidence_chain": [
                    {
                        "category": "Image structure",
                        "status": "verified",
                        "description": "Valid JPEG container",
                        "score_impact": 0.0,
                        "evidence_type": "verified_fact",
                    }
                ],
                "transformations": [],
                "metadata": {"hashes": {"sha256": hashlib.sha256(preview_bytes).hexdigest()}},
                "artifacts": {"preview": preview_ref},
                "correlation": {},
                "provenance": {"manifest_found": False},
                "discovery": {},
            }
        )
        return owner

    def test_level1_default_export_and_require_signature_behavior(self):
        owner = self._seed_case_and_evidence("case-l1")
        now = datetime(2026, 12, 11, 8, 0, 0, tzinfo=timezone.utc)
        req = StarletteRequest({"type": "http", "method": "POST", "path": "/api/v1/cases/case-l1/export-package", "headers": []})

        self.assertIsNone(load_configured_signing_context())
        res = asyncio.run(
            export_case_evidence_package(
                self.db, "case-l1", user=owner, request=req, package_id="pkg-l1", exported_at=now
            )
        )
        try:
            self.assertEqual(res.integrity_level, "level_1_sha256")
            self.assertIsNone(res.signing_key_sha256)
            with zipfile.ZipFile(res.temp_path, "r") as zf:
                self.assertNotIn(SIGNATURE_FILENAME, zf.namelist())
                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            self.assertEqual(manifest["integrity_level"], "level_1_sha256")
            self.assertIsNone(manifest["signature"])

            ver_default = verifier.verify_evidence_package(res.temp_path)
            self.assertTrue(ver_default["valid"])
            self.assertTrue(ver_default["sha256_integrity_valid"])
            self.assertEqual(ver_default["signature_verification"]["status"], "unsigned_level_1")

            ver_req_sig = verifier.verify_evidence_package(res.temp_path, require_signature=True)
            self.assertFalse(ver_req_sig["valid"])
            self.assertEqual(ver_req_sig["signature_verification"]["status"], "unsigned_package")
            self.assertEqual(verifier.main([res.temp_path, "--require-signature"]), 1)
        finally:
            cleanup_temp_file(res.temp_path)

    def test_level2_deterministic_export_verification_tamper_and_key_hygiene(self):
        priv_pem, pub_pem, pub_sha = _generate_ed25519_keypair_pems()
        _, wrong_pub_pem, _ = _generate_ed25519_keypair_pems()
        priv_text = priv_pem.decode("utf-8")

        os.environ["VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM"] = priv_text
        os.environ["VERISHADE_PACKAGE_SIGNING_KEY_ID"] = "verishade-release-key-01"

        owner = self._seed_case_and_evidence("case-l2")
        now = datetime(2026, 12, 11, 8, 0, 0, tzinfo=timezone.utc)
        req = StarletteRequest({"type": "http", "method": "POST", "path": "/api/v1/cases/case-l2/export-package", "headers": []})

        ctx = load_configured_signing_context()
        self.assertIsNotNone(ctx)
        self.assertNotIn("PRIVATE KEY", repr(ctx))

        r1 = asyncio.run(
            export_case_evidence_package(
                self.db, "case-l2", user=owner, request=req, package_id="pkg-l2", exported_at=now
            )
        )
        r2 = asyncio.run(
            export_case_evidence_package(
                self.db, "case-l2", user=owner, request=req, package_id="pkg-l2", exported_at=now
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = os.path.join(tmp, "pub.pem")
            wrong_pub_path = os.path.join(tmp, "wrong_pub.pem")
            with open(pub_path, "wb") as f1:
                f1.write(pub_pem)
            with open(wrong_pub_path, "wb") as f2:
                f2.write(wrong_pub_pem)

            try:
                self.assertEqual(r1.integrity_level, "level_2_ed25519")
                self.assertEqual(r1.signing_key_sha256, pub_sha)
                self.assertEqual(r1.manifest_sha256, r2.manifest_sha256)
                with open(r1.temp_path, "rb") as f_a, open(r2.temp_path, "rb") as f_b:
                    self.assertEqual(f_a.read(), f_b.read())

                # Ensure private key NEVER appears anywhere inside the ZIP
                with zipfile.ZipFile(r1.temp_path, "r") as zf:
                    self.assertIn(SIGNATURE_FILENAME, zf.namelist())
                    self.assertIn(VALIDATION_DISCLOSURE_FILENAME, zf.namelist())
                    for name in zf.namelist():
                        raw_entry = zf.read(name)
                        self.assertNotIn(b"PRIVATE KEY", raw_entry)
                        self.assertNotIn(priv_pem.strip(), raw_entry)

                # 1. Level 2 without --public-key MUST fail closed
                no_key = verifier.verify_evidence_package(r1.temp_path)
                self.assertFalse(no_key["valid"])
                self.assertTrue(no_key["sha256_integrity_valid"])
                self.assertEqual(no_key["signature_verification"]["status"], "unverified_no_public_key")

                # 2. Level 2 with wrong --public-key MUST fail
                wrong_key = verifier.verify_evidence_package(r1.temp_path, public_key_path=wrong_pub_path)
                self.assertFalse(wrong_key["valid"])
                self.assertEqual(wrong_key["signature_verification"]["status"], "public_key_mismatch")

                # 3. Level 2 with matching --public-key passes inside isolated -S subprocess (NO site-packages / zero third-party packages!)
                clean_env = {k: v for k, v in os.environ.items() if k not in {"PYTHONPATH", "PYTHONHOME"}}
                proc = subprocess.run(
                    [sys.executable, "-S", VERIFIER_SCRIPT, r1.temp_path, "--public-key", pub_path, "--require-signature", "--json"],
                    cwd=tmp,
                    env=clean_env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                cli_res = json.loads(proc.stdout)
                self.assertTrue(cli_res["valid"])
                self.assertTrue(cli_res["sha256_integrity_valid"])
                self.assertEqual(cli_res["signature_verification"]["status"], "verified")
                self.assertEqual(cli_res["signature_verification"]["key_id"], "verishade-release-key-01")
                self.assertEqual(cli_res["signature_verification"]["public_key_sha256"], pub_sha)

                # 4. Coordinated tamper of BOTH validation_disclosure.json AND manifest.json defeats Level 1 hash check
                #    but MUST FAIL Level 2 Ed25519 signature verification!
                coord_zip = os.path.join(tmp, "coordinated_tamper.zip")
                with zipfile.ZipFile(r1.temp_path, "r") as zin, zipfile.ZipFile(coord_zip, "w") as zout:
                    new_disc = b'{"tampered":true}\n'
                    manifest = json.loads(zin.read("manifest.json").decode("utf-8"))
                    for entry in manifest["files"]:
                        if entry["path"] == VALIDATION_DISCLOSURE_FILENAME:
                            entry["sha256"] = hashlib.sha256(new_disc).hexdigest()
                            entry["size_bytes"] = len(new_disc)
                    new_manifest = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
                    for info in zin.infolist():
                        if info.filename == VALIDATION_DISCLOSURE_FILENAME:
                            zout.writestr(info, new_disc)
                        elif info.filename == "manifest.json":
                            zout.writestr(info, new_manifest)
                        else:
                            zout.writestr(info, zin.read(info.filename))
                coord_res = verifier.verify_evidence_package(coord_zip, public_key_path=pub_path)
                self.assertFalse(coord_res["valid"])
                self.assertTrue(coord_res["sha256_integrity_valid"])
                self.assertIn(coord_res["signature_verification"]["status"], {"malformed_signature", "invalid_signature"})

                # 5. Tampered detached signature fails closed
                sig_tamper_zip = os.path.join(tmp, "sig_tamper.zip")
                with zipfile.ZipFile(r1.temp_path, "r") as zin, zipfile.ZipFile(sig_tamper_zip, "w") as zout:
                    for info in zin.infolist():
                        data = zin.read(info.filename)
                        if info.filename == SIGNATURE_FILENAME:
                            sig_doc = json.loads(data.decode("utf-8"))
                            sig_doc["signature_b64"] = "A" * 86 + "=="
                            data = json.dumps(sig_doc).encode("utf-8")
                        zout.writestr(info, data)
                sig_res = verifier.verify_evidence_package(sig_tamper_zip, public_key_path=pub_path)
                self.assertFalse(sig_res["valid"])
                self.assertEqual(sig_res["signature_verification"]["status"], "invalid_signature")

                # 6. Missing detached signature fails closed
                no_sig_zip = os.path.join(tmp, "no_sig.zip")
                with zipfile.ZipFile(r1.temp_path, "r") as zin, zipfile.ZipFile(no_sig_zip, "w") as zout:
                    for info in zin.infolist():
                        if info.filename != SIGNATURE_FILENAME:
                            zout.writestr(info, zin.read(info.filename))
                no_sig_res = verifier.verify_evidence_package(no_sig_zip, public_key_path=pub_path)
                self.assertFalse(no_sig_res["valid"])
                self.assertEqual(no_sig_res["signature_verification"]["status"], "missing_signature")
            finally:
                cleanup_temp_file(r1.temp_path)
                cleanup_temp_file(r2.temp_path)

    def test_malformed_or_wrong_type_configured_key_aborts_export_without_downgrade(self):
        before_temps = set(glob.glob(os.path.join(tempfile.gettempdir(), "verishade-export-*.zip")))
        owner = self._seed_case_and_evidence("case-badkey")
        req = StarletteRequest({"type": "http", "method": "POST", "path": "/api/v1/cases/case-badkey/export-package", "headers": []})

        # Corrupt PEM must raise PackageSigningConfigError and abort export with HTTP 500
        bad_secret = "-----BEGIN PRIVATE KEY-----\nCORRUPT-KEY-MATERIAL-DO-NOT-LEAK\n-----END PRIVATE KEY-----"
        os.environ["VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM"] = bad_secret
        with self.assertRaises(PackageSigningConfigError) as ctx:
            load_configured_signing_context()
        self.assertNotIn("CORRUPT-KEY-MATERIAL", str(ctx.exception))

        with self.assertRaises(HTTPException) as http_ctx:
            asyncio.run(export_case_evidence_package(self.db, "case-badkey", user=owner, request=req))
        self.assertEqual(http_ctx.exception.status_code, 500)
        self.assertNotIn("CORRUPT-KEY-MATERIAL", http_ctx.exception.detail)

        # RSA private key (wrong algorithm) must be rejected cleanly
        rsa_pem = (
            generate_rsa_key(public_exponent=65537, key_size=2048)
            .private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
            .decode("utf-8")
        )
        os.environ["VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM"] = rsa_pem
        with self.assertRaises(PackageSigningConfigError):
            load_configured_signing_context()

        # PEM file path support + conflicting config rejection
        priv_pem, pub_pem, pub_sha = _generate_ed25519_keypair_pems()
        with tempfile.TemporaryDirectory() as tmp:
            priv_file = os.path.join(tmp, "signing.pem")
            with open(priv_file, "wb") as fh:
                fh.write(priv_pem)
            os.environ["VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE"] = priv_file
            with self.assertRaises(PackageSigningConfigError):
                load_configured_signing_context()  # both inline PEM and file set!

            os.environ.pop("VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM", None)
            loaded = load_configured_signing_context()
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.public_key_sha256, pub_sha)

        after_temps = set(glob.glob(os.path.join(tempfile.gettempdir(), "verishade-export-*.zip")))
        self.assertEqual(before_temps, after_temps)

    def test_http_export_headers_include_integrity_level_and_key_sha256(self):
        priv_pem, pub_pem, pub_sha = _generate_ed25519_keypair_pems()
        os.environ["VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM"] = priv_pem.decode("utf-8")

        with TestClient(self.app) as client:
            reg = client.post(
                "/api/v1/auth/register",
                json={"email": "s96_http@verishade.test", "password": "StrongPackagePassword!2026", "full_name": "HTTP S96"},
                headers=_ORIGIN,
            )
            self.assertEqual(reg.status_code, 201)
            csrf = reg.json().get("csrf_token") or client.cookies.get(get_settings().CSRF_COOKIE_NAME) or ""

            c_resp = client.post("/api/v1/cases", json={"title": "S96 HTTP Case"}, headers={**_ORIGIN, "X-CSRF-Token": csrf})
            self.assertEqual(c_resp.status_code, 201)
            case_id = c_resp.json().get("_id") or c_resp.json().get("id")

            exp = client.post(
                f"/api/v1/cases/{case_id}/export-package",
                headers={**_ORIGIN, "X-CSRF-Token": csrf},
            )
            self.assertEqual(exp.status_code, 200)
            self.assertEqual(exp.headers.get("x-verishade-integrity-level"), "level_2_ed25519")
            self.assertEqual(exp.headers.get("x-verishade-signing-key-sha256"), pub_sha)
            self.assertNotIn(b"PRIVATE KEY", exp.content)


if __name__ == "__main__":
    unittest.main()
