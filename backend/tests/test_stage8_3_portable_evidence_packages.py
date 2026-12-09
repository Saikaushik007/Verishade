"""Comprehensive unit, security, offline-verifier, and API tests for Stage 8.3 Portable Evidence Packages."""

from __future__ import annotations

import ast
import asyncio
from datetime import datetime, timezone
import glob
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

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
from app.models.security import UserPublic  # noqa: E402
from app.services.artifact_vault import store_artifact  # noqa: E402
from app.services.evidence_package import (  # noqa: E402
    cleanup_temp_file,
    export_case_evidence_package,
)
from app.services.rate_limiter import dev_memory_quota_store  # noqa: E402
from main import create_app  # noqa: E402
from starlette.requests import Request as StarletteRequest  # noqa: E402
from tests._memory_db import MemoryDatabase  # noqa: E402

_ORIGIN = {"Origin": "http://localhost:5173"}


def _build_valid_minimal_zip(zip_path: str, *, extra_files: dict[str, bytes] | None = None) -> dict:
    """Create a valid Level 1 package ZIP directly for targeted verifier tamper tests."""
    files_map: dict[str, bytes] = {
        "README_VERIFICATION.txt": b"VeriShade Level 1 verification test\n",
        "case/case.json": b'{"case_id":"case-1","status":"open"}\n',
        "evidence/inv-1/analysis.json": b'{"investigation_id":"inv-1","trust_score":50.0}\n',
        "evidence/inv-1/artifacts/preview.jpg": b"\xff\xd8\xff\xe0test-jpeg-bytes\xff\xd9",
    }
    if extra_files:
        files_map.update(extra_files)

    manifest_entries = []
    for path in sorted(files_map.keys()):
        raw = files_map[path]
        manifest_entries.append({
            "path": path,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "role": "evidence_analysis",
            "content_type": "application/octet-stream",
        })

    manifest = {
        "format": "verishade.evidence_package",
        "schema_version": "1.0",
        "integrity_level": "level_1_sha256",
        "signature": None,
        "package_id": "pkg-test-001",
        "exported_at": "2026-12-09T00:00:00+00:00",
        "case": {"case_id": "case-1", "title": "Test", "status": "open"},
        "counts": {"investigations": 1, "files": len(manifest_entries), "total_uncompressed_bytes": sum(len(v) for v in files_map.values())},
        "files": manifest_entries,
        "limitations": ["Internal SHA-256 consistency only."],
    }
    manifest_bytes = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, raw in files_map.items():
            info = zipfile.ZipInfo(path, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            zf.writestr(info, raw, compress_type=zipfile.ZIP_DEFLATED)
        m_info = zipfile.ZipInfo("manifest.json", date_time=(2026, 1, 1, 0, 0, 0))
        m_info.compress_type = zipfile.ZIP_DEFLATED
        m_info.external_attr = 0o100644 << 16
        zf.writestr(m_info, manifest_bytes, compress_type=zipfile.ZIP_DEFLATED)
    return manifest


class TestStage83OfflineVerifier(unittest.TestCase):
    def test_verifier_uses_only_stdlib_and_zero_network_or_app_imports(self):
        with open(VERIFIER_SCRIPT, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=VERIFIER_SCRIPT)

        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])

        stdlib_names = getattr(sys, "stdlib_module_names", set())
        forbidden_net = {"socket", "urllib", "http", "ftplib", "smtplib", "ssl", "requests", "httpx"}
        self.assertTrue(imported.issubset(stdlib_names), f"Non-stdlib imports found: {imported - stdlib_names}")
        self.assertFalse(imported & forbidden_net, f"Network modules imported: {imported & forbidden_net}")
        self.assertNotIn("app", imported)
        self.assertNotIn("fastapi", imported)
        self.assertNotIn("pymongo", imported)
        self.assertNotIn("redis", imported)

    def test_valid_package_passes_and_cli_runs_isolated_without_app_pythonpath(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "valid.zip")
            _build_valid_minimal_zip(pkg)

            report = verifier.verify_evidence_package(pkg)
            self.assertTrue(report["valid"], report)
            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["verified_files"], 4)
            self.assertEqual(report["checked_files"], 4)

            # Run standalone CLI in isolated subprocess with empty PYTHONPATH (cannot import app)
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            proc = subprocess.run(
                [sys.executable, VERIFIER_SCRIPT, pkg, "--json"],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            cli_data = json.loads(proc.stdout)
            self.assertTrue(cli_data["valid"])
            self.assertEqual(cli_data["manifest_sha256"], report["manifest_sha256"])

    def test_modified_file_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "modified.zip")
            _build_valid_minimal_zip(pkg)
            # Rewrite ZIP with tampered preview.jpg (same size, different bytes)
            tampered = os.path.join(tmp, "modified_tampered.zip")
            with zipfile.ZipFile(pkg, "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
                for info in zin.infolist():
                    data = zin.read(info.filename)
                    if info.filename == "evidence/inv-1/artifacts/preview.jpg":
                        data = b"\xff\xd8\xff\xe0TAMPERED-BYTES!!\xff\xd9"[: len(data)]
                    zout.writestr(info, data)

            report = verifier.verify_evidence_package(tampered)
            self.assertFalse(report["valid"])
            self.assertEqual(len(report["modified_files"]), 1)
            self.assertEqual(report["modified_files"][0]["path"], "evidence/inv-1/artifacts/preview.jpg")
            self.assertEqual(verifier.main([tampered]), 1)

    def test_missing_file_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "base.zip")
            _build_valid_minimal_zip(pkg)
            missing_zip = os.path.join(tmp, "missing.zip")
            with zipfile.ZipFile(pkg, "r") as zin, zipfile.ZipFile(missing_zip, "w") as zout:
                for info in zin.infolist():
                    if info.filename == "case/case.json":
                        continue
                    zout.writestr(info, zin.read(info.filename))

            report = verifier.verify_evidence_package(missing_zip)
            self.assertFalse(report["valid"])
            self.assertEqual(report["missing_files"], ["case/case.json"])

    def test_unexpected_file_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "extra.zip")
            _build_valid_minimal_zip(pkg)
            with zipfile.ZipFile(pkg, "a") as zf:
                zf.writestr("rogue/injected.txt", b"unexpected")

            report = verifier.verify_evidence_package(pkg)
            self.assertFalse(report["valid"])
            self.assertEqual(report["unexpected_files"], ["rogue/injected.txt"])

    def test_size_mismatch_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "size_bad.zip")
            manifest = _build_valid_minimal_zip(pkg)
            manifest["files"][0]["size_bytes"] += 10
            fixed = os.path.join(tmp, "size_bad2.zip")
            with zipfile.ZipFile(pkg, "r") as zin, zipfile.ZipFile(fixed, "w") as zout:
                for info in zin.infolist():
                    data = (
                        json.dumps(manifest, sort_keys=True).encode("utf-8")
                        if info.filename == "manifest.json"
                        else zin.read(info.filename)
                    )
                    zout.writestr(info, data)

            report = verifier.verify_evidence_package(fixed)
            self.assertFalse(report["valid"])
            self.assertEqual(len(report["size_mismatches"]), 1)

    def test_duplicate_paths_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "dup.zip")
            _build_valid_minimal_zip(pkg)
            with zipfile.ZipFile(pkg, "a") as zf:
                zf.writestr("case/case.json", b'{"case_id":"case-1","status":"open"}\n')

            report = verifier.verify_evidence_package(pkg)
            self.assertFalse(report["valid"])
            self.assertTrue(any(u["reason"] == "duplicate_archive_path" for u in report["unsafe_entries"]))

    def test_traversal_absolute_and_backslash_paths_rejected(self):
        ok_bs, bs_reason = verifier._validate_archive_path("a\\b.txt")
        self.assertFalse(ok_bs)
        self.assertEqual(bs_reason, "backslash_in_path")

        for bad_name in ("../escape.txt", "/etc/passwd", "C:/windows/win.ini", "a/../b.txt"):
            with tempfile.TemporaryDirectory() as tmp:
                pkg = os.path.join(tmp, "bad_path.zip")
                with zipfile.ZipFile(pkg, "w") as zf:
                    info = zipfile.ZipInfo("placeholder")
                    info.filename = bad_name
                    zf.writestr(info, b"evil")
                report = verifier.verify_evidence_package(pkg)
                self.assertFalse(report["valid"], bad_name)
                self.assertTrue(report["unsafe_entries"], bad_name)

    def test_symlink_entry_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "symlink.zip")
            with zipfile.ZipFile(pkg, "w") as zf:
                info = zipfile.ZipInfo("evidence/link.txt")
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, "/etc/passwd")

            report = verifier.verify_evidence_package(pkg)
            self.assertFalse(report["valid"])
            self.assertTrue(any(u["reason"] == "symlink_or_special_file" for u in report["unsafe_entries"]))

    def test_malformed_and_unsupported_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Malformed JSON
            bad_json = os.path.join(tmp, "bad_json.zip")
            with zipfile.ZipFile(bad_json, "w") as zf:
                zf.writestr("manifest.json", b"{not-valid-json")
            r1 = verifier.verify_evidence_package(bad_json)
            self.assertFalse(r1["valid"])
            self.assertTrue(r1["schema_errors"])

            # Unsupported schema_version
            bad_ver = os.path.join(tmp, "bad_ver.zip")
            with zipfile.ZipFile(bad_ver, "w") as zf:
                zf.writestr(
                    "manifest.json",
                    json.dumps({
                        "format": "verishade.evidence_package",
                        "schema_version": "99.0",
                        "integrity_level": "level_1_sha256",
                        "package_id": "p1",
                        "exported_at": "2026-12-09T00:00:00Z",
                        "case": {"case_id": "c1"},
                        "files": [],
                    }).encode("utf-8"),
                )
            r2 = verifier.verify_evidence_package(bad_ver)
            self.assertFalse(r2["valid"])
            self.assertTrue(any("schema_version" in e for e in r2["schema_errors"]))

    def test_zip_bomb_and_resource_limits_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            # High compression ratio bomb: 512 KiB of zeroes compresses to < 1 KiB (> 500x ratio)
            bomb = os.path.join(tmp, "bomb.zip")
            _build_valid_minimal_zip(bomb, extra_files={"evidence/inv-1/bomb.bin": b"\x00" * (512 * 1024)})
            r_bomb = verifier.verify_evidence_package(bomb)
            self.assertFalse(r_bomb["valid"])
            self.assertTrue(any("compression_ratio" in u["reason"] for u in r_bomb["unsafe_entries"]))

            # Entry count limit
            many = os.path.join(tmp, "many.zip")
            _build_valid_minimal_zip(many)
            r_many = verifier.verify_evidence_package(many, max_entries=2)
            self.assertFalse(r_many["valid"])
            self.assertTrue(any("entry_count" in u["reason"] for u in r_many["unsafe_entries"]))

            # Single file size limit
            r_single = verifier.verify_evidence_package(many, max_single_file_bytes=10)
            self.assertFalse(r_single["valid"])
            self.assertTrue(any("single_file_size" in u["reason"] for u in r_single["unsafe_entries"]))


class TestStage83PackageExportAPI(unittest.TestCase):
    def setUp(self):
        self.tmp_vault = tempfile.TemporaryDirectory()
        self._prev_vault_dir = os.environ.get("VERISHADE_VAULT_LOCAL_DIR")
        os.environ["VERISHADE_VAULT_LOCAL_DIR"] = self.tmp_vault.name

        self.db = MemoryDatabase()
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        async def _noop():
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
        if self._prev_vault_dir is None:
            os.environ.pop("VERISHADE_VAULT_LOCAL_DIR", None)
        else:
            os.environ["VERISHADE_VAULT_LOCAL_DIR"] = self._prev_vault_dir
        self.tmp_vault.cleanup()

    def _register(self, client: TestClient, email: str, name: str) -> tuple[str, str]:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "StrongPackagePassword!2026", "full_name": name},
            headers=_ORIGIN,
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        data = reg.json()
        csrf = data.get("csrf_token") or client.cookies.get(get_settings().CSRF_COOKIE_NAME) or ""
        return data["user"]["id"], csrf

    def _seed_vault_analysis(
        self,
        *,
        inv_id: str,
        owner_id: str | None,
        case_id: str | None,
        filename: str = "evidence.jpg",
        preview_bytes: bytes = b"\xff\xd8\xff\xe0preview-payload\xff\xd9",
        ela_bytes: bytes = b"\x89PNG\r\n\x1a\nela-payload",
    ) -> dict:
        preview_ref = asyncio.run(store_artifact(preview_bytes, content_type="image/jpeg", artifact_kind="preview"))
        ela_ref = asyncio.run(store_artifact(ela_bytes, content_type="image/png", artifact_kind="ela"))
        doc = {
            "_id": inv_id,
            "owner_id": owner_id,
            "case_id": case_id,
            "filename": filename,
            "file_type": "image/jpeg",
            "upload_timestamp": datetime(2026, 12, 9, 1, 0, 0, tzinfo=timezone.utc),
            "trust_score": 54.0,
            "verdict": "Inconclusive",
            "evidence_chain": [
                {
                    "category": "Image structure",
                    "status": "verified",
                    "description": "Valid JPEG",
                    "score_impact": 0.0,
                    "evidence_type": "verified_fact",
                }
            ],
            "transformations": [],
            "metadata": {
                "mime_type": "image/jpeg",
                "hashes": {"sha256": hashlib.sha256(preview_bytes).hexdigest()},
                "forensics": {"visualizations": {"image_preview": "data:image/jpeg;base64,AAA="}},
            },
            "artifacts": {"preview": preview_ref, "ela": ela_ref},
            "correlation": {},
            "provenance": {"manifest_found": False},
            "discovery": {},
        }
        self.db.analyses.records.append(doc)
        return doc

    def test_deterministic_export_output_for_identical_inputs(self):
        now = datetime(2026, 12, 9, 2, 0, 0, tzinfo=timezone.utc)
        owner = UserPublic(
            id="owner-det",
            email="det@verishade.test",
            full_name="Det",
            role="analyst",
            is_active=True,
            email_verified=True,
            created_at=now,
            updated_at=now,
        )
        self.db.cases.records.append({
            "_id": "case-det",
            "owner_id": owner.id,
            "title": "Deterministic Case",
            "status": "open",
            "created_at": now,
            "updated_at": now,
        })
        self._seed_vault_analysis(inv_id="inv-det-1", owner_id=owner.id, case_id="case-det")
        req = StarletteRequest({"type": "http", "method": "POST", "path": "/api/v1/cases/case-det/export-package", "headers": []})

        r1 = asyncio.run(
            export_case_evidence_package(
                self.db, "case-det", user=owner, request=req, package_id="fixed-pkg-1", exported_at=now
            )
        )
        r2 = asyncio.run(
            export_case_evidence_package(
                self.db, "case-det", user=owner, request=req, package_id="fixed-pkg-1", exported_at=now
            )
        )
        try:
            self.assertEqual(r1.manifest_sha256, r2.manifest_sha256)
            with open(r1.temp_path, "rb") as f1, open(r2.temp_path, "rb") as f2:
                self.assertEqual(f1.read(), f2.read())
            ver = verifier.verify_evidence_package(r1.temp_path)
            self.assertTrue(ver["valid"], ver)
        finally:
            cleanup_temp_file(r1.temp_path)
            cleanup_temp_file(r2.temp_path)

    def test_end_to_end_export_auth_isolation_hold_vault_tamper_and_temp_cleanup(self):
        before_temps = set(glob.glob(os.path.join(tempfile.gettempdir(), "verishade-export-*.zip")))

        with TestClient(self.app) as client_a, TestClient(self.app) as client_b:
            # Unauthenticated -> 401
            self.assertEqual(client_a.post("/api/v1/cases/case-x/export-package", headers=_ORIGIN).status_code, 401)

            user_a, csrf_a = self._register(client_a, "pkg_a@verishade.test", "Pkg Owner A")
            user_b, csrf_b = self._register(client_b, "pkg_b@verishade.test", "Pkg Owner B")

            # Missing CSRF token -> 403
            self.assertEqual(client_a.post("/api/v1/cases/case-x/export-package", headers=_ORIGIN).status_code, 403)

            # Create Case A1 (active) and Case A2 (cross-case)
            c1 = client_a.post("/api/v1/cases", json={"title": "Export Case A1"}, headers={**_ORIGIN, "X-CSRF-Token": csrf_a})
            self.assertEqual(c1.status_code, 201, c1.text)
            case_a1 = c1.json().get("_id") or c1.json().get("id")

            c2 = client_a.post("/api/v1/cases", json={"title": "Export Case A2"}, headers={**_ORIGIN, "X-CSRF-Token": csrf_a})
            case_a2 = c2.json().get("_id") or c2.json().get("id")

            # Apply retention hold on Case A1 (upgrade user_a to analyst in memory DB)
            for u in self.db.users.records:
                if u["_id"] == user_a:
                    u["role"] = "analyst"
            hold_resp = client_a.post(
                f"/api/v1/cases/{case_a1}/retention-hold",
                json={"reason": "Legal preservation hold for portable package export test"},
                headers={**_ORIGIN, "X-CSRF-Token": csrf_a},
            )
            self.assertEqual(hold_resp.status_code, 200, hold_resp.text)

            # Seed: valid owned item with malicious uploaded filename, cross-case item, cross-owner item, quarantined unowned item
            owned_doc = self._seed_vault_analysis(
                inv_id="inv-owned-1",
                owner_id=user_a,
                case_id=case_a1,
                filename="../../etc/passwd\x00evil.jpg",
            )
            self._seed_vault_analysis(inv_id="inv-other-case", owner_id=user_a, case_id=case_a2)
            self._seed_vault_analysis(inv_id="inv-other-owner", owner_id=user_b, case_id=case_a1)
            self._seed_vault_analysis(inv_id="inv-quarantined", owner_id=None, case_id=case_a1)

            # Malformed case ID -> 422
            self.assertEqual(
                client_a.post("/api/v1/cases/bad.case$id/export-package", headers={**_ORIGIN, "X-CSRF-Token": csrf_a}).status_code,
                422,
            )

            # Non-owner User B -> 404 + audit log
            b_resp = client_b.post(
                f"/api/v1/cases/{case_a1}/export-package",
                headers={**_ORIGIN, "X-CSRF-Token": csrf_b},
            )
            self.assertEqual(b_resp.status_code, 404)

            # Authorized export succeeds and streams valid Level 1 ZIP
            exp = client_a.post(
                f"/api/v1/cases/{case_a1}/export-package",
                headers={**_ORIGIN, "X-CSRF-Token": csrf_a},
            )
            self.assertEqual(exp.status_code, 200, exp.text)
            self.assertEqual(exp.headers.get("content-type"), "application/zip")
            self.assertEqual(exp.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(exp.headers.get("cache-control"), "no-store")
            hdr_manifest_sha = exp.headers.get("x-verishade-manifest-sha256")
            self.assertTrue(hdr_manifest_sha and len(hdr_manifest_sha) == 64)

            with tempfile.TemporaryDirectory() as verify_tmp:
                out_zip = os.path.join(verify_tmp, "exported.zip")
                with open(out_zip, "wb") as fh:
                    fh.write(exp.content)

                ver = verifier.verify_evidence_package(out_zip)
                self.assertTrue(ver["valid"], ver)
                self.assertEqual(ver["manifest_sha256"], hdr_manifest_sha)

                with zipfile.ZipFile(out_zip, "r") as zf:
                    names = set(zf.namelist())
                    self.assertIn("manifest.json", names)
                    self.assertIn("case/case.json", names)
                    self.assertIn("evidence/inv-owned-1/analysis.json", names)
                    self.assertIn("evidence/inv-owned-1/artifacts/preview.jpg", names)
                    self.assertIn("evidence/inv-owned-1/artifacts/ela.png", names)
                    # Cross-case, cross-owner, and quarantined items strictly excluded
                    self.assertFalse(any("inv-other-case" in n for n in names))
                    self.assertFalse(any("inv-other-owner" in n for n in names))
                    self.assertFalse(any("inv-quarantined" in n for n in names))
                    # Malicious uploaded filename never used as archive path
                    self.assertFalse(any("passwd" in n for n in names))

                    # Verify sanitization: no storage_key, no owner_id, no inline base64 visualizations
                    analysis_json = json.loads(zf.read("evidence/inv-owned-1/analysis.json").decode("utf-8"))
                    self.assertNotIn("owner_id", analysis_json)
                    self.assertNotIn("storage_key", json.dumps(analysis_json))
                    self.assertNotIn("visualizations", analysis_json["metadata"].get("forensics", {}))

                    case_json = json.loads(zf.read("case/case.json").decode("utf-8"))
                    self.assertTrue(case_json["retention_hold"]["active"])

            # Audit log recorded without secrets
            export_audits = [a for a in self.db.audit_logs.records if a.get("action") == "case.export_package"]
            self.assertEqual(len(export_audits), 1)
            self.assertEqual(export_audits[0]["details"]["manifest_sha256"], hdr_manifest_sha)

            # Tamper with vault object on disk -> export MUST fail closed (500), never silently omit!
            storage_key = owned_doc["artifacts"]["preview"]["storage_key"]
            tampered_path = None
            for root, _dirs, files in os.walk(self.tmp_vault.name):
                for fn in files:
                    if storage_key in fn or storage_key.replace("/", os.sep) in os.path.join(root, fn):
                        tampered_path = os.path.join(root, fn)
                        break
            self.assertIsNotNone(tampered_path, "Expected vault object file on disk")
            with open(tampered_path, "wb") as fh:
                fh.write(b"corrupted-vault-bytes")

            fail_exp = client_a.post(
                f"/api/v1/cases/{case_a1}/export-package",
                headers={**_ORIGIN, "X-CSRF-Token": csrf_a},
            )
            self.assertEqual(fail_exp.status_code, 500)

            # Archived case -> 400
            client_a.patch(
                f"/api/v1/cases/{case_a2}",
                json={"status": "archived"},
                headers={**_ORIGIN, "X-CSRF-Token": csrf_a},
            )
            arch_exp = client_a.post(
                f"/api/v1/cases/{case_a2}/export-package",
                headers={**_ORIGIN, "X-CSRF-Token": csrf_a},
            )
            self.assertEqual(arch_exp.status_code, 400)

        # Verify zero leaked temporary export ZIP files after both success and failure
        after_temps = set(glob.glob(os.path.join(tempfile.gettempdir(), "verishade-export-*.zip")))
        self.assertEqual(after_temps - before_temps, set())


if __name__ == "__main__":
    unittest.main()
