"""Automated tests for Stage 9.8 Case-Level Forensic Dossier PDF Export."""

from __future__ import annotations

import asyncio
import base64
import copy
from datetime import datetime, timezone
import hashlib
import os
import sys
import unittest
from unittest.mock import patch
import zlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pymongo.errors import PyMongoError
from starlette.requests import Request as StarletteRequest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.config import get_settings  # noqa: E402
from app.db.mongodb import mongodb  # noqa: E402
from app.db.redis import redis_client  # noqa: E402
from app.models.security import UserPublic  # noqa: E402
from app.services.case_report import (  # noqa: E402
    build_case_dossier_pdf,
    sanitize_case_id_for_filename,
)
from app.services.rate_limiter import dev_memory_quota_store  # noqa: E402
from main import create_app  # noqa: E402
from tests._memory_db import MemoryDatabase  # noqa: E402

_ORIGIN = {"Origin": "http://localhost:5173"}


def _extract_pdf_text_streams(pdf_bytes: bytes) -> str:
    """Decompress FlateDecode PDF streams via stdlib zlib without extra dependencies."""
    chunks: list[str] = []
    pos = 0
    while True:
        start = pdf_bytes.find(b"stream", pos)
        if start == -1:
            break
        stream_start = start + len(b"stream")
        if pdf_bytes[stream_start : stream_start + 2] == b"\r\n":
            stream_start += 2
        elif pdf_bytes[stream_start : stream_start + 1] == b"\n":
            stream_start += 1
        end = pdf_bytes.find(b"endstream", stream_start)
        if end == -1:
            break
        raw_stream = pdf_bytes[stream_start:end].strip()
        decoded = raw_stream
        if decoded.endswith(b"~>"):
            try:
                decoded = base64.a85decode(decoded, adobe=True)
            except ValueError:
                pass
        try:
            text = zlib.decompress(decoded).decode("latin-1", errors="ignore")
        except zlib.error:
            text = decoded.decode("latin-1", errors="ignore")
        chunks.append(text.replace("\\(", "(").replace("\\)", ")").replace("\\\\", "\\"))
        pos = end + len(b"endstream")
    return "\n".join(chunks)


def _generate_signing_env() -> tuple[str, str]:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode("utf-8")
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv_pem, hashlib.sha256(pub_raw).hexdigest()


class TestStage98CaseForensicDossierPdf(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        self.env_backup = {
            key: os.environ.get(key)
            for key in (
                "VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM",
                "VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE",
                "VERISHADE_PACKAGE_SIGNING_KEY_ID",
            )
        }
        for key in self.env_backup:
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

    def _register(self, client: TestClient, email: str) -> tuple[str, str]:
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "password": "StrongDossierPassword!2026",
                "full_name": "Dossier Analyst",
            },
            headers=_ORIGIN,
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        csrf = reg.json().get("csrf_token") or client.cookies.get(get_settings().CSRF_COOKIE_NAME) or ""
        return reg.json()["user"]["id"], csrf

    def _seed_case_with_intelligence(
        self,
        *,
        case_id: str,
        owner_id: str,
        owner_email: str,
        status: str = "open",
        title: str = "Stage 9.8 Dossier Investigation",
        description: str = "Coordinated image authenticity review",
        hold_reason: str = "Preserve originals and derived reports pending formal review",
        active_hold: bool = True,
        item_count: int = 2,
    ) -> None:
        now = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
        self.db.cases.records.append(
            {
                "_id": case_id,
                "owner_id": owner_id,
                "title": title,
                "description": description,
                "status": status,
                "created_at": now,
                "updated_at": now,
                "retention_hold": (
                    {
                        "active": True,
                        "reason": hold_reason,
                        "placed_by_id": owner_id,
                        "placed_by_email": owner_email,
                        "placed_by_role": "analyst",
                        "placed_at": now,
                    }
                    if active_hold
                    else {"active": False}
                ),
            }
        )
        shared_sha = "a" * 64
        for idx in range(item_count):
            upload_dt = datetime(2026, 12, 11, 10, idx // 60, idx % 60, tzinfo=timezone.utc)
            self.db.analyses.records.append(
                {
                    "_id": f"inv-{case_id}-{idx:03d}",
                    "owner_id": owner_id,
                    "case_id": case_id,
                    "filename": f"evidence_{idx:03d}.jpg",
                    "file_type": "image/jpeg",
                    "upload_timestamp": upload_dt,
                    "trust_score": 64.5,
                    "verdict": "Inconclusive",
                    "evidence_chain": [],
                    "transformations": [],
                    "metadata": {
                        "hashes": {"sha256": shared_sha},
                        "exif": {"DateTimeOriginal": "2026:12:12 12:00:00" if idx == 0 else "2026:12:10 08:00:00"},
                        "forensics": {"perceptual_hash": "0f0f0f0f0f0f0f0f"},
                    },
                    "provenance": {"manifest_found": False},
                    "discovery": {},
                }
            )

    def test_auth_foreign_owner_archived_and_validation_boundaries(self):
        with TestClient(self.app) as client:
            # Unauthenticated -> 401
            self.assertEqual(client.get("/api/v1/cases/case-unauth/report").status_code, 401)

            owner_id, _ = self._register(client, "owner98@verishade.test")
            self._seed_case_with_intelligence(
                case_id="case-owned-98",
                owner_id=owner_id,
                owner_email="owner98@verishade.test",
            )
            self._seed_case_with_intelligence(
                case_id="case-arch-98",
                owner_id=owner_id,
                owner_email="owner98@verishade.test",
                status="archived",
            )

            # Archived case -> 400
            arch_resp = client.get("/api/v1/cases/case-arch-98/report", headers=_ORIGIN)
            self.assertEqual(arch_resp.status_code, 400)

            # Malformed case ID -> 422
            bad_resp = client.get("/api/v1/cases/bad$id/report", headers=_ORIGIN)
            self.assertEqual(bad_resp.status_code, 422)

            # Foreign owner -> 404 + case.access_denied audit entry
            self._register(client, "other98@verishade.test")
            foreign_resp = client.get("/api/v1/cases/case-owned-98/report", headers=_ORIGIN)
            self.assertEqual(foreign_resp.status_code, 404)
            denied_audits = [
                a for a in self.db.audit_logs.records
                if a.get("action") == "case.access_denied" and a.get("resource_id") == "case-owned-98"
            ]
            self.assertEqual(len(denied_audits), 1)
            self.assertEqual(denied_audits[0]["outcome"], "denied")

    def test_populated_active_case_dossier_pdf_headers_cors_audit_and_readonly(self):
        priv_pem, pub_sha = _generate_signing_env()
        os.environ["VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM"] = priv_pem
        os.environ["VERISHADE_PACKAGE_SIGNING_KEY_ID"] = "dossier-check-key"

        with TestClient(self.app) as client:
            owner_id, _ = self._register(client, "dossier_full@verishade.test")
            self._seed_case_with_intelligence(
                case_id="case-dossier-full",
                owner_id=owner_id,
                owner_email="dossier_full@verishade.test",
                item_count=2,
            )

            cases_before = copy.deepcopy(self.db.cases.records)
            analyses_before = copy.deepcopy(self.db.analyses.records)

            resp = client.get("/api/v1/cases/case-dossier-full/report", headers=_ORIGIN)
            self.assertEqual(resp.status_code, 200, resp.text)
            self.assertIn("application/pdf", resp.headers.get("content-type", ""))
            self.assertEqual(resp.headers.get("cache-control"), "no-store")
            self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(
                resp.headers.get("content-disposition"),
                'attachment; filename="verishade-case-case-dossier-full-dossier.pdf"',
            )
            self.assertTrue(resp.content.startswith(b"%PDF-"))
            self.assertIn(b"%%EOF", resp.content[-64:])

            expected_sha = hashlib.sha256(resp.content).hexdigest()
            self.assertEqual(resp.headers.get("x-verishade-report-sha256"), expected_sha)

            exposed = {
                h.strip().lower()
                for h in (resp.headers.get("access-control-expose-headers") or "").split(",")
                if h.strip()
            }
            for expected_hdr in (
                "x-verishade-package-id",
                "x-verishade-manifest-sha256",
                "x-verishade-integrity-level",
                "x-verishade-signing-key-sha256",
                "x-verishade-signing-key-id",
                "x-verishade-report-sha256",
            ):
                self.assertIn(expected_hdr, exposed)

            # Audit trail entry verified
            dl_audits = [
                a for a in self.db.audit_logs.records
                if a.get("action") == "case.download_report" and a.get("resource_id") == "case-dossier-full"
            ]
            self.assertEqual(len(dl_audits), 1)
            details = dl_audits[0]["details"]
            self.assertEqual(details["report_sha256"], expected_sha)
            self.assertEqual(details["investigation_count"], 2)
            self.assertTrue(details["retention_hold_active"])
            self.assertGreaterEqual(details["graph_edge_count"], 1)
            self.assertGreaterEqual(details["timeline_event_count"], 2)

            # PDF content inspection via stdlib zlib stream decompression
            text = _extract_pdf_text_streams(resp.content)
            self.assertIn("Stage 9.8 Dossier Investigation", text)
            self.assertIn("ACTIVE RETENTION HOLD", text)
            self.assertIn("evidence_000.jpg", text)
            self.assertIn("evidence_001.jpg", text)
            self.assertIn("exact_sha256", text)
            self.assertIn("unauthenticated_metadata", text)
            self.assertIn("system_recorded", text)
            self.assertIn("exploratory_synthetic", text)
            self.assertIn("level_2_ed25519", text)
            self.assertIn("dossier-check-key", text)
            self.assertIn(pub_sha[:12], text)
            self.assertNotIn("PRIVATE KEY", text)
            self.assertNotIn("PRIVATE KEY", resp.content.decode("latin-1", errors="ignore"))

            # Read-only guarantee: DB records unmutated
            self.assertEqual(self.db.cases.records, cases_before)
            self.assertEqual(self.db.analyses.records, analyses_before)

    def test_adversarial_xml_control_chars_and_truncation_and_fail_closed_audit(self):
        self.assertEqual(sanitize_case_id_for_filename("../../bad\r\ncase*"), "bad-case")
        self.assertEqual(sanitize_case_id_for_filename("..."), "case")

        owner = UserPublic(
            id="owner-adv-98",
            email="adv98@verishade.test",
            full_name="Adv Analyst",
            role="analyst",
            is_active=True,
            email_verified=True,
            created_at=datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc),
            updated_at=datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc),
        )
        self._seed_case_with_intelligence(
            case_id="case-adv-98",
            owner_id=owner.id,
            owner_email=owner.email,
            title="<script>alert(1)</script> & <b><para>Title > Check\x00\x07",
            description="Desc with <tag> & unclosed <b> and control\x01chars",
            hold_reason="Hold & <b><script>reason</script></b> with > check\x00",
            item_count=12,
        )
        self.db.analyses.records[0]["filename"] = "<script>evil</script>_&_<b>img>.jpg\x00"
        req = StarletteRequest({"type": "http", "method": "GET", "path": "/api/v1/cases/case-adv-98/report", "headers": []})

        result = asyncio.run(
            build_case_dossier_pdf(
                self.db,
                "case-adv-98",
                user=owner,
                request=req,
                max_investigations=6,
                max_rendered_evidence=3,
                max_rendered_edges=2,
                max_rendered_timeline_events=4,
            )
        )
        self.assertTrue(result.pdf_bytes.startswith(b"%PDF-"))
        self.assertEqual(result.investigation_count, 12)
        self.assertEqual(result.included_investigations, 6)
        text = _extract_pdf_text_streams(result.pdf_bytes)
        self.assertIn("Showing top 3 of 12 total case investigation", text)
        self.assertIn("Showing top 2 of", text)
        self.assertIn("Showing top 4 of", text)
        self.assertIn("alert(1)", text)

        # Fail-closed audit failure must raise 503 rather than returning an un-audited PDF
        with patch.object(self.db.audit_logs, "insert_one", side_effect=PyMongoError("audit down")):
            with self.assertRaises(HTTPException) as ctx:
                asyncio.run(build_case_dossier_pdf(self.db, "case-adv-98", user=owner, request=req))
            self.assertEqual(ctx.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
