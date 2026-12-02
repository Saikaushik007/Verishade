"""Stage 5.5 end-to-end security matrix: exhaustive subroute isolation, CSRF/Origin router checks, production quota fail-closed, global cap, rate limits, and expired reset tokens."""

import asyncio
import copy
import io
import os
import unittest
from datetime import timedelta
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from PIL import Image

from app.core.security import sha256_hex, utc_now
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.routers import discovery as discovery_router
from app.services.metadata import metadata_extractor
from app.services.password_recovery import complete_password_reset
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


def _jpeg_bytes() -> bytes:
    img = Image.new("RGB", (120, 96), "#345f4d")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=90)
    return buf.getvalue()


class Stage55SecurityMatrixTests(unittest.TestCase):
    def setUp(self):
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        self.db = MemoryDatabase()
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        app = create_app()
        app.router.lifespan_context = None
        self.app = app
        self.meta_patch = patch.object(
            metadata_extractor,
            "extract",
            side_effect=lambda content, filename: {
                "mime_type": "image/jpeg",
                "filename": filename,
                "size": len(content),
                "exif": {},
            },
        )
        self.meta_patch.start()

    def tearDown(self):
        self.meta_patch.stop()
        dev_memory_quota_store.clear()
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis

    def _register_client(self, email: str, bootstrap_admin: bool = False):
        client = TestClient(self.app)
        env = {"VERISHADE_INITIAL_ADMIN_EMAIL": email} if bootstrap_admin else {}
        with patch.dict(os.environ, env, clear=False):
            r = client.post(
                "/api/v1/auth/register",
                json={
                    "email": email,
                    "password": "MatrixSecurityPass!2026",
                    "full_name": "Matrix Tester",
                },
                headers={"Origin": ORIGIN},
            )
        self.assertEqual(r.status_code, 201, r.text)
        body = r.json()
        return client, body["user"], body["csrf_token"]

    def test_exhaustive_subroute_denial_for_non_owner(self):
        owner_client, _owner, owner_csrf = self._register_client("owner@verishade.test")
        intruder_client, _intruder, intruder_csrf = self._register_client("intruder@verishade.test")

        up = owner_client.post(
            "/api/v1/scan",
            files={"file": ("confidential.jpg", _jpeg_bytes(), "image/jpeg")},
            headers={"Origin": ORIGIN, "X-CSRF-Token": owner_csrf},
        )
        self.assertEqual(up.status_code, 200)
        sid = up.json()["_id"]

        for get_path in (
            f"/api/v1/scan/{sid}",
            f"/api/v1/scan/{sid}/status",
            f"/api/v1/scan/{sid}/evidence",
            f"/api/v1/scan/{sid}/similarity",
            f"/api/v1/scan/{sid}/visualizations",
            f"/api/v1/scan/{sid}/report",
            f"/api/v1/provenance/{sid}",
            f"/api/v1/provenance/{sid}/manifest",
            f"/api/v1/provenance/{sid}/timeline",
            f"/api/v1/provenance/{sid}/validation",
            f"/api/v1/discovery/{sid}",
            f"/api/v1/discovery/{sid}/sources",
            f"/api/v1/discovery/{sid}/timeline",
            f"/api/v1/discovery/{sid}/context",
        ):
            resp = intruder_client.get(get_path)
            self.assertEqual(resp.status_code, 404, f"Expected 404 for {get_path}, got {resp.status_code}")

        self.assertEqual(
            intruder_client.post(
                f"/api/v1/discovery/{sid}/run",
                json={"consent_to_external_processing": True},
                headers={"Origin": ORIGIN, "X-CSRF-Token": intruder_csrf},
            ).status_code,
            404,
        )
        self.assertEqual(
            intruder_client.delete(
                f"/api/v1/discovery/{sid}",
                headers={"Origin": ORIGIN, "X-CSRF-Token": intruder_csrf},
            ).status_code,
            404,
        )
        self.assertEqual(
            intruder_client.delete(
                f"/api/v1/scan/{sid}",
                headers={"Origin": ORIGIN, "X-CSRF-Token": intruder_csrf},
            ).status_code,
            404,
        )

    def test_csrf_and_origin_defenses_across_auth_upload_and_case_endpoints(self):
        client, _user, csrf = self._register_client("csrf@verishade.test")

        # Missing CSRF token on multipart upload -> 403
        no_csrf_scan = client.post(
            "/api/v1/scan",
            files={"file": ("e.jpg", _jpeg_bytes(), "image/jpeg")},
            headers={"Origin": ORIGIN},
        )
        self.assertEqual(no_csrf_scan.status_code, 403)

        # Wrong CSRF token on case creation -> 403
        bad_csrf_case = client.post(
            "/api/v1/cases",
            json={"title": "Forged Case"},
            headers={"Origin": ORIGIN, "X-CSRF-Token": "forged-token-value"},
        )
        self.assertEqual(bad_csrf_case.status_code, 403)

        # Untrusted Origin with valid session cookie + CSRF token -> 403
        evil_origin = client.post(
            "/api/v1/cases",
            json={"title": "Cross-Origin Case"},
            headers={"Origin": "https://evil.example", "X-CSRF-Token": csrf},
        )
        self.assertEqual(evil_origin.status_code, 403)

        # Pre-session login from untrusted Origin -> 403
        anon = TestClient(self.app)
        login_csrf = anon.post(
            "/api/v1/auth/login",
            json={"email": "csrf@verishade.test", "password": "MatrixSecurityPass!2026"},
            headers={"Origin": "https://attacker.example"},
        )
        self.assertEqual(login_csrf.status_code, 403)

    def test_production_discovery_endpoint_fails_closed_when_redis_unavailable(self):
        with patch.dict(
            os.environ,
            {
                "VERISHADE_SECRET_KEY": "k" * 48,
                "CORS_ORIGINS": ORIGIN,
            },
            clear=False,
        ):
            admin_client, _admin, admin_csrf = self._register_client("prod-admin@verishade.test", bootstrap_admin=True)
            up = admin_client.post(
                "/api/v1/scan",
                files={"file": ("prod.jpg", _jpeg_bytes(), "image/jpeg")},
                headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
            )
            sid = up.json()["_id"]

            redis_client.client = None
            with patch.dict(
                os.environ,
                {
                    "VERISHADE_ENV": "production",
                    "VERISHADE_WEB_DISCOVERY_ENABLED": "true",
                },
                clear=False,
            ), patch.object(discovery_router, "run_external_discovery", new_callable=AsyncMock) as provider_call:
                cfg_resp = admin_client.get("/api/v1/discovery/config")
                self.assertEqual(cfg_resp.status_code, 200)
                self.assertFalse(cfg_resp.json()["enabled"])
                self.assertFalse(cfg_resp.json()["quota_enforcement_available"])

                run_resp = admin_client.post(
                    f"/api/v1/discovery/{sid}/run",
                    json={"consent_to_external_processing": True},
                    headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
                )
                self.assertEqual(run_resp.status_code, 503)
                provider_call.assert_not_awaited()

    def test_global_project_discovery_quota_blocks_second_user_while_cached_reads_still_work(self):
        admin_client, _admin, admin_csrf = self._register_client("g-admin@verishade.test", bootstrap_admin=True)
        analyst_client, analyst_pub, _analyst_csrf = self._register_client("g-analyst@verishade.test")
        admin_client.patch(
            f"/api/v1/admin/users/{analyst_pub['id']}/role",
            json={"role": "analyst", "reason": "Promote second investigator for global quota check"},
            headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
        )
        relogin = analyst_client.post(
            "/api/v1/auth/login",
            json={"email": "g-analyst@verishade.test", "password": "MatrixSecurityPass!2026"},
            headers={"Origin": ORIGIN},
        )
        analyst_csrf = relogin.json()["csrf_token"]

        s1 = admin_client.post(
            "/api/v1/scan",
            files={"file": ("u1.jpg", _jpeg_bytes(), "image/jpeg")},
            headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
        ).json()["_id"]
        s2 = analyst_client.post(
            "/api/v1/scan",
            files={"file": ("u2.jpg", _jpeg_bytes(), "image/jpeg")},
            headers={"Origin": ORIGIN, "X-CSRF-Token": analyst_csrf},
        ).json()["_id"]

        fake_result = {
            "enabled": True,
            "provider": "google_vision",
            "provider_name": "Google Cloud Vision Web Detection",
            "state": "completed",
            "executed_at": "2026-12-02T10:00:00+00:00",
            "source_count": 0,
            "sources": [],
            "matches": {"full": [], "partial": [], "visually_similar": []},
            "web_entities": [],
            "best_guess_labels": [],
            "context_analysis": {"state": "claim_not_provided", "findings": []},
            "timeline": {"timeline": [], "earliest_discovered_appearance": None, "publication_date_count": 0, "limitations": []},
            "limitations": [],
        }

        with patch.dict(
            os.environ,
            {
                "VERISHADE_WEB_DISCOVERY_ENABLED": "true",
                "VERISHADE_DISCOVERY_DAILY_QUOTA_PER_USER": "5",
                "VERISHADE_DISCOVERY_DAILY_GLOBAL_QUOTA": "1",
            },
            clear=False,
        ), patch.object(discovery_router, "run_external_discovery", new_callable=AsyncMock, return_value=copy.deepcopy(fake_result)) as provider_call:
            first_live = admin_client.post(
                f"/api/v1/discovery/{s1}/run",
                json={"consent_to_external_processing": True},
                headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
            )
            self.assertEqual(first_live.status_code, 200)
            self.assertTrue(first_live.json()["billable_call"])

            # Second user hits global project daily cap (1) -> 429
            second_live = analyst_client.post(
                f"/api/v1/discovery/{s2}/run",
                json={"consent_to_external_processing": True},
                headers={"Origin": ORIGIN, "X-CSRF-Token": analyst_csrf},
            )
            self.assertEqual(second_live.status_code, 429)
            self.assertIn("project-wide", second_live.json()["detail"])

            # First user can still re-evaluate local claim against cached result for free
            cached_recheck = admin_client.post(
                f"/api/v1/discovery/{s1}/run",
                json={"consent_to_external_processing": True, "investigator_claim": "Updated local claim"},
                headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
            )
            self.assertEqual(cached_recheck.status_code, 200)
            self.assertTrue(cached_recheck.json()["cached"])
            self.assertFalse(cached_recheck.json()["billable_call"])
            provider_call.assert_awaited_once()

    def test_expired_password_reset_token_and_registration_rate_limit(self):
        _client, user_pub, _csrf = self._register_client("exp-reset@verishade.test")
        expired_raw = "expired-single-use-reset-token-value-123456"
        asyncio.run(
            self.db.password_reset_tokens.insert_one(
                {
                    "_id": "tok-exp-1",
                    "user_id": user_pub["id"],
                    "token_hash": sha256_hex(expired_raw),
                    "created_at": utc_now() - timedelta(hours=2),
                    "expires_at": utc_now() - timedelta(minutes=1),
                    "used_at": None,
                }
            )
        )
        with patch.dict(
            os.environ,
            {
                "VERISHADE_SMTP_HOST": "smtp.verishade.local",
                "VERISHADE_SMTP_FROM_EMAIL": "noreply@verishade.local",
            },
            clear=False,
        ):
            from fastapi import HTTPException

            with self.assertRaises(HTTPException) as exp_err:
                asyncio.run(complete_password_reset(raw_token=expired_raw, new_password="FreshValidPassword!2026"))
            self.assertEqual(exp_err.exception.status_code, 400)

        # Registration hourly rate limit prevents mass throwaway account creation
        dev_memory_quota_store.clear()
        with patch.dict(os.environ, {"VERISHADE_REGISTRATION_RATE_LIMIT_PER_HOUR": "2"}, clear=False):
            c = TestClient(self.app)
            for idx in range(2):
                ok_reg = c.post(
                    "/api/v1/auth/register",
                    json={
                        "email": f"burst{idx}@verishade.test",
                        "password": "BurstAccountPass!2026",
                        "full_name": "Burst User",
                    },
                    headers={"Origin": ORIGIN},
                )
                self.assertEqual(ok_reg.status_code, 201)
            blocked_reg = c.post(
                "/api/v1/auth/register",
                json={
                    "email": "burst3@verishade.test",
                    "password": "BurstAccountPass!2026",
                    "full_name": "Burst User",
                },
                headers={"Origin": ORIGIN},
            )
            self.assertEqual(blocked_reg.status_code, 429)


if __name__ == "__main__":
    unittest.main()
