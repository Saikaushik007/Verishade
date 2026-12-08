"""Stage 5.2 tests: Auth APIs, RBAC admin updates, password recovery, secret-safe audit logs, and Redis Lua quotas."""

import asyncio
import copy
import os
import types
import unittest
import uuid
from urllib.parse import parse_qs, urlparse
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.audit_logger import record_audit_event
from app.services.password_recovery import (
    GENERIC_RECOVERY_RESPONSE,
    complete_password_reset,
    initiate_password_recovery,
)
from app.services.rate_limiter import (
    consume_paid_discovery_quota,
    dev_memory_quota_store,
    discovery_quota_available,
    enforce_rate_limit,
)
from main import create_app


class _Cursor:
    def __init__(self, items):
        self.items = list(items)

    def sort(self, field, direction=-1):
        specs = list(field) if isinstance(field, list) else [(field, direction)]
        for key, spec_dir in reversed(specs):
            self.items.sort(key=lambda d, k=key: str(d.get(k, "")), reverse=(spec_dir < 0))
        return self

    def limit(self, count):
        self.items = self.items[:count]
        return self

    async def to_list(self, length=None):
        return copy.deepcopy(self.items[:length])


class _Collection:
    def __init__(self):
        self.docs: list[dict] = []

    def _matches(self, item: dict, query: dict) -> bool:
        for k, v in (query or {}).items():
            if isinstance(v, dict):
                if "$ne" in v and item.get(k) == v["$ne"]:
                    return False
            elif item.get(k) != v:
                return False
        return True

    def find(self, query=None, projection=None):
        matched = [copy.deepcopy(d) for d in self.docs if self._matches(d, query or {})]
        if projection:
            excluded = {k for k, v in projection.items() if v == 0}
            for doc in matched:
                for key in excluded:
                    doc.pop(key, None)
        return _Cursor(matched)

    async def find_one(self, query, _projection=None):
        for item in self.docs:
            if self._matches(item, query):
                return copy.deepcopy(item)
        return None

    async def insert_one(self, doc):
        self.docs.append(copy.deepcopy(doc))
        return types.SimpleNamespace(acknowledged=True, inserted_id=doc.get("_id"))

    async def update_one(self, query, update):
        for item in self.docs:
            if self._matches(item, query):
                for sk, sv in update.get("$set", {}).items():
                    item[sk] = copy.deepcopy(sv)
                return types.SimpleNamespace(acknowledged=True, matched_count=1, modified_count=1)
        return types.SimpleNamespace(acknowledged=True, matched_count=0, modified_count=0)

    async def update_many(self, query, update):
        modified = 0
        for item in self.docs:
            if self._matches(item, query):
                for sk, sv in update.get("$set", {}).items():
                    item[sk] = copy.deepcopy(sv)
                modified += 1
        return types.SimpleNamespace(acknowledged=True, matched_count=modified, modified_count=modified)


class _AuthFakeDb:
    def __init__(self):
        self.users = _Collection()
        self.sessions = _Collection()
        self.password_reset_tokens = _Collection()
        self.audit_logs = _Collection()
        self.analyses = _Collection()
        self.cases = _Collection()

    async def command(self, _name: str):
        return {"ok": 1.0}


ORIGIN = {"Origin": "http://localhost:5173"}


class Stage52AuthAuditAndQuotaTests(unittest.TestCase):
    def setUp(self):
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        self.db = _AuthFakeDb()
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        app = create_app()
        app.router.lifespan_context = None
        self.app = app

    def tearDown(self):
        dev_memory_quota_store.clear()
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis

    def test_register_login_logout_and_least_privileged_role_enforcement(self):
        client = TestClient(self.app)
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "Alice@Example.org",
                "password": "EvidenceSecurePassword!1",
                "full_name": "Alice Analyst",
            },
            headers=ORIGIN,
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        body = reg.json()
        self.assertEqual(body["user"]["role"], "user")
        self.assertFalse(body["user"]["discovery_approved"])
        csrf = body["csrf_token"]

        # Profile update cannot inject a role field
        elevate_attempt = client.patch(
            "/api/v1/auth/profile",
            json={"full_name": "Alice Updated", "role": "admin"},
            headers={**ORIGIN, "X-CSRF-Token": csrf},
        )
        self.assertEqual(elevate_attempt.status_code, 422)

        # Ordinary user cannot access admin routes
        self.assertEqual(client.get("/api/v1/admin/users").status_code, 403)

        # Logout invalidates session immediately
        out = client.post("/api/v1/auth/logout", headers={**ORIGIN, "X-CSRF-Token": csrf})
        self.assertEqual(out.status_code, 200)
        self.assertEqual(client.get("/api/v1/auth/me").status_code, 401)

        # Invalid password vs unknown email return uniform 401
        bad_pwd = client.post(
            "/api/v1/auth/login",
            json={"email": "alice@example.org", "password": "WrongPassword!999"},
            headers=ORIGIN,
        )
        unknown_email = client.post(
            "/api/v1/auth/login",
            json={"email": "nobody@example.org", "password": "WrongPassword!999"},
            headers=ORIGIN,
        )
        self.assertEqual(bad_pwd.status_code, 401)
        self.assertEqual(unknown_email.status_code, 401)
        self.assertEqual(bad_pwd.json()["detail"], unknown_email.json()["detail"])

    def test_admin_role_change_revokes_target_user_sessions_and_audits_reason(self):
        with patch.dict(
            os.environ,
            {"VERISHADE_INITIAL_ADMIN_EMAIL": "admin@verishade.local"},
            clear=False,
        ):
            admin_client = TestClient(self.app)
            admin_reg = admin_client.post(
                "/api/v1/auth/register",
                json={
                    "email": "admin@verishade.local",
                    "password": "AdminMasterPassphrase!2026",
                    "full_name": "Lead Admin",
                },
                headers=ORIGIN,
            )
            self.assertEqual(admin_reg.status_code, 201)
            self.assertEqual(admin_reg.json()["user"]["role"], "admin")
            admin_csrf = admin_reg.json()["csrf_token"]

            user_client = TestClient(self.app)
            user_reg = user_client.post(
                "/api/v1/auth/register",
                json={
                    "email": "member@verishade.local",
                    "password": "MemberPassphrase!2026",
                    "full_name": "Team Member",
                },
                headers=ORIGIN,
            )
            self.assertEqual(user_reg.status_code, 201)
            member_id = user_reg.json()["user"]["id"]
            self.assertEqual(user_client.get("/api/v1/auth/me").status_code, 200)

            promote = admin_client.patch(
                f"/api/v1/admin/users/{member_id}/role",
                json={"role": "analyst", "reason": "Approved investigator onboarding ticket #42"},
                headers={**ORIGIN, "X-CSRF-Token": admin_csrf},
            )
            self.assertEqual(promote.status_code, 200, promote.text)
            self.assertEqual(promote.json()["role"], "analyst")

            # Target user's pre-promotion session must now be revoked
            self.assertEqual(user_client.get("/api/v1/auth/me").status_code, 401)

            logs = admin_client.get("/api/v1/admin/audit-logs?action=admin.role_change")
            self.assertEqual(logs.status_code, 200)
            self.assertEqual(logs.json()[0]["reason"], "Approved investigator onboarding ticket #42")

    def test_password_recovery_unavailable_without_smtp_and_blocks_token_reuse_when_enabled(self):
        client = TestClient(self.app)
        # Without SMTP configured, forgot-password honestly reports 503 unavailable
        unavail = client.post(
            "/api/v1/auth/forgot-password",
            json={"email": "anyone@example.org"},
            headers=ORIGIN,
        )
        self.assertEqual(unavail.status_code, 503)

        # Register a user and sign in
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "recover@example.org",
                "password": "InitialPassword!2026",
                "full_name": "Recover User",
            },
            headers=ORIGIN,
        )
        self.assertEqual(reg.status_code, 201)
        self.assertEqual(client.get("/api/v1/auth/me").status_code, 200)

        sent_messages: list[dict] = []

        def fake_smtp_sender(*, recipient: str, reset_url: str, ttl_minutes: int):
            sent_messages.append({"recipient": recipient, "reset_url": reset_url, "ttl": ttl_minutes})

        with patch.dict(
            os.environ,
            {
                "VERISHADE_SMTP_HOST": "smtp.verishade.local",
                "VERISHADE_SMTP_FROM_EMAIL": "noreply@verishade.local",
            },
            clear=False,
        ):
            r_existing = asyncio.run(
                initiate_password_recovery("recover@example.org", mail_sender=fake_smtp_sender)
            )
            r_missing = asyncio.run(
                initiate_password_recovery("unregistered@example.org", mail_sender=fake_smtp_sender)
            )
            self.assertEqual(r_existing["message"], GENERIC_RECOVERY_RESPONSE)
            self.assertEqual(r_missing["message"], GENERIC_RECOVERY_RESPONSE)
            self.assertEqual(len(sent_messages), 1)

            parsed = urlparse(sent_messages[0]["reset_url"])
            raw_token = parse_qs(parsed.query)["reset_token"][0]
            # Verify raw token is NOT stored in DB
            self.assertNotEqual(self.db.password_reset_tokens.docs[0]["token_hash"], raw_token)

            # First reset succeeds and revokes active session
            asyncio.run(complete_password_reset(raw_token=raw_token, new_password="RotatedNewPassword!2026"))
            self.assertEqual(client.get("/api/v1/auth/me").status_code, 401)

            # Reusing the same single-use reset token MUST fail
            with self.assertRaises(HTTPException) as reuse_err:
                asyncio.run(complete_password_reset(raw_token=raw_token, new_password="AnotherPassword!2026"))
            self.assertEqual(reuse_err.exception.status_code, 400)

    def test_audit_logger_redacts_secrets_and_tokens(self):
        asyncio.run(
            record_audit_event(
                action="security.test",
                resource_type="session",
                details={
                    "password": "raw-password-value",
                    "reset_token": "raw-reset-token-value",
                    "csrf_header": "raw-csrf-value",
                    "safe_field": "kept",
                },
                require_acknowledged=True,
            )
        )
        saved = self.db.audit_logs.docs[-1]["details"]
        self.assertEqual(saved["password"], "[REDACTED]")
        self.assertEqual(saved["reset_token"], "[REDACTED]")
        self.assertEqual(saved["csrf_header"], "[REDACTED]")
        self.assertEqual(saved["safe_field"], "kept")

    def test_production_discovery_quota_fails_closed_when_redis_is_unavailable(self):
        redis_client.client = None
        with patch.dict(
            os.environ,
            {
                "VERISHADE_ENV": "production",
                "VERISHADE_SECRET_KEY": "z" * 48,
                "CORS_ORIGINS": "https://verishade.example.org",
            },
            clear=False,
        ):
            avail, reason = asyncio.run(discovery_quota_available())
            self.assertFalse(avail)
            self.assertIn("unavailable", reason or "")
            with self.assertRaises(HTTPException) as ctx:
                asyncio.run(consume_paid_discovery_quota("user-1"))
            self.assertEqual(ctx.exception.status_code, 503)

    def test_atomic_redis_lua_quotas_against_live_redis_when_available(self):
        async def _run_live_lua_check():
            from app.core.security import utc_now

            connected = await redis_client.connect()
            if not connected:
                return None
            prefix = f"test-{uuid.uuid4().hex[:8]}"
            day_bucket = utc_now().strftime("%Y-%m-%d")
            global_quota_key = f"verishade:quota:discovery:global:{day_bucket}"
            prior_global = await redis_client.client.get(global_quota_key)
            await redis_client.client.delete(global_quota_key)
            try:
                res1 = await enforce_rate_limit(
                    scope=prefix, subject="ip1", limit=2, window_seconds=30
                )
                res2 = await enforce_rate_limit(
                    scope=prefix, subject="ip1", limit=2, window_seconds=30
                )
                self.assertEqual(res1["backend"], "redis_lua")
                self.assertEqual(res2["count"], 2)
                with self.assertRaises(HTTPException) as rate_err:
                    await enforce_rate_limit(
                        scope=prefix, subject="ip1", limit=2, window_seconds=30
                    )
                self.assertEqual(rate_err.exception.status_code, 429)

                with patch.dict(
                    os.environ,
                    {
                        "VERISHADE_DISCOVERY_DAILY_QUOTA_PER_USER": "1",
                        "VERISHADE_DISCOVERY_DAILY_GLOBAL_QUOTA": "2",
                    },
                    clear=False,
                ):
                    q1 = await consume_paid_discovery_quota(f"{prefix}-u1")
                    self.assertEqual(q1["backend"], "redis_lua")
                    self.assertEqual(q1["user_used"], 1)
                    # Second call for same user hits per-user cap (429) without consuming global slot 2
                    with self.assertRaises(HTTPException) as u_err:
                        await consume_paid_discovery_quota(f"{prefix}-u1")
                    self.assertEqual(u_err.exception.status_code, 429)
                return True
            finally:
                # Clean up test keys and restore prior global counter if one existed
                keys = await redis_client.client.keys(f"*{prefix}*")
                if keys:
                    await redis_client.client.delete(*keys)
                if prior_global is not None:
                    await redis_client.client.set(global_quota_key, prior_global, ex=86400)
                else:
                    await redis_client.client.delete(global_quota_key)
                await redis_client.close()

        outcome = asyncio.run(_run_live_lua_check())
        if outcome is None:
            self.skipTest("Live Redis is not running locally; Lua script test skipped.")


if __name__ == "__main__":
    unittest.main()
