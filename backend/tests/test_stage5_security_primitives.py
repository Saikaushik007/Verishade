"""Stage 5.1 tests: Argon2id, opaque sessions, idle/absolute timeouts, rotation, CSRF, Origin/Referer, and indexes."""

import asyncio
import copy
import types
import unittest
from datetime import timedelta
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.testclient import TestClient

from app.core.security import (
    authenticate_session_request,
    create_rotated_session,
    hash_password,
    normalize_email,
    revoke_all_user_sessions,
    sha256_hex,
    utc_now,
    validate_password_strength,
    validate_request_origin,
    verify_csrf_token,
    verify_password,
)
from app.db.indexes import ensure_security_indexes
from app.db.mongodb import mongodb
from app.models.security import RegisterRequest


class _InMemoryCollection:
    def __init__(self):
        self.docs: list[dict] = []
        self.indexes: list[tuple] = []

    async def create_index(self, keys, **kwargs):
        self.indexes.append((keys, kwargs))
        return kwargs.get("name", "idx")

    async def insert_one(self, doc):
        self.docs.append(copy.deepcopy(doc))
        return types.SimpleNamespace(acknowledged=True, inserted_id=doc.get("_id"))

    async def find_one(self, query):
        for item in self.docs:
            if all(item.get(k) == v for k, v in query.items()):
                return copy.deepcopy(item)
        return None

    async def update_one(self, query, update):
        for item in self.docs:
            matched = True
            for k, v in query.items():
                if isinstance(v, dict) and "$ne" in v:
                    if item.get(k) == v["$ne"]:
                        matched = False
                        break
                elif item.get(k) != v:
                    matched = False
                    break
            if matched:
                for sk, sv in update.get("$set", {}).items():
                    item[sk] = copy.deepcopy(sv)
                return types.SimpleNamespace(acknowledged=True, matched_count=1, modified_count=1)
        return types.SimpleNamespace(acknowledged=True, matched_count=0, modified_count=0)

    async def update_many(self, query, update):
        modified = 0
        for item in self.docs:
            matched = True
            for k, v in query.items():
                if isinstance(v, dict) and "$ne" in v:
                    if item.get(k) == v["$ne"]:
                        matched = False
                        break
                elif item.get(k) != v:
                    matched = False
                    break
            if matched:
                for sk, sv in update.get("$set", {}).items():
                    item[sk] = copy.deepcopy(sv)
                modified += 1
        return types.SimpleNamespace(acknowledged=True, matched_count=modified, modified_count=modified)


class _SecurityFakeDb:
    def __init__(self):
        self.users = _InMemoryCollection()
        self.sessions = _InMemoryCollection()
        self.password_reset_tokens = _InMemoryCollection()
        self.analyses = _InMemoryCollection()
        self.cases = _InMemoryCollection()
        self.audit_logs = _InMemoryCollection()

    async def command(self, _name: str):
        return {"ok": 1.0}


class Stage51SecurityPrimitivesTests(unittest.TestCase):
    def setUp(self):
        self.prev_db = mongodb.db
        self.db = _SecurityFakeDb()
        mongodb.db = self.db

    def tearDown(self):
        mongodb.db = self.prev_db

    def test_argon2id_hash_verify_and_password_policy(self):
        with self.assertRaises(HTTPException):
            validate_password_strength("short")
        with self.assertRaises(HTTPException):
            normalize_email("not-an-email")

        digest = asyncio.run(hash_password("StrongEvidencePass!2026"))
        self.assertTrue(digest.startswith("$argon2id$"))
        ok, _rehash = asyncio.run(verify_password(digest, "StrongEvidencePass!2026"))
        bad, _ = asyncio.run(verify_password(digest, "WrongEvidencePass!2026"))
        self.assertTrue(ok)
        self.assertFalse(bad)

    def test_register_model_rejects_extra_role_self_elevation_field(self):
        from pydantic import ValidationError

        with self.assertRaises(ValidationError):
            RegisterRequest(
                email="user@example.org",
                password="StrongEvidencePass!2026",
                full_name="Test User",
                role="admin",  # type: ignore[call-arg]
            )

    def test_session_hashes_secrets_rotates_on_reauth_and_uses_authoritative_user_role(self):
        now = utc_now()
        asyncio.run(
            self.db.users.insert_one(
                {
                    "_id": "u-1",
                    "email": "investigator@example.org",
                    "email_normalized": "investigator@example.org",
                    "full_name": "Case Investigator",
                    "role": "user",
                    "is_active": True,
                    "created_at": now,
                    "updated_at": now,
                }
            )
        )

        app = FastAPI()

        @app.post("/test-login")
        async def _login(request: Request, response: Response):
            sid, csrf, exp = await create_rotated_session(user_id="u-1", request=request, response=response)
            return {"session_id": sid, "csrf_token": csrf, "expires_at": exp.isoformat()}

        @app.get("/test-me")
        async def _me(request: Request):
            ctx = await authenticate_session_request(request)
            return {"role": ctx.user.role, "csrf_token": ctx.csrf_token, "session_id": ctx.session_id}

        @app.post("/test-mutate")
        async def _mutate(request: Request):
            ctx = await authenticate_session_request(request)
            return {"ok": True, "role": ctx.user.role}

        client = TestClient(app)
        login1 = client.post("/test-login", json={}, headers={"Origin": "http://localhost:5173"})
        self.assertEqual(login1.status_code, 200)
        raw_cookie_1 = client.cookies.get("verishade_session")
        csrf_1 = login1.json()["csrf_token"]

        # Verify neither raw session token nor raw CSRF token is stored in MongoDB
        stored_session_1 = self.db.sessions.docs[0]
        self.assertNotEqual(stored_session_1["token_hash"], raw_cookie_1)
        self.assertEqual(stored_session_1["token_hash"], sha256_hex(raw_cookie_1))
        self.assertNotIn("csrf_token", stored_session_1)
        self.assertTrue(verify_csrf_token(csrf_1, stored_session_1["csrf_token_hash"]))

        # Re-login with existing cookie rotates identifier and revokes prior session
        login2 = client.post("/test-login", json={}, headers={"Origin": "http://localhost:5173"})
        self.assertEqual(login2.status_code, 200)
        raw_cookie_2 = client.cookies.get("verishade_session")
        csrf_2 = login2.json()["csrf_token"]
        self.assertNotEqual(raw_cookie_1, raw_cookie_2)
        self.assertIsNotNone(self.db.sessions.docs[0]["revoked_at"])

        # CSRF required on unsafe POST
        no_csrf = client.post("/test-mutate", json={}, headers={"Origin": "http://localhost:5173"})
        self.assertEqual(no_csrf.status_code, 403)
        with_csrf = client.post(
            "/test-mutate",
            json={},
            headers={"Origin": "http://localhost:5173", "X-CSRF-Token": csrf_2},
        )
        self.assertEqual(with_csrf.status_code, 200)
        self.assertEqual(with_csrf.json()["role"], "user")

        # Authoritative role lookup reflects live DB role without session role caching
        self.db.users.docs[0]["role"] = "analyst"
        me_updated = client.get("/test-me")
        self.assertEqual(me_updated.status_code, 200)
        self.assertEqual(me_updated.json()["role"], "analyst")

        # Revoking user sessions blocks subsequent requests immediately
        asyncio.run(revoke_all_user_sessions("u-1", reason="role_changed"))
        after_revoke = client.get("/test-me")
        self.assertEqual(after_revoke.status_code, 401)

    def test_idle_and_absolute_timeouts_enforced_independently(self):
        now = utc_now()
        asyncio.run(
            self.db.users.insert_one(
                {
                    "_id": "u-timeout",
                    "email": "timeout@example.org",
                    "email_normalized": "timeout@example.org",
                    "full_name": "Timeout User",
                    "role": "user",
                    "is_active": True,
                    "created_at": now,
                    "updated_at": now,
                }
            )
        )
        app = FastAPI()

        @app.post("/login")
        async def _login(request: Request, response: Response):
            sid, csrf, _ = await create_rotated_session(user_id="u-timeout", request=request, response=response)
            return {"session_id": sid, "csrf_token": csrf}

        @app.get("/protected")
        async def _protected(request: Request):
            await authenticate_session_request(request)
            return {"ok": True}

        client = TestClient(app)
        client.post("/login", json={}, headers={"Origin": "http://localhost:5173"})
        self.assertEqual(client.get("/protected").status_code, 200)

        # Backdate last_seen_at past 30m idle timeout while absolute expires_at is still 11h in future
        self.db.sessions.docs[0]["last_seen_at"] = utc_now() - timedelta(minutes=31)
        idle_expired = client.get("/protected")
        self.assertEqual(idle_expired.status_code, 401)
        self.assertIn("inactivity", idle_expired.json()["detail"])

        # Fresh login, then backdate absolute expires_at while last_seen_at is recent
        client.post("/login", json={}, headers={"Origin": "http://localhost:5173"})
        self.db.sessions.docs[1]["last_seen_at"] = utc_now()
        self.db.sessions.docs[1]["expires_at"] = utc_now() - timedelta(seconds=5)
        abs_expired = client.get("/protected")
        self.assertEqual(abs_expired.status_code, 401)
        self.assertIn("expired", abs_expired.json()["detail"])

    def test_origin_and_referer_validation_blocks_untrusted_and_null_origins(self):
        app = FastAPI()

        @app.post("/public-auth")
        async def _public_auth(request: Request):
            validate_request_origin(request)
            return {"ok": True}

        client = TestClient(app)
        # Trusted origin allowed
        self.assertEqual(
            client.post("/public-auth", json={"a": 1}, headers={"Origin": "http://localhost:5173"}).status_code,
            200,
        )
        # Untrusted origin blocked
        self.assertEqual(
            client.post("/public-auth", json={"a": 1}, headers={"Origin": "https://evil.example"}).status_code,
            403,
        )
        # Sandboxed iframe Origin: null blocked
        self.assertEqual(
            client.post("/public-auth", json={"a": 1}, headers={"Origin": "null"}).status_code,
            403,
        )
        # Trusted Referer fallback allowed when Origin omitted
        self.assertEqual(
            client.post(
                "/public-auth",
                json={"a": 1},
                headers={"Referer": "http://localhost:5173/login"},
            ).status_code,
            200,
        )
        # Untrusted Referer blocked
        self.assertEqual(
            client.post(
                "/public-auth",
                json={"a": 1},
                headers={"Referer": "https://phishing.example/form"},
            ).status_code,
            403,
        )
        # Form-encoded POST with no Origin, no Referer, and no custom header blocked
        self.assertEqual(
            client.post("/public-auth", data={"email": "x@y.com"}).status_code,
            403,
        )

    def test_security_indexes_created_with_unique_and_ttl_constraints(self):
        ok = asyncio.run(ensure_security_indexes(self.db))
        self.assertTrue(ok)
        self.assertTrue(any(kw.get("unique") for _, kw in self.db.users.indexes))
        self.assertTrue(any(kw.get("unique") for _, kw in self.db.sessions.indexes))
        self.assertTrue(any(kw.get("expireAfterSeconds") == 0 for _, kw in self.db.sessions.indexes))
        self.assertTrue(any(kw.get("unique") for _, kw in self.db.password_reset_tokens.indexes))
        self.assertTrue(any(kw.get("expireAfterSeconds") == 0 for _, kw in self.db.password_reset_tokens.indexes))


if __name__ == "__main__":
    unittest.main()
