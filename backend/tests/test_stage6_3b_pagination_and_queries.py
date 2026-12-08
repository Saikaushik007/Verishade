"""Stage 6.3B tests: HMAC-signed scope-bound cursors, N+1 elimination, deterministic tie-breaker pagination, and CORS X-Next-Cursor."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import time
import unittest
from unittest.mock import patch
import uuid

from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.pagination import (
    compute_filter_fingerprint,
    decode_cursor,
    encode_cursor,
)
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryCollection, MemoryDatabase

ORIGIN = "http://localhost:5173"


class _CountingCollection(MemoryCollection):
    def __init__(self, counter: dict[str, int], name: str) -> None:
        super().__init__()
        self._counter = counter
        self._name = name

    def find(self, query=None, projection=None):
        self._counter[f"{self._name}.find"] = self._counter.get(f"{self._name}.find", 0) + 1
        return super().find(query, projection)

    def aggregate(self, pipeline):
        self._counter[f"{self._name}.aggregate"] = self._counter.get(f"{self._name}.aggregate", 0) + 1
        return super().aggregate(pipeline)


class Stage63BPaginationAndQueriesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        self.counts: dict[str, int] = {}
        self.db = MemoryDatabase()
        self.db.cases = _CountingCollection(self.counts, "cases")
        self.db.analyses = _CountingCollection(self.counts, "analyses")
        self.db.audit_logs = _CountingCollection(self.counts, "audit_logs")
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        self.secret_env = patch.dict(
            os.environ,
            {"VERISHADE_SECRET_KEY": "stage6-3b-cursor-signing-secret-key-32bytes!!"},
            clear=False,
        )
        self.secret_env.start()

        app = create_app()
        app.router.lifespan_context = None
        self.app = app

    def tearDown(self) -> None:
        self.secret_env.stop()
        dev_memory_quota_store.clear()
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis

    def _register(self, email: str, *, bootstrap_admin: bool = False) -> tuple[TestClient, dict, str]:
        client = TestClient(self.app)
        env = {"VERISHADE_INITIAL_ADMIN_EMAIL": email} if bootstrap_admin else {}
        with patch.dict(os.environ, env, clear=False):
            r = client.post(
                "/api/v1/auth/register",
                json={
                    "email": email,
                    "password": "CursorSecurityPass!2026",
                    "full_name": "Pagination Tester",
                },
                headers={"Origin": ORIGIN},
            )
        self.assertEqual(r.status_code, 201, r.text)
        body = r.json()
        return client, body["user"], body["csrf_token"]

    def _seed_analysis(
        self,
        owner_id: str,
        *,
        record_id: str | None = None,
        case_id: str | None = None,
        ts: datetime,
        filename: str = "sample.jpg",
        file_type: str = "image/jpeg",
    ) -> str:
        rid = record_id or str(uuid.uuid4())
        self.db.analyses.records.append(
            {
                "_id": rid,
                "owner_id": owner_id,
                "case_id": case_id,
                "filename": filename,
                "file_type": file_type,
                "upload_timestamp": ts,
                "trust_score": 50.0,
                "processed_time": 0.1,
                "verdict": "Inconclusive",
                "evidence_chain": [],
                "transformations": [],
                "metadata": {"hashes": {"sha256": "a" * 64}},
                "ingestion": {},
                "artifacts": {},
                "correlation": {},
                "provenance": {},
                "discovery": {},
            }
        )
        return rid

    def test_hmac_cursor_strict_validation_expiry_rotation_and_scope_binding(self) -> None:
        uid = str(uuid.uuid4())
        rec_id = str(uuid.uuid4())
        ts = datetime(2026, 12, 6, 7, 0, 0, tzinfo=timezone.utc)
        flt = compute_filter_fingerprint({"case_id": None})
        srt = "upload_timestamp:-1,_id:-1"

        token = encode_cursor(
            user_id=uid,
            endpoint="scans",
            filter_fingerprint=flt,
            sort_spec=srt,
            timestamp=ts,
            record_id=rec_id,
            ttl_seconds=120,
        )
        decoded = decode_cursor(
            token,
            user_id=uid,
            endpoint="scans",
            filter_fingerprint=flt,
            sort_spec=srt,
        )
        self.assertEqual(decoded.record_id, rec_id)
        self.assertEqual(decoded.timestamp, ts)

        # Tampered signature / payload / malformed Base64 / oversized
        p_b64, s_b64 = token.split(".")
        bad_sig = s_b64[:-1] + ("A" if s_b64[-1] != "A" else "B")
        for invalid_token in (
            "",
            "no-dot-token",
            "a.b.c",
            "not@base64!.sig",
            f"{p_b64}.{bad_sig}",
            "A" * 1025,
        ):
            with self.assertRaises(HTTPException) as ctx:
                decode_cursor(
                    invalid_token,
                    user_id=uid,
                    endpoint="scans",
                    filter_fingerprint=flt,
                    sort_spec=srt,
                )
            self.assertEqual(ctx.exception.status_code, 400)

        # Expired cursor (exp <= now) rejected
        with self.assertRaises(HTTPException) as exp_ctx:
            decode_cursor(
                token,
                user_id=uid,
                endpoint="scans",
                filter_fingerprint=flt,
                sort_spec=srt,
                now_epoch=decoded.expires_at,
            )
        self.assertEqual(exp_ctx.exception.status_code, 400)

        # Cross-user, cross-endpoint, cross-filter, and sort-order mismatches rejected
        for kwargs in (
            {"user_id": str(uuid.uuid4()), "endpoint": "scans", "filter_fingerprint": flt, "sort_spec": srt},
            {"user_id": uid, "endpoint": "cases", "filter_fingerprint": flt, "sort_spec": srt},
            {"user_id": uid, "endpoint": "scans", "filter_fingerprint": compute_filter_fingerprint({"case_id": "x"}), "sort_spec": srt},
            {"user_id": uid, "endpoint": "scans", "filter_fingerprint": flt, "sort_spec": "upload_timestamp:1,_id:1"},
        ):
            with self.assertRaises(HTTPException) as scope_ctx:
                decode_cursor(token, **kwargs)
            self.assertEqual(scope_ctx.exception.status_code, 400)

        # Secret rotation invalidates previously issued cursor
        with patch.dict(
            os.environ,
            {"VERISHADE_SECRET_KEY": "rotated-new-production-signing-secret-key-32bytes!!"},
            clear=False,
        ):
            with self.assertRaises(HTTPException) as rot_ctx:
                decode_cursor(
                    token,
                    user_id=uid,
                    endpoint="scans",
                    filter_fingerprint=flt,
                    sort_spec=srt,
                )
            self.assertEqual(rot_ctx.exception.status_code, 400)

        # Forged valid-signature payload with naive timestamp or non-UUID id rejected
        key = hashlib.sha256(
            b"verishade-cursor-v1:stage6-3b-cursor-signing-secret-key-32bytes!!"
        ).digest()
        for bad_payload in (
            {"v": 1, "uid": uid, "ep": "scans", "flt": flt, "srt": srt, "ts": "2026-12-06T07:00:00", "id": rec_id, "exp": int(time.time()) + 300},
            {"v": 1, "uid": uid, "ep": "scans", "flt": flt, "srt": srt, "ts": ts.isoformat(), "id": "not-a-uuid-at-all-1234567890123456", "exp": int(time.time()) + 300},
        ):
            raw_b = json.dumps(bad_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            pb = base64.urlsafe_b64encode(raw_b).decode("ascii").rstrip("=")
            sig = hmac.new(key, b"verishade-cursor-v1:" + pb.encode("ascii"), hashlib.sha256).digest()
            sb = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
            with self.assertRaises(HTTPException) as forged_ctx:
                decode_cursor(f"{pb}.{sb}", user_id=uid, endpoint="scans", filter_fingerprint=flt, sort_spec=srt)
            self.assertEqual(forged_ctx.exception.status_code, 400)

    def test_list_cases_eliminates_n_plus_1_and_paginates_accurately(self) -> None:
        client, user, _csrf = self._register("cases-opt@verishade.test")
        owner_id = user["id"]
        base_ts = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)

        # Create 25 cases (5 sharing identical timestamps) with 3 investigations each
        expected_ids: list[str] = []
        for idx in range(25):
            cid = str(uuid.uuid4())
            expected_ids.append(cid)
            ts = base_ts if idx < 5 else base_ts + timedelta(seconds=idx)
            self.db.cases.records.append(
                {
                    "_id": cid,
                    "owner_id": owner_id,
                    "title": f"Case {idx:02d}",
                    "description": None,
                    "status": "open",
                    "history": [],
                    "created_at": ts,
                    "updated_at": ts,
                }
            )
            for j in range(3):
                self._seed_analysis(owner_id, case_id=cid, ts=ts + timedelta(milliseconds=j))

        # Single full-page call must execute exactly 2 DB ops (1 cases.find + 1 analyses.aggregate)
        self.counts.clear()
        full_resp = client.get("/api/v1/cases?limit=100", headers={"Origin": ORIGIN})
        self.assertEqual(full_resp.status_code, 200)
        self.assertEqual(self.counts.get("cases.find"), 1)
        self.assertEqual(self.counts.get("analyses.aggregate"), 1)
        self.assertEqual(self.counts.get("analyses.find", 0), 0)
        self.assertNotIn("X-Next-Cursor", full_resp.headers)
        self.assertIn("X-Next-Cursor", full_resp.headers.get("Access-Control-Expose-Headers", ""))
        self.assertEqual(len(full_resp.json()), 25)
        self.assertTrue(all(c["investigation_count"] == 3 for c in full_resp.json()))

        # Walk all 25 cases across pages with varying page sizes (7 -> 10 -> 20)
        collected: list[str] = []
        cursor = None
        for page_size in (7, 10, 20):
            params = {"limit": page_size}
            if cursor:
                params["cursor"] = cursor
            page = client.get("/api/v1/cases", params=params)
            self.assertEqual(page.status_code, 200)
            collected.extend(row["_id"] for row in page.json())
            cursor = page.headers.get("X-Next-Cursor")
            if cursor is None:
                break

        self.assertIsNone(cursor)
        self.assertEqual(len(collected), 25)
        self.assertEqual(len(set(collected)), 25)
        self.assertEqual(set(collected), set(expected_ids))

    def test_scans_pagination_tied_timestamps_concurrent_inserts_cross_user_and_logout(self) -> None:
        owner_client, owner, owner_csrf = self._register("scan-pager@verishade.test")
        other_client, _other, _other_csrf = self._register("scan-other@verishade.test")

        # Empty result set -> [], no X-Next-Cursor
        empty = owner_client.get("/api/v1/scans?limit=5")
        self.assertEqual(empty.status_code, 200)
        self.assertEqual(empty.json(), [])
        self.assertNotIn("X-Next-Cursor", empty.headers)

        # Seed 11 scans where 4 share the exact same timestamp
        tied_ts = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)
        seeded_ids: set[str] = set()
        for i in range(4):
            seeded_ids.add(self._seed_analysis(owner["id"], ts=tied_ts, filename=f"tied_{i}.jpg"))
        for i in range(7):
            seeded_ids.add(
                self._seed_analysis(
                    owner["id"],
                    ts=tied_ts + timedelta(seconds=i + 1),
                    filename=f"seq_{i}.jpg",
                )
            )

        # Page 1 (limit=4)
        p1 = owner_client.get("/api/v1/scans?limit=4")
        self.assertEqual(p1.status_code, 200)
        c1 = p1.headers.get("X-Next-Cursor")
        self.assertTrue(c1)

        # Cross-user cursor replay -> 400
        self.assertEqual(other_client.get("/api/v1/scans", params={"cursor": c1}).status_code, 400)

        # Cross-filter cursor reuse (adding case_id filter) -> 400
        self.assertEqual(
            owner_client.get("/api/v1/scans", params={"cursor": c1, "case_id": "some-case"}).status_code,
            400,
        )

        # Concurrent insertion of a brand-new scan while user is paginating
        self._seed_analysis(
            owner["id"],
            ts=tied_ts + timedelta(hours=1),
            filename="concurrent_new.jpg",
        )

        # Walk remaining pages (switching page size from 4 -> 3 -> 10)
        seen = [row["_id"] for row in p1.json()]
        cur = c1
        for sz in (3, 10):
            resp = owner_client.get("/api/v1/scans", params={"limit": sz, "cursor": cur})
            self.assertEqual(resp.status_code, 200)
            seen.extend(row["_id"] for row in resp.json())
            cur = resp.headers.get("X-Next-Cursor")
            if cur is None:
                break

        self.assertIsNone(cur)
        self.assertEqual(len(seen), 11)
        self.assertEqual(len(set(seen)), 11)
        self.assertEqual(set(seen), seeded_ids)

        # After logout, previously issued cursor must return 401 (auth checked first)
        logout = owner_client.post(
            "/api/v1/auth/logout",
            headers={"Origin": ORIGIN, "X-CSRF-Token": owner_csrf},
        )
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(
            owner_client.get("/api/v1/scans", params={"cursor": c1}).status_code,
            401,
        )

    def test_admin_audit_logs_action_filter_and_cursor_pagination(self) -> None:
        admin_client, _admin, _csrf = self._register("audit-admin@verishade.test", bootstrap_admin=True)
        base_ts = datetime(2026, 12, 5, 9, 0, 0, tzinfo=timezone.utc)

        target_ids: set[str] = set()
        for i in range(9):
            aid = str(uuid.uuid4())
            action = "user.login_failed" if i < 6 else "user.login"
            if action == "user.login_failed":
                target_ids.add(aid)
            self.db.audit_logs.records.append(
                {
                    "_id": aid,
                    "timestamp": base_ts + timedelta(seconds=i // 2),  # includes tied timestamps
                    "request_id": None,
                    "actor_id": None,
                    "actor_email": None,
                    "actor_role": None,
                    "action": action,
                    "resource_type": "session",
                    "resource_id": None,
                    "target_user_id": None,
                    "outcome": "denied" if action == "user.login_failed" else "success",
                    "reason": None,
                    "ip_address": "198.51.100.1",
                    "user_agent": "testclient",
                    "details": {},
                }
            )

        collected: list[str] = []
        cursor = None
        while True:
            params: dict = {"action": "user.login_failed", "limit": 2}
            if cursor:
                params["cursor"] = cursor
            resp = admin_client.get("/api/v1/admin/audit-logs", params=params)
            self.assertEqual(resp.status_code, 200, resp.text)
            rows = resp.json()
            self.assertTrue(all(r["action"] == "user.login_failed" for r in rows))
            collected.extend(r["_id"] for r in rows)
            next_cur = resp.headers.get("X-Next-Cursor")
            if next_cur and cursor is None:
                # Reusing action-filtered cursor without action filter must fail with 400
                self.assertEqual(
                    admin_client.get("/api/v1/admin/audit-logs", params={"cursor": next_cur}).status_code,
                    400,
                )
            cursor = next_cur
            if not cursor:
                break

        self.assertEqual(len(collected), 6)
        self.assertEqual(set(collected), target_ids)

    def test_ensure_security_indexes_has_no_duplicate_key_pattern_conflicts(self) -> None:
        from app.db.indexes import ensure_security_indexes

        ok = asyncio.run(ensure_security_indexes(self.db))
        self.assertTrue(ok)
        # Running twice is idempotent and raises zero code-85 conflicts
        self.assertTrue(asyncio.run(ensure_security_indexes(self.db)))

    def test_legacy_opaque_cursor_ids_and_quarantine_page_boundary_pagination(self) -> None:
        uid = str(uuid.uuid4())
        ts = datetime(2026, 12, 6, 8, 0, 0, tzinfo=timezone.utc)
        flt = compute_filter_fingerprint({"quarantine": True})
        srt = "upload_timestamp:-1,_id:-1"

        # Strict UUID mode (default) rejects non-UUID legacy IDs
        with self.assertRaises(ValueError):
            encode_cursor(
                user_id=uid,
                endpoint="quarantine",
                filter_fingerprint=flt,
                sort_spec=srt,
                timestamp=ts,
                record_id="legacy-scan-2025-0001",
            )

        # Legacy mode accepts valid safe ASCII opaque IDs and round-trips cleanly
        legacy_token = encode_cursor(
            user_id=uid,
            endpoint="quarantine",
            filter_fingerprint=flt,
            sort_spec=srt,
            timestamp=ts,
            record_id="legacy-scan_2025.0001",
            allow_legacy_id=True,
        )
        decoded = decode_cursor(
            legacy_token,
            user_id=uid,
            endpoint="quarantine",
            filter_fingerprint=flt,
            sort_spec=srt,
            allow_legacy_id=True,
        )
        self.assertEqual(decoded.record_id, "legacy-scan_2025.0001")

        # Strict UUID decoder must still reject a legacy-ID cursor with 400
        with self.assertRaises(HTTPException) as strict_ctx:
            decode_cursor(
                legacy_token,
                user_id=uid,
                endpoint="quarantine",
                filter_fingerprint=flt,
                sort_spec=srt,
                allow_legacy_id=False,
            )
        self.assertEqual(strict_ctx.exception.status_code, 400)

        # Invalid characters, empty IDs, and oversized (>128) IDs rejected even in legacy mode
        for bad_id in ("", "../etc/passwd", "bad space id", "a$b", "x" * 129, "bad\x00id"):
            with self.assertRaises(ValueError):
                encode_cursor(
                    user_id=uid,
                    endpoint="quarantine",
                    filter_fingerprint=flt,
                    sort_spec=srt,
                    timestamp=ts,
                    record_id=bad_id,
                    allow_legacy_id=True,
                )

        # End-to-end quarantine pagination across page boundaries containing non-UUID legacy IDs
        admin_client, admin_user, admin_csrf = self._register("quar-admin@verishade.test", bootstrap_admin=True)
        self.assertEqual(
            admin_client.patch(
                f"/api/v1/admin/users/{admin_user['id']}/privileges",
                json={
                    "elevated_evidence_access": True,
                    "reason": "Enable elevated quarantine pagination test",
                },
                headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
            ).status_code,
            200,
        )
        relogin = admin_client.post(
            "/api/v1/auth/login",
            json={"email": "quar-admin@verishade.test", "password": "CursorSecurityPass!2026"},
            headers={"Origin": ORIGIN},
        )
        self.assertEqual(relogin.status_code, 200)

        legacy_ids = [
            "legacy-record-001",
            "legacy-record-002",
            str(uuid.uuid4()),
            "legacy-record-004",
            "legacy-record-005",
        ]
        for idx, lid in enumerate(legacy_ids):
            self._seed_analysis(
                owner_id=None,  # type: ignore[arg-type]
                record_id=lid,
                ts=ts + timedelta(seconds=idx),
                filename=f"legacy_{idx}.jpg",
            )

        seen_quar: list[str] = []
        cur = None
        while True:
            params: dict = {"limit": 2}
            if cur:
                params["cursor"] = cur
            resp = admin_client.get("/api/v1/admin/quarantine", params=params)
            self.assertEqual(resp.status_code, 200, resp.text)
            seen_quar.extend(item["_id"] for item in resp.json()["items"])
            cur = resp.headers.get("X-Next-Cursor")
            if not cur:
                break

        self.assertEqual(len(seen_quar), 5)
        self.assertEqual(set(seen_quar), set(legacy_ids))

        # Also verify /api/v1/scans paginates cleanly across a legacy-owned non-UUID record
        owner_client, owner, _owner_csrf = self._register("legacy-scan-owner@verishade.test")
        owner_ids = ["legacy-owned-001", "legacy-owned-002", str(uuid.uuid4())]
        for idx, oid in enumerate(owner_ids):
            self._seed_analysis(
                owner_id=owner["id"],
                record_id=oid,
                ts=ts + timedelta(seconds=idx),
                filename=f"owned_{idx}.jpg",
            )
        seen_owned: list[str] = []
        cur = None
        while True:
            params = {"limit": 1}
            if cur:
                params["cursor"] = cur
            r = owner_client.get("/api/v1/scans", params=params)
            self.assertEqual(r.status_code, 200, r.text)
            seen_owned.extend(item["_id"] for item in r.json())
            cur = r.headers.get("X-Next-Cursor")
            if not cur:
                break
        self.assertEqual(len(seen_owned), 3)
        self.assertEqual(set(seen_owned), set(owner_ids))


if __name__ == "__main__":
    unittest.main()
