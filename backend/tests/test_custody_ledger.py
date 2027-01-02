"""Tests for hash-chained investigation custody ledger."""

import asyncio
import unittest
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.models.security import UserPublic
from app.services.audit_logger import record_audit_event, verify_investigation_ledger
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


class CustodyLedgerTests(unittest.TestCase):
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
        self.client = TestClient(app)

    def tearDown(self):
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis
        dev_memory_quota_store.clear()

    def _register_and_headers(self, email: str, full_name: str, client: TestClient | None = None) -> tuple[str, dict[str, str]]:
        active_client = client or self.client
        resp = active_client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "StrongPassword123!", "full_name": full_name},
            headers={"Origin": ORIGIN, "X-Requested-With": "VeriShadeWeb"},
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        data = resp.json()
        return data["user"]["id"], {
            "Origin": ORIGIN,
            "X-Requested-With": "VeriShadeWeb",
            "X-CSRF-Token": data["csrf_token"],
        }

    def test_hash_chained_ledger_verification_tamper_detection_and_isolation(self):
        owner_id, _ = self._register_and_headers("owner-led@verishade.test", "Owner")
        other_client = TestClient(self.app)
        _, other_headers = self._register_and_headers("other-led@verishade.test", "Other", client=other_client)

        asyncio.run(
            self.db.analyses.insert_one(
                {
                    "_id": "scan-led-1",
                    "owner_id": owner_id,
                    "filename": "ledger.png",
                    "mime_type": "image/png",
                    "created_at": datetime.now(timezone.utc),
                }
            )
        )

        now = datetime.now(timezone.utc)
        actor = UserPublic(
            id=owner_id,
            email="owner-led@verishade.test",
            full_name="Owner",
            role="user",
            created_at=now,
            updated_at=now,
        )
        asyncio.run(record_audit_event(action="investigation.create", resource_type="investigation", resource_id="scan-led-1", actor=actor))
        asyncio.run(record_audit_event(action="investigation.verify_integrity", resource_type="investigation", resource_id="scan-led-1", actor=actor))

        # Owner can read verified ledger
        resp = self.client.get("/api/v1/scan/scan-led-1/custody-ledger")
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["status"], "verified")
        self.assertEqual(body["chained_count"], 2)
        self.assertEqual(body["legacy_count"], 0)

        # Non-owner rejected with 404
        non_owner = other_client.get("/api/v1/scan/scan-led-1/custody-ledger", headers=other_headers)
        self.assertEqual(non_owner.status_code, 404)

        # Tampering with a chained event is detected
        first_id = body["events"][0]["id"]
        asyncio.run(self.db.audit_logs.update_one({"_id": first_id}, {"$set": {"action": "tampered.action"}}))
        tampered = asyncio.run(verify_investigation_ledger(self.db, "scan-led-1"))
        self.assertEqual(tampered["status"], "tampered")
        self.assertIn(first_id, tampered["tampered_event_ids"])

    def test_missing_duplicate_sequence_legacy_mix_and_db_failure(self):
        now = datetime.now(timezone.utc)
        actor = UserPublic(
            id="owner-seq",
            email="seq@verishade.test",
            full_name="Seq",
            role="user",
            created_at=now,
            updated_at=now,
        )
        # Mix legacy + 2 chained events
        asyncio.run(self.db.audit_logs.insert_one({
            "_id": "legacy-1",
            "timestamp": now,
            "actor_id": "owner-seq",
            "action": "investigation.legacy",
            "resource_type": "investigation",
            "resource_id": "scan-seq-1",
            "outcome": "success",
            "details": {},
        }))
        asyncio.run(record_audit_event(action="investigation.create", resource_type="investigation", resource_id="scan-seq-1", actor=actor))
        asyncio.run(record_audit_event(action="investigation.verify_integrity", resource_type="investigation", resource_id="scan-seq-1", actor=actor))

        ok_res = asyncio.run(verify_investigation_ledger(self.db, "scan-seq-1"))
        self.assertEqual(ok_res["status"], "verified")
        self.assertEqual(ok_res["chained_count"], 2)
        self.assertEqual(ok_res["legacy_count"], 1)

        # Missing sequence (delete seq 1) -> tampered
        asyncio.run(self.db.audit_logs.delete_one({"resource_id": "scan-seq-1", "chain_seq": 1}))
        gap_res = asyncio.run(verify_investigation_ledger(self.db, "scan-seq-1"))
        self.assertEqual(gap_res["status"], "tampered")

        # DB failure -> verification_failed (never verified)
        class _BrokenAudit:
            def find(self, *args, **kwargs):
                from pymongo.errors import PyMongoError
                raise PyMongoError("db down")

        class _BrokenDb:
            audit_logs = _BrokenAudit()

        err_res = asyncio.run(verify_investigation_ledger(_BrokenDb(), "scan-seq-1"))
        self.assertEqual(err_res["status"], "verification_failed")

    def test_unique_chain_seq_index_enforces_uniqueness_and_concurrent_appends(self):
        from pymongo.errors import DuplicateKeyError
        from app.db.indexes import ensure_security_indexes

        asyncio.run(ensure_security_indexes(self.db))
        now = datetime.now(timezone.utc)
        actor = UserPublic(
            id="owner-conc",
            email="conc@verishade.test",
            full_name="Conc",
            role="user",
            created_at=now,
            updated_at=now,
        )

        async def _concurrent():
            await asyncio.gather(
                record_audit_event(action="investigation.a", resource_type="investigation", resource_id="scan-conc-1", actor=actor),
                record_audit_event(action="investigation.b", resource_type="investigation", resource_id="scan-conc-1", actor=actor),
            )

        asyncio.run(_concurrent())
        res = asyncio.run(verify_investigation_ledger(self.db, "scan-conc-1"))
        self.assertEqual(res["status"], "verified")
        self.assertEqual([e["chain_seq"] for e in res["events"]], [1, 2])

        with self.assertRaises(DuplicateKeyError):
            asyncio.run(self.db.audit_logs.insert_one({
                "_id": "dup-seq-doc",
                "timestamp": now,
                "resource_type": "investigation",
                "resource_id": "scan-conc-1",
                "ledger_version": 1,
                "chain_seq": 1,
            }))

    def test_mongodb_connect_requires_security_indexes_for_readiness(self):
        from unittest.mock import AsyncMock, patch
        from app.db.mongodb import MongoDB

        mgr = MongoDB()
        with (
            patch.object(mgr, "ping", new=AsyncMock(return_value=True)),
            patch("app.db.indexes.ensure_security_indexes", new=AsyncMock(return_value=False)),
        ):
            self.assertFalse(asyncio.run(mgr.connect(ensure_indexes=True)))

        with (
            patch.object(mgr, "ping", new=AsyncMock(return_value=True)),
            patch("app.db.indexes.ensure_security_indexes", new=AsyncMock(return_value=True)),
        ):
            self.assertTrue(asyncio.run(mgr.connect(ensure_indexes=True)))

        with patch.object(mgr, "ping", new=AsyncMock(return_value=False)):
            self.assertFalse(asyncio.run(mgr.connect(ensure_indexes=True)))
