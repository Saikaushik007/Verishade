"""Stage 6.3C.4: Production Deployment & CI Hardening regression tests.

Covers:
- Workstream A: Runtime config cross-field validation (retry bounds, heartbeat stale vs interval, prod S3 TLS).
- Workstream B: Redis BLPOP socket_timeout override and benign timeout vs genuine error handling.
- Workstream C: Instance-specific worker healthcheck CLI (`python -m app.worker --healthcheck`).
"""

from __future__ import annotations

import asyncio
import logging
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from app.core.config import ConfigurationError, get_settings
from app.db.mongodb import MongoDB, mongodb
from app.db.redis import RedisClient
from app.services.worker_service import (
    check_worker_instance_health,
    pop_redis_wakeup_job_id,
    record_worker_heartbeat,
)
from app.worker import (
    _read_worker_id_file,
    _remove_worker_id_file,
    _write_worker_id_file,
    main as worker_main,
    run_worker_healthcheck,
    run_worker_process,
)
from tests._memory_db import MemoryDatabase


class Stage63C4ConfigValidationTests(unittest.TestCase):
    """Workstream A: Cross-field runtime configuration validation."""

    def _validated(self, env_overrides: dict[str, str]):
        with patch.dict(os.environ, env_overrides, clear=False):
            cfg = get_settings()
            cfg.validate_runtime_settings()
            return cfg

    def test_retry_bounds_valid_equal_and_greater(self) -> None:
        self._validated(
            {
                "VERISHADE_ENV": "development",
                "VERISHADE_JOB_RETRY_BASE_SECONDS": "10",
                "VERISHADE_JOB_RETRY_MAX_SECONDS": "10",
            }
        )
        self._validated(
            {
                "VERISHADE_ENV": "development",
                "VERISHADE_JOB_RETRY_BASE_SECONDS": "5",
                "VERISHADE_JOB_RETRY_MAX_SECONDS": "120",
            }
        )

    def test_retry_bounds_invalid_max_less_than_base_raises(self) -> None:
        with self.assertRaises(ConfigurationError) as ctx:
            self._validated(
                {
                    "VERISHADE_ENV": "development",
                    "VERISHADE_JOB_RETRY_BASE_SECONDS": "30",
                    "VERISHADE_JOB_RETRY_MAX_SECONDS": "15",
                }
            )
        self.assertIn("VERISHADE_JOB_RETRY_MAX_SECONDS", str(ctx.exception))

    def test_heartbeat_stale_must_exceed_interval(self) -> None:
        self._validated(
            {
                "VERISHADE_ENV": "development",
                "VERISHADE_WORKER_HEARTBEAT_SECONDS": "20",
                "VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS": "60",
            }
        )
        for stale in ("20", "15"):
            with self.assertRaises(ConfigurationError) as ctx:
                self._validated(
                    {
                        "VERISHADE_ENV": "development",
                        "VERISHADE_WORKER_HEARTBEAT_SECONDS": "20",
                        "VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS": stale,
                    }
                )
            self.assertIn("VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS", str(ctx.exception))

    def test_production_s3_requires_tls_verification(self) -> None:
        prod_s3_base = {
            "VERISHADE_ENV": "production",
            "VERISHADE_SECRET_KEY": "a" * 48,
            "CORS_ORIGINS": "https://verishade.example.com",
            "VERISHADE_VAULT_BACKEND": "s3",
            "VERISHADE_S3_ENDPOINT_URL": "https://s3.example.com",
            "VERISHADE_S3_BUCKET": "verishade-prod-vault",
            "VERISHADE_S3_ACCESS_KEY_ID": "prod-access-key",
            "VERISHADE_S3_SECRET_ACCESS_KEY": "prod-secret-key",
        }

        # Production with TLS disabled MUST fail
        with self.assertRaises(ConfigurationError) as ctx:
            self._validated({**prod_s3_base, "VERISHADE_S3_VERIFY_TLS": "false"})
        self.assertIn("VERISHADE_S3_VERIFY_TLS", str(ctx.exception))

        # Production with TLS enabled MUST succeed
        cfg = self._validated({**prod_s3_base, "VERISHADE_S3_VERIFY_TLS": "true"})
        self.assertTrue(cfg.VERISHADE_S3_VERIFY_TLS)

        # Development with TLS disabled is allowed (e.g. local self-signed MinIO)
        dev_cfg = self._validated(
            {
                "VERISHADE_ENV": "development",
                "VERISHADE_VAULT_BACKEND": "s3",
                "VERISHADE_S3_ENDPOINT_URL": "http://localhost:9000",
                "VERISHADE_S3_BUCKET": "verishade-dev-vault",
                "VERISHADE_S3_ACCESS_KEY_ID": "dev-key",
                "VERISHADE_S3_SECRET_ACCESS_KEY": "dev-secret",
                "VERISHADE_S3_VERIFY_TLS": "false",
            }
        )
        self.assertFalse(dev_cfg.VERISHADE_S3_VERIFY_TLS)


class Stage63C4RedisBlockingSafetyTests(unittest.TestCase):
    """Workstream B: Redis BLPOP socket timeout override and log-level separation."""

    def test_redis_connect_applies_socket_timeout_override_only_to_socket_timeout(self) -> None:
        client = RedisClient()
        fake_conn = MagicMock()
        fake_conn._unavailable = False
        fake_conn.ping = AsyncMock(return_value=True)
        captured_kwargs: dict[str, object] = {}

        def _fake_from_url(url: str, **kwargs):
            captured_kwargs.update(kwargs)
            return fake_conn

        with patch("app.db.redis.redis.from_url", side_effect=_fake_from_url):
            connected = asyncio.run(client.connect(socket_timeout_override=6.5))

        self.assertTrue(connected)
        self.assertEqual(captured_kwargs["socket_timeout"], 6.5)
        self.assertLess(captured_kwargs["socket_connect_timeout"], 6.5)

    def test_pop_redis_wakeup_normal_empty_timeout_and_connection_error(self) -> None:
        # 1. Normal pop returns job_id
        conn_hit = MagicMock()
        conn_hit.blpop = AsyncMock(return_value=("verishade:forensic_jobs:wake", "job-123"))
        self.assertEqual(asyncio.run(pop_redis_wakeup_job_id(conn_hit, timeout_seconds=1)), "job-123")

        # 2. Empty queue returns None
        conn_empty = MagicMock()
        conn_empty.blpop = AsyncMock(return_value=None)
        self.assertIsNone(asyncio.run(pop_redis_wakeup_job_id(conn_empty, timeout_seconds=1)))

        # 3. Idle TimeoutError returns None WITHOUT emitting WARNING log spam
        conn_timeout = MagicMock()
        conn_timeout.blpop = AsyncMock(side_effect=TimeoutError("socket timed out"))
        with self.assertNoLogs("app.services.worker_service", level=logging.WARNING):
            self.assertIsNone(asyncio.run(pop_redis_wakeup_job_id(conn_timeout, timeout_seconds=1)))

        # 4. Genuine ConnectionError returns None AND logs WARNING
        conn_err = MagicMock()
        conn_err.blpop = AsyncMock(side_effect=ConnectionError("redis down"))
        with self.assertLogs("app.services.worker_service", level=logging.WARNING) as logs:
            self.assertIsNone(asyncio.run(pop_redis_wakeup_job_id(conn_err, timeout_seconds=1)))
        self.assertTrue(any("Redis wake-up BLPOP failed" in msg for msg in logs.output))


class Stage63C4WorkerHealthcheckCLITests(unittest.TestCase):
    """Workstream C: Instance-specific worker healthcheck CLI."""

    def setUp(self) -> None:
        self.db = MemoryDatabase()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.worker_id_file = Path(self.tmpdir.name) / "worker.id"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_check_worker_instance_health_is_strictly_instance_specific(self) -> None:
        now = datetime.now(timezone.utc)

        # Peer worker writes a fresh heartbeat; target worker does NOT.
        asyncio.run(
            record_worker_heartbeat(
                self.db,
                worker_id="worker-peer-healthy",
                active_jobs=0,
                concurrency=2,
            )
        )
        # Peer heartbeat MUST NOT mark worker-target healthy
        self.assertFalse(
            asyncio.run(check_worker_instance_health(self.db, "worker-target", now=now))
        )
        # Peer itself IS healthy
        self.assertTrue(
            asyncio.run(check_worker_instance_health(self.db, "worker-peer-healthy", now=now))
        )

        # Target worker writes a fresh heartbeat -> healthy
        asyncio.run(
            record_worker_heartbeat(
                self.db,
                worker_id="worker-target",
                active_jobs=1,
                concurrency=2,
            )
        )
        self.assertTrue(
            asyncio.run(check_worker_instance_health(self.db, "worker-target", now=now))
        )

        # Target worker's heartbeat becomes stale (> VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS) -> unhealthy
        stale_ts = now - timedelta(seconds=120)
        asyncio.run(
            self.db.worker_heartbeats.update_one(
                {"_id": "worker-target"},
                {"$set": {"last_heartbeat_at": stale_ts}},
            )
        )
        self.assertFalse(
            asyncio.run(check_worker_instance_health(self.db, "worker-target", now=now))
        )

    def test_run_worker_healthcheck_exit_codes_and_clean_mongo_close(self) -> None:
        events: list[str] = []
        ensure_indexes_flags: list[bool] = []

        async def _fake_connect(*, ensure_indexes: bool = True) -> bool:
            events.append("mongo.connect")
            ensure_indexes_flags.append(ensure_indexes)
            return True

        async def _fake_close() -> None:
            events.append("mongo.close")

        # Write target worker ID to file and fresh heartbeat in fake DB
        _write_worker_id_file(self.worker_id_file, "worker-hc-1")
        asyncio.run(
            record_worker_heartbeat(self.db, worker_id="worker-hc-1", active_jobs=0, concurrency=2)
        )

        # 1. Healthy target instance via worker_id_file -> exit 0, ensure_indexes=False, no redundant ping
        ping_spy = AsyncMock(return_value=True)
        with patch.object(mongodb, "connect", side_effect=_fake_connect), patch.object(
            mongodb, "ping", new=ping_spy
        ), patch.object(mongodb, "db", self.db), patch.object(
            mongodb, "close", side_effect=_fake_close
        ):
            code = asyncio.run(run_worker_healthcheck(worker_id_file=self.worker_id_file))
        self.assertEqual(code, 0)
        self.assertEqual(events, ["mongo.connect", "mongo.close"])
        self.assertEqual(ensure_indexes_flags, [False])
        ping_spy.assert_not_awaited()

        # 2. Missing worker ID file -> exit 1 without even needing MongoDB
        events.clear()
        _remove_worker_id_file(self.worker_id_file, "worker-hc-1")
        self.assertIsNone(_read_worker_id_file(self.worker_id_file))
        code_missing = asyncio.run(run_worker_healthcheck(worker_id_file=self.worker_id_file))
        self.assertEqual(code_missing, 1)

        # 3. Unknown worker ID via explicit --worker-id -> exit 1, MongoDB closed
        events.clear()
        ensure_indexes_flags.clear()
        with patch.object(mongodb, "connect", side_effect=_fake_connect), patch.object(
            mongodb, "db", self.db
        ), patch.object(mongodb, "close", side_effect=_fake_close):
            code_unknown = asyncio.run(run_worker_healthcheck(worker_id="worker-missing"))
        self.assertEqual(code_unknown, 1)
        self.assertEqual(events, ["mongo.connect", "mongo.close"])
        self.assertEqual(ensure_indexes_flags, [False])

        # 4. MongoDB unavailable -> exit 1, MongoDB close still called
        events.clear()

        async def _fail_connect(*, ensure_indexes: bool = True) -> bool:
            events.append("mongo.connect_fail")
            return False

        with patch.object(mongodb, "connect", side_effect=_fail_connect), patch.object(
            mongodb, "close", side_effect=_fake_close
        ):
            code_db_down = asyncio.run(run_worker_healthcheck(worker_id="worker-hc-1"))
        self.assertEqual(code_db_down, 1)
        self.assertEqual(events, ["mongo.connect_fail", "mongo.close"])

    def test_a4_m2_mongodb_connect_skips_index_ddl_when_ensure_indexes_false(self) -> None:
        """A4-M2: MongoDB.connect(ensure_indexes=False) pings once and skips ensure_security_indexes."""
        mgr = MongoDB()
        fake_client = MagicMock()
        fake_client.__getitem__.return_value = self.db

        # 1. Read-only healthcheck mode: ensure_indexes=False -> zero index DDL calls
        with patch("app.db.mongodb.AsyncIOMotorClient", return_value=fake_client), patch.object(
            mgr, "ping", new=AsyncMock(return_value=True)
        ) as ping_mock, patch(
            "app.db.indexes.ensure_security_indexes", new=AsyncMock(return_value=True)
        ) as idx_mock:
            ok = asyncio.run(mgr.connect(ensure_indexes=False))
        self.assertTrue(ok)
        ping_mock.assert_awaited_once()
        idx_mock.assert_not_awaited()

        # 2. Normal startup mode: default ensure_indexes=True -> ensures indexes
        with patch("app.db.mongodb.AsyncIOMotorClient", return_value=fake_client), patch.object(
            mgr, "ping", new=AsyncMock(return_value=True)
        ) as ping_mock2, patch(
            "app.db.indexes.ensure_security_indexes", new=AsyncMock(return_value=True)
        ) as idx_mock2:
            ok2 = asyncio.run(mgr.connect())
        self.assertTrue(ok2)
        ping_mock2.assert_awaited_once()
        idx_mock2.assert_awaited_once_with(self.db)

    def test_a4_m3_restarted_worker_overwrites_crashed_predecessor_id_before_connect(self) -> None:
        """A4-M3: Stale crashed-predecessor ID file cannot mask a failing or starting restarted worker."""
        # Seed crashed predecessor's ID file AND a still-fresh heartbeat in MongoDB
        _write_worker_id_file(self.worker_id_file, "worker-crashed-old")
        asyncio.run(
            record_worker_heartbeat(self.db, worker_id="worker-crashed-old", active_jobs=0, concurrency=2)
        )

        # 1. During restarted worker's mongodb.connect(), ID file is ALREADY overwritten with new ID
        #    and a healthcheck returns 1 (never accepting worker-crashed-old's fresh heartbeat).
        seen_id_during_mongo_connect: list[str | None] = []
        healthcheck_result_during_connect: list[int] = []

        async def _failing_mongo_connect(*, ensure_indexes: bool = True) -> bool:
            seen_id_during_mongo_connect.append(_read_worker_id_file(self.worker_id_file))
            # Simulate a concurrent healthcheck reading worker_id_file against live DB
            read_id = _read_worker_id_file(self.worker_id_file) or ""
            healthy = await check_worker_instance_health(self.db, read_id)
            healthcheck_result_during_connect.append(0 if healthy else 1)
            raise RuntimeError("mongo unreachable during restart")

        with patch.object(mongodb, "connect", side_effect=_failing_mongo_connect), patch.object(
            mongodb, "close", new=AsyncMock()
        ), patch("app.worker.redis_client.close", new=AsyncMock()):
            with self.assertRaises(RuntimeError):
                asyncio.run(
                    run_worker_process(
                        worker_id="worker-restarted-new",
                        worker_id_file=self.worker_id_file,
                    )
                )

        self.assertEqual(seen_id_during_mongo_connect, ["worker-restarted-new"])
        self.assertEqual(healthcheck_result_during_connect, [1])
        # Startup failure cleanly removed the new worker's ID file (no stale file left behind)
        self.assertFalse(self.worker_id_file.exists())

        # 2. Redis connect failure during startup also cleans up the overwritten ID file
        _write_worker_id_file(self.worker_id_file, "worker-crashed-old")

        async def _ok_mongo_connect(*, ensure_indexes: bool = True) -> bool:
            self.assertEqual(_read_worker_id_file(self.worker_id_file), "worker-restarted-redis-fail")
            return True

        async def _failing_redis_connect(*, socket_timeout_override=None) -> bool:
            raise RuntimeError("redis client init exploded")

        with patch.object(mongodb, "connect", side_effect=_ok_mongo_connect), patch.object(
            mongodb, "require_db", new=AsyncMock(return_value=self.db)
        ), patch.object(mongodb, "close", new=AsyncMock()), patch(
            "app.worker.redis_client.connect", side_effect=_failing_redis_connect
        ), patch("app.worker.redis_client.close", new=AsyncMock()):
            with self.assertRaises(RuntimeError):
                asyncio.run(
                    run_worker_process(
                        worker_id="worker-restarted-redis-fail",
                        worker_id_file=self.worker_id_file,
                    )
                )

        self.assertFalse(self.worker_id_file.exists())

        # 3. Ownership-aware cleanup: removing worker-A never deletes worker-B's ID file
        _write_worker_id_file(self.worker_id_file, "worker-B")
        _remove_worker_id_file(self.worker_id_file, "worker-A")
        self.assertEqual(_read_worker_id_file(self.worker_id_file), "worker-B")

    def test_worker_cli_main_healthcheck_and_id_file_lifecycle(self) -> None:
        # CLI --healthcheck routes to run_worker_healthcheck and returns its exit code
        with patch("app.worker.run_worker_healthcheck", new=AsyncMock(return_value=0)) as hc_mock:
            self.assertEqual(
                worker_main(["--healthcheck", "--worker-id", "worker-cli-1"]),
                0,
            )
            hc_mock.assert_awaited_once()

        # Normal run_worker_process writes worker ID file during run and removes it on exit
        observed_id_during_run: list[str | None] = []

        async def _fake_connect() -> bool:
            return True

        async def _fake_redis_connect(*, socket_timeout_override=None) -> bool:
            self.assertIsNotNone(socket_timeout_override)
            self.assertGreaterEqual(socket_timeout_override, 5.0)
            return False

        async def _fake_runner_run(self_runner) -> None:
            observed_id_during_run.append(_read_worker_id_file(self.worker_id_file))

        with patch.object(mongodb, "connect", side_effect=_fake_connect), patch.object(
            mongodb, "require_db", return_value=self.db
        ), patch.object(mongodb, "close", new=AsyncMock()), patch(
            "app.worker.redis_client.connect", side_effect=_fake_redis_connect
        ), patch("app.worker.redis_client.close", new=AsyncMock()), patch(
            "app.worker.ForensicWorkerRunner.run", new=_fake_runner_run
        ):
            asyncio.run(run_worker_process(worker_id_file=self.worker_id_file))

        self.assertEqual(len(observed_id_during_run), 1)
        self.assertIsNotNone(observed_id_during_run[0])
        self.assertTrue(observed_id_during_run[0].startswith("worker-"))
        self.assertFalse(self.worker_id_file.exists())


if __name__ == "__main__":
    unittest.main()
