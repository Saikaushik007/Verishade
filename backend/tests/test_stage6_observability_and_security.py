"""Stage 6.1 tests: structured JSON logging, X-Request-ID correlation, trusted-proxy CIDRs, HTTP security headers, admin telemetry RBAC, 500 sanitization, and secret redaction."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import os
import re
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from PIL import Image

from app.core.config import ConfigurationError, get_settings
from app.core.logging_config import (
    build_log_handler,
    redact_sensitive_data,
    sanitize_request_id,
)
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.metadata import metadata_extractor
from app.services.rate_limiter import dev_memory_quota_store
from app.services.telemetry import operational_metrics
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"
HEX_UUID_RE = re.compile(r"^[0-9a-f]{32}$")


def _sample_jpeg() -> bytes:
    img = Image.new("RGB", (96, 96), "#2e5548")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=88)
    return buf.getvalue()


class Stage61ObservabilityAndSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        self.db = MemoryDatabase()
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()
        operational_metrics.reset()

        app = create_app()
        app.router.lifespan_context = None

        @app.get("/api/v1/_test/crash-secret")
        async def _intentional_crash():
            raise RuntimeError(
                "Database crash at mongodb://svc_admin:SuperSecretDbPass99@10.42.0.99:27017/verishade"
            )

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

        self.log_stream = io.StringIO()
        self.capture_handler = build_log_handler(stream=self.log_stream, log_format="json")
        self.capture_handler.setLevel(logging.DEBUG)
        self.app_logger = logging.getLogger("app")
        self.app_logger.addHandler(self.capture_handler)

    def tearDown(self) -> None:
        self.app_logger.removeHandler(self.capture_handler)
        self.meta_patch.stop()
        dev_memory_quota_store.clear()
        operational_metrics.reset()
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis

    def _parsed_json_logs(self) -> list[dict]:
        lines = [ln.strip() for ln in self.log_stream.getvalue().splitlines() if ln.strip()]
        return [json.loads(line) for line in lines]

    def _register_user(
        self,
        email: str,
        *,
        bootstrap_admin: bool = False,
        password: str = "Stage6SecurePass!2026",
        client_addr: tuple[str, int] = ("198.51.100.20", 50000),
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[TestClient, dict, str, object]:
        client = TestClient(self.app, client=client_addr)
        env = {"VERISHADE_INITIAL_ADMIN_EMAIL": email} if bootstrap_admin else {}
        headers = {"Origin": ORIGIN, **(extra_headers or {})}
        with patch.dict(os.environ, env, clear=False):
            resp = client.post(
                "/api/v1/auth/register",
                json={
                    "email": email,
                    "password": password,
                    "full_name": "Stage Six Investigator",
                },
                headers=headers,
            )
        self.assertEqual(resp.status_code, 201, resp.text)
        data = resp.json()
        return client, data["user"], data["csrf_token"], resp

    def test_untrusted_peer_cannot_spoof_forwarded_headers_or_bypass_rate_limits(self) -> None:
        # Even when a trusted proxy CIDR is configured (10.0.0.0/8), a direct connection from
        # an untrusted peer (203.0.113.77) must NEVER have its X-Forwarded-For or X-Real-IP trusted.
        env = {
            "VERISHADE_TRUSTED_PROXIES": "10.0.0.0/8",
            "VERISHADE_AUTH_RATE_LIMIT_PER_MINUTE": "2",
        }
        with patch.dict(os.environ, env, clear=False):
            attacker = TestClient(self.app, client=("203.0.113.77", 51234))

            for idx, spoofed_ip in enumerate(("198.51.100.1", "198.51.100.2")):
                r = attacker.post(
                    "/api/v1/auth/login",
                    json={"email": f"target{idx}@verishade.test", "password": "WrongPassword!123"},
                    headers={
                        "Origin": ORIGIN,
                        "X-Forwarded-For": spoofed_ip,
                        "X-Real-IP": spoofed_ip,
                    },
                )
                self.assertEqual(r.status_code, 401)

            # Third attempt with yet another spoofed X-Forwarded-For MUST still hit 429 on 203.0.113.77!
            third = attacker.post(
                "/api/v1/auth/login",
                json={"email": "target3@verishade.test", "password": "WrongPassword!123"},
                headers={
                    "Origin": ORIGIN,
                    "X-Forwarded-For": "198.51.100.99",
                    "X-Real-IP": "198.51.100.99",
                },
            )
            self.assertEqual(third.status_code, 429)

            audits = asyncio.run(self.db.audit_logs.find({}).to_list(length=20))
            self.assertGreaterEqual(len(audits), 2)
            for entry in audits:
                self.assertEqual(entry["ip_address"], "203.0.113.77")
                self.assertNotIn(entry["ip_address"], {"198.51.100.1", "198.51.100.2", "198.51.100.99"})

    def test_trusted_proxy_cidr_resolves_rightmost_untrusted_client_ip_across_hops(self) -> None:
        env = {"VERISHADE_TRUSTED_PROXIES": "10.0.0.0/8, 172.16.0.0/12"}
        with patch.dict(os.environ, env, clear=False):
            # Peer 10.1.2.3 is trusted; hop 172.16.5.9 is trusted CDN; 198.51.100.42 is actual client;
            # 1.1.1.1 on the far left was spoofed by the client prior to hitting the CDN.
            proxy_client = TestClient(self.app, client=("10.1.2.3", 443))
            reg = proxy_client.post(
                "/api/v1/auth/register",
                json={
                    "email": "proxied@verishade.test",
                    "password": "TrustedProxyPass!2026",
                    "full_name": "Proxied Analyst",
                },
                headers={
                    "Origin": ORIGIN,
                    "X-Forwarded-For": "1.1.1.1, 198.51.100.42, 172.16.5.9",
                },
            )
            self.assertEqual(reg.status_code, 201, reg.text)

            audits = asyncio.run(
                self.db.audit_logs.find({"action": "user.register"}).to_list(length=5)
            )
            self.assertEqual(len(audits), 1)
            self.assertEqual(audits[0]["ip_address"], "198.51.100.42")

            # Malformed X-Forwarded-For from a proxy must fail closed to X-Real-IP / direct peer IP.
            bad_xff = proxy_client.post(
                "/api/v1/auth/login",
                json={"email": "nobody@verishade.test", "password": "WrongPassword!123"},
                headers={
                    "Origin": ORIGIN,
                    "X-Forwarded-For": "198.51.100.42, garbage_not_an_ip",
                    "X-Real-IP": "198.51.100.55",
                },
            )
            self.assertEqual(bad_xff.status_code, 401)
            failed_audits = asyncio.run(
                self.db.audit_logs.find({"action": "user.login_failed"}).to_list(length=5)
            )
            self.assertEqual(failed_audits[0]["ip_address"], "198.51.100.55")

    def test_invalid_or_wildcard_trusted_proxy_cidr_rejected(self) -> None:
        for invalid_value in ("not-a-valid-cidr", "0.0.0.0/0", "::/0"):
            with patch.dict(
                os.environ, {"VERISHADE_TRUSTED_PROXIES": invalid_value}, clear=False
            ):
                with self.assertRaises(ConfigurationError):
                    get_settings().validate_runtime_settings()

    def test_request_id_generation_validation_and_correlation_across_layers(self) -> None:
        valid_req_id = "req-verishade_2026.stage6-01"
        client, _user, csrf, reg_resp = self._register_user(
            "correlate@verishade.test",
            extra_headers={"X-Request-ID": valid_req_id},
        )
        self.assertEqual(reg_resp.headers.get("X-Request-ID"), valid_req_id)

        # Perform a scan with another valid X-Request-ID to verify middleware + route + service correlation.
        scan_req_id = "scan-trace-998877"
        scan_resp = client.post(
            "/api/v1/scan",
            files={"file": ("evidence.jpg", _sample_jpeg(), "image/jpeg")},
            headers={
                "Origin": ORIGIN,
                "X-CSRF-Token": csrf,
                "X-Request-ID": scan_req_id,
            },
        )
        self.assertEqual(scan_resp.status_code, 200, scan_resp.text)
        self.assertEqual(scan_resp.headers.get("X-Request-ID"), scan_req_id)

        # Verify MongoDB audit_logs persisted the exact correlated request_id.
        scan_audits = asyncio.run(
            self.db.audit_logs.find({"action": "investigation.create"}).to_list(length=5)
        )
        self.assertEqual(len(scan_audits), 1)
        self.assertEqual(scan_audits[0]["request_id"], scan_req_id)

        # Verify structured JSON logs across service, route, and middleware all share scan_req_id.
        records = [r for r in self._parsed_json_logs() if r.get("request_id") == scan_req_id]
        loggers_seen = {r["logger"] for r in records}
        self.assertIn("app.services.audit_logger", loggers_seen)
        self.assertIn("app.routers.scanner", loggers_seen)
        self.assertIn("app.core.middleware", loggers_seen)

        # Malicious or malformed X-Request-ID values must be rejected and replaced with safe hex UUIDs.
        for unsafe_id in (
            "",
            "bad space id",
            "inject\r\nX-Evil: 1",
            "../etc/passwd",
            "-leading-dash",
            "x" * 129,
        ):
            generated = sanitize_request_id(unsafe_id)
            self.assertRegex(generated, HEX_UUID_RE)

        bad_header_resp = client.get(
            "/health/live",
            headers={"X-Request-ID": "bad;header<script>"},
        )
        self.assertEqual(bad_header_resp.status_code, 200)
        self.assertRegex(bad_header_resp.headers.get("X-Request-ID", ""), HEX_UUID_RE)

    def test_http_security_headers_configurable_csp_and_hsts_enforcement(self) -> None:
        client = TestClient(self.app, client=("198.51.100.30", 50000))
        live = client.get("/health/live")
        self.assertEqual(live.status_code, 200)
        self.assertEqual(live.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(live.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(live.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")
        self.assertIn("camera=()", live.headers.get("Permissions-Policy", ""))
        self.assertEqual(live.headers.get("Cross-Origin-Opener-Policy"), "same-origin")
        self.assertIn("default-src 'self'", live.headers.get("Content-Security-Policy", ""))
        self.assertNotIn("Strict-Transport-Security", live.headers)

        # Untrusted peer sending X-Forwarded-Proto: https in development must NOT trigger HSTS.
        spoofed_proto = client.get("/health/live", headers={"X-Forwarded-Proto": "https"})
        self.assertNotIn("Strict-Transport-Security", spoofed_proto.headers)

        # Auth endpoints receive Cache-Control: no-store and custom CSP + production HSTS work.
        custom_csp = "default-src 'none'; connect-src 'self'; frame-ancestors 'none'"
        prod_env = {
            "VERISHADE_ENV": "production",
            "VERISHADE_SECRET_KEY": "stage6-production-secret-key-at-least-32-bytes!!",
            "VERISHADE_CSP_POLICY": custom_csp,
            "VERISHADE_HSTS_MAX_AGE_SECONDS": "63072000",
        }
        with patch.dict(os.environ, prod_env, clear=False):
            unauth_me = client.get("/api/v1/auth/me")
            self.assertEqual(unauth_me.status_code, 401)
            self.assertEqual(unauth_me.headers.get("Content-Security-Policy"), custom_csp)
            self.assertEqual(
                unauth_me.headers.get("Strict-Transport-Security"),
                "max-age=63072000; includeSubDomains",
            )
            self.assertEqual(unauth_me.headers.get("Cache-Control"), "no-store")

        # Header-injection newline in VERISHADE_CSP_POLICY is rejected at validation time.
        with patch.dict(
            os.environ,
            {"VERISHADE_CSP_POLICY": "default-src 'self'\r\nX-Injected: true"},
            clear=False,
        ):
            with self.assertRaises(ConfigurationError):
                get_settings().validate_runtime_settings()

    def test_unhandled_exception_never_leaks_stack_trace_or_credentials(self) -> None:
        client = TestClient(self.app, raise_server_exceptions=False)
        resp = client.get(
            "/api/v1/_test/crash-secret",
            headers={"Origin": ORIGIN, "X-Request-ID": "crash-check-001"},
        )
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(resp.headers.get("X-Request-ID"), "crash-check-001")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("Access-Control-Allow-Origin"), ORIGIN)

        body = resp.json()
        self.assertEqual(
            body,
            {
                "detail": "An internal server error occurred.",
                "request_id": "crash-check-001",
            },
        )
        raw_text = resp.text
        self.assertNotIn("SuperSecretDbPass99", raw_text)
        self.assertNotIn("mongodb://", raw_text)
        self.assertNotIn("10.42.0.99", raw_text)
        self.assertNotIn("Traceback", raw_text)

        # Internal structured JSON log must also redact the database password!
        all_logs_raw = self.log_stream.getvalue()
        self.assertNotIn("SuperSecretDbPass99", all_logs_raw)
        crash_logs = [
            entry
            for entry in self._parsed_json_logs()
            if entry.get("event") == "http.unhandled_exception"
        ]
        self.assertEqual(len(crash_logs), 1)
        self.assertEqual(crash_logs[0]["request_id"], "crash-check-001")
        self.assertEqual(crash_logs[0]["error_type"], "RuntimeError")
        self.assertIn("[REDACTED]@", crash_logs[0]["details"]["summary"])

    def test_admin_telemetry_rbac_latency_error_metrics_and_zero_secret_exposure(self) -> None:
        operational_metrics.reset()
        secret_env = {
            "VERISHADE_SECRET_KEY": "TelemetryMustNeverExposeThisMasterSecretKey!!",
            "MONGODB_URL": "mongodb://telemetry_user:TelemetryMongoSecret88@mongo.internal:27017",
        }
        with patch.dict(os.environ, secret_env, clear=False):
            admin_client, _admin, admin_csrf, _ = self._register_user(
                "admin-ops@verishade.test", bootstrap_admin=True
            )
            user_client, regular_user, _user_csrf, _ = self._register_user(
                "member@verishade.test"
            )
            analyst_client, analyst_user, _analyst_csrf, _ = self._register_user(
                "analyst@verishade.test"
            )

            # Promote analyst_user to analyst role so we verify analyst is also denied /admin/telemetry.
            role_resp = admin_client.patch(
                f"/api/v1/admin/users/{analyst_user['id']}/role",
                json={"role": "analyst", "reason": "Stage 6.1 RBAC verification for analyst role"},
                headers={"Origin": ORIGIN, "X-CSRF-Token": admin_csrf},
            )
            self.assertEqual(role_resp.status_code, 200, role_resp.text)
            # Re-login analyst after session revocation on role change.
            analyst_login = analyst_client.post(
                "/api/v1/auth/login",
                json={"email": "analyst@verishade.test", "password": "Stage6SecurePass!2026"},
                headers={"Origin": ORIGIN},
            )
            self.assertEqual(analyst_login.status_code, 200)

            anon_client = TestClient(self.app)
            self.assertEqual(anon_client.get("/api/v1/admin/telemetry").status_code, 401)
            self.assertEqual(user_client.get("/api/v1/admin/telemetry").status_code, 403)
            self.assertEqual(analyst_client.get("/api/v1/admin/telemetry").status_code, 403)

            # Trigger one 500 crash so error counters are populated.
            self.assertEqual(anon_client.get("/api/v1/_test/crash-secret").status_code, 500)

            audit_count_before = len(asyncio.run(self.db.audit_logs.find({}).to_list(length=200)))

            telem_resp = admin_client.get(
                "/api/v1/admin/telemetry",
                headers={"X-Request-ID": "telemetry-read-01"},
            )
        self.assertEqual(telem_resp.status_code, 200, telem_resp.text)
        self.assertEqual(telem_resp.headers.get("Cache-Control"), "no-store")

        # GET /api/v1/admin/telemetry must remain strictly read-only (zero DB mutations).
        audit_count_after = len(asyncio.run(self.db.audit_logs.find({}).to_list(length=200)))
        self.assertEqual(audit_count_before, audit_count_after)

        payload = telem_resp.json()
        self.assertEqual(payload["request_id"], "telemetry-read-01")
        self.assertEqual(payload["dependencies"]["mongodb"]["status"], "connected")
        metrics = payload["metrics"]
        self.assertGreaterEqual(metrics["total_requests"], 8)
        self.assertGreaterEqual(metrics["status_classes"]["2xx"], 4)
        self.assertGreaterEqual(metrics["status_classes"]["4xx"], 3)
        self.assertGreaterEqual(metrics["status_classes"]["5xx"], 1)
        self.assertGreaterEqual(metrics["error_counts"]["unauthorized_401"], 1)
        self.assertGreaterEqual(metrics["error_counts"]["forbidden_403"], 2)
        self.assertEqual(metrics["error_counts"]["server_error_500"], 1)
        self.assertEqual(metrics["error_counts"]["unhandled_exceptions"], 1)
        self.assertGreater(metrics["latency_ms"]["sample_count"], 0)
        self.assertGreaterEqual(metrics["latency_ms"]["max_ms"], metrics["latency_ms"]["p95_ms"])
        self.assertGreaterEqual(metrics["route_groups"]["auth"]["requests"], 4)
        self.assertGreaterEqual(metrics["route_groups"]["admin"]["requests"], 3)

        serialized = json.dumps(payload)
        for forbidden in (
            "TelemetryMustNeverExposeThisMasterSecretKey",
            "TelemetryMongoSecret88",
            "mongo.internal",
            "admin-ops@verishade.test",
            "member@verishade.test",
            regular_user["id"],
        ):
            self.assertNotIn(forbidden, serialized)

    def test_sensitive_data_redaction_covers_passwords_cookies_csrf_keys_and_media(self) -> None:
        raw_jpeg = _sample_jpeg()
        sensitive_secret_pw = "UltraConfidentialPass!9001"
        client, _user, csrf, reg_resp = self._register_user(
            "redact@verishade.test",
            password=sensitive_secret_pw,
        )
        raw_session_cookie = reg_resp.cookies.get("verishade_session") or client.cookies.get(
            "verishade_session"
        )
        self.assertTrue(raw_session_cookie)

        scan_resp = client.post(
            "/api/v1/scan",
            files={"file": ("secret_photo.jpg", raw_jpeg, "image/jpeg")},
            headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
        )
        self.assertEqual(scan_resp.status_code, 200)

        # Emit deliberate service log containing inline tokens, cookies, API keys, data URIs, and bytes.
        test_logger = logging.getLogger("app.services.redaction_probe")
        test_logger.warning(
            "Probe header Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload "
            "Cookie: verishade_session=%s api_key=AIzaSyDummyGoogleKey999 "
            "preview=data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA== "
            "uri=redis://:TopSecretRedisPass@redis.internal:6379/0",
            raw_session_cookie,
            extra={
                "details": {
                    "password": sensitive_secret_pw,
                    "csrf_token": csrf,
                    "x-api-key": "AIzaSyDummyGoogleKey999",
                    "uploaded_evidence": raw_jpeg,
                    "safe_counter": 42,
                }
            },
        )

        # Also test direct recursive dictionary/bytes redaction helper.
        scrubbed = redact_sensitive_data(
            {
                "session_cookie": raw_session_cookie,
                "nested": {
                    "Authorization": "Bearer secret-jwt-value",
                    "raw_media": b"\xff\xd8\xff\xe0binary-jpeg",
                    "argon2": "$argon2id$v=19$m=47104,t=2,p=1$abcd$efgh123456",
                },
            }
        )
        self.assertEqual(scrubbed["session_cookie"], "[REDACTED]")
        self.assertEqual(scrubbed["nested"]["Authorization"], "[REDACTED]")
        self.assertEqual(scrubbed["nested"]["raw_media"], "[REDACTED_BYTES]")
        self.assertEqual(scrubbed["nested"]["argon2"], "[REDACTED_HASH]")

        full_log_output = self.log_stream.getvalue()
        for secret_marker in (
            sensitive_secret_pw,
            str(raw_session_cookie),
            csrf,
            "eyJhbGciOiJIUzI1NiJ9.secretpayload",
            "AIzaSyDummyGoogleKey999",
            "/9j/4AAQSkZJRgABAQAAAQABAAD",
            "TopSecretRedisPass",
        ):
            self.assertNotIn(secret_marker, full_log_output)


if __name__ == "__main__":
    unittest.main()
