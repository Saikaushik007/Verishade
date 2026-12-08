#!/usr/bin/env python3
"""Stage 6.4 Workstream C: Live Docker Compose end-to-end verification script.

Exercises the real multi-container stack (frontend Nginx -> backend FastAPI ->
worker -> MongoDB 7 + Redis 7 + shared vault_data volume) using Python's
standard library only.
"""

from __future__ import annotations

import http.cookiejar
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib

BASE_URL = os.getenv("VERISHADE_E2E_BASE_URL", "http://localhost:5173").rstrip("/")
POLL_TIMEOUT_SECONDS = float(os.getenv("VERISHADE_E2E_TIMEOUT_SECONDS", "60"))


def _make_valid_png(width: int = 24, height: int = 24) -> bytes:
    """Create a valid RGB PNG image without external dependencies."""
    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # filter type 0
        for x in range(width):
            raw_rows.extend(((x * 10) % 255, (y * 10) % 255, 140))

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(bytes(raw_rows)))
        + _chunk(b"IEND", b"")
    )


def _encode_multipart(filename: str, content: bytes, content_type: str = "image/png") -> tuple[bytes, str]:
    boundary = f"----VeriShadeE2E{uuid.uuid4().hex}"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n"
    ).encode("utf-8") + content + f"\r\n--{boundary}--\r\n".encode("utf-8")
    return body, f"multipart/form-data; boundary={boundary}"


def extract_record_id(record: dict) -> str:
    """Extract canonical record ID from either `id` or Pydantic-aliased `_id` payloads."""
    if not isinstance(record, dict):
        raise ValueError(f"Expected record dict with 'id' or '_id', got {type(record).__name__}")
    raw = record.get("id")
    if not isinstance(raw, str) or not raw.strip():
        raw = record.get("_id")
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Record missing non-empty 'id'/'_id' identifier: keys={sorted(record.keys())}")
    return raw.strip()


def _request(
    opener: urllib.request.OpenerDirector,
    method: str,
    path: str,
    *,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str], bytes]:
    req_headers = {"Origin": BASE_URL}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read()
        raise RuntimeError(
            f"{method} {path} failed with HTTP {exc.code}: {body.decode('utf-8', errors='replace')[:500]}"
        ) from exc


def main() -> int:
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    # 1. Frontend SPA served by Nginx
    status, _hdrs, html_bytes = _request(opener, "GET", "/")
    assert status == 200, f"Expected 200 for frontend /, got {status}"
    assert b"root" in html_bytes, "Frontend HTML missing root container"
    print("[E2E 1/8] Frontend Nginx SPA served 200 OK")

    # 2. Readiness probe proxied through Nginx -> backend:8000
    status, _hdrs, ready_bytes = _request(opener, "GET", "/health/ready")
    assert status == 200, f"Expected 200 for /health/ready, got {status}"
    ready_payload = json.loads(ready_bytes.decode("utf-8"))
    assert ready_payload.get("ready") is True, f"Backend not ready: {ready_payload}"
    print("[E2E 2/8] Nginx /health/ready proxy confirmed MongoDB + Redis ready")

    # 3. Register and authenticate test user via Nginx /api/ proxy
    email = f"e2e-{uuid.uuid4().hex[:10]}@verishade.test"
    reg_payload = json.dumps(
        {
            "email": email,
            "password": "StrongE2EPassword!2026",
            "full_name": "Compose E2E Tester",
        }
    ).encode("utf-8")
    status, _hdrs, reg_bytes = _request(
        opener,
        "POST",
        "/api/v1/auth/register",
        data=reg_payload,
        headers={"Content-Type": "application/json"},
    )
    assert status in {200, 201}, f"Expected 201 on register, got {status}"
    session_data = json.loads(reg_bytes.decode("utf-8"))
    csrf_token = session_data.get("csrf_token")
    assert csrf_token, "Register response missing csrf_token"
    print(f"[E2E 3/8] Registered and authenticated {email}")

    # 4. Submit async durable forensic job with Idempotency-Key
    png_bytes = _make_valid_png()
    multipart_body, content_type = _encode_multipart("e2e_async.png", png_bytes)
    idem_key = f"e2e-{uuid.uuid4().hex}"
    status, _hdrs, job_bytes = _request(
        opener,
        "POST",
        "/api/v1/jobs",
        data=multipart_body,
        headers={
            "Content-Type": content_type,
            "X-CSRF-Token": csrf_token,
            "Idempotency-Key": idem_key,
        },
    )
    assert status == 202, f"Expected 202 Accepted on POST /api/v1/jobs, got {status}"
    job = json.loads(job_bytes.decode("utf-8"))
    job_id = job["job_id"]
    assert job["status"] in {"queued", "processing", "completed"}, f"Unexpected initial job status: {job}"

    # Verify idempotent replay returns 200 with same job_id
    replay_status, _hdrs, replay_bytes = _request(
        opener,
        "POST",
        "/api/v1/jobs",
        data=multipart_body,
        headers={
            "Content-Type": content_type,
            "X-CSRF-Token": csrf_token,
            "Idempotency-Key": idem_key,
        },
    )
    assert replay_status == 200, f"Expected 200 on idempotent replay, got {replay_status}"
    assert json.loads(replay_bytes.decode("utf-8"))["job_id"] == job_id
    print(f"[E2E 4/8] Enqueued durable job {job_id} (202) and verified idempotent replay (200)")

    # 5. Poll until real worker processes the job to completed
    encoded_job_id = urllib.parse.quote(str(job_id), safe="")
    deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
    final_job = job
    while time.monotonic() < deadline:
        status, _hdrs, poll_bytes = _request(opener, "GET", f"/api/v1/jobs/{encoded_job_id}")
        assert status == 200, f"Expected 200 polling job, got {status}"
        final_job = json.loads(poll_bytes.decode("utf-8"))
        if final_job["status"] in {"completed", "failed", "cancelled"}:
            break
        time.sleep(1.0)

    assert final_job["status"] == "completed", f"Job did not complete within {POLL_TIMEOUT_SECONDS}s: {final_job}"
    investigation_id = final_job.get("result_investigation_id")
    assert investigation_id, f"Completed job missing result_investigation_id: {final_job}"
    encoded_inv_id = urllib.parse.quote(str(investigation_id), safe="")
    print(f"[E2E 5/8] Worker completed job {job_id} -> investigation {investigation_id}")

    # 6. Retrieve completed analysis record & verify Phase 7 experimental analyzers + vault artifact
    status, _hdrs, scan_bytes = _request(opener, "GET", f"/api/v1/scan/{encoded_inv_id}")
    assert status == 200, f"Expected 200 on GET /api/v1/scan/{investigation_id}, got {status}"
    scan = json.loads(scan_bytes.decode("utf-8"))
    assert scan["filename"] == "e2e_async.png"
    assert scan.get("metadata", {}).get("hashes", {}).get("sha256"), "Missing authoritative SHA-256"
    analyzers = scan.get("metadata", {}).get("forensics", {}).get("analyzers", {})
    assert "noise_residual" in analyzers, f"Missing Phase 7 noise_residual analyzer metadata: {analyzers}"
    print(f"[E2E 6/8] Retrieved completed analysis (verdict={scan.get('verdict')}, score={scan.get('trust_score')}, analyzers={sorted(analyzers.keys())})")

    # 7. Download authenticated PDF report
    status, hdrs, pdf_bytes = _request(opener, "GET", f"/api/v1/scan/{encoded_inv_id}/report")
    assert status == 200, f"Expected 200 on PDF report, got {status}"
    assert pdf_bytes.startswith(b"%PDF-"), "PDF report did not start with %PDF- header"
    assert "application/pdf" in hdrs.get("content-type", ""), f"Unexpected PDF content-type: {hdrs}"
    print(f"[E2E 7/8] Verified PDF report generation ({len(pdf_bytes)} bytes)")

    # 8. Verify synchronous POST /api/v1/scan compatibility & X-Next-Cursor pagination
    sync_body, sync_ct = _encode_multipart("e2e_sync.png", _make_valid_png(20, 20))
    status, _hdrs, sync_bytes = _request(
        opener,
        "POST",
        "/api/v1/scan",
        data=sync_body,
        headers={"Content-Type": sync_ct, "X-CSRF-Token": csrf_token},
    )
    assert status == 200, f"Expected 200 on sync POST /api/v1/scan, got {status}"
    sync_scan = json.loads(sync_bytes.decode("utf-8"))
    assert sync_scan["filename"] == "e2e_sync.png"

    status, page1_hdrs, page1_bytes = _request(opener, "GET", "/api/v1/scans?limit=1")
    assert status == 200
    next_cursor = page1_hdrs.get("x-next-cursor")
    assert next_cursor, "Expected X-Next-Cursor header when 2 scans exist and limit=1"
    encoded_cursor = urllib.parse.quote(next_cursor, safe="")
    status, _page2_hdrs, page2_bytes = _request(
        opener, "GET", f"/api/v1/scans?limit=1&cursor={encoded_cursor}"
    )
    assert status == 200
    page1_items = json.loads(page1_bytes.decode("utf-8"))
    page2_items = json.loads(page2_bytes.decode("utf-8"))
    assert page1_items and page2_items, "Expected non-empty scan pages for cursor pagination check"
    p1_id = extract_record_id(page1_items[0])
    p2_id = extract_record_id(page2_items[0])
    assert p1_id != p2_id, "Cursor pagination returned duplicate scan across pages"
    print("[E2E 8/8] Verified sync /api/v1/scan compatibility and X-Next-Cursor pagination")

    print("ALL COMPOSE E2E CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
