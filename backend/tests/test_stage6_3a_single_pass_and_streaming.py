"""Stage 6.3A tests: single-pass image decoding, forensic equivalence, ELA block alignment, base64 round-trip elimination, and streaming upload hashing."""

from __future__ import annotations

import asyncio
import hashlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException, UploadFile
from fastapi.testclient import TestClient
from PIL import Image

from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services import ela_analyzer, image_forensics, image_similarity, metadata_analyzer
from app.services.metadata import metadata_extractor
from app.services.rate_limiter import dev_memory_quota_store
from app.services.upload_stream import stream_upload_with_hashes
from main import create_app
from tests._memory_db import MemoryDatabase

ORIGIN = "http://localhost:5173"


def _make_jpeg(*, width: int = 320, height: int = 200, orientation: int | None = None) -> bytes:
    img = Image.new("RGB", (width, height), "#365f4d")
    for x in range(40, 140):
        for y in range(30, 120):
            img.putpixel((x, y), (220, 40, 45))
    buf = io.BytesIO()
    save_kwargs: dict = {"format": "JPEG", "quality": 92}
    if orientation is not None:
        exif = img.getexif()
        exif[274] = orientation  # EXIF Orientation tag
        exif[305] = "VeriShade Test Camera"
        save_kwargs["exif"] = exif.tobytes()
    img.save(buf, **save_kwargs)
    return buf.getvalue()


def _make_png(*, width: int = 240, height: int = 160) -> bytes:
    img = Image.new("RGB", (width, height), "#2c4a6b")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class Stage63ASinglePassAndStreamingTests(unittest.TestCase):
    def test_single_pass_image_open_count_for_jpeg_and_png(self) -> None:
        jpeg_bytes = _make_jpeg()
        jpeg_sha = hashlib.sha256(jpeg_bytes).hexdigest()

        real_open = Image.open
        jpeg_opens = 0

        def count_jpeg_open(*args, **kwargs):
            nonlocal jpeg_opens
            jpeg_opens += 1
            return real_open(*args, **kwargs)

        with patch.dict(os.environ, {"VERISHADE_ANALYZER_JPEG_GHOST_ENABLED": "false"}, clear=False):
            with patch.object(Image, "open", side_effect=count_jpeg_open):
                res = image_forensics.analyze_image(jpeg_bytes, jpeg_sha, [])
        # 1 open for the original JPEG + 1 open for ELA's Q=90 recompressed buffer (down from 6).
        self.assertEqual(jpeg_opens, 2)
        self.assertTrue(res["ela"]["available"])

        # With Phase 7 6-quality JPEG ghost enabled, DQT reuses single-pass header (zero extra original opens):
        # 1 original + 1 ELA + 6 ghost recompression buffers = 8 total.
        jpeg_opens_with_ghost = 0

        def count_jpeg_open_ghost(*args, **kwargs):
            nonlocal jpeg_opens_with_ghost
            jpeg_opens_with_ghost += 1
            return real_open(*args, **kwargs)

        with patch.dict(os.environ, {"VERISHADE_ANALYZER_JPEG_GHOST_ENABLED": "true"}, clear=False):
            with patch.object(Image, "open", side_effect=count_jpeg_open_ghost):
                res_ghost = image_forensics.analyze_image(jpeg_bytes, jpeg_sha, [])
        self.assertEqual(jpeg_opens_with_ghost, 8)
        self.assertEqual(res_ghost["analyzers"]["jpeg_dqt_ghost"]["status"], "ok")

        png_bytes = _make_png()
        png_sha = hashlib.sha256(png_bytes).hexdigest()
        png_opens = 0

        def count_png_open(*args, **kwargs):
            nonlocal png_opens
            png_opens += 1
            return real_open(*args, **kwargs)

        with patch.object(Image, "open", side_effect=count_png_open):
            png_res = image_forensics.analyze_image(png_bytes, png_sha, [])
        # Non-JPEG skips ELA recompression -> exactly 1 Image.open total (down from 5).
        self.assertEqual(png_opens, 1)
        self.assertFalse(png_res["ela"]["available"])

    def test_forensic_equivalence_and_exif_rotated_ela_block_alignment(self) -> None:
        # Orientation=6 rotates a 320x200 image to 200x320 for display preview,
        # while ELA must stay on the untransposed 320x200 pixel grid.
        raw = _make_jpeg(width=320, height=200, orientation=6)
        sha = hashlib.sha256(raw).hexdigest()

        single_pass = image_forensics.analyze_image(raw, sha, [], include_data_uris=False)
        standalone_meta = metadata_analyzer.inspect_image_metadata(raw)
        standalone_phash = image_similarity.perceptual_hash(raw)
        standalone_ela = ela_analyzer.analyze_ela(raw)

        self.assertNotIn("visualizations", single_pass)
        self.assertEqual(single_pass["exif"], standalone_meta["exif"])
        self.assertEqual(single_pass["perceptual_hash"], standalone_phash)
        self.assertEqual(single_pass["ela"]["tile_count"], standalone_ela["tile_count"])
        self.assertEqual(single_pass["ela"]["outlier_tiles"], standalone_ela["outlier_tiles"])
        self.assertEqual(single_pass["ela"]["scale_factor"], standalone_ela["scale_factor"])
        self.assertEqual(
            single_pass["artifact_hashes"]["ela_sha256"],
            hashlib.sha256(standalone_ela["heatmap"]).hexdigest(),
        )
        self.assertEqual(
            single_pass["artifact_bytes"]["ela"],
            standalone_ela["heatmap"],
        )

        # Verify visual preview respected EXIF Orientation=6 (dimensions swapped to 200x320)
        with Image.open(io.BytesIO(single_pass["artifact_bytes"]["preview"])) as prev_img:
            self.assertEqual(prev_img.size, (200, 320))

    def test_corrupt_unsupported_and_oversized_images_rejected_safely(self) -> None:
        # Corrupt / truncated JPEG
        truncated = _make_jpeg()[:80]
        with self.assertRaises(ValueError):
            image_forensics.analyze_image(truncated, hashlib.sha256(truncated).hexdigest(), [])

        # Unsupported BMP format
        bmp_buf = io.BytesIO()
        Image.new("RGB", (64, 64), "#112233").save(bmp_buf, format="BMP")
        bmp_bytes = bmp_buf.getvalue()
        with self.assertRaises(ValueError):
            image_forensics.analyze_image(bmp_bytes, hashlib.sha256(bmp_bytes).hexdigest(), [])

        # Oversized pixel limit rejected before pixel decode
        jpeg_bytes = _make_jpeg(width=200, height=200)  # 40,000 pixels
        with patch.dict(os.environ, {"VERISHADE_MAX_IMAGE_PIXELS": "10000"}, clear=False):
            with self.assertRaises(ValueError) as ctx:
                image_forensics.analyze_image(jpeg_bytes, hashlib.sha256(jpeg_bytes).hexdigest(), [])
            self.assertIn("20 megapixel", str(ctx.exception))

    def test_streaming_upload_incremental_hashes_and_early_413_abort(self) -> None:
        payload = b"VeriShadeChunkedEvidence" * 4000  # ~96 KiB
        upload = UploadFile(filename="stream.jpg", file=io.BytesIO(payload))

        content, hashes, size = asyncio.run(
            stream_upload_with_hashes(upload, max_bytes=200_000, chunk_size=16_384)
        )
        self.assertEqual(content, payload)
        self.assertEqual(size, len(payload))
        self.assertEqual(hashes["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(hashes["md5"], hashlib.md5(payload).hexdigest())

        # Empty upload -> 400
        empty_upload = UploadFile(filename="empty.jpg", file=io.BytesIO(b""))
        with self.assertRaises(HTTPException) as empty_ctx:
            asyncio.run(stream_upload_with_hashes(empty_upload, max_bytes=1024))
        self.assertEqual(empty_ctx.exception.status_code, 400)

        # Oversized upload -> early 413 abort without reading entire stream
        class _CountingStream:
            def __init__(self) -> None:
                self.chunks_read = 0

            async def read(self, size: int = -1) -> bytes:
                self.chunks_read += 1
                if self.chunks_read > 50:
                    return b""
                return b"A" * 16_384

        fake_upload = _CountingStream()
        with self.assertRaises(HTTPException) as over_ctx:
            asyncio.run(
                stream_upload_with_hashes(fake_upload, max_bytes=32_768, chunk_size=16_384)  # type: ignore[arg-type]
            )
        self.assertEqual(over_ctx.exception.status_code, 413)
        # Aborted on chunk 3 (49,152 > 32,768) instead of reading all 50 chunks!
        self.assertEqual(fake_upload.chunks_read, 3)

    def test_scan_endpoint_persists_raw_vault_bytes_without_base64_decode_roundtrip(self) -> None:
        prev_db = mongodb.db
        prev_redis = redis_client.client
        db = MemoryDatabase()
        mongodb.db = db
        redis_client.client = None
        dev_memory_quota_store.clear()

        with tempfile.TemporaryDirectory(prefix="verishade_63a_vault_") as tmp_dir, patch.dict(
            os.environ,
            {
                "VERISHADE_VAULT_BACKEND": "local",
                "VERISHADE_VAULT_LOCAL_DIR": tmp_dir,
            },
            clear=False,
        ):
            app = create_app()
            app.router.lifespan_context = None
            client = TestClient(app)

            try:
                reg = client.post(
                    "/api/v1/auth/register",
                    json={
                        "email": "stage63a@verishade.test",
                        "password": "SinglePassSecure!2026",
                        "full_name": "Stage 63A Tester",
                    },
                    headers={"Origin": ORIGIN},
                )
                self.assertEqual(reg.status_code, 201, reg.text)
                csrf = reg.json()["csrf_token"]

                raw_jpeg = _make_jpeg(width=320, height=200)
                with patch.object(
                    metadata_extractor,
                    "extract",
                    side_effect=lambda content, filename: {
                        "mime_type": "image/jpeg",
                        "filename": filename,
                        "size": len(content),
                        "exif": {},
                    },
                ), patch(
                    "app.routers.scanner.decode_data_uri",
                    side_effect=AssertionError("decode_data_uri must not be called on new uploads"),
                ):
                    scan = client.post(
                        "/api/v1/scan",
                        files={"file": ("direct_vault.jpg", raw_jpeg, "image/jpeg")},
                        headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
                    )
                self.assertEqual(scan.status_code, 200, scan.text)
                body = scan.json()
                scan_id = body["_id"]

                # Response preserves visualizations and never leaks raw binary artifact_bytes
                self.assertTrue(
                    body["metadata"]["forensics"]["visualizations"]["image_preview"].startswith(
                        "data:image/jpeg;base64,"
                    )
                )
                self.assertNotIn("artifact_bytes", body["metadata"]["forensics"])

                # Stored MongoDB doc has vault refs and zero inline base64 or raw artifact_bytes
                stored = asyncio.run(db.analyses.find_one({"_id": scan_id}))
                self.assertNotIn("artifact_bytes", stored["metadata"]["forensics"])
                self.assertNotIn("visualizations", stored["metadata"]["forensics"])
                self.assertIn("preview", stored["artifacts"])
                self.assertIn("ela", stored["artifacts"])

                # Vault artifact download verifies SHA-256 cleanly
                dl = client.get(f"/api/v1/scan/{scan_id}/artifacts/preview")
                self.assertEqual(dl.status_code, 200)
                self.assertEqual(
                    dl.headers.get("X-Artifact-SHA256"),
                    body["ingestion"]["preview_sha256"],
                )
            finally:
                dev_memory_quota_store.clear()
                mongodb.db = prev_db
                redis_client.client = prev_redis


if __name__ == "__main__":
    unittest.main()
