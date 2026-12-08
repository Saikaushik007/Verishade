"""Stage 6.4 Workstream B: Live MinIO S3-compatible Evidence Artifact Vault integration tests.

Exercises the real production `S3CompatibleVaultStorage` and `artifact_vault`
helpers against a live MinIO container (enforced in CI via `VERISHADE_REQUIRE_LIVE_MINIO=1`).
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import unittest
import uuid
from unittest.mock import patch

import httpx

from app.services.artifact_vault import (
    delete_staging_ref,
    get_storage_backend,
    retrieve_verified_staging_artifact,
    store_artifact,
    store_staging_artifact,
)
from app.services.storage import (
    ArtifactIntegrityError,
    ArtifactNotFoundError,
    InvalidStorageKeyError,
    S3CompatibleVaultStorage,
    StorageUnavailableError,
    compute_sha256_hex,
    generate_opaque_storage_key,
)

_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


async def _ensure_minio_bucket(storage: S3CompatibleVaultStorage) -> bool:
    """Create the test bucket in MinIO if absent using signed SigV4 PUT, returning reachability."""
    url, host, canonical_uri = storage._build_url_and_canonical_uri(None)
    headers = storage._signed_headers(
        method="PUT",
        host=host,
        canonical_uri=canonical_uri,
        payload_sha256=_EMPTY_SHA256,
    )
    try:
        async with httpx.AsyncClient(timeout=5.0, verify=False) as client:
            resp = await client.put(url, headers=headers)
        # 200 OK = created; 409 BucketAlreadyOwnedByYou / BucketAlreadyExists = already present
        return resp.status_code in {200, 204, 409}
    except Exception:
        return False


class LiveMinIOS3VaultTests(unittest.TestCase):
    """Live MinIO integration verification for S3CompatibleVaultStorage."""

    def setUp(self) -> None:
        self.require_live = os.getenv("VERISHADE_REQUIRE_LIVE_MINIO", "").strip() == "1"
        self.endpoint_url = os.getenv("VERISHADE_S3_TEST_ENDPOINT_URL", "http://127.0.0.1:9000").strip()
        self.bucket = os.getenv("VERISHADE_S3_TEST_BUCKET", "verishade-ci-vault").strip()
        self.region = os.getenv("VERISHADE_S3_TEST_REGION", "us-east-1").strip()
        self.access_key = os.getenv("VERISHADE_S3_TEST_ACCESS_KEY", "minioadmin").strip()
        self.secret_key = os.getenv("VERISHADE_S3_TEST_SECRET_KEY", "minioadmin").strip()
        self.prefix = f"ci-live-{uuid.uuid4().hex[:12]}"
        self.created_keys: list[tuple[S3CompatibleVaultStorage, str]] = []

        self.storage = S3CompatibleVaultStorage(
            endpoint_url=self.endpoint_url,
            bucket=self.bucket,
            region=self.region,
            access_key_id=self.access_key,
            secret_access_key=self.secret_key,
            key_prefix=self.prefix,
            path_style=True,
            timeout_seconds=10.0,
            verify_tls=False,
        )

        reachable = asyncio.run(_ensure_minio_bucket(self.storage))
        if not reachable:
            if self.require_live:
                self.fail(
                    f"VERISHADE_REQUIRE_LIVE_MINIO=1 is set, but live MinIO at {self.endpoint_url} is unreachable."
                )
            self.skipTest(f"Live MinIO is not running at {self.endpoint_url}; skipping live S3 integration test.")

    def tearDown(self) -> None:
        async def _cleanup() -> None:
            for backend, key in reversed(self.created_keys):
                try:
                    await backend.delete(key)
                except Exception:
                    pass

        if self.created_keys:
            asyncio.run(_cleanup())

    def test_live_minio_upload_retrieve_exists_delete_and_healthcheck(self) -> None:
        """1, 2, 4, 8: Live object PUT, GET, HEAD, DELETE, missing-object 404, and bucket healthcheck."""
        self.assertTrue(asyncio.run(self.storage.health_check()))

        key = generate_opaque_storage_key()
        payload = b"\xff\xd8\xff\xe0live-minio-evidence-bytes-" + uuid.uuid4().bytes
        expected_sha = compute_sha256_hex(payload)

        ref = asyncio.run(self.storage.put_bytes(key, payload, content_type="image/jpeg"))
        self.created_keys.append((self.storage, key))

        self.assertEqual(ref.backend, "s3")
        self.assertEqual(ref.storage_key, key)
        self.assertEqual(ref.sha256, expected_sha)
        self.assertEqual(ref.size_bytes, len(payload))
        self.assertTrue(asyncio.run(self.storage.exists(key)))
        self.assertEqual(asyncio.run(self.storage.get_bytes(key)), payload)

        # Delete object and confirm missing-object behavior
        self.assertTrue(asyncio.run(self.storage.delete(key)))
        self.assertFalse(asyncio.run(self.storage.exists(key)))
        with self.assertRaises(ArtifactNotFoundError):
            asyncio.run(self.storage.get_bytes(key))

    def test_live_minio_vault_sha256_verification_and_tamper_detection(self) -> None:
        """3, 5, 8: End-to-end artifact_vault store/verify and ArtifactIntegrityError on corrupted object."""
        env = {
            "VERISHADE_ENV": "development",
            "VERISHADE_VAULT_BACKEND": "s3",
            "VERISHADE_S3_ENDPOINT_URL": self.endpoint_url,
            "VERISHADE_S3_BUCKET": self.bucket,
            "VERISHADE_S3_REGION": self.region,
            "VERISHADE_S3_ACCESS_KEY_ID": self.access_key,
            "VERISHADE_S3_SECRET_ACCESS_KEY": self.secret_key,
            "VERISHADE_S3_KEY_PREFIX": self.prefix,
            "VERISHADE_S3_PATH_STYLE": "true",
            "VERISHADE_S3_VERIFY_TLS": "false",
        }
        original_bytes = b"\x89PNG\r\n\x1a\nlive-minio-ela-bytes-" + uuid.uuid4().bytes

        with patch.dict(os.environ, env, clear=False):
            backend = get_storage_backend()
            self.assertIsInstance(backend, S3CompatibleVaultStorage)
            self.assertTrue(asyncio.run(backend.health_check()))

            artifact_ref = asyncio.run(
                store_staging_artifact(
                    original_bytes,
                    content_type="image/png",
                )
            )
            self.created_keys.append((self.storage, artifact_ref["storage_key"]))

            # Also verify canonical store_artifact() works against live MinIO
            canonical_ref = asyncio.run(
                store_artifact(
                    original_bytes,
                    content_type="image/png",
                    artifact_kind="ela",
                )
            )
            self.created_keys.append((self.storage, canonical_ref["storage_key"]))
            self.assertEqual(canonical_ref["backend"], "s3")
            self.assertEqual(canonical_ref["sha256"], compute_sha256_hex(original_bytes))

            # Uncorrupted read passes SHA-256 verification
            verified_bytes = asyncio.run(
                retrieve_verified_staging_artifact(artifact_ref, expected_sha256=artifact_ref["sha256"])
            )
            self.assertEqual(verified_bytes, original_bytes)

            # Tamper with object bytes directly in MinIO -> MUST raise ArtifactIntegrityError
            tampered_bytes = original_bytes + b"CORRUPTED"
            asyncio.run(
                self.storage.put_bytes(
                    artifact_ref["storage_key"],
                    tampered_bytes,
                    content_type="image/png",
                )
            )
            with self.assertRaises(ArtifactIntegrityError):
                asyncio.run(
                    retrieve_verified_staging_artifact(artifact_ref, expected_sha256=artifact_ref["sha256"])
                )

            # Cleanup via vault interface
            self.assertTrue(asyncio.run(delete_staging_ref(artifact_ref)))

    def test_live_minio_prefix_isolation_and_error_handling(self) -> None:
        """6, 7: Prefix isolation, traversal rejection, invalid config, and unreachable endpoint."""
        other_storage = S3CompatibleVaultStorage(
            endpoint_url=self.endpoint_url,
            bucket=self.bucket,
            region=self.region,
            access_key_id=self.access_key,
            secret_access_key=self.secret_key,
            key_prefix=f"{self.prefix}-isolated-other",
            path_style=True,
            timeout_seconds=10.0,
            verify_tls=False,
        )

        key = generate_opaque_storage_key()
        payload = b"isolated-owner-payload-" + uuid.uuid4().bytes
        asyncio.run(self.storage.put_bytes(key, payload, content_type="application/octet-stream"))
        self.created_keys.append((self.storage, key))

        # Object stored under prefix A is NOT visible under prefix B
        self.assertFalse(asyncio.run(other_storage.exists(key)))
        with self.assertRaises(ArtifactNotFoundError):
            asyncio.run(other_storage.get_bytes(key))

        # Path traversal storage keys are rejected before any S3 call
        with self.assertRaises(InvalidStorageKeyError):
            asyncio.run(self.storage.get_bytes("../escape/secret.bin"))

        # Invalid configuration fails closed
        with self.assertRaises(StorageUnavailableError):
            S3CompatibleVaultStorage(
                endpoint_url="not-a-url",
                bucket=self.bucket,
                region=self.region,
                access_key_id=self.access_key,
                secret_access_key=self.secret_key,
            )

        # Unreachable endpoint raises StorageUnavailableError on I/O and False on health_check
        unreachable = S3CompatibleVaultStorage(
            endpoint_url="http://127.0.0.1:19",
            bucket=self.bucket,
            region=self.region,
            access_key_id=self.access_key,
            secret_access_key=self.secret_key,
            timeout_seconds=1.5,
            verify_tls=False,
        )
        self.assertFalse(asyncio.run(unreachable.health_check()))
        with self.assertRaises(StorageUnavailableError):
            asyncio.run(unreachable.put_bytes(key, payload, content_type="application/octet-stream"))


if __name__ == "__main__":
    unittest.main()
