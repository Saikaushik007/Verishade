"""Optional zero-dependency S3-compatible / MinIO Evidence Artifact Vault adapter (Stage 6.2)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import logging
from urllib.parse import quote, urlparse

import httpx

from app.services.storage.base import (
    ArtifactNotFoundError,
    EvidenceStorageBackend,
    StorageUnavailableError,
    StoredArtifactRef,
    compute_sha256_hex,
    validate_storage_key,
)

logger = logging.getLogger(__name__)

_EMPTY_PAYLOAD_SHA256 = hashlib.sha256(b"").hexdigest()


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _aws_sigv4_signing_key(secret_key: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


class S3CompatibleVaultStorage(EvidenceStorageBackend):
    """Async S3-compatible / MinIO adapter using AWS Signature Version 4 over httpx."""

    backend_name = "s3"

    def __init__(
        self,
        *,
        endpoint_url: str,
        bucket: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        key_prefix: str = "verishade-vault",
        path_style: bool = True,
        timeout_seconds: float = 15.0,
        verify_tls: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        parsed = urlparse(endpoint_url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise StorageUnavailableError("S3-compatible endpoint URL is invalid.")
        if not bucket.strip():
            raise StorageUnavailableError("S3-compatible bucket name is required.")
        if not access_key_id.strip() or not secret_access_key.strip():
            raise StorageUnavailableError("S3-compatible credentials are required.")

        self._scheme = parsed.scheme
        self._netloc = parsed.netloc
        self._base_path = parsed.path.rstrip("/")
        self._bucket = bucket.strip()
        self._region = (region or "us-east-1").strip()
        self._access_key_id = access_key_id.strip()
        self._secret_access_key = secret_access_key.strip()
        self._key_prefix = key_prefix.strip().strip("/")
        self._path_style = bool(path_style)
        self._timeout = float(timeout_seconds)
        self._verify_tls = bool(verify_tls)
        self._transport = transport

    def _object_key(self, storage_key: str) -> str:
        valid_key = validate_storage_key(storage_key)
        return f"{self._key_prefix}/{valid_key}" if self._key_prefix else valid_key

    def _build_url_and_canonical_uri(self, object_key: str | None) -> tuple[str, str, str]:
        quoted_key = quote(object_key, safe="/-_.~") if object_key else ""
        if self._path_style:
            host = self._netloc
            bucket_part = quote(self._bucket, safe="-_.~")
            path_parts = [p for p in (self._base_path.strip("/"), bucket_part, quoted_key) if p]
            canonical_uri = "/" + "/".join(path_parts)
        else:
            host = f"{self._bucket}.{self._netloc}"
            path_parts = [p for p in (self._base_path.strip("/"), quoted_key) if p]
            canonical_uri = "/" + "/".join(path_parts) if path_parts else "/"
        url = f"{self._scheme}://{host}{canonical_uri}"
        return url, host, canonical_uri

    def _signed_headers(
        self,
        *,
        method: str,
        host: str,
        canonical_uri: str,
        payload_sha256: str,
        content_type: str | None = None,
    ) -> dict[str, str]:
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        headers_to_sign: dict[str, str] = {
            "host": host,
            "x-amz-content-sha256": payload_sha256,
            "x-amz-date": amz_date,
        }
        if content_type:
            headers_to_sign["content-type"] = content_type

        sorted_keys = sorted(headers_to_sign.keys())
        canonical_headers = "".join(f"{k}:{headers_to_sign[k]}\n" for k in sorted_keys)
        signed_headers_str = ";".join(sorted_keys)

        canonical_request = "\n".join(
            [
                method.upper(),
                canonical_uri,
                "",  # empty canonical query string
                canonical_headers,
                signed_headers_str,
                payload_sha256,
            ]
        )
        credential_scope = f"{date_stamp}/{self._region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )
        signing_key = _aws_sigv4_signing_key(self._secret_access_key, date_stamp, self._region)
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        authorization = (
            f"AWS4-HMAC-SHA256 Credential={self._access_key_id}/{credential_scope}, "
            f"SignedHeaders={signed_headers_str}, Signature={signature}"
        )

        outbound = {
            "X-Amz-Date": amz_date,
            "X-Amz-Content-Sha256": payload_sha256,
            "Authorization": authorization,
        }
        if content_type:
            outbound["Content-Type"] = content_type
        return outbound

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self._timeout,
            verify=self._verify_tls,
            transport=self._transport,
        )

    async def put_bytes(
        self,
        storage_key: str,
        data: bytes,
        *,
        content_type: str,
    ) -> StoredArtifactRef:
        if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
            raise StorageUnavailableError("Artifact payload must be non-empty bytes.")
        payload = bytes(data)
        payload_sha256 = compute_sha256_hex(payload)
        obj_key = self._object_key(storage_key)
        url, host, canonical_uri = self._build_url_and_canonical_uri(obj_key)
        headers = self._signed_headers(
            method="PUT",
            host=host,
            canonical_uri=canonical_uri,
            payload_sha256=payload_sha256,
            content_type=content_type[:120],
        )

        try:
            async with self._client() as client:
                resp = await client.put(url, content=payload, headers=headers)
        except httpx.HTTPError as exc:
            logger.error("S3-compatible vault PUT network error (%s)", type(exc).__name__)
            raise StorageUnavailableError("S3-compatible evidence vault is unreachable.") from exc

        if resp.status_code not in {200, 201, 204}:
            logger.error("S3-compatible vault PUT failed with status %s", resp.status_code)
            raise StorageUnavailableError(
                f"S3-compatible evidence vault rejected upload (HTTP {resp.status_code})."
            )

        return StoredArtifactRef(
            backend="s3",
            storage_key=storage_key,
            sha256=payload_sha256,
            size_bytes=len(payload),
            content_type=content_type[:120],
            created_at_utc=datetime.now(timezone.utc).isoformat(),
        )

    async def get_bytes(self, storage_key: str) -> bytes:
        obj_key = self._object_key(storage_key)
        url, host, canonical_uri = self._build_url_and_canonical_uri(obj_key)
        headers = self._signed_headers(
            method="GET",
            host=host,
            canonical_uri=canonical_uri,
            payload_sha256=_EMPTY_PAYLOAD_SHA256,
        )
        try:
            async with self._client() as client:
                resp = await client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            logger.error("S3-compatible vault GET network error (%s)", type(exc).__name__)
            raise StorageUnavailableError("S3-compatible evidence vault is unreachable.") from exc

        if resp.status_code in {404, 410}:
            raise ArtifactNotFoundError("Requested artifact was not found in S3-compatible vault.")
        if resp.status_code != 200:
            logger.error("S3-compatible vault GET failed with status %s", resp.status_code)
            raise StorageUnavailableError(
                f"S3-compatible evidence vault read failed (HTTP {resp.status_code})."
            )
        return bytes(resp.content)

    async def exists(self, storage_key: str) -> bool:
        obj_key = self._object_key(storage_key)
        url, host, canonical_uri = self._build_url_and_canonical_uri(obj_key)
        headers = self._signed_headers(
            method="HEAD",
            host=host,
            canonical_uri=canonical_uri,
            payload_sha256=_EMPTY_PAYLOAD_SHA256,
        )
        try:
            async with self._client() as client:
                resp = await client.head(url, headers=headers)
        except httpx.HTTPError as exc:
            logger.error("S3-compatible vault HEAD network error (%s)", type(exc).__name__)
            raise StorageUnavailableError("S3-compatible evidence vault is unreachable.") from exc

        if resp.status_code == 200:
            return True
        if resp.status_code in {404, 410}:
            return False
        raise StorageUnavailableError(
            f"S3-compatible evidence vault existence check failed (HTTP {resp.status_code})."
        )

    async def delete(self, storage_key: str) -> bool:
        obj_key = self._object_key(storage_key)
        url, host, canonical_uri = self._build_url_and_canonical_uri(obj_key)
        headers = self._signed_headers(
            method="DELETE",
            host=host,
            canonical_uri=canonical_uri,
            payload_sha256=_EMPTY_PAYLOAD_SHA256,
        )
        try:
            async with self._client() as client:
                resp = await client.delete(url, headers=headers)
        except httpx.HTTPError as exc:
            logger.error("S3-compatible vault DELETE network error (%s)", type(exc).__name__)
            raise StorageUnavailableError("S3-compatible evidence vault is unreachable.") from exc

        if resp.status_code in {200, 202, 204}:
            return True
        if resp.status_code in {404, 410}:
            return False
        logger.error("S3-compatible vault DELETE failed with status %s", resp.status_code)
        raise StorageUnavailableError(
            f"S3-compatible evidence vault delete failed (HTTP {resp.status_code})."
        )

    async def health_check(self) -> bool:
        url, host, canonical_uri = self._build_url_and_canonical_uri(None)
        headers = self._signed_headers(
            method="HEAD",
            host=host,
            canonical_uri=canonical_uri,
            payload_sha256=_EMPTY_PAYLOAD_SHA256,
        )
        try:
            async with self._client() as client:
                resp = await client.head(url, headers=headers)
            return resp.status_code in {200, 204}
        except Exception:
            return False
