"""Pluggable Evidence Artifact Vault storage interface, opaque key validation, and typed errors (Stage 6.2)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import re
import secrets
from typing import Any, Literal

VaultBackendName = Literal["local", "s3"]

# Opaque, sharded, CSPRNG-derived key format: v1/<2-hex>/<2-hex>/<64-hex>.bin
# Guarantees zero user-controlled path components, filenames, or traversal characters.
_OPAQUE_STORAGE_KEY_RE = re.compile(r"^v1/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{64}\.bin$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class VaultStorageError(Exception):
    """Base error for Evidence Artifact Vault storage operations."""


class InvalidStorageKeyError(VaultStorageError):
    """Raised when a storage key fails strict opaque-identifier validation or path containment checks."""


class ArtifactNotFoundError(VaultStorageError):
    """Raised when an expected vault artifact object does not exist in the storage backend."""


class ArtifactIntegrityError(VaultStorageError):
    """Raised when retrieved artifact bytes do not match their recorded SHA-256 digest."""

    def __init__(
        self,
        message: str,
        *,
        artifact_kind: str,
        expected_sha256: str,
        actual_sha256: str,
    ) -> None:
        super().__init__(message)
        self.artifact_kind = artifact_kind
        self.expected_sha256 = expected_sha256
        self.actual_sha256 = actual_sha256


class StorageUnavailableError(VaultStorageError):
    """Raised when the configured storage backend cannot complete an I/O or network operation."""


def generate_opaque_storage_key() -> str:
    """Generate a 256-bit unpredictable, sharded storage key decoupled from user input."""
    token = secrets.token_hex(32)
    return f"v1/{token[:2]}/{token[2:4]}/{token}.bin"


def validate_storage_key(storage_key: str) -> str:
    """Strictly validate an opaque storage key before any filesystem or object-store operation."""
    if not isinstance(storage_key, str) or not _OPAQUE_STORAGE_KEY_RE.fullmatch(storage_key):
        raise InvalidStorageKeyError("Invalid or unsafe vault storage key.")
    return storage_key


def validate_sha256_hex(digest: str) -> str:
    """Validate a canonical 64-character lowercase SHA-256 hex digest."""
    if not isinstance(digest, str) or not _SHA256_HEX_RE.fullmatch(digest.strip().lower()):
        raise VaultStorageError("Invalid SHA-256 digest format.")
    return digest.strip().lower()


def compute_sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class StoredArtifactRef:
    """Provider-agnostic metadata reference persisted in MongoDB instead of inline binary blobs."""

    backend: VaultBackendName
    storage_key: str
    sha256: str
    size_bytes: int
    content_type: str
    created_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "storage_key": self.storage_key,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "content_type": self.content_type,
            "created_at_utc": self.created_at_utc,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StoredArtifactRef:
        backend = str(raw.get("backend") or "").strip().lower()
        if backend not in {"local", "s3"}:
            raise VaultStorageError("Unsupported artifact vault backend reference.")
        storage_key = validate_storage_key(str(raw.get("storage_key") or ""))
        sha256 = validate_sha256_hex(str(raw.get("sha256") or ""))
        size_bytes = int(raw.get("size_bytes") or 0)
        if size_bytes < 0:
            raise VaultStorageError("Artifact reference size_bytes cannot be negative.")
        content_type = str(raw.get("content_type") or "application/octet-stream")[:120]
        created_at = str(
            raw.get("created_at_utc") or datetime.now(timezone.utc).isoformat()
        )
        return cls(
            backend=backend,  # type: ignore[arg-type]
            storage_key=storage_key,
            sha256=sha256,
            size_bytes=size_bytes,
            content_type=content_type,
            created_at_utc=created_at,
        )


class EvidenceStorageBackend(ABC):
    """Abstract storage interface separating evidence persistence from application logic."""

    backend_name: VaultBackendName

    @abstractmethod
    async def put_bytes(
        self,
        storage_key: str,
        data: bytes,
        *,
        content_type: str,
    ) -> StoredArtifactRef:
        """Persist bytes atomically under `storage_key` and return its metadata reference."""

    @abstractmethod
    async def get_bytes(self, storage_key: str) -> bytes:
        """Retrieve raw bytes for `storage_key` or raise ArtifactNotFoundError."""

    @abstractmethod
    async def exists(self, storage_key: str) -> bool:
        """Return True if an artifact exists under `storage_key`."""

    @abstractmethod
    async def delete(self, storage_key: str) -> bool:
        """Delete an artifact under `storage_key`; returns True if an object was removed."""

    @abstractmethod
    async def health_check(self) -> bool:
        """Check whether the storage backend is operational without exposing secrets."""
