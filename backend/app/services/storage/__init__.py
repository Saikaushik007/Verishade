"""Pluggable Evidence Artifact Vault storage backends."""

from app.services.storage.base import (
    ArtifactIntegrityError,
    ArtifactNotFoundError,
    EvidenceStorageBackend,
    InvalidStorageKeyError,
    StorageUnavailableError,
    StoredArtifactRef,
    VaultBackendName,
    VaultStorageError,
    compute_sha256_hex,
    generate_opaque_storage_key,
    validate_sha256_hex,
    validate_storage_key,
)
from app.services.storage.local_vault import LocalVaultStorage
from app.services.storage.s3_vault import S3CompatibleVaultStorage

__all__ = [
    "ArtifactIntegrityError",
    "ArtifactNotFoundError",
    "EvidenceStorageBackend",
    "InvalidStorageKeyError",
    "LocalVaultStorage",
    "S3CompatibleVaultStorage",
    "StorageUnavailableError",
    "StoredArtifactRef",
    "VaultBackendName",
    "VaultStorageError",
    "compute_sha256_hex",
    "generate_opaque_storage_key",
    "validate_sha256_hex",
    "validate_storage_key",
]
