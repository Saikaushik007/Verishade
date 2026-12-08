"""Hardened local filesystem Evidence Artifact Vault backend (Stage 6.2)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import secrets

from app.services.storage.base import (
    ArtifactNotFoundError,
    EvidenceStorageBackend,
    InvalidStorageKeyError,
    StorageUnavailableError,
    StoredArtifactRef,
    compute_sha256_hex,
    validate_storage_key,
)

logger = logging.getLogger(__name__)


def _best_effort_chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        # Windows ACLs do not map directly to POSIX octal bits; ignore benign chmod limits.
        pass


class LocalVaultStorage(EvidenceStorageBackend):
    """Stores evidence artifacts outside MongoDB using opaque keys, atomic writes, and 0700/0600 permissions."""

    backend_name = "local"

    def __init__(self, root_dir: str | Path) -> None:
        raw_root = Path(root_dir)
        self._root = raw_root.resolve()

    @property
    def root_dir(self) -> Path:
        return self._root

    def _ensure_root_sync(self) -> None:
        if self._root.exists():
            if self._root.is_symlink() or not self._root.is_dir():
                raise StorageUnavailableError("Configured local evidence vault root is invalid.")
            return
        try:
            self._root.mkdir(parents=True, mode=0o700, exist_ok=True)
            _best_effort_chmod(self._root, 0o700)
        except OSError as exc:
            logger.error("Failed to initialize local vault directory (%s)", type(exc).__name__)
            raise StorageUnavailableError("Local evidence vault directory could not be initialized.") from exc

    def _safe_target_path(self, storage_key: str) -> Path:
        valid_key = validate_storage_key(storage_key)
        rel_parts = valid_key.split("/")

        current = self._root
        for part in rel_parts[:-1]:
            current = current / part
            if current.exists() and current.is_symlink():
                raise InvalidStorageKeyError("Symlinked directory inside evidence vault is forbidden.")

        target = current / rel_parts[-1]
        if target.exists() and target.is_symlink():
            raise InvalidStorageKeyError("Symlinked artifact inside evidence vault is forbidden.")

        try:
            resolved_target = target.resolve(strict=False)
            if not resolved_target.is_relative_to(self._root):
                raise InvalidStorageKeyError("Resolved artifact path escapes evidence vault root.")
        except ValueError as exc:
            raise InvalidStorageKeyError("Resolved artifact path escapes evidence vault root.") from exc

        return target

    def _put_sync(self, storage_key: str, data: bytes, content_type: str) -> StoredArtifactRef:
        if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
            raise StorageUnavailableError("Artifact payload must be non-empty bytes.")
        payload = bytes(data)

        self._ensure_root_sync()
        target = self._safe_target_path(storage_key)
        parent = target.parent

        try:
            parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            _best_effort_chmod(parent, 0o700)
        except OSError as exc:
            logger.error("Failed to create local vault shard directory (%s)", type(exc).__name__)
            raise StorageUnavailableError("Evidence vault could not prepare storage shard.") from exc

        # Atomic write via O_EXCL temporary file + fsync + os.replace so partial uploads never linger.
        tmp_path = parent / f".tmp-{secrets.token_hex(12)}"
        fd: int | None = None
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY
            fd = os.open(str(tmp_path), flags, 0o600)
            view = memoryview(payload)
            total_written = 0
            while total_written < len(payload):
                written = os.write(fd, view[total_written:])
                if written <= 0:
                    raise OSError("Short write while persisting evidence artifact.")
                total_written += written
            os.fsync(fd)
            os.close(fd)
            fd = None

            _best_effort_chmod(tmp_path, 0o600)
            os.replace(str(tmp_path), str(target))
            _best_effort_chmod(target, 0o600)
        except Exception as exc:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            logger.error("Local vault atomic artifact write failed (%s)", type(exc).__name__)
            raise StorageUnavailableError("Failed to persist evidence artifact safely.") from exc

        return StoredArtifactRef(
            backend="local",
            storage_key=storage_key,
            sha256=compute_sha256_hex(payload),
            size_bytes=len(payload),
            content_type=content_type[:120],
            created_at_utc=datetime.now(timezone.utc).isoformat(),
        )

    def _get_sync(self, storage_key: str) -> bytes:
        target = self._safe_target_path(storage_key)
        if not target.exists() or not target.is_file():
            raise ArtifactNotFoundError("Requested artifact was not found in local vault.")
        try:
            return target.read_bytes()
        except FileNotFoundError as exc:
            raise ArtifactNotFoundError("Requested artifact was not found in local vault.") from exc
        except OSError as exc:
            logger.error("Local vault artifact read failed (%s)", type(exc).__name__)
            raise StorageUnavailableError("Evidence artifact could not be read from local vault.") from exc

    def _exists_sync(self, storage_key: str) -> bool:
        target = self._safe_target_path(storage_key)
        return target.exists() and target.is_file()

    def _delete_sync(self, storage_key: str) -> bool:
        target = self._safe_target_path(storage_key)
        if not target.exists():
            return False
        try:
            target.unlink()
            return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            logger.error("Local vault artifact delete failed (%s)", type(exc).__name__)
            raise StorageUnavailableError("Evidence artifact could not be deleted from local vault.") from exc

    def _health_sync(self) -> bool:
        try:
            self._ensure_root_sync()
            return os.access(self._root, os.W_OK | os.R_OK)
        except Exception:
            return False

    async def put_bytes(
        self,
        storage_key: str,
        data: bytes,
        *,
        content_type: str,
    ) -> StoredArtifactRef:
        return await asyncio.to_thread(self._put_sync, storage_key, data, content_type)

    async def get_bytes(self, storage_key: str) -> bytes:
        return await asyncio.to_thread(self._get_sync, storage_key)

    async def exists(self, storage_key: str) -> bool:
        return await asyncio.to_thread(self._exists_sync, storage_key)

    async def delete(self, storage_key: str) -> bool:
        return await asyncio.to_thread(self._delete_sync, storage_key)

    async def health_check(self) -> bool:
        return await asyncio.to_thread(self._health_sync)
