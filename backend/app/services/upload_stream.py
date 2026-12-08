"""Chunked streaming upload reader with incremental SHA-256/MD5 hashing and early size enforcement (Stage 6.3A)."""

from __future__ import annotations

import hashlib
import tempfile
from fastapi import HTTPException, UploadFile

DEFAULT_UPLOAD_CHUNK_BYTES = 64 * 1024
DEFAULT_SPOOL_THRESHOLD_BYTES = 2 * 1024 * 1024


async def stream_upload_with_hashes(
    file: UploadFile,
    *,
    max_bytes: int,
    chunk_size: int = DEFAULT_UPLOAD_CHUNK_BYTES,
    spool_threshold_bytes: int = DEFAULT_SPOOL_THRESHOLD_BYTES,
) -> tuple[bytes, dict[str, str], int]:
    """Stream an UploadFile in bounded chunks, computing SHA-256/MD5 incrementally and aborting early on >max_bytes."""
    sha256_hasher = hashlib.sha256()
    md5_hasher = hashlib.md5()
    total_bytes = 0

    with tempfile.SpooledTemporaryFile(max_size=spool_threshold_bytes, mode="w+b") as spool:
        while True:
            chunk = await file.read(chunk_size)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > max_bytes:
                raise HTTPException(status_code=413, detail="Files must be 25 MB or smaller")
            sha256_hasher.update(chunk)
            md5_hasher.update(chunk)
            spool.write(chunk)

        if total_bytes == 0:
            raise HTTPException(status_code=400, detail="The uploaded file is empty")

        spool.seek(0)
        content = spool.read()

    hashes = {
        "sha256": sha256_hasher.hexdigest(),
        "md5": md5_hasher.hexdigest(),
    }
    return content, hashes, total_bytes
