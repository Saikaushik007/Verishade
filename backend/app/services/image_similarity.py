"""Dependency-light perceptual hashing, 4x16-bit band indexing, and similarity helpers (Stage 8.0)."""

from __future__ import annotations

from io import BytesIO
import re
from typing import Any, Iterable

import numpy as np
from PIL import Image, ImageOps

PHASH_HEX_LENGTH = 16
PHASH_BAND_COUNT = 4
PHASH_BAND_HEX_CHARS = PHASH_HEX_LENGTH // PHASH_BAND_COUNT  # 4 hex chars = 16 bits per band
MAX_PHASH_CANDIDATES = 1000
LEGACY_PHASH_FALLBACK_LIMIT = 300
EXACT_SHA256_MATCH_LIMIT = 20
SIMILARITY_HAMMING_THRESHOLD = 8

_PHASH_HEX_RE = re.compile(r"^[0-9a-fA-F]{16}$")

SIMILARITY_CANDIDATE_PROJECTION: dict[str, int] = {
    "_id": 1,
    "filename": 1,
    "upload_timestamp": 1,
    "metadata.hashes.sha256": 1,
    "metadata.forensics.perceptual_hash": 1,
}


def is_valid_phash(value: Any) -> bool:
    """Return True iff `value` is a valid 64-bit (16-hex-character) perceptual hash."""
    return isinstance(value, str) and bool(_PHASH_HEX_RE.match(value.strip()))


def normalize_phash(value: str) -> str:
    """Validate and return lowercase 16-hex-character perceptual hash, or raise ValueError."""
    if not is_valid_phash(value):
        raise ValueError(f"Invalid 64-bit perceptual hash: {value!r}")
    return value.strip().lower()


def compute_phash_bands(image_hash: str) -> list[str]:
    """Split a 64-bit hex pHash into four disjoint 16-bit band tokens (`b0:xxxx`..`b3:xxxx`).

    Mathematical guarantee (pigeonhole principle):
    - If two 64-bit hashes have Hamming distance d <= 3, at least one of the four
      disjoint 16-bit bands is guaranteed to match identically (100% recall for d <= 3).
    - For 4 <= d <= 8, band collision is empirical, not guaranteed.
    - This guarantee applies strictly to actual hash Hamming distance, NOT to arbitrary
      image transformations (recompression, resizing, cropping) whose hash distance may exceed 3.
    """
    normalized = normalize_phash(image_hash)
    return [
        f"b{idx}:{normalized[idx * PHASH_BAND_HEX_CHARS : (idx + 1) * PHASH_BAND_HEX_CHARS]}"
        for idx in range(PHASH_BAND_COUNT)
    ]


def safe_phash_bands(value: Any) -> list[str] | None:
    """Return 4x16-bit band tokens for a valid pHash, or None if missing/malformed."""
    if not is_valid_phash(value):
        return None
    return compute_phash_bands(value)


def perceptual_hash_from_image(image: Image.Image) -> str:
    """Compute 64-bit DCT perceptual hash directly from an already-decoded Pillow image."""
    gray = ImageOps.grayscale(image)
    try:
        resized = gray.resize((32, 32), Image.Resampling.LANCZOS)
        try:
            pixels = np.asarray(resized, dtype=np.float32)
        finally:
            resized.close()
    finally:
        gray.close()

    size = pixels.shape[0]
    axis = np.arange(size)
    basis = np.cos((2 * axis[:, None] + 1) * axis[None, :] * np.pi / (2 * size))
    basis[:, 0] *= 1 / np.sqrt(2)
    basis *= np.sqrt(2 / size)
    coefficients = basis.T @ pixels @ basis
    low = coefficients[:8, :8].flatten()
    median = np.median(low[1:])
    bits = low > median
    bits[0] = False
    value = 0
    for bit in bits:
        value = (value << 1) | int(bit)
    return f"{value:016x}"


def perceptual_hash(content: bytes) -> str:
    """Backward-compatible byte-based DCT perceptual hash helper."""
    with Image.open(BytesIO(content)) as image:
        return perceptual_hash_from_image(image)


def hamming_distance(left: str, right: str) -> int:
    return (int(normalize_phash(left), 16) ^ int(normalize_phash(right), 16)).bit_count()


def compare_with_records(
    image_hash: str | None,
    sha256: str,
    records: list[dict[str, Any]],
    max_matches: int = 5,
    max_hamming_distance: int = SIMILARITY_HAMMING_THRESHOLD,
) -> list[dict[str, Any]]:
    """Compare target hash/SHA-256 against candidate records with deduplication and exact Hamming check."""
    valid_target_phash = normalize_phash(image_hash) if is_valid_phash(image_hash) else None
    seen_ids: set[str] = set()
    matches: list[dict[str, Any]] = []

    for record in records:
        if not isinstance(record, dict):
            continue
        inv_id = str(record.get("_id", ""))
        if inv_id:
            if inv_id in seen_ids:
                continue
            seen_ids.add(inv_id)

        metadata = record.get("metadata") or {}
        forensic = metadata.get("forensics") or {}
        known_hash = forensic.get("perceptual_hash")
        known_sha = (metadata.get("hashes") or {}).get("sha256")

        if sha256 and known_sha == sha256:
            distance = 0
            match_type = "exact"
        elif valid_target_phash and is_valid_phash(known_hash):
            distance = hamming_distance(valid_target_phash, known_hash)
            if distance > max_hamming_distance:
                continue
            match_type = "visually_similar"
        else:
            continue

        matches.append({
            "investigation_id": inv_id,
            "filename": record.get("filename", "Previously investigated image"),
            "match_type": match_type,
            "hamming_distance": distance,
        })

    matches.sort(key=lambda item: (item["hamming_distance"], item["filename"].lower(), item["investigation_id"]))
    return matches[:max_matches]


async def fetch_similarity_candidates(
    db: Any,
    owner_id: str,
    *,
    sha256: str,
    image_hash: str | None,
    image_mime_types: Iterable[str],
    max_candidates: int = MAX_PHASH_CANDIDATES,
    legacy_fallback_limit: int = LEGACY_PHASH_FALLBACK_LIMIT,
) -> tuple[list[dict[str, Any]], bool]:
    """Fetch owner-scoped similarity candidates using indexed SHA-256 + 4x16-bit pHash bands + legacy fallback.

    Returns `(deduplicated_candidates, similarity_search_truncated)`:
    1. Independent exact SHA-256 lookup (`ix_analyses_owner_sha256`) — never depends on pHash or band caps.
    2. Indexed multikey pHash band lookup (`ix_analyses_owner_phash_bands`) sorted deterministically
       by `(upload_timestamp DESC, _id DESC)` using `LIMIT + 1` (`max_candidates + 1`) so
       `similarity_search_truncated` is True iff strictly more than `max_candidates` band matches exist.
    3. Bounded legacy fallback (`<= legacy_fallback_limit`) for pre-Stage-8.0 image docs lacking `phash_bands`.
    """
    analyses = db.analyses
    sort_spec = [("upload_timestamp", -1), ("_id", -1)]
    deduped: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _extend_unique(rows: list[dict[str, Any]]) -> None:
        for row in rows:
            if not isinstance(row, dict):
                continue
            rid = str(row.get("_id", ""))
            if rid and rid in seen_ids:
                continue
            if rid:
                seen_ids.add(rid)
            deduped.append(row)

    # 1. Independent exact SHA-256 lookup (always 100% recall for byte-identical owned duplicates).
    if sha256:
        sha_cursor = (
            analyses.find(
                {"owner_id": owner_id, "metadata.hashes.sha256": sha256},
                SIMILARITY_CANDIDATE_PROJECTION,
            )
            .sort(sort_spec)
            .limit(EXACT_SHA256_MATCH_LIMIT)
        )
        _extend_unique(await sha_cursor.to_list(length=EXACT_SHA256_MATCH_LIMIT))

    # 2. Indexed 4x16-bit pHash band lookup with exact LIMIT+1 truncation detection.
    truncated = False
    bands = safe_phash_bands(image_hash)
    if bands and max_candidates > 0:
        fetch_limit = max_candidates + 1
        band_cursor = (
            analyses.find(
                {"owner_id": owner_id, "metadata.forensics.phash_bands": {"$in": bands}},
                SIMILARITY_CANDIDATE_PROJECTION,
            )
            .sort(sort_spec)
            .limit(fetch_limit)
        )
        band_rows = await band_cursor.to_list(length=fetch_limit)
        if len(band_rows) > max_candidates:
            truncated = True
            band_rows = band_rows[:max_candidates]
        _extend_unique(band_rows)

    # 3. Bounded legacy fallback for pre-Stage-8.0 image analyses without `phash_bands`.
    mime_list = list(image_mime_types)
    if legacy_fallback_limit > 0 and mime_list:
        legacy_cursor = (
            analyses.find(
                {
                    "owner_id": owner_id,
                    "file_type": {"$in": mime_list},
                    "metadata.forensics.phash_bands": {"$exists": False},
                },
                SIMILARITY_CANDIDATE_PROJECTION,
            )
            .sort(sort_spec)
            .limit(legacy_fallback_limit)
        )
        _extend_unique(await legacy_cursor.to_list(length=legacy_fallback_limit))

    return deduped, truncated
