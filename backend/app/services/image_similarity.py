"""Dependency-light perceptual hashing and comparison helpers."""

from io import BytesIO

import numpy as np
from PIL import Image, ImageOps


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
    return (int(left, 16) ^ int(right, 16)).bit_count()


def compare_with_records(image_hash: str, sha256: str, records: list[dict], max_matches: int = 5) -> list[dict]:
    matches = []
    for record in records:
        metadata = record.get("metadata", {})
        forensic = metadata.get("forensics", {})
        known_hash = forensic.get("perceptual_hash")
        known_sha = metadata.get("hashes", {}).get("sha256")
        if known_sha == sha256:
            distance = 0
            match_type = "exact"
        elif known_hash:
            distance = hamming_distance(image_hash, known_hash)
            if distance > 8:
                continue
            match_type = "visually_similar"
        else:
            continue
        matches.append({
            "investigation_id": str(record.get("_id", "")),
            "filename": record.get("filename", "Previously investigated image"),
            "match_type": match_type,
            "hamming_distance": distance,
        })
    matches.sort(key=lambda item: (item["hamming_distance"], item["filename"].lower()))
    return matches[:max_matches]
