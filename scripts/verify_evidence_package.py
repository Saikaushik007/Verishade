#!/usr/bin/env python3
"""Standalone offline verifier for VeriShade AI Portable Forensic Evidence Packages (Level 1 & Level 2).

Uses ONLY the Python standard library. Performs zero network calls, zero VeriShade
application imports, and never extracts archive contents to disk.

Level 1 integrity verification establishes internal consistency between the archive
contents and `manifest.json` using SHA-256 digests and exact byte sizes.

Level 2 verification additionally checks a detached Ed25519 signature (`manifest.sig`)
over the exact raw bytes of `manifest.json` using a pinned Ed25519 public key (RFC 8032 /
RFC 8410 SPKI PEM), implemented with canonical pure-Python RFC 8032 Section 5.1 integer
arithmetic and `hashlib.sha512` (zero external dependencies).

Neither Level 1 consistency nor Level 2 signature verification proves media authenticity,
authorship, source identity, or legal chain-of-custody validity.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import posixpath
import re
import stat
import sys
from typing import Any
import zipfile

PACKAGE_FORMAT_ID = "verishade.evidence_package"
SUPPORTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({"1.0"})
SUPPORTED_INTEGRITY_LEVELS: frozenset[str] = frozenset({"level_1_sha256", "level_2_ed25519"})
MANIFEST_FILENAME = "manifest.json"
SIGNATURE_FILENAME = "manifest.sig"

MAX_ARCHIVE_ENTRIES = 500
MAX_SINGLE_FILE_BYTES = 50 * 1024 * 1024  # 50 MiB
MAX_TOTAL_UNCOMPRESSED_BYTES = 250 * 1024 * 1024  # 250 MiB
MAX_MANIFEST_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_SIGNATURE_BYTES = 64 * 1024  # 64 KiB
MAX_COMPRESSION_RATIO = 100.0
MIN_RATIO_CHECK_BYTES = 64 * 1024  # 64 KiB
STREAM_CHUNK_BYTES = 64 * 1024

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SINGLE_SPKI_PEM_RE = re.compile(
    r"-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+?)\r?\n-----END PUBLIC KEY-----"
)
_EXPECTED_MANIFEST_SIG_META_KEYS = frozenset(
    {"algorithm", "key_id", "public_key_sha256", "signature_file"}
)
_EXPECTED_SIG_ENVELOPE_KEYS = frozenset(
    {"algorithm", "key_id", "manifest_sha256", "public_key_sha256", "signature_b64", "signed_file"}
)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON object key: {key!r}")
        obj[key] = val
    return obj


def _reject_invalid_json_constant(const: str) -> Any:
    raise ValueError(f"Invalid non-standard JSON constant: {const!r}")


def _loads_strict_json(raw_text: str) -> Any:
    return json.loads(
        raw_text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_invalid_json_constant,
    )

# RFC 8032 Section 5.1 Ed25519 constants (standard-library integer verification).
# Provenance: Derived directly from IETF RFC 8032 Sections 5.1 & 5.1.3-5.1.7; RFC 8410 Section 4.
_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

LEVEL1_LIMITATIONS: list[str] = [
    "Level 1 verification checks internal SHA-256 consistency between packaged files and manifest.json only.",
    "Because Level 1 packages are unsigned, a party with access to the ZIP could modify both a file and manifest.json together unless manifest_sha256 is checked against an independent record.",
    "Package integrity verification does not prove that the underlying media is authentic, unedited, or factually accurate, nor does it establish chain-of-custody validity.",
]

LEVEL2_LIMITATIONS: list[str] = [
    "Level 2 verification checks both SHA-256 file consistency and the detached Ed25519 signature over manifest.json.",
    "An Ed25519 signature attests only to manifest integrity since signing by the holder of the corresponding private key; verify key provenance out of band.",
    "Level 2 signature verification does NOT prove media authenticity, authorship, source identity, or legal chain-of-custody.",
]


def _validate_archive_path(raw_name: str) -> tuple[bool, str | None]:
    """Validate that a ZIP entry path is strictly relative, normalized, and traversal-free."""
    if not isinstance(raw_name, str) or not raw_name:
        return False, "empty_path"
    if "\x00" in raw_name or any(ord(ch) < 32 for ch in raw_name):
        return False, "control_character_in_path"
    if "\\" in raw_name:
        return False, "backslash_in_path"
    if raw_name.startswith("/") or _DRIVE_RE.match(raw_name):
        return False, "absolute_path"
    if raw_name.endswith("/"):
        return False, "directory_entry_not_allowed"
    segments = raw_name.split("/")
    for seg in segments:
        if seg in {"", ".", ".."}:
            return False, "path_traversal_or_empty_segment"
    normalized = posixpath.normpath(raw_name)
    if normalized != raw_name or normalized.startswith("../") or normalized == "..":
        return False, "non_canonical_path"
    return True, None


def _is_symlink_or_special(info: zipfile.ZipInfo) -> bool:
    """Detect Unix symlinks or special files (FIFO, device, socket) stored in ZIP external_attr."""
    mode = info.external_attr >> 16
    if mode == 0:
        return False
    file_type = stat.S_IFMT(mode)
    if file_type == 0:
        return False
    if stat.S_ISLNK(mode):
        return True
    # Only allow regular files (S_IFREG) when POSIX mode bits are set
    return not stat.S_ISREG(mode)


def _stream_hash_entry(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_single_bytes: int,
    remaining_total_bytes: int,
) -> tuple[str | None, int, str | None]:
    """Stream-read a ZIP entry without writing to disk, enforcing strict byte limits."""
    hasher = hashlib.sha256()
    actual_size = 0
    try:
        with zf.open(info, "r") as handle:
            while True:
                chunk = handle.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                actual_size += len(chunk)
                if actual_size > max_single_bytes:
                    return None, actual_size, "single_file_size_limit_exceeded"
                if actual_size > remaining_total_bytes:
                    return None, actual_size, "total_uncompressed_size_limit_exceeded"
                hasher.update(chunk)
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError) as exc:
        return None, actual_size, f"decompression_error:{type(exc).__name__}"
    return hasher.hexdigest(), actual_size, None


def _ed25519_recover_x(y: int, sign: int) -> int:
    """Recover x-coordinate per RFC 8032 Section 5.1.3 with strict canonical checks."""
    p = _ED25519_P
    if y >= p:
        raise ValueError("Non-canonical y-coordinate (>= p).")
    y2 = (y * y) % p
    u = (y2 - 1) % p
    v = (_ED25519_D * y2 + 1) % p
    uv3 = (u * pow(v, 3, p)) % p
    uv7 = (u * pow(v, 7, p)) % p
    x = (uv3 * pow(uv7, (p - 5) // 8, p)) % p
    vxx = (v * x * x) % p
    if vxx != u:
        if vxx == (-u) % p:
            x = (x * _ED25519_I) % p
        else:
            raise ValueError("Encoded point does not lie on Ed25519 curve.")
    if x == 0 and sign == 1:
        raise ValueError("Non-canonical negative zero x-coordinate.")
    if (x & 1) != sign:
        x = (p - x) % p
    return x


def _ed25519_point_decompress(encoded: bytes) -> tuple[int, int, int, int]:
    """Decode a 32-byte RFC 8032 Ed25519 compressed point into extended coordinates."""
    if not isinstance(encoded, (bytes, bytearray)) or len(encoded) != 32:
        raise ValueError("Ed25519 encoded point must be 32 bytes.")
    raw = bytes(encoded)
    y_le = int.from_bytes(raw, "little")
    sign = (y_le >> 255) & 1
    y = y_le & ((1 << 255) - 1)
    x = _ed25519_recover_x(y, sign)
    return (x, y, 1, (x * y) % _ED25519_P)


_ED25519_BY = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_BX = _ed25519_recover_x(_ED25519_BY, 0)
_ED25519_BASE = (_ED25519_BX, _ED25519_BY, 1, (_ED25519_BX * _ED25519_BY) % _ED25519_P)
_ED25519_IDENTITY = (0, 1, 1, 0)


def _ed25519_point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    """Extended twisted Edwards point addition per RFC 8032 Section 5.1.4."""
    p = _ED25519_P
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (t1 * 2 * _ED25519_D * t2) % p
    d = (z1 * 2 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed25519_point_mul(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    """Scalar multiplication in extended coordinates (verification uses public inputs only)."""
    acc = _ED25519_IDENTITY
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed25519_point_add(acc, addend)
        addend = _ed25519_point_add(addend, addend)
        k >>= 1
    return acc


def _ed25519_point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    p = _ED25519_P
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    if z1 % p == 0 or z2 % p == 0:
        return False
    return ((x1 * z2 - x2 * z1) % p == 0) and ((y1 * z2 - y2 * z1) % p == 0)


def _ed25519_is_small_order(point: tuple[int, int, int, int]) -> bool:
    """Return True if 8 * point equals the identity point (torsion / small-order subgroup check)."""
    p8 = _ed25519_point_mul(point, 8)
    return _ed25519_point_equal(p8, _ED25519_IDENTITY)


def ed25519_verify(public_key_raw: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature strictly per RFC 8032 Section 5.1.7 using stdlib only.

    Acceptance policy:
      - Enforces the non-cofactored RFC 8032 Section 5.1.7 equation `[S]B == R + [h]A`.
      - Enforces strict canonical encodings (`y < p`, `x=0 && sign=1` rejected, on-curve check,
        and `0 <= S < L`).
      - Hardened beyond minimal RFC 8032 (aligned with `libsodium` / `ed25519-dalek::verify_strict`):
        rejects small-order / identity points (`[8]P == O`) for BOTH the public key `A` and the
        signature commitment `R`, preventing mixed-order `A` + small-order `R` cofactor games.
      - Verification operates exclusively on public inputs (`public_key_raw`, `message`, `signature`).
    """
    if not isinstance(public_key_raw, (bytes, bytearray)) or len(public_key_raw) != 32:
        return False
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        return False
    if not isinstance(message, (bytes, bytearray)):
        return False

    pub_raw = bytes(public_key_raw)
    sig_raw = bytes(signature)
    msg = bytes(message)
    r_bytes = sig_raw[:32]
    s_scalar = int.from_bytes(sig_raw[32:], "little")
    if s_scalar >= _ED25519_L:
        return False

    try:
        point_a = _ed25519_point_decompress(pub_raw)
        if _ed25519_is_small_order(point_a):
            return False
        point_r = _ed25519_point_decompress(r_bytes)
        if _ed25519_is_small_order(point_r):
            return False
    except ValueError:
        return False

    h = int.from_bytes(hashlib.sha512(r_bytes + pub_raw + msg).digest(), "little") % _ED25519_L
    lhs = _ed25519_point_mul(_ED25519_BASE, s_scalar)
    rhs = _ed25519_point_add(point_r, _ed25519_point_mul(point_a, h))
    return _ed25519_point_equal(lhs, rhs)


def load_ed25519_public_key_pem(public_key_path: str | os.PathLike[str]) -> bytes:
    """Parse an RFC 8410 Ed25519 SPKI PEM file using stdlib only and return the raw 32-byte key."""
    if not os.path.isfile(public_key_path):
        raise ValueError("Public key file does not exist or is not a regular file.")
    size = os.path.getsize(public_key_path)
    if size <= 0 or size > 16 * 1024:
        raise ValueError("Public key PEM file size is invalid.")
    with open(public_key_path, "r", encoding="utf-8") as fh:
        pem_text = fh.read()

    match = _SINGLE_SPKI_PEM_RE.fullmatch(pem_text.strip())
    if not match:
        raise ValueError("Public key file must contain a single valid PEM SubjectPublicKeyInfo block.")

    b64_body = match.group(1).replace("\r", "").replace("\n", "")
    try:
        der = base64.b64decode(b64_body, validate=True)
    except ValueError as exc:
        raise ValueError("Public key PEM base64 encoding is invalid.") from exc

    if base64.b64encode(der).decode("ascii") != b64_body:
        raise ValueError("Public key PEM base64 encoding is non-canonical.")

    if len(der) != len(_ED25519_SPKI_PREFIX) + 32 or not der.startswith(_ED25519_SPKI_PREFIX):
        raise ValueError("Public key is not a valid RFC 8410 Ed25519 public key.")

    raw_pub = der[len(_ED25519_SPKI_PREFIX) :]
    # Validate point on curve and non-torsion subgroup immediately so forged identity keys fail at load time
    point_a = _ed25519_point_decompress(raw_pub)
    if _ed25519_is_small_order(point_a):
        raise ValueError("Public key cannot be the identity or a small-order curve point.")
    return raw_pub


def verify_evidence_package(
    package_path: str | os.PathLike[str],
    *,
    public_key_path: str | os.PathLike[str] | None = None,
    require_signature: bool = False,
    max_entries: int = MAX_ARCHIVE_ENTRIES,
    max_single_file_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_total_uncompressed_bytes: int = MAX_TOTAL_UNCOMPRESSED_BYTES,
    max_compression_ratio: float = MAX_COMPRESSION_RATIO,
) -> dict[str, Any]:
    """Verify a VeriShade Level 1 or Level 2 Portable Evidence Package safely in memory without extraction."""
    result: dict[str, Any] = {
        "valid": False,
        "status": "failed",
        "sha256_integrity_valid": False,
        "signature_verification": {
            "status": "not_checked",
            "algorithm": None,
            "key_id": None,
            "public_key_sha256": None,
            "provided_public_key_sha256": None,
            "error": None,
        },
        "package_path": str(package_path),
        "format": None,
        "schema_version": None,
        "integrity_level": None,
        "package_id": None,
        "case_id": None,
        "exported_at": None,
        "manifest_sha256": None,
        "checked_files": 0,
        "verified_files": 0,
        "missing_files": [],
        "modified_files": [],
        "size_mismatches": [],
        "unexpected_files": [],
        "unsafe_entries": [],
        "schema_errors": [],
        "summary": "",
        "limitations": list(LEVEL1_LIMITATIONS),
    }

    if not os.path.isfile(package_path):
        result["schema_errors"].append("Package file does not exist or is not a regular file.")
        result["summary"] = "FAILED: Package file not found."
        return result

    try:
        zf_ctx = zipfile.ZipFile(package_path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        result["schema_errors"].append(f"Archive is not a valid ZIP file ({type(exc).__name__}).")
        result["summary"] = "FAILED: Invalid or corrupted ZIP archive."
        return result

    with zf_ctx as zf:
        infos = zf.infolist()
        if not infos:
            result["schema_errors"].append("Archive is empty.")
            result["summary"] = "FAILED: Archive contains no entries."
            return result

        if len(infos) > max_entries:
            result["unsafe_entries"].append(
                {
                    "path": "*",
                    "reason": f"archive_entry_count_limit_exceeded ({len(infos)} > {max_entries})",
                }
            )
            result["summary"] = f"FAILED: Archive exceeds maximum entry count ({max_entries})."
            return result

        seen_paths: set[str] = set()
        entry_by_path: dict[str, zipfile.ZipInfo] = {}
        declared_total_bytes = 0

        for info in infos:
            raw_name = info.filename
            if info.is_dir():
                # Reject directory entries or unsafe directory names
                ok_dir, reason = _validate_archive_path(raw_name.rstrip("/"))
                result["unsafe_entries"].append(
                    {
                        "path": raw_name,
                        "reason": "directory_entry_not_allowed" if ok_dir else str(reason),
                    }
                )
                continue

            if _is_symlink_or_special(info):
                result["unsafe_entries"].append({"path": raw_name, "reason": "symlink_or_special_file"})
                continue

            ok_path, path_reason = _validate_archive_path(raw_name)
            if not ok_path:
                result["unsafe_entries"].append({"path": raw_name, "reason": str(path_reason)})
                continue

            if raw_name in seen_paths:
                result["unsafe_entries"].append({"path": raw_name, "reason": "duplicate_archive_path"})
                continue
            seen_paths.add(raw_name)

            # Header-level ZIP bomb checks before reading bytes
            if info.file_size > max_single_file_bytes:
                result["unsafe_entries"].append(
                    {
                        "path": raw_name,
                        "reason": f"declared_single_file_size_exceeded ({info.file_size} > {max_single_file_bytes})",
                    }
                )
                continue

            declared_total_bytes += info.file_size
            if declared_total_bytes > max_total_uncompressed_bytes:
                result["unsafe_entries"].append(
                    {
                        "path": raw_name,
                        "reason": f"declared_total_uncompressed_size_exceeded (> {max_total_uncompressed_bytes})",
                    }
                )
                continue

            if info.file_size >= MIN_RATIO_CHECK_BYTES:
                if info.compress_size <= 0:
                    result["unsafe_entries"].append({"path": raw_name, "reason": "invalid_compressed_size"})
                    continue
                ratio = info.file_size / info.compress_size
                if ratio > max_compression_ratio:
                    result["unsafe_entries"].append(
                        {
                            "path": raw_name,
                            "reason": f"compression_ratio_limit_exceeded ({ratio:.1f}x > {max_compression_ratio:.1f}x)",
                        }
                    )
                    continue

            entry_by_path[raw_name] = info

        if result["unsafe_entries"]:
            result["summary"] = (
                f"FAILED: Archive rejected due to {len(result['unsafe_entries'])} unsafe or policy-violating entry(s)."
            )
            return result

        # Load and validate manifest.json
        manifest_info = entry_by_path.get(MANIFEST_FILENAME)
        if manifest_info is None:
            result["schema_errors"].append(f"Required manifest '{MANIFEST_FILENAME}' is missing from archive.")
            result["summary"] = "FAILED: Missing manifest.json."
            return result

        if manifest_info.file_size > MAX_MANIFEST_BYTES:
            result["schema_errors"].append("manifest.json exceeds maximum allowed size.")
            result["summary"] = "FAILED: Oversized manifest.json."
            return result

        try:
            with zf.open(manifest_info, "r") as mf_handle:
                manifest_raw = mf_handle.read(MAX_MANIFEST_BYTES + 1)
        except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
            result["schema_errors"].append(f"Could not read manifest.json ({type(exc).__name__}).")
            result["summary"] = "FAILED: Unreadable manifest.json."
            return result

        if len(manifest_raw) > MAX_MANIFEST_BYTES:
            result["schema_errors"].append("manifest.json stream exceeded maximum allowed size.")
            result["summary"] = "FAILED: Oversized manifest.json."
            return result

        result["manifest_sha256"] = hashlib.sha256(manifest_raw).hexdigest()

        try:
            manifest = _loads_strict_json(manifest_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            result["schema_errors"].append(f"manifest.json is not valid UTF-8 JSON ({type(exc).__name__}).")
            result["summary"] = "FAILED: Malformed manifest.json."
            return result

        if not isinstance(manifest, dict):
            result["schema_errors"].append("manifest.json root must be a JSON object.")
            result["summary"] = "FAILED: Malformed manifest.json."
            return result

        fmt = manifest.get("format")
        schema_ver = manifest.get("schema_version")
        integrity_level = manifest.get("integrity_level")
        result["format"] = fmt
        result["schema_version"] = schema_ver
        result["integrity_level"] = integrity_level
        result["package_id"] = manifest.get("package_id")
        result["exported_at"] = manifest.get("exported_at")

        if fmt != PACKAGE_FORMAT_ID:
            result["schema_errors"].append(f"Unsupported or missing package format: {fmt!r}.")
        if schema_ver not in SUPPORTED_SCHEMA_VERSIONS:
            result["schema_errors"].append(f"Unsupported manifest schema_version: {schema_ver!r}.")
        if integrity_level not in SUPPORTED_INTEGRITY_LEVELS:
            result["schema_errors"].append(f"Unsupported integrity_level: {integrity_level!r}.")
        if integrity_level == "level_1_sha256":
            if manifest.get("signature") is not None:
                result["schema_errors"].append("Level 1 manifest must have signature=null.")
        elif integrity_level == "level_2_ed25519":
            result["limitations"] = list(LEVEL2_LIMITATIONS)
            sig_meta = manifest.get("signature")
            if not isinstance(sig_meta, dict):
                result["schema_errors"].append("Level 2 manifest requires a 'signature' metadata object.")
            else:
                if set(sig_meta.keys()) != _EXPECTED_MANIFEST_SIG_META_KEYS:
                    result["schema_errors"].append(
                        "Level 2 manifest signature metadata contains missing or unexpected fields."
                    )
                if sig_meta.get("algorithm") != "Ed25519":
                    result["schema_errors"].append("Level 2 manifest signature.algorithm must be 'Ed25519'.")
                if not isinstance(sig_meta.get("key_id"), str) or not sig_meta["key_id"].strip():
                    result["schema_errors"].append("Level 2 manifest signature.key_id must be a nonempty string.")
                if not isinstance(sig_meta.get("public_key_sha256"), str) or not _SHA256_RE.match(sig_meta["public_key_sha256"]):
                    result["schema_errors"].append("Level 2 manifest signature.public_key_sha256 must be 64 lowercase hex chars.")
                if sig_meta.get("signature_file") != SIGNATURE_FILENAME:
                    result["schema_errors"].append(f"Level 2 manifest signature.signature_file must be {SIGNATURE_FILENAME!r}.")
        if not isinstance(manifest.get("package_id"), str) or not manifest["package_id"].strip():
            result["schema_errors"].append("Manifest 'package_id' must be a nonempty string.")
        if not isinstance(manifest.get("exported_at"), str) or not manifest["exported_at"].strip():
            result["schema_errors"].append("Manifest 'exported_at' must be a nonempty ISO-8601 string.")

        case_ref = manifest.get("case")
        if not isinstance(case_ref, dict) or not isinstance(case_ref.get("case_id"), str) or not case_ref["case_id"].strip():
            result["schema_errors"].append("Manifest 'case' must be an object with a nonempty 'case_id'.")
        else:
            result["case_id"] = case_ref["case_id"]

        files_list = manifest.get("files")
        if not isinstance(files_list, list):
            result["schema_errors"].append("Manifest 'files' must be a list.")
            result["summary"] = "FAILED: Invalid manifest schema."
            return result

        declared_entries: dict[str, dict[str, Any]] = {}
        for idx, item in enumerate(files_list):
            if not isinstance(item, dict):
                result["schema_errors"].append(f"Manifest files[{idx}] must be an object.")
                continue
            path = item.get("path")
            sha = item.get("sha256")
            size = item.get("size_bytes")
            role = item.get("role")
            ctype = item.get("content_type")

            if not isinstance(path, str):
                result["schema_errors"].append(f"Manifest files[{idx}].path must be a string.")
                continue
            ok_p, p_reason = _validate_archive_path(path)
            if not ok_p or path in {MANIFEST_FILENAME, SIGNATURE_FILENAME}:
                result["schema_errors"].append(
                    f"Manifest files[{idx}].path is invalid ({p_reason or 'cannot_list_manifest_or_signature'}): {path!r}."
                )
                continue
            if path in declared_entries:
                result["schema_errors"].append(f"Duplicate path in manifest.json: {path!r}.")
                continue
            if not isinstance(sha, str) or not _SHA256_RE.match(sha):
                result["schema_errors"].append(f"Manifest files[{idx}].sha256 must be 64 lowercase hex chars.")
                continue
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                result["schema_errors"].append(f"Manifest files[{idx}].size_bytes must be a non-negative integer.")
                continue
            if not isinstance(role, str) or not role.strip():
                result["schema_errors"].append(f"Manifest files[{idx}].role must be a nonempty string.")
                continue
            if not isinstance(ctype, str) or not ctype.strip():
                result["schema_errors"].append(f"Manifest files[{idx}].content_type must be a nonempty string.")
                continue
            declared_entries[path] = item

        if result["schema_errors"]:
            result["summary"] = f"FAILED: Manifest schema validation failed ({len(result['schema_errors'])} error(s))."
            return result

        # Check unexpected files in archive (present in ZIP, not listed in manifest; exempt manifest.sig only for Level 2)
        exempt_paths = {MANIFEST_FILENAME}
        if integrity_level == "level_2_ed25519":
            exempt_paths.add(SIGNATURE_FILENAME)
        archive_data_paths = sorted(p for p in entry_by_path if p not in exempt_paths)
        for p in archive_data_paths:
            if p not in declared_entries:
                result["unexpected_files"].append(p)

        # Verify every declared file by streaming from ZIP (enforcing cumulative uncompressed byte budget)
        remaining_bytes = max_total_uncompressed_bytes - len(manifest_raw)
        for path in sorted(declared_entries.keys()):
            declared = declared_entries[path]
            info = entry_by_path.get(path)
            if info is None:
                result["missing_files"].append(path)
                continue

            result["checked_files"] += 1
            actual_sha, actual_size, stream_err = _stream_hash_entry(
                zf,
                info,
                max_single_bytes=max_single_file_bytes,
                remaining_total_bytes=remaining_bytes,
            )
            remaining_bytes -= actual_size
            if stream_err is not None:
                result["unsafe_entries"].append({"path": path, "reason": stream_err})
                continue

            size_ok = actual_size == declared["size_bytes"]
            sha_ok = actual_sha == declared["sha256"]

            if not size_ok:
                result["size_mismatches"].append(
                    {
                        "path": path,
                        "expected_size_bytes": declared["size_bytes"],
                        "actual_size_bytes": actual_size,
                    }
                )
            if not sha_ok:
                result["modified_files"].append(
                    {
                        "path": path,
                        "expected_sha256": declared["sha256"],
                        "actual_sha256": actual_sha,
                    }
                )
            if size_ok and sha_ok:
                result["verified_files"] += 1

        sha_issues = bool(
            result["missing_files"]
            or result["modified_files"]
            or result["size_mismatches"]
            or result["unexpected_files"]
            or result["unsafe_entries"]
            or result["schema_errors"]
        )
        result["sha256_integrity_valid"] = not sha_issues

        # Separate cryptographic signature verification check (Level 1 vs Level 2)
        sig_ver = result["signature_verification"]
        if integrity_level == "level_1_sha256":
            if require_signature or public_key_path is not None:
                sig_ver["status"] = "unsigned_package"
                if require_signature:
                    sig_ver["error"] = "Package is Level 1 unsigned while --require-signature was requested."
                else:
                    sig_ver["error"] = (
                        "Package is Level 1 unsigned while --public-key was supplied "
                        "(failing closed against signature-stripping downgrade)."
                    )
                sig_ok = False
            else:
                sig_ver["status"] = "unsigned_level_1"
                sig_ok = True
        else:
            sig_meta = manifest["signature"]
            sig_ver["algorithm"] = sig_meta["algorithm"]
            sig_ver["key_id"] = sig_meta["key_id"]
            sig_ver["public_key_sha256"] = sig_meta["public_key_sha256"]
            sig_ok = False

            sig_info = entry_by_path.get(SIGNATURE_FILENAME)
            if sig_info is None:
                sig_ver["status"] = "missing_signature"
                sig_ver["error"] = f"Detached signature file '{SIGNATURE_FILENAME}' is missing from archive."
            elif sig_info.file_size > MAX_SIGNATURE_BYTES or sig_info.file_size > max(0, remaining_bytes):
                sig_ver["status"] = "malformed_signature"
                sig_ver["error"] = "Detached signature file exceeds maximum allowed size."
            else:
                sig_limit = min(MAX_SIGNATURE_BYTES, max(0, remaining_bytes))
                try:
                    with zf.open(sig_info, "r") as sf_handle:
                        sig_file_raw = sf_handle.read(sig_limit + 1)
                except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
                    sig_ver["status"] = "malformed_signature"
                    sig_ver["error"] = f"Could not read '{SIGNATURE_FILENAME}' ({type(exc).__name__})."
                    sig_file_raw = b""

                if sig_ver["status"] == "not_checked":
                    if len(sig_file_raw) > sig_limit:
                        sig_ver["status"] = "malformed_signature"
                        sig_ver["error"] = "Detached signature stream exceeded maximum allowed size."
                    else:
                        try:
                            sig_doc = _loads_strict_json(sig_file_raw.decode("utf-8"))
                        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                            sig_ver["status"] = "malformed_signature"
                            sig_ver["error"] = f"'{SIGNATURE_FILENAME}' is not valid UTF-8 JSON ({type(exc).__name__})."
                            sig_doc = None

                        if isinstance(sig_doc, dict):
                            sig_b64 = sig_doc.get("signature_b64")
                            envelope_ok = (
                                set(sig_doc.keys()) == _EXPECTED_SIG_ENVELOPE_KEYS
                                and sig_doc.get("algorithm") == "Ed25519"
                                and sig_doc.get("signed_file") == MANIFEST_FILENAME
                                and sig_doc.get("key_id") == sig_meta["key_id"]
                                and sig_doc.get("public_key_sha256") == sig_meta["public_key_sha256"]
                                and sig_doc.get("manifest_sha256") == result["manifest_sha256"]
                                and isinstance(sig_b64, str)
                            )
                            if not envelope_ok:
                                sig_ver["status"] = "malformed_signature"
                                sig_ver["error"] = "Detached signature metadata does not match manifest.json."
                            else:
                                try:
                                    sig_raw = base64.b64decode(sig_b64, validate=True)
                                except ValueError:
                                    sig_raw = b""
                                if len(sig_raw) != 64 or base64.b64encode(sig_raw).decode("ascii") != sig_b64:
                                    sig_ver["status"] = "malformed_signature"
                                    sig_ver["error"] = "Ed25519 signature bytes must be canonical base64 for 64 bytes."
                                elif public_key_path is None:
                                    sig_ver["status"] = "unverified_no_public_key"
                                    sig_ver["error"] = (
                                        "Package is Level 2 signed; supply --public-key to verify the Ed25519 signature."
                                    )
                                else:
                                    try:
                                        provided_pub_raw = load_ed25519_public_key_pem(public_key_path)
                                    except (ValueError, OSError) as exc:
                                        sig_ver["status"] = "invalid_public_key"
                                        sig_ver["error"] = str(exc)
                                    else:
                                        provided_pub_sha = hashlib.sha256(provided_pub_raw).hexdigest()
                                        sig_ver["provided_public_key_sha256"] = provided_pub_sha
                                        if provided_pub_sha != sig_meta["public_key_sha256"]:
                                            sig_ver["status"] = "public_key_mismatch"
                                            sig_ver["error"] = (
                                                "Provided public key does not match the signing public key declared in manifest.json."
                                            )
                                        elif ed25519_verify(provided_pub_raw, manifest_raw, sig_raw):
                                            sig_ver["status"] = "verified"
                                            sig_ok = True
                                        else:
                                            sig_ver["status"] = "invalid_signature"
                                            sig_ver["error"] = (
                                                "Ed25519 signature verification failed over manifest.json bytes."
                                            )
                        elif sig_ver["status"] == "not_checked":
                            sig_ver["status"] = "malformed_signature"
                            sig_ver["error"] = f"'{SIGNATURE_FILENAME}' root must be a JSON object."

    result["valid"] = bool(result["sha256_integrity_valid"] and sig_ok)
    result["status"] = "passed" if result["valid"] else "failed"

    if result["valid"]:
        if integrity_level == "level_2_ed25519":
            result["summary"] = (
                f"PASSED (Level 2 Ed25519 + SHA-256): {result['verified_files']} file(s) and manifest signature verified "
                f"(key_id={result['signature_verification']['key_id']}, pub_sha256={result['signature_verification']['public_key_sha256'][:16]}...). "
                f"Attests manifest integrity since export; does NOT prove media authenticity or chain of custody."
            )
        else:
            result["summary"] = (
                f"PASSED (Level 1 SHA-256 consistency): {result['verified_files']} file(s) verified "
                f"against manifest.json (manifest_sha256={result['manifest_sha256'][:16]}...). "
                f"Package is internally consistent; this does not prove media authenticity or chain of custody."
            )
    else:
        parts = []
        if result["missing_files"]:
            parts.append(f"{len(result['missing_files'])} missing")
        if result["modified_files"]:
            parts.append(f"{len(result['modified_files'])} modified")
        if result["size_mismatches"]:
            parts.append(f"{len(result['size_mismatches'])} size mismatch(es)")
        if result["unexpected_files"]:
            parts.append(f"{len(result['unexpected_files'])} unexpected")
        if result["unsafe_entries"]:
            parts.append(f"{len(result['unsafe_entries'])} unsafe")
        if result["schema_errors"]:
            parts.append(f"{len(result['schema_errors'])} schema error(s)")
        if not sig_ok:
            parts.append(f"signature={result['signature_verification']['status']}")
        result["summary"] = "FAILED: " + ", ".join(parts) + "."

    return result


def _format_human_report(report: dict[str, Any]) -> str:
    sig_ver = report.get("signature_verification") or {}
    lines = [
        "VeriShade AI — Portable Forensic Evidence Package Verifier (Level 1 & Level 2)",
        f"Status:          {report['status'].upper()}",
        f"Package:         {report['package_path']}",
        f"Package ID:      {report.get('package_id') or 'N/A'}",
        f"Case ID:         {report.get('case_id') or 'N/A'}",
        f"Schema Version:  {report.get('schema_version') or 'N/A'}",
        f"Integrity Level: {report.get('integrity_level') or 'N/A'}",
        f"Manifest SHA256: {report.get('manifest_sha256') or 'N/A'}",
        f"SHA-256 Check:   {'PASSED' if report.get('sha256_integrity_valid') else 'FAILED'}",
        f"Signature Check: {sig_ver.get('status', 'not_checked')}",
        f"Files Verified:  {report['verified_files']}/{report['checked_files']}",
        f"Summary:         {report['summary']}",
    ]
    if sig_ver.get("error"):
        lines.append(f"Signature Error: {sig_ver['error']}")
    if report["missing_files"]:
        lines.append("Missing files:")
        lines.extend(f"  - {p}" for p in report["missing_files"])
    if report["modified_files"]:
        lines.append("Modified files (SHA-256 mismatch):")
        lines.extend(
            f"  - {m['path']} (expected {m['expected_sha256'][:16]}..., got {m['actual_sha256'][:16]}...)"
            for m in report["modified_files"]
        )
    if report["size_mismatches"]:
        lines.append("Size mismatches:")
        lines.extend(
            f"  - {s['path']} (expected {s['expected_size_bytes']} B, got {s['actual_size_bytes']} B)"
            for s in report["size_mismatches"]
        )
    if report["unexpected_files"]:
        lines.append("Unexpected files (not listed in manifest.json):")
        lines.extend(f"  - {p}" for p in report["unexpected_files"])
    if report["unsafe_entries"]:
        lines.append("Unsafe archive entries:")
        lines.extend(f"  - {u['path']}: {u['reason']}" for u in report["unsafe_entries"])
    if report["schema_errors"]:
        lines.append("Schema errors:")
        lines.extend(f"  - {e}" for e in report["schema_errors"])
    lines.append("Limitations:")
    lines.extend(f"  * {lim}" for lim in report.get("limitations", []))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline Level 1 & Level 2 integrity verifier for VeriShade Portable Evidence Packages."
    )
    parser.add_argument("package", help="Path to the .zip portable evidence package.")
    parser.add_argument(
        "--public-key",
        dest="public_key_path",
        default=None,
        help="Path to Ed25519 SPKI PEM public key for Level 2 signature verification.",
    )
    parser.add_argument(
        "--require-signature",
        action="store_true",
        help="Fail closed unless the package carries a valid Level 2 signature verified by --public-key.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output machine-readable JSON verification report.",
    )
    args = parser.parse_args(argv)
    report = verify_evidence_package(
        args.package,
        public_key_path=args.public_key_path,
        require_signature=args.require_signature,
    )
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(_format_human_report(report))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
