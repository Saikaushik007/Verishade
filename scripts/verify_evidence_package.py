#!/usr/bin/env python3
"""Standalone offline verifier for VeriShade AI Portable Forensic Evidence Packages (Level 1).

Uses ONLY the Python standard library. Performs zero network calls, zero VeriShade
application imports, and never extracts archive contents to disk.

Level 1 integrity verification establishes internal consistency between the archive
contents and `manifest.json` using SHA-256 digests and exact byte sizes. It does NOT
cryptographically authenticate the exporter (Level 2 Ed25519 signing is deferred) and
does NOT prove media authenticity, authorship, or chain-of-custody validity.
"""

from __future__ import annotations

import argparse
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
SUPPORTED_INTEGRITY_LEVELS: frozenset[str] = frozenset({"level_1_sha256"})
MANIFEST_FILENAME = "manifest.json"

MAX_ARCHIVE_ENTRIES = 500
MAX_SINGLE_FILE_BYTES = 50 * 1024 * 1024  # 50 MiB
MAX_TOTAL_UNCOMPRESSED_BYTES = 250 * 1024 * 1024  # 250 MiB
MAX_MANIFEST_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_COMPRESSION_RATIO = 100.0
MIN_RATIO_CHECK_BYTES = 64 * 1024  # 64 KiB
STREAM_CHUNK_BYTES = 64 * 1024

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")

LEVEL1_LIMITATIONS: list[str] = [
    "Level 1 verification checks internal SHA-256 consistency between packaged files and manifest.json only.",
    "Because Level 1 packages are unsigned, a party with access to the ZIP could modify both a file and manifest.json together unless manifest_sha256 is checked against an independent record.",
    "Package integrity verification does not prove that the underlying media is authentic, unedited, or factually accurate, nor does it establish chain-of-custody validity.",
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


def verify_evidence_package(
    package_path: str | os.PathLike[str],
    *,
    max_entries: int = MAX_ARCHIVE_ENTRIES,
    max_single_file_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_total_uncompressed_bytes: int = MAX_TOTAL_UNCOMPRESSED_BYTES,
    max_compression_ratio: float = MAX_COMPRESSION_RATIO,
) -> dict[str, Any]:
    """Verify a VeriShade Level 1 Portable Evidence Package safely in memory without extraction."""
    result: dict[str, Any] = {
        "valid": False,
        "status": "failed",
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
            manifest = json.loads(manifest_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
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
            if not ok_p or path == MANIFEST_FILENAME:
                result["schema_errors"].append(
                    f"Manifest files[{idx}].path is invalid ({p_reason or 'cannot_list_manifest'}): {path!r}."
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

        # Check unexpected files in archive (present in ZIP, not listed in manifest)
        archive_data_paths = sorted(p for p in entry_by_path if p != MANIFEST_FILENAME)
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

    has_issues = bool(
        result["missing_files"]
        or result["modified_files"]
        or result["size_mismatches"]
        or result["unexpected_files"]
        or result["unsafe_entries"]
        or result["schema_errors"]
    )
    result["valid"] = not has_issues
    result["status"] = "passed" if result["valid"] else "failed"

    if result["valid"]:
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
        result["summary"] = "FAILED: " + ", ".join(parts) + "."

    return result


def _format_human_report(report: dict[str, Any]) -> str:
    lines = [
        "VeriShade AI — Portable Forensic Evidence Package Verifier (Level 1)",
        f"Status:          {report['status'].upper()}",
        f"Package:         {report['package_path']}",
        f"Package ID:      {report.get('package_id') or 'N/A'}",
        f"Case ID:         {report.get('case_id') or 'N/A'}",
        f"Schema Version:  {report.get('schema_version') or 'N/A'}",
        f"Integrity Level: {report.get('integrity_level') or 'N/A'}",
        f"Manifest SHA256: {report.get('manifest_sha256') or 'N/A'}",
        f"Files Verified:  {report['verified_files']}/{report['checked_files']}",
        f"Summary:         {report['summary']}",
    ]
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
        description="Offline Level 1 SHA-256 integrity verifier for VeriShade Portable Evidence Packages."
    )
    parser.add_argument("package", help="Path to the .zip portable evidence package.")
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output machine-readable JSON verification report.",
    )
    args = parser.parse_args(argv)
    report = verify_evidence_package(args.package)
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(_format_human_report(report))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
