"""Case-scoped Portable Forensic Evidence Package exporter (Stage 8.3, Level 1).

Exports an active, owned case and its attached, vault-verified evidence artifacts into
a deterministic, bounded temporary ZIP archive with a canonical SHA-256 `manifest.json`.
Never bypasses the Evidence Artifact Vault, never loads the whole package into RAM,
fails closed on authorization or artifact integrity errors, and cleans up temporary
files on both success and failure.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
import re
import tempfile
from typing import Any
import uuid
import zipfile

from fastapi import HTTPException, Request

from app.core.security import utc_now
from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.models.security import UserPublic
from app.services.artifact_vault import (
    ALLOWED_ARTIFACT_KINDS,
    retrieve_verified_artifact,
)
from app.services.audit_logger import record_audit_event
from app.services.evidence_graph import ACTIVE_GRAPH_CASE_STATUSES, validate_case_id
from app.services.package_signing import (
    PACKAGE_SIGNING_ALGORITHM,
    SIGNATURE_FILENAME,
    PackageSigningConfigError,
    PackageSigningContext,
    load_configured_signing_context,
    sign_manifest_bytes,
)
from app.services.validation_summary import get_forensic_validation_summary
from app.services.retention_hold import case_has_active_hold

logger = logging.getLogger(__name__)

PACKAGE_FORMAT_ID = "verishade.evidence_package"
PACKAGE_SCHEMA_VERSION = "1.0"
PACKAGE_INTEGRITY_LEVEL_L1 = "level_1_sha256"
PACKAGE_INTEGRITY_LEVEL = PACKAGE_INTEGRITY_LEVEL_L1
PACKAGE_INTEGRITY_LEVEL_L2 = "level_2_ed25519"
MANIFEST_FILENAME = "manifest.json"
README_FILENAME = "README_VERIFICATION.txt"
VALIDATION_DISCLOSURE_FILENAME = "validation_disclosure.json"

MAX_EXPORT_INVESTIGATIONS = 100
MAX_EXPORT_ENTRIES = 500
MAX_EXPORT_TOTAL_BYTES = 200 * 1024 * 1024  # 200 MiB uncompressed budget
MAX_EXPORT_SINGLE_FILE_BYTES = 50 * 1024 * 1024  # 50 MiB

_DETERMINISTIC_ZIP_DT = (2026, 1, 1, 0, 0, 0)
_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9_-]+")

_CONTENT_TYPE_TO_EXT: dict[str, str] = {
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "application/pdf": ".pdf",
    "video/mp4": ".mp4",
    "video/quicktime": ".mov",
    "video/webm": ".webm",
    "audio/mpeg": ".mp3",
    "audio/wav": ".wav",
    "audio/x-wav": ".wav",
    "audio/mp4": ".m4a",
}

_PACKAGE_LIMITATIONS: list[str] = [
    "Level 1 integrity verification checks SHA-256 consistency between packaged files and manifest.json only.",
    "This package is unsigned (Level 2 Ed25519 signing is deferred). Compare manifest_sha256 against an independent record to detect coordinated tampering.",
    "Package consistency confirms files have not changed since export; it does NOT prove media authenticity, authorship, or chain-of-custody validity.",
]

_PACKAGE_LIMITATIONS_L2: list[str] = [
    "Level 2 verification checks both SHA-256 file consistency and the detached Ed25519 signature over manifest.json.",
    "An Ed25519 signature attests only to manifest integrity since signing by the holder of the signing key.",
    "Package signatures do NOT establish media authenticity, authorship, source identity, or legal chain-of-custody.",
]


@dataclass(frozen=True)
class ExportedPackageResult:
    """Metadata and temporary file path for a freshly built portable evidence package."""

    temp_path: str
    download_filename: str
    package_id: str
    manifest_sha256: str
    investigation_count: int
    file_count: int
    total_uncompressed_bytes: int
    integrity_level: str = PACKAGE_INTEGRITY_LEVEL_L1
    signing_key_sha256: str | None = None


def cleanup_temp_file(path: str | None) -> None:
    """Best-effort, idempotent removal of a temporary export ZIP file."""
    if not path:
        return
    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError as exc:
        logger.warning(
            "Failed to remove temporary export package file (%s)",
            type(exc).__name__,
            extra={"event": "package_export.temp_cleanup_warning", "error_type": type(exc).__name__},
        )


def _canonical_json_bytes(payload: Any) -> bytes:
    """Serialize JSON deterministically with sorted keys and compact separators."""
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=_json_default) + "\n"
    return text.encode("utf-8")


def _json_default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        utc = obj.astimezone(timezone.utc) if obj.tzinfo else obj.replace(tzinfo=timezone.utc)
        return utc.isoformat()
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _safe_segment(raw: str, *, fallback: str = "item") -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", str(raw or "").strip()).strip("_")
    return (cleaned[:96] or fallback)


def _safe_extension(content_type: str | None) -> str:
    ctype = str(content_type or "").split(";", 1)[0].strip().lower()
    return _CONTENT_TYPE_TO_EXT.get(ctype, ".bin")


def _sanitize_case_metadata(case_doc: dict[str, Any], *, investigation_count: int) -> dict[str, Any]:
    """Build safe case reference metadata without owner emails, secrets, or internal paths."""
    hold = case_doc.get("retention_hold") if isinstance(case_doc.get("retention_hold"), dict) else {}
    return {
        "case_id": str(case_doc["_id"]),
        "title": str(case_doc.get("title") or ""),
        "description": case_doc.get("description"),
        "status": str(case_doc.get("status") or "open"),
        "created_at": case_doc.get("created_at"),
        "updated_at": case_doc.get("updated_at"),
        "retention_hold": {
            "active": case_has_active_hold(case_doc),
            "placed_at": hold.get("placed_at") if case_has_active_hold(case_doc) else None,
            "reason": hold.get("reason") if case_has_active_hold(case_doc) else None,
        },
        "investigation_count": investigation_count,
    }


def _sanitize_analysis_for_export(
    doc: dict[str, Any],
    *,
    packaged_artifacts: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Sanitize an analysis record for portable export, stripping internal keys/secrets/inline URIs."""
    raw_metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    safe_metadata = {
        k: v
        for k, v in raw_metadata.items()
        if k not in {"storage_key", "vault_path", "internal_path"}
    }
    if isinstance(safe_metadata.get("forensics"), dict):
        safe_forensics = dict(safe_metadata["forensics"])
        # Exclude inline base64 data URIs; raw verified artifacts are packaged separately.
        safe_forensics.pop("visualizations", None)
        safe_metadata["forensics"] = safe_forensics

    return {
        "investigation_id": str(doc["_id"]),
        "case_id": str(doc.get("case_id") or ""),
        "declared_filename": str(doc.get("filename") or "uploaded-file"),
        "file_type": str(doc.get("file_type") or "application/octet-stream"),
        "upload_timestamp": doc.get("upload_timestamp"),
        "trust_score": doc.get("trust_score"),
        "verdict": doc.get("verdict"),
        "processed_time": doc.get("processed_time"),
        "evidence_chain": doc.get("evidence_chain") or [],
        "transformations": doc.get("transformations") or [],
        "correlation": doc.get("correlation") or {},
        "provenance": doc.get("provenance") or {},
        "discovery": doc.get("discovery") or {},
        "metadata": safe_metadata,
        "packaged_artifacts": packaged_artifacts,
    }


def _build_verification_readme(
    case_id: str,
    package_id: str,
    *,
    signing_ctx: PackageSigningContext | None = None,
) -> bytes:
    if signing_ctx is None:
        text = (
            "VeriShade AI — Portable Forensic Evidence Package (Level 1)\n"
            "============================================================\n\n"
            f"Package ID:      {package_id}\n"
            f"Case ID:         {case_id}\n"
            f"Format:          {PACKAGE_FORMAT_ID}\n"
            f"Schema Version:  {PACKAGE_SCHEMA_VERSION}\n"
            f"Integrity Level: {PACKAGE_INTEGRITY_LEVEL_L1}\n\n"
            "OFFLINE VERIFICATION INSTRUCTIONS\n"
            "---------------------------------\n"
            "This package can be verified offline using only Python 3 standard library\n"
            "with no network access and no VeriShade server required:\n\n"
            "    python scripts/verify_evidence_package.py <package.zip>\n"
            "    python scripts/verify_evidence_package.py <package.zip> --json\n\n"
            "The verifier checks archive safety (no traversal, symlinks, duplicate paths,\n"
            "or ZIP bombs), validates manifest.json schema, recomputes SHA-256 digests and\n"
            "exact byte sizes for every listed file, and detects missing, modified, or\n"
            "unexpected files without extracting the archive to disk.\n\n"
            "IMPORTANT LIMITATIONS\n"
            "---------------------\n"
            "1. Level 1 verification checks internal SHA-256 consistency between packaged\n"
            "   files and manifest.json only.\n"
            "2. Level 1 packages are unsigned (opt-in Level 2 Ed25519 signing was not enabled for this export). Compare\n"
            "   the manifest_sha256 header/value against an independent record to detect\n"
            "   coordinated modification of both files and manifest.json.\n"
            "3. Package consistency does NOT prove media authenticity, authorship, or\n"
            "   chain-of-custody validity.\n"
        )
        return text.encode("utf-8")

    text = (
        "VeriShade AI — Portable Forensic Evidence Package (Level 2 Signed)\n"
        "===================================================================\n\n"
        f"Package ID:         {package_id}\n"
        f"Case ID:            {case_id}\n"
        f"Format:             {PACKAGE_FORMAT_ID}\n"
        f"Schema Version:     {PACKAGE_SCHEMA_VERSION}\n"
        f"Integrity Level:    {PACKAGE_INTEGRITY_LEVEL_L2}\n"
        f"Signature File:     {SIGNATURE_FILENAME}\n"
        f"Signing Key ID:     {signing_ctx.key_id}\n"
        f"Public Key SHA-256: {signing_ctx.public_key_sha256}\n\n"
        "OFFLINE VERIFICATION INSTRUCTIONS\n"
        "---------------------------------\n"
        "This package can be verified offline using only Python 3 standard library\n"
        "with no network access and no VeriShade server required:\n\n"
        "    python scripts/verify_evidence_package.py <package.zip> --public-key <pubkey.pem>\n"
        "    python scripts/verify_evidence_package.py <package.zip> --public-key <pubkey.pem> --require-signature --json\n\n"
        "The verifier checks archive safety, validates manifest.json schema, verifies the\n"
        "SHA-256 digest and size of every packaged file, and verifies the Ed25519 signature\n"
        "in manifest.sig over the exact canonical bytes of manifest.json.\n\n"
        "IMPORTANT LIMITATIONS\n"
        "---------------------\n"
        "1. An Ed25519 signature attests ONLY to manifest integrity since signing by the\n"
        "   holder of the corresponding signing key.\n"
        "2. Level 2 signature verification checks cryptographic validity against the pinned\n"
        "   public key; verify key provenance out of band before trusting a public key.\n"
        "3. Signature verification does NOT prove original media authenticity, authorship,\n"
        "   source identity, or legal chain-of-custody.\n"
    )
    return text.encode("utf-8")


def _write_deterministic_zip_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=_DETERMINISTIC_ZIP_DT)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # Unix
    info.external_attr = 0o100644 << 16  # Regular file, rw-r--r--
    zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)


async def export_case_evidence_package(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
    package_id: str | None = None,
    exported_at: datetime | None = None,
    max_investigations: int = MAX_EXPORT_INVESTIGATIONS,
    max_total_bytes: int = MAX_EXPORT_TOTAL_BYTES,
    max_entries: int = MAX_EXPORT_ENTRIES,
) -> ExportedPackageResult:
    """Export an active owned case and its vault-verified evidence to a bounded temporary ZIP."""
    clean_case_id = validate_case_id(case_id)

    try:
        case_doc = await db.cases.find_one({"_id": clean_case_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not case_doc or case_doc.get("owner_id") != user.id:
        if case_doc:
            await record_audit_event(
                action="case.access_denied",
                resource_type="case",
                resource_id=clean_case_id,
                actor=user,
                target_user_id=str(case_doc.get("owner_id") or ""),
                outcome="denied",
                request=request,
            )
        raise HTTPException(status_code=404, detail="Case not found.")

    if case_doc.get("status") not in ACTIVE_GRAPH_CASE_STATUSES:
        raise HTTPException(
            status_code=400,
            detail="Only active (non-archived) cases can be exported as evidence packages.",
        )

    # Fetch owned analyses attached to this case deterministically.
    # Use limit + 1 to fail closed rather than silently omitting evidence.
    try:
        cursor = (
            db.analyses.find({"owner_id": user.id, "case_id": clean_case_id})
            .sort([("upload_timestamp", 1), ("_id", 1)])
            .limit(max_investigations + 1)
        )
        analyses = await cursor.to_list(length=max_investigations + 1)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if len(analyses) > max_investigations:
        raise HTTPException(
            status_code=413,
            detail=(
                f"Case contains more than {max_investigations} evidence items; export aborted "
                "rather than silently omitting evidence."
            ),
        )

    # Fail closed before touching disk if Level 2 signing configuration is malformed.
    try:
        signing_ctx = load_configured_signing_context()
    except PackageSigningConfigError as exc:
        logger.error("Portable evidence package signing configuration error: %s", exc)
        raise HTTPException(
            status_code=500,
            detail="Evidence package export failed due to invalid signing key configuration.",
        ) from exc

    pkg_id = package_id or str(uuid.uuid4())
    export_ts = exported_at or utc_now()
    if export_ts.tzinfo is None:
        export_ts = export_ts.replace(tzinfo=timezone.utc)

    fd, temp_path = tempfile.mkstemp(prefix="verishade-export-", suffix=".zip")
    os.close(fd)

    manifest_entries: list[dict[str, Any]] = []
    used_paths: set[str] = set()
    total_bytes = 0
    entry_count = 0
    reserved_trailer_entries = 2 if signing_ctx is not None else 1

    def _register_and_write(
        zf: zipfile.ZipFile,
        *,
        arcname: str,
        data: bytes,
        role: str,
        content_type: str,
        investigation_id: str | None = None,
    ) -> dict[str, Any]:
        nonlocal total_bytes, entry_count
        if arcname in used_paths or arcname in {MANIFEST_FILENAME, SIGNATURE_FILENAME}:
            raise HTTPException(status_code=500, detail="Export aborted due to duplicate internal archive path.")
        size = len(data)
        if size > MAX_EXPORT_SINGLE_FILE_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Artifact '{arcname}' exceeds single-file export limit ({MAX_EXPORT_SINGLE_FILE_BYTES} bytes).",
            )
        # Reserve slot(s) for manifest.json (and manifest.sig when Level 2 signed)
        if entry_count + 1 + reserved_trailer_entries > max_entries:
            raise HTTPException(
                status_code=413,
                detail=f"Case export exceeds maximum archive entry limit ({max_entries}).",
            )
        if total_bytes + size > max_total_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Case export exceeds maximum uncompressed size limit ({max_total_bytes} bytes).",
            )

        digest = hashlib.sha256(data).hexdigest()
        _write_deterministic_zip_entry(zf, arcname, data)
        used_paths.add(arcname)
        total_bytes += size
        entry_count += 1
        entry: dict[str, Any] = {
            "path": arcname,
            "sha256": digest,
            "size_bytes": size,
            "role": role,
            "content_type": content_type,
        }
        if investigation_id is not None:
            entry["investigation_id"] = investigation_id
        manifest_entries.append(entry)
        return entry

    try:
        with zipfile.ZipFile(temp_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            # 1. Verification instructions
            _register_and_write(
                zf,
                arcname=README_FILENAME,
                data=_build_verification_readme(clean_case_id, pkg_id, signing_ctx=signing_ctx),
                role="verification_instructions",
                content_type="text/plain; charset=utf-8",
            )

            # 2. Sanitized case metadata
            case_meta = _sanitize_case_metadata(case_doc, investigation_count=len(analyses))
            _register_and_write(
                zf,
                arcname="case/case.json",
                data=_canonical_json_bytes(case_meta),
                role="case_metadata",
                content_type="application/json",
            )

            # 2b. Scientific validation & limitations disclosure (Stage 9.5)
            validation_payload = get_forensic_validation_summary().model_dump()
            _register_and_write(
                zf,
                arcname=VALIDATION_DISCLOSURE_FILENAME,
                data=_canonical_json_bytes(validation_payload),
                role="validation_disclosure",
                content_type="application/json",
            )

            # 3. Evidence analyses + vault-verified artifacts (fail closed on any integrity failure)
            for doc in analyses:
                if doc.get("owner_id") != user.id or doc.get("case_id") != clean_case_id:
                    raise HTTPException(status_code=500, detail="Export aborted due to ownership/case mismatch.")

                inv_id = str(doc["_id"])
                safe_inv = _safe_segment(inv_id, fallback="evidence")
                raw_artifacts = doc.get("artifacts") if isinstance(doc.get("artifacts"), dict) else {}
                packaged_artifacts: dict[str, dict[str, Any]] = {}

                for kind in sorted(ALLOWED_ARTIFACT_KINDS):
                    if not isinstance(raw_artifacts.get(kind), dict):
                        continue
                    # Retrieve strictly through Evidence Artifact Vault (verifies SHA-256 and fails closed)
                    raw_bytes, meta = await retrieve_verified_artifact(
                        doc,
                        kind,  # type: ignore[arg-type]
                        request=request,
                        actor=user,
                    )
                    ctype = str(meta.get("content_type") or "application/octet-stream")
                    ext = _safe_extension(ctype)
                    art_path = f"evidence/{safe_inv}/artifacts/{kind}{ext}"
                    art_entry = _register_and_write(
                        zf,
                        arcname=art_path,
                        data=raw_bytes,
                        role=f"artifact_{kind}",
                        content_type=ctype,
                        investigation_id=inv_id,
                    )
                    packaged_artifacts[kind] = {
                        "path": art_entry["path"],
                        "sha256": art_entry["sha256"],
                        "size_bytes": art_entry["size_bytes"],
                        "content_type": ctype,
                    }

                sanitized_analysis = _sanitize_analysis_for_export(
                    doc,
                    packaged_artifacts=packaged_artifacts,
                )
                _register_and_write(
                    zf,
                    arcname=f"evidence/{safe_inv}/analysis.json",
                    data=_canonical_json_bytes(sanitized_analysis),
                    role="evidence_analysis",
                    content_type="application/json",
                    investigation_id=inv_id,
                )

            # 4. Canonical manifest.json (sorted by path for deterministic serialization)
            manifest_entries.sort(key=lambda item: item["path"])
            integrity_level = PACKAGE_INTEGRITY_LEVEL_L2 if signing_ctx is not None else PACKAGE_INTEGRITY_LEVEL_L1
            signature_meta: dict[str, Any] | None = (
                {
                    "algorithm": PACKAGE_SIGNING_ALGORITHM,
                    "key_id": signing_ctx.key_id,
                    "public_key_sha256": signing_ctx.public_key_sha256,
                    "signature_file": SIGNATURE_FILENAME,
                }
                if signing_ctx is not None
                else None
            )
            manifest_doc: dict[str, Any] = {
                "format": PACKAGE_FORMAT_ID,
                "schema_version": PACKAGE_SCHEMA_VERSION,
                "integrity_level": integrity_level,
                "signature": signature_meta,
                "package_id": pkg_id,
                "exported_at": export_ts.isoformat(),
                "case": {
                    "case_id": clean_case_id,
                    "title": str(case_doc.get("title") or ""),
                    "status": str(case_doc.get("status") or "open"),
                    "retention_hold_active": case_has_active_hold(case_doc),
                },
                "counts": {
                    "investigations": len(analyses),
                    "files": len(manifest_entries),
                    "total_uncompressed_bytes": total_bytes,
                },
                "files": manifest_entries,
                "limitations": list(_PACKAGE_LIMITATIONS_L2 if signing_ctx is not None else _PACKAGE_LIMITATIONS),
            }
            manifest_bytes = _canonical_json_bytes(manifest_doc)
            manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
            _write_deterministic_zip_entry(zf, MANIFEST_FILENAME, manifest_bytes)
            if signing_ctx is not None:
                sig_bytes = sign_manifest_bytes(signing_ctx, manifest_bytes)
                _write_deterministic_zip_entry(zf, SIGNATURE_FILENAME, sig_bytes)

        audit_details: dict[str, Any] = {
            "package_id": pkg_id,
            "integrity_level": integrity_level,
            "manifest_sha256": manifest_sha256,
            "investigation_count": len(analyses),
            "file_count": len(manifest_entries),
            "total_uncompressed_bytes": total_bytes,
        }
        if signing_ctx is not None:
            audit_details["signing_key_id"] = signing_ctx.key_id
            audit_details["signing_key_sha256"] = signing_ctx.public_key_sha256

        await record_audit_event(
            action="case.export_package",
            resource_type="case",
            resource_id=clean_case_id,
            actor=user,
            request=request,
            details=audit_details,
        )

        safe_case_fname = _safe_segment(clean_case_id, fallback="case")
        return ExportedPackageResult(
            temp_path=temp_path,
            download_filename=f"verishade-case-{safe_case_fname}-evidence-package.zip",
            package_id=pkg_id,
            manifest_sha256=manifest_sha256,
            investigation_count=len(analyses),
            file_count=len(manifest_entries),
            total_uncompressed_bytes=total_bytes,
            integrity_level=integrity_level,
            signing_key_sha256=signing_ctx.public_key_sha256 if signing_ctx is not None else None,
        )
    except Exception:
        cleanup_temp_file(temp_path)
        raise
