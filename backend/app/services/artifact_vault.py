"""Provider-agnostic Evidence Artifact Vault orchestrator with SHA-256 verification and legacy read-through (Stage 6.2)."""

from __future__ import annotations

import base64
import binascii
import copy
from datetime import datetime, timedelta, timezone
import hmac
import logging
from typing import Any, Literal

from fastapi import HTTPException, Request

from app.core.config import get_settings
from app.models.security import UserPublic
from app.services.audit_logger import record_audit_event
from app.services.storage import (
    ArtifactIntegrityError,
    ArtifactNotFoundError,
    EvidenceStorageBackend,
    InvalidStorageKeyError,
    LocalVaultStorage,
    S3CompatibleVaultStorage,
    StorageUnavailableError,
    StoredArtifactRef,
    VaultBackendName,
    VaultStorageError,
    compute_sha256_hex,
    generate_opaque_storage_key,
    validate_sha256_hex,
    validate_storage_key,
)

logger = logging.getLogger(__name__)

ArtifactKind = Literal["original", "preview", "ela", "noise_residual", "copy_move_overlay"]
ALLOWED_ARTIFACT_KINDS: frozenset[str] = frozenset(
    {"original", "preview", "ela", "noise_residual", "copy_move_overlay"}
)

_LEGACY_VIZ_KEYS: dict[str, tuple[str, str, str]] = {
    "preview": ("image_preview", "image/jpeg", "preview_sha256"),
    "ela": ("ela_heatmap", "image/png", "ela_sha256"),
}

_INTEGRITY_DISTINCTION_NOTE = (
    "SHA-256 storage integrity confirms that the retrieved artifact bytes match the hash recorded at ingestion. "
    "It verifies storage integrity only and does not prove that the underlying media is authentic or unedited."
)


def get_storage_backend(backend_override: VaultBackendName | None = None) -> EvidenceStorageBackend:
    """Resolve the active EvidenceStorageBackend from centralized environment settings."""
    cfg = get_settings()
    selected: VaultBackendName = backend_override or cfg.VERISHADE_VAULT_BACKEND

    if selected == "local":
        return LocalVaultStorage(cfg.VERISHADE_VAULT_LOCAL_DIR)

    if selected == "s3":
        return S3CompatibleVaultStorage(
            endpoint_url=cfg.VERISHADE_S3_ENDPOINT_URL,
            bucket=cfg.VERISHADE_S3_BUCKET,
            region=cfg.VERISHADE_S3_REGION,
            access_key_id=cfg.VERISHADE_S3_ACCESS_KEY_ID.get_secret_value(),
            secret_access_key=cfg.VERISHADE_S3_SECRET_ACCESS_KEY.get_secret_value(),
            key_prefix=cfg.VERISHADE_S3_KEY_PREFIX,
            path_style=cfg.VERISHADE_S3_PATH_STYLE,
            timeout_seconds=cfg.VERISHADE_S3_TIMEOUT_SECONDS,
            verify_tls=cfg.VERISHADE_S3_VERIFY_TLS,
        )

    raise StorageUnavailableError("Unsupported Evidence Artifact Vault backend configuration.")


def decode_data_uri(data_uri: str) -> tuple[bytes, str]:
    """Safely decode a legacy inline data:<mime>;base64,<payload> URI."""
    if not isinstance(data_uri, str) or not data_uri.startswith("data:") or ";base64," not in data_uri:
        raise ValueError("Invalid data URI format.")
    header, b64_payload = data_uri.split(",", 1)
    mime_type = header[5:].split(";", 1)[0].strip().lower() or "application/octet-stream"
    try:
        raw_bytes = base64.b64decode(b64_payload, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Invalid base64 artifact payload.") from exc
    if not raw_bytes:
        raise ValueError("Decoded artifact payload is empty.")
    return raw_bytes, mime_type


def encode_data_uri(data: bytes, content_type: str) -> str:
    return f"data:{content_type};base64," + base64.b64encode(data).decode("ascii")


def _expected_ingestion_hash(doc: dict[str, Any], artifact_kind: str) -> str | None:
    ingestion = doc.get("ingestion") or {}
    if artifact_kind == "original":
        candidate = ingestion.get("original_sha256") or doc.get("metadata", {}).get("hashes", {}).get("sha256")
    elif artifact_kind == "preview":
        candidate = ingestion.get("preview_sha256") or doc.get("metadata", {}).get("forensics", {}).get("artifact_hashes", {}).get("preview_sha256")
    elif artifact_kind == "ela":
        candidate = ingestion.get("ela_sha256") or doc.get("metadata", {}).get("forensics", {}).get("artifact_hashes", {}).get("ela_sha256")
    else:
        candidate = None
    if isinstance(candidate, str) and len(candidate.strip()) == 64:
        return candidate.strip().lower()
    return None


async def store_artifact(
    data: bytes,
    *,
    content_type: str,
    artifact_kind: ArtifactKind,
    backend: EvidenceStorageBackend | None = None,
) -> dict[str, Any]:
    """Persist an artifact into the configured vault under an opaque key and return its metadata ref."""
    if artifact_kind not in ALLOWED_ARTIFACT_KINDS:
        raise HTTPException(status_code=400, detail="Unsupported artifact kind.")

    active_backend = backend or get_storage_backend()
    storage_key = generate_opaque_storage_key()
    try:
        ref = await active_backend.put_bytes(
            storage_key,
            data,
            content_type=content_type,
        )
    except StorageUnavailableError as exc:
        raise HTTPException(
            status_code=503,
            detail="Evidence artifact storage is unavailable. Upload aborted without persisting incomplete evidence.",
        ) from exc

    logger.info(
        "Evidence artifact persisted to vault",
        extra={
            "event": "vault.artifact_stored",
            "action": artifact_kind,
            "outcome": "success",
        },
    )
    return ref.to_dict()


async def store_staging_artifact(
    data: bytes,
    *,
    content_type: str,
    backend: EvidenceStorageBackend | None = None,
) -> dict[str, Any]:
    """Persist temporary job-staging bytes into the vault under an opaque key.

    Staging artifacts are strictly internal to the durable job pipeline and are
    never exposed through public ALLOWED_ARTIFACT_KINDS download endpoints.
    """
    active_backend = backend or get_storage_backend()
    storage_key = generate_opaque_storage_key()
    try:
        ref = await active_backend.put_bytes(
            storage_key,
            data,
            content_type=content_type or "application/octet-stream",
        )
    except StorageUnavailableError as exc:
        raise HTTPException(
            status_code=503,
            detail="Evidence artifact storage is unavailable. Job could not be queued.",
        ) from exc

    logger.info(
        "Staged job input persisted to vault",
        extra={
            "event": "vault.staging_stored",
            "action": "staging",
            "outcome": "success",
        },
    )
    return ref.to_dict()


async def delete_staging_ref(
    staging_ref: dict[str, Any] | None,
    *,
    backend: EvidenceStorageBackend | None = None,
) -> bool:
    """Idempotent removal of a staged job input object from the vault.

    Returns True when the object was deleted or is already absent; returns False
    only when a validation or storage error prevents confirming removal.
    """
    if staging_ref is None:
        return True
    if not isinstance(staging_ref, dict):
        return False
    try:
        ref = StoredArtifactRef.from_dict(staging_ref)
        target_backend = backend or get_storage_backend(ref.backend)
        await target_backend.delete(ref.storage_key)
        return True
    except Exception as exc:
        logger.warning(
            "Staged artifact cleanup encountered error (%s)",
            type(exc).__name__,
            extra={"event": "vault.staging_delete_warning", "error_type": type(exc).__name__},
        )
        return False


async def retrieve_verified_staging_artifact(
    staging_ref: dict[str, Any] | None,
    *,
    expected_sha256: str,
    backend: EvidenceStorageBackend | None = None,
) -> bytes:
    """Read a staged job artifact through the vault and strictly verify its SHA-256 digest (M2).

    Fails closed on invalid reference, unsupported backend, missing object, or
    constant-time SHA-256 mismatch. Never exposed via public download endpoints.
    """
    if not isinstance(staging_ref, dict):
        raise InvalidStorageKeyError("Staged artifact reference is missing or invalid.")

    ref = StoredArtifactRef.from_dict(staging_ref)
    normalized_expected = validate_sha256_hex(expected_sha256)
    if not hmac.compare_digest(ref.sha256, normalized_expected):
        raise ArtifactIntegrityError(
            "Staged artifact metadata digest does not match expected job SHA-256.",
            artifact_kind="staging",
            expected_sha256=normalized_expected,
            actual_sha256=ref.sha256,
        )

    target_backend = backend or get_storage_backend(ref.backend)
    raw_bytes = await target_backend.get_bytes(ref.storage_key)
    actual_sha256 = compute_sha256_hex(raw_bytes)
    if not hmac.compare_digest(actual_sha256, normalized_expected):
        raise ArtifactIntegrityError(
            "Staged artifact bytes failed SHA-256 integrity verification.",
            artifact_kind="staging",
            expected_sha256=normalized_expected,
            actual_sha256=actual_sha256,
        )
    return raw_bytes


async def cleanup_orphan_staging_artifacts(
    db: Any,
    *,
    max_age_hours: int | None = None,
    backend: EvidenceStorageBackend | None = None,
    now: datetime | None = None,
) -> dict[str, int]:
    """Fail-safe, idempotent cleanup of aged unreferenced local vault objects (M2).

    Because staging and canonical artifacts share the opaque `v1/<2>/<2>/<64>.bin`
    keyspace, this routine cross-checks BOTH `db.forensic_jobs` (all docs with a
    `staging_ref.storage_key`) and `db.analyses` (all canonical artifact refs)
    before deleting any object older than `VERISHADE_STAGING_ORPHAN_MAX_AGE_HOURS`.
    If reference collection fails for any reason, it aborts with zero deletions.
    """
    cfg = get_settings()
    age_hours = max(1, int(max_age_hours if max_age_hours is not None else cfg.VERISHADE_STAGING_ORPHAN_MAX_AGE_HOURS))
    target_backend = backend or get_storage_backend()
    if not isinstance(target_backend, LocalVaultStorage):
        return {"scanned": 0, "skipped_referenced": 0, "skipped_recent": 0, "deleted": 0}
    if db is None:
        raise StorageUnavailableError("Database handle is required for safe orphan artifact cleanup.")

    # Fail-closed reference sweep across BOTH forensic_jobs and canonical analyses.
    referenced_keys: set[str] = set()
    try:
        jobs_coll = getattr(db, "forensic_jobs", None)
        if jobs_coll is None:
            raise StorageUnavailableError("forensic_jobs collection unavailable for orphan check.")
        job_docs = await jobs_coll.find(
            {"staging_ref.storage_key": {"$type": "string"}},
            {"staging_ref.storage_key": 1},
        ).to_list(length=None)
        for doc in job_docs:
            key = (doc.get("staging_ref") or {}).get("storage_key")
            if isinstance(key, str) and key:
                referenced_keys.add(key)

        analyses_coll = getattr(db, "analyses", None)
        if analyses_coll is None:
            raise StorageUnavailableError("analyses collection unavailable for orphan check.")
        analysis_docs = await analyses_coll.find({}, {"artifacts": 1}).to_list(length=None)
        for doc in analysis_docs:
            arts = doc.get("artifacts")
            if not isinstance(arts, dict):
                continue
            for kind in ALLOWED_ARTIFACT_KINDS:
                raw_ref = arts.get(kind)
                if isinstance(raw_ref, dict) and isinstance(raw_ref.get("storage_key"), str):
                    referenced_keys.add(raw_ref["storage_key"])
    except Exception as exc:
        logger.warning(
            "Orphan staging cleanup aborted safely because reference verification failed (%s)",
            type(exc).__name__,
            extra={"event": "vault.orphan_cleanup_aborted", "error_type": type(exc).__name__},
        )
        raise StorageUnavailableError("Orphan cleanup aborted: could not verify active references.") from exc

    current_utc = now or datetime.now(timezone.utc)
    cutoff = current_utc - timedelta(hours=age_hours)
    root = target_backend.root_dir
    if not root.exists():
        return {"scanned": 0, "skipped_referenced": 0, "skipped_recent": 0, "deleted": 0}

    scanned = 0
    skipped_referenced = 0
    skipped_recent = 0
    deleted = 0

    for candidate in root.rglob("*.bin"):
        if not candidate.is_file() or candidate.is_symlink():
            continue
        rel_key = candidate.relative_to(root).as_posix()
        try:
            valid_key = validate_storage_key(rel_key)
        except InvalidStorageKeyError:
            continue
        scanned += 1
        if valid_key in referenced_keys:
            skipped_referenced += 1
            continue
        try:
            mtime_utc = datetime.fromtimestamp(candidate.stat().st_mtime, tz=timezone.utc)
        except OSError:
            continue
        if mtime_utc > cutoff:
            skipped_recent += 1
            continue
        if await target_backend.delete(valid_key):
            deleted += 1

    return {
        "scanned": scanned,
        "skipped_referenced": skipped_referenced,
        "skipped_recent": skipped_recent,
        "deleted": deleted,
    }


async def rollback_stored_refs(
    refs: list[dict[str, Any]],
    *,
    backend: EvidenceStorageBackend | None = None,
) -> None:
    """Best-effort cleanup of newly written vault objects when a multi-step upload/DB insert fails."""
    for raw_ref in refs:
        try:
            ref = StoredArtifactRef.from_dict(raw_ref)
            target_backend = backend or get_storage_backend(ref.backend)
            await target_backend.delete(ref.storage_key)
        except Exception as exc:
            logger.warning(
                "Vault rollback cleanup encountered error (%s)",
                type(exc).__name__,
                extra={"event": "vault.rollback_error", "error_type": type(exc).__name__},
            )


async def delete_investigation_artifacts(
    doc: dict[str, Any],
    *,
    backend: EvidenceStorageBackend | None = None,
) -> int:
    """Delete all vault-backed artifacts referenced by an investigation (never touching legacy inline docs)."""
    artifacts = doc.get("artifacts")
    if not isinstance(artifacts, dict):
        return 0
    deleted = 0
    for kind in ALLOWED_ARTIFACT_KINDS:
        raw_ref = artifacts.get(kind)
        if not isinstance(raw_ref, dict):
            continue
        try:
            ref = StoredArtifactRef.from_dict(raw_ref)
            target_backend = backend or get_storage_backend(ref.backend)
            if await target_backend.delete(ref.storage_key):
                deleted += 1
        except Exception as exc:
            logger.warning(
                "Failed to remove vault artifact during investigation deletion (%s)",
                type(exc).__name__,
                extra={
                    "event": "vault.delete_warning",
                    "investigation_id": str(doc.get("_id") or ""),
                    "action": kind,
                    "error_type": type(exc).__name__,
                },
            )
    return deleted


async def retrieve_verified_artifact(
    doc: dict[str, Any],
    artifact_kind: ArtifactKind,
    *,
    request: Request | None = None,
    actor: UserPublic | None = None,
    backend: EvidenceStorageBackend | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Retrieve an artifact (vault or legacy read-through) and strictly verify its SHA-256 digest."""
    if artifact_kind not in ALLOWED_ARTIFACT_KINDS:
        raise HTTPException(status_code=400, detail="Unsupported artifact kind.")

    investigation_id = str(doc.get("_id") or "")
    artifacts = doc.get("artifacts") if isinstance(doc.get("artifacts"), dict) else {}
    raw_ref = artifacts.get(artifact_kind)

    # Path A: Vault-backed artifact
    if isinstance(raw_ref, dict):
        try:
            ref = StoredArtifactRef.from_dict(raw_ref)
        except (InvalidStorageKeyError, VaultStorageError) as exc:
            logger.error(
                "Stored artifact reference failed validation",
                extra={
                    "event": "vault.invalid_reference",
                    "investigation_id": investigation_id,
                    "action": artifact_kind,
                    "error_type": type(exc).__name__,
                },
            )
            await record_audit_event(
                action="artifact.integrity_failed",
                resource_type="investigation",
                resource_id=investigation_id,
                actor=actor,
                outcome="failure",
                request=request,
                details={"artifact_kind": artifact_kind, "reason": "invalid_storage_reference"},
            )
            raise HTTPException(
                status_code=500,
                detail="Stored evidence artifact reference is invalid and cannot be served.",
            ) from exc

        target_backend = backend or get_storage_backend(ref.backend)
        try:
            raw_bytes = await target_backend.get_bytes(ref.storage_key)
        except ArtifactNotFoundError as exc:
            logger.error(
                "Stored evidence artifact missing from vault",
                extra={
                    "event": "vault.artifact_missing",
                    "investigation_id": investigation_id,
                    "action": artifact_kind,
                    "outcome": "failure",
                },
            )
            await record_audit_event(
                action="artifact.missing",
                resource_type="investigation",
                resource_id=investigation_id,
                actor=actor,
                outcome="failure",
                request=request,
                details={"artifact_kind": artifact_kind, "backend": ref.backend},
            )
            raise HTTPException(
                status_code=500,
                detail="Stored evidence artifact is missing from the vault and cannot be served.",
            ) from exc
        except InvalidStorageKeyError as exc:
            logger.error(
                "Unsafe storage key blocked during artifact read",
                extra={
                    "event": "vault.unsafe_key_blocked",
                    "investigation_id": investigation_id,
                    "action": artifact_kind,
                    "outcome": "denied",
                },
            )
            raise HTTPException(
                status_code=500,
                detail="Stored evidence artifact reference is invalid and cannot be served.",
            ) from exc
        except StorageUnavailableError as exc:
            raise HTTPException(
                status_code=503,
                detail="Evidence artifact storage is temporarily unavailable.",
            ) from exc

        actual_sha256 = compute_sha256_hex(raw_bytes)
        ingestion_expected = _expected_ingestion_hash(doc, artifact_kind)

        ref_matches = hmac.compare_digest(actual_sha256, ref.sha256)
        ingestion_matches = (
            ingestion_expected is None or hmac.compare_digest(actual_sha256, ingestion_expected)
        )
        if not ref_matches or not ingestion_matches:
            logger.error(
                "Evidence artifact failed SHA-256 integrity verification",
                extra={
                    "event": "vault.integrity_failure",
                    "investigation_id": investigation_id,
                    "action": artifact_kind,
                    "outcome": "failure",
                    "details": {
                        "expected_sha256_prefix": ref.sha256[:16],
                        "actual_sha256_prefix": actual_sha256[:16],
                        "ingestion_hash_mismatch": not ingestion_matches,
                    },
                },
            )
            await record_audit_event(
                action="artifact.integrity_failed",
                resource_type="investigation",
                resource_id=investigation_id,
                actor=actor,
                outcome="failure",
                request=request,
                details={
                    "artifact_kind": artifact_kind,
                    "expected_sha256_prefix": ref.sha256[:16],
                    "actual_sha256_prefix": actual_sha256[:16],
                },
            )
            raise HTTPException(
                status_code=500,
                detail="Stored evidence artifact failed SHA-256 integrity verification and cannot be served.",
            )

        return raw_bytes, {
            "kind": artifact_kind,
            "sha256": actual_sha256,
            "size_bytes": len(raw_bytes),
            "content_type": ref.content_type,
            "storage_mode": "vault",
            "integrity_verified": True,
            "integrity_note": _INTEGRITY_DISTINCTION_NOTE,
        }

    # Path B: Safe read-through compatibility for legacy MongoDB inline-base64 records
    if artifact_kind in _LEGACY_VIZ_KEYS:
        viz_key, default_mime, _hash_key = _LEGACY_VIZ_KEYS[artifact_kind]
        legacy_uri = (
            doc.get("metadata", {})
            .get("forensics", {})
            .get("visualizations", {})
            .get(viz_key)
        )
        if isinstance(legacy_uri, str) and legacy_uri.startswith("data:"):
            try:
                raw_bytes, mime_type = decode_data_uri(legacy_uri)
            except ValueError as exc:
                logger.error(
                    "Legacy inline artifact payload could not be decoded",
                    extra={
                        "event": "vault.legacy_decode_failed",
                        "investigation_id": investigation_id,
                        "action": artifact_kind,
                        "outcome": "failure",
                    },
                )
                raise HTTPException(
                    status_code=500,
                    detail="Stored legacy evidence artifact is corrupted and cannot be decoded.",
                ) from exc

            actual_sha256 = compute_sha256_hex(raw_bytes)
            expected_sha256 = _expected_ingestion_hash(doc, artifact_kind)
            if expected_sha256 is not None and not hmac.compare_digest(actual_sha256, expected_sha256):
                logger.error(
                    "Legacy inline evidence artifact failed SHA-256 integrity verification",
                    extra={
                        "event": "vault.integrity_failure",
                        "investigation_id": investigation_id,
                        "action": artifact_kind,
                        "outcome": "failure",
                        "details": {
                            "storage_mode": "legacy_inline",
                            "expected_sha256_prefix": expected_sha256[:16],
                            "actual_sha256_prefix": actual_sha256[:16],
                        },
                    },
                )
                await record_audit_event(
                    action="artifact.integrity_failed",
                    resource_type="investigation",
                    resource_id=investigation_id,
                    actor=actor,
                    outcome="failure",
                    request=request,
                    details={
                        "artifact_kind": artifact_kind,
                        "storage_mode": "legacy_inline",
                        "expected_sha256_prefix": expected_sha256[:16],
                        "actual_sha256_prefix": actual_sha256[:16],
                    },
                )
                raise HTTPException(
                    status_code=500,
                    detail="Stored evidence artifact failed SHA-256 integrity verification and cannot be served.",
                )

            return raw_bytes, {
                "kind": artifact_kind,
                "sha256": actual_sha256,
                "size_bytes": len(raw_bytes),
                "content_type": mime_type or default_mime,
                "storage_mode": "legacy_inline",
                "integrity_verified": True,
                "integrity_note": _INTEGRITY_DISTINCTION_NOTE,
            }

    raise HTTPException(
        status_code=404,
        detail=f"No stored '{artifact_kind}' artifact is available for this investigation.",
    )


async def resolve_visualizations_for_doc(
    doc: dict[str, Any],
    *,
    request: Request | None = None,
    actor: UserPublic | None = None,
) -> dict[str, str | None] | None:
    """Hydrate preview/ELA visualizations from vault (with SHA-256 check) or legacy inline read-through."""
    artifacts = doc.get("artifacts") if isinstance(doc.get("artifacts"), dict) else {}
    legacy_viz = doc.get("metadata", {}).get("forensics", {}).get("visualizations")
    has_preview = isinstance(artifacts.get("preview"), dict) or (
        isinstance(legacy_viz, dict) and isinstance(legacy_viz.get("image_preview"), str)
    )
    has_ela = isinstance(artifacts.get("ela"), dict) or (
        isinstance(legacy_viz, dict) and isinstance(legacy_viz.get("ela_heatmap"), str)
    )

    if not has_preview and not has_ela:
        return None

    hydrated: dict[str, str | None] = {"image_preview": None, "ela_heatmap": None}
    if has_preview:
        preview_bytes, preview_meta = await retrieve_verified_artifact(
            doc, "preview", request=request, actor=actor
        )
        hydrated["image_preview"] = encode_data_uri(preview_bytes, preview_meta["content_type"])

    if has_ela:
        ela_bytes, ela_meta = await retrieve_verified_artifact(
            doc, "ela", request=request, actor=actor
        )
        hydrated["ela_heatmap"] = encode_data_uri(ela_bytes, ela_meta["content_type"])

    if isinstance(artifacts.get("noise_residual"), dict):
        nr_bytes, nr_meta = await retrieve_verified_artifact(
            doc, "noise_residual", request=request, actor=actor
        )
        hydrated["noise_residual_heatmap"] = encode_data_uri(nr_bytes, nr_meta["content_type"])

    if isinstance(artifacts.get("copy_move_overlay"), dict):
        cm_bytes, cm_meta = await retrieve_verified_artifact(
            doc, "copy_move_overlay", request=request, actor=actor
        )
        hydrated["copy_move_overlay"] = encode_data_uri(cm_bytes, cm_meta["content_type"])

    return hydrated


def public_artifacts_map(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Build a safe public artifact metadata map that NEVER exposes filesystem paths or storage keys."""
    result: dict[str, dict[str, Any]] = {}
    artifacts = doc.get("artifacts") if isinstance(doc.get("artifacts"), dict) else {}
    for kind in ("original", "preview", "ela", "noise_residual", "copy_move_overlay"):
        raw = artifacts.get(kind)
        if isinstance(raw, dict):
            result[kind] = {
                "storage_mode": "vault",
                "sha256": raw.get("sha256"),
                "size_bytes": raw.get("size_bytes"),
                "content_type": raw.get("content_type"),
                "created_at_utc": raw.get("created_at_utc"),
            }

    # Include legacy inline-base64 availability without exposing raw blobs in the artifact index.
    legacy_viz = doc.get("metadata", {}).get("forensics", {}).get("visualizations")
    if isinstance(legacy_viz, dict):
        for kind, (viz_key, default_mime, _hash_key) in _LEGACY_VIZ_KEYS.items():
            if kind not in result and isinstance(legacy_viz.get(viz_key), str) and legacy_viz[viz_key].startswith("data:"):
                result[kind] = {
                    "storage_mode": "legacy_inline",
                    "sha256": _expected_ingestion_hash(doc, kind),
                    "size_bytes": None,
                    "content_type": default_mime,
                    "created_at_utc": doc.get("ingestion", {}).get("analyzed_at_utc"),
                }
    return result


def list_artifact_descriptors(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Return a list of safe public artifact descriptors for GET /api/v1/scan/{id}/artifacts."""
    mapping = public_artifacts_map(doc)
    return [
        {
            "kind": kind,
            **meta,
            "integrity_note": _INTEGRITY_DISTINCTION_NOTE,
        }
        for kind, meta in mapping.items()
    ]


def sanitize_analysis_doc_for_response(
    doc: dict[str, Any],
    *,
    hydrated_visualizations: dict[str, str | None] | None = None,
) -> dict[str, Any]:
    """Return a response-safe copy of an analysis document without internal storage keys or paths."""
    cleaned = copy.deepcopy(doc)
    cleaned["artifacts"] = public_artifacts_map(doc)
    if hydrated_visualizations is not None:
        cleaned.setdefault("metadata", {}).setdefault("forensics", {})["visualizations"] = hydrated_visualizations
    return cleaned


async def migrate_legacy_investigation_artifacts(
    db: Any,
    doc: dict[str, Any],
    *,
    keep_legacy_inline: bool = True,
    backend: EvidenceStorageBackend | None = None,
) -> dict[str, Any]:
    """Reversibly copy legacy inline-base64 artifacts into the vault and verify SHA-256 round-trip."""
    investigation_id = str(doc.get("_id") or "")
    existing_artifacts = dict(doc.get("artifacts") or {}) if isinstance(doc.get("artifacts"), dict) else {}
    legacy_viz = doc.get("metadata", {}).get("forensics", {}).get("visualizations")
    if not isinstance(legacy_viz, dict):
        return {"id": investigation_id, "migrated_kinds": [], "keep_legacy_inline": keep_legacy_inline}

    newly_stored: list[dict[str, Any]] = []
    migrated_kinds: list[str] = []
    active_backend = backend or get_storage_backend()

    try:
        for kind in ("preview", "ela"):
            if kind in existing_artifacts:
                continue
            viz_key, default_mime, _hash_key = _LEGACY_VIZ_KEYS[kind]
            uri = legacy_viz.get(viz_key)
            if not isinstance(uri, str) or not uri.startswith("data:"):
                continue

            raw_bytes, mime_type = decode_data_uri(uri)
            expected = _expected_ingestion_hash(doc, kind)
            actual = compute_sha256_hex(raw_bytes)
            if expected and not hmac.compare_digest(actual, expected):
                raise HTTPException(
                    status_code=409,
                    detail=f"Legacy '{kind}' artifact failed SHA-256 verification prior to migration.",
                )

            ref_dict = await store_artifact(
                raw_bytes,
                content_type=mime_type or default_mime,
                artifact_kind=kind,  # type: ignore[arg-type]
                backend=active_backend,
            )
            # Round-trip verify written bytes before updating MongoDB.
            readback = await active_backend.get_bytes(ref_dict["storage_key"])
            if not hmac.compare_digest(compute_sha256_hex(readback), ref_dict["sha256"]):
                raise StorageUnavailableError("Vault read-back verification failed during migration.")

            newly_stored.append(ref_dict)
            existing_artifacts[kind] = ref_dict
            migrated_kinds.append(kind)

        if migrated_kinds:
            update_ops: dict[str, Any] = {"$set": {"artifacts": existing_artifacts}}
            if not keep_legacy_inline:
                update_ops["$unset"] = {"metadata.forensics.visualizations": ""}
            res = await db.analyses.update_one({"_id": investigation_id}, update_ops)
            if res is not None and getattr(res, "acknowledged", True) is False:
                raise HTTPException(status_code=503, detail="Artifact migration update was not acknowledged.")
    except Exception:
        await rollback_stored_refs(newly_stored, backend=active_backend)
        raise

    return {
        "id": investigation_id,
        "migrated_kinds": migrated_kinds,
        "keep_legacy_inline": keep_legacy_inline,
    }


async def verify_artifact_integrity(
    doc: dict[str, Any],
    artifact_kind: ArtifactKind,
    *,
    backend: EvidenceStorageBackend | None = None,
) -> dict[str, Any]:
    """Verify a stored vault or legacy inline artifact without conflating outages with tampering."""
    import hashlib
    import hmac
    if artifact_kind not in ALLOWED_ARTIFACT_KINDS:
        return {
            "present": False,
            "status": "unavailable",
            "recorded_sha256": None,
            "computed_sha256": None,
            "match": None,
        }

    artifacts = doc.get("artifacts") if isinstance(doc.get("artifacts"), dict) else {}
    raw_ref = artifacts.get(artifact_kind)
    recorded_digest = _expected_ingestion_hash(doc, artifact_kind)

    if raw_ref is None:
        return {
            "present": False,
            "status": "unavailable",
            "recorded_sha256": recorded_digest,
            "computed_sha256": None,
            "match": None,
        }

    if isinstance(raw_ref, dict):
        try:
            ref = StoredArtifactRef.from_dict(raw_ref)
        except (InvalidStorageKeyError, VaultStorageError):
            return {
                "present": True,
                "status": "unavailable",
                "recorded_sha256": recorded_digest,
                "computed_sha256": None,
                "match": None,
            }

        expected_ref = ref.sha256 if len(ref.sha256 or "") == 64 else None
        expected_ing = recorded_digest if len(recorded_digest or "") == 64 else None
        primary_recorded = expected_ing or expected_ref
        try:
            target_backend = backend or get_storage_backend(ref.backend)
            raw_bytes = await target_backend.get_bytes(ref.storage_key)
        except (ArtifactNotFoundError, VaultStorageError):
            return {
                "present": True,
                "status": "unavailable",
                "recorded_sha256": primary_recorded,
                "computed_sha256": None,
                "match": None,
            }

        computed = hashlib.sha256(raw_bytes).hexdigest()
        digests_to_check = [d for d in (expected_ref, expected_ing) if d]
        if not digests_to_check:
            return {
                "present": True,
                "status": "unverifiable",
                "recorded_sha256": primary_recorded,
                "computed_sha256": computed,
                "match": None,
            }
        match = all(hmac.compare_digest(computed, d) for d in digests_to_check)
        return {
            "present": True,
            "status": "verified" if match else "mismatch",
            "recorded_sha256": primary_recorded,
            "computed_sha256": computed,
            "match": match,
        }

    if isinstance(raw_ref, str) and raw_ref.startswith("data:"):
        try:
            raw_bytes, _ = decode_data_uri(raw_ref)
        except (ValueError, TypeError):
            return {
                "present": True,
                "status": "unavailable",
                "recorded_sha256": recorded_digest,
                "computed_sha256": None,
                "match": None,
            }
        computed = hashlib.sha256(raw_bytes).hexdigest()
        if not recorded_digest or len(recorded_digest) != 64:
            return {
                "present": True,
                "status": "unverifiable",
                "recorded_sha256": recorded_digest,
                "computed_sha256": computed,
                "match": None,
            }
        match = hmac.compare_digest(computed, recorded_digest)
        return {
            "present": True,
            "status": "verified" if match else "mismatch",
            "recorded_sha256": recorded_digest,
            "computed_sha256": computed,
            "match": match,
        }

    return {
        "present": True,
        "status": "unavailable",
        "recorded_sha256": recorded_digest,
        "computed_sha256": None,
        "match": None,
    }
