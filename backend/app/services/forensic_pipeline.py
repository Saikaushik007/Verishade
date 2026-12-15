"""Shared forensic analysis and persistence pipeline used by both sync /scan and async workers (Stage 6.3C.1)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from io import BytesIO
import logging
from pathlib import Path
import time
from typing import Any
import uuid
import zipfile

from fastapi import HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pymongo.errors import DuplicateKeyError

from app.core.config import get_settings
from app.core.security import utc_now
from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.models.analysis import AnalysisResult, EvidenceItem
from app.models.security import UserPublic
from app.services.artifact_vault import (
    decode_data_uri,
    encode_data_uri,
    rollback_stored_refs,
    sanitize_analysis_doc_for_response,
    store_artifact,
)
from app.services.audit_logger import record_audit_event
from app.services.image_forensics import analyze_image, apply_similarity_results
from app.services.image_similarity import fetch_similarity_candidates

logger = logging.getLogger(__name__)

ALLOWED_UPLOAD_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".jpg", ".jpeg", ".png", ".webp", ".gif",
        ".mp4", ".mov", ".webm",
        ".mp3", ".wav", ".m4a",
        ".pdf", ".docx",
    }
)

SUPPORTED_IMAGE_MIME_TYPES: tuple[str, ...] = (
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
)


def sanitize_upload_filename(raw_filename: str | None) -> tuple[str, str]:
    """Return (sanitized_basename, lowercase_suffix) after rejecting unsupported extensions."""
    filename = Path((raw_filename or "uploaded-file").replace("\\", "/")).name[:255]
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED_UPLOAD_EXTENSIONS:
        raise HTTPException(status_code=415, detail="Unsupported file extension")
    return filename, suffix


def validate_detected_format(content: bytes, suffix: str, detected_type: str) -> None:
    """Validate that sniffed MIME contents match the declared file extension."""
    if suffix in {".jpg", ".jpeg", ".png", ".webp", ".gif"} and not detected_type.startswith("image/"):
        raise HTTPException(status_code=415, detail="The file contents do not match an image format")
    if suffix in {".mp4", ".mov", ".webm"} and not detected_type.startswith("video/"):
        raise HTTPException(status_code=415, detail="The file contents do not match a video format")
    if suffix in {".mp3", ".wav", ".m4a"} and not detected_type.startswith("audio/"):
        raise HTTPException(status_code=415, detail="The file contents do not match an audio format")
    if suffix == ".pdf" and detected_type != "application/pdf":
        raise HTTPException(status_code=415, detail="The file contents do not match a PDF")
    if suffix == ".docx":
        if not zipfile.is_zipfile(BytesIO(content)):
            raise HTTPException(status_code=415, detail="The file contents do not match a DOCX document")
        with zipfile.ZipFile(BytesIO(content)) as docx:
            names = set(docx.namelist())
        if "[Content_Types].xml" not in names or "word/document.xml" not in names:
            raise HTTPException(status_code=415, detail="The uploaded ZIP file is not a valid DOCX document")


async def run_forensic_pipeline(
    *,
    db: Any,
    user: UserPublic,
    content: bytes,
    hashes: dict[str, str],
    filename: str,
    suffix: str,
    declared_content_type: str | None,
    clean_case_id: str | None,
    linked_case: dict[str, Any] | None,
    uploaded_at: datetime,
    request: Request | None = None,
    investigation_id: str | None = None,
    existing_original_ref: dict[str, Any] | None = None,
    stage_callback: Callable[[str], Awaitable[None]] | None = None,
    pre_persist_fence: Callable[[], Awaitable[None]] | None = None,
    case_history_event_id: str | None = None,
    audit_dedupe_key: str | None = None,
    completion_checkpoints: dict[str, bool] | None = None,
    start_time: float | None = None,
    decode_uri_fn: Callable[[str], tuple[bytes, str]] | None = None,
) -> AnalysisResult:
    """Execute metadata, C2PA provenance, single-pass image forensics, vault writes, and DB persistence."""
    cfg = get_settings()
    file_id = investigation_id or str(uuid.uuid4())
    t0 = start_time if start_time is not None else time.time()

    if stage_callback is not None:
        await stage_callback("extracting_metadata")

    from app.services.metadata import metadata_extractor

    try:
        metadata = metadata_extractor.extract(content, filename)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="The file could not be safely parsed") from exc

    detected_type = metadata.get("mime_type", "application/octet-stream")
    validate_detected_format(content, suffix, detected_type)
    metadata["hashes"] = hashes

    if stage_callback is not None:
        await stage_callback("verifying_provenance")

    from app.services.provenance_verifier import verify_provenance

    provenance = await verify_provenance(content, detected_type)

    observations = None
    correlation: dict[str, Any] = {}
    artifact_hashes: dict[str, str | None] = {"preview_sha256": None, "ela_sha256": None}
    raw_artifact_bytes: dict[str, bytes | None] | None = None

    if detected_type.startswith("image/"):
        if stage_callback is not None:
            await stage_callback("forensic_analysis")
        try:
            image_result = await run_in_threadpool(
                analyze_image,
                content,
                hashes["sha256"],
                [],
                include_data_uris=False,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=422, detail="Image forensic analysis failed safely") from exc
        observations = image_result.pop("findings")
        raw_artifact_bytes = image_result.pop("artifact_bytes", None)
        artifact_hashes = image_result.get("artifact_hashes") or artifact_hashes

        try:
            candidates, similarity_search_truncated = await fetch_similarity_candidates(
                db,
                user.id,
                sha256=hashes["sha256"],
                image_hash=image_result.get("perceptual_hash"),
                image_mime_types=SUPPORTED_IMAGE_MIME_TYPES,
            )
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)

        apply_similarity_results(
            image_result,
            observations,
            sha256=hashes["sha256"],
            candidates=candidates,
            similarity_search_truncated=similarity_search_truncated,
        )
        metadata["forensics"] = image_result

    from app.services.trust_engine import trust_engine

    trust_score, verdict, evidence_chain = trust_engine.evaluate(metadata, observations)
    provenance_evidence = {
        "category": "Digital provenance",
        "status": "verified" if provenance.get("state") in {"trusted_signer", "valid_signer_untrusted", "valid_trust_unestablished"} else "inconclusive",
        "evidence_type": "verified_fact" if provenance.get("manifest_found") else "unknown",
        "description": provenance.get("message") or {
            "trusted_signer": "C2PA manifest validated and its signer is trusted under the active SDK trust policy.",
            "valid_signer_untrusted": "C2PA cryptographic checks passed, but the signing identity is not trusted under the active policy.",
            "valid_trust_unestablished": "C2PA cryptographic checks passed; signer trust is not established.",
            "certificate_expired": "The C2PA validator reported an expired signing certificate.",
            "certificate_revoked": "The C2PA validator reported a revoked signing certificate.",
            "asset_binding_failure": "C2PA validation reported a failure in the asset-content binding.",
            "manifest_validation_failed": "A C2PA manifest was present but validation failed or could not complete.",
        }.get(provenance.get("state"), "C2PA provenance is unavailable or no manifest was found."),
        "method": "Official c2pa-python SDK; embedded-only validation",
        "limitations": "Provenance records do not establish factual truth; missing credentials are neutral.",
        "score_impact": 0.0,
    }
    evidence_chain.append(EvidenceItem(**provenance_evidence))
    from app.services.evidence_correlation import correlate_evidence

    correlation = correlate_evidence([item.model_dump() for item in evidence_chain], provenance)

    analyzed_at = datetime.now(timezone.utc)
    processed_time = time.time() - t0

    if stage_callback is not None:
        await stage_callback("persisting_artifacts")

    retain_original = bool(cfg.VERISHADE_RETAIN_ORIGINALS)
    stored_artifacts: dict[str, dict[str, Any]] = {}
    attempt_written_refs: list[dict[str, Any]] = []
    response_visualizations: dict[str, str | None] | None = None
    uri_decoder = decode_uri_fn or decode_data_uri

    try:
        if retain_original:
            if existing_original_ref is not None:
                # Promote verified staging object directly (zero redundant write).
                stored_artifacts["original"] = dict(existing_original_ref)
            else:
                original_ref = await store_artifact(
                    content,
                    content_type=detected_type or (declared_content_type or "application/octet-stream"),
                    artifact_kind="original",
                )
                stored_artifacts["original"] = original_ref
                attempt_written_refs.append(original_ref)

        forensics_block = metadata.get("forensics")
        if isinstance(raw_artifact_bytes, dict):
            preview_raw = raw_artifact_bytes.get("preview")
            ela_raw = raw_artifact_bytes.get("ela")
            response_visualizations = {
                "image_preview": encode_data_uri(preview_raw, "image/jpeg") if preview_raw else None,
                "ela_heatmap": encode_data_uri(ela_raw, "image/png") if ela_raw else None,
            }
            if preview_raw:
                preview_ref = await store_artifact(
                    preview_raw,
                    content_type="image/jpeg",
                    artifact_kind="preview",
                )
                stored_artifacts["preview"] = preview_ref
                attempt_written_refs.append(preview_ref)
            if ela_raw:
                ela_ref = await store_artifact(
                    ela_raw,
                    content_type="image/png",
                    artifact_kind="ela",
                )
                stored_artifacts["ela"] = ela_ref
                attempt_written_refs.append(ela_ref)
            noise_raw = raw_artifact_bytes.get("noise_residual")
            if noise_raw:
                noise_ref = await store_artifact(
                    noise_raw,
                    content_type="image/png",
                    artifact_kind="noise_residual",
                )
                stored_artifacts["noise_residual"] = noise_ref
                attempt_written_refs.append(noise_ref)
                response_visualizations["noise_residual_heatmap"] = encode_data_uri(noise_raw, "image/png")
            cm_raw = raw_artifact_bytes.get("copy_move_overlay")
            if cm_raw:
                cm_ref = await store_artifact(
                    cm_raw,
                    content_type="image/png",
                    artifact_kind="copy_move_overlay",
                )
                stored_artifacts["copy_move_overlay"] = cm_ref
                attempt_written_refs.append(cm_ref)
                response_visualizations["copy_move_overlay"] = encode_data_uri(cm_raw, "image/png")
        elif isinstance(forensics_block, dict) and isinstance(forensics_block.get("visualizations"), dict):
            viz_block = forensics_block.pop("visualizations")
            response_visualizations = dict(viz_block)

            preview_uri = viz_block.get("image_preview")
            if isinstance(preview_uri, str) and preview_uri.startswith("data:"):
                preview_raw, preview_mime = uri_decoder(preview_uri)
                preview_ref = await store_artifact(
                    preview_raw,
                    content_type=preview_mime,
                    artifact_kind="preview",
                )
                stored_artifacts["preview"] = preview_ref
                attempt_written_refs.append(preview_ref)

            ela_uri = viz_block.get("ela_heatmap")
            if isinstance(ela_uri, str) and ela_uri.startswith("data:"):
                ela_raw, ela_mime = uri_decoder(ela_uri)
                ela_ref = await store_artifact(
                    ela_raw,
                    content_type=ela_mime,
                    artifact_kind="ela",
                )
                stored_artifacts["ela"] = ela_ref
                attempt_written_refs.append(ela_ref)

        ingestion = {
            "original_sha256": hashes["sha256"],
            "original_size_bytes": len(content),
            "detected_mime_type": detected_type,
            "sanitized_filename": filename,
            "uploaded_at_utc": uploaded_at.isoformat(),
            "analyzed_at_utc": analyzed_at.isoformat(),
            "original_retained": retain_original,
            "preview_sha256": artifact_hashes.get("preview_sha256"),
            "ela_sha256": artifact_hashes.get("ela_sha256"),
            "noise_residual_sha256": artifact_hashes.get("noise_residual_sha256"),
            "copy_move_overlay_sha256": artifact_hashes.get("copy_move_overlay_sha256"),
            "processing_software": "VeriShade AI",
            "engine_version": cfg.VERSION,
            "c2pa_sdk_version": "0.39.0",
            "analysis_basis_note": (
                "Initial SHA-256 fingerprinting, metadata extraction, C2PA verification, and ELA ran on the original uploaded bytes. "
                + (
                    "The original upload and derived artifacts are stored in the Evidence Artifact Vault with distinct SHA-256 digests."
                    if retain_original
                    else "Original uploads are not retained; only the derived 1200px JPEG preview (and PNG ELA artifact where applicable) is stored in the Evidence Artifact Vault, and any later external web image discovery searches that derived preview."
                )
            ),
        }

        from app.services.relationship_lifecycle import compute_provenance_ref_keys
        from app.services.web_image_discovery import discovery_configuration

        if isinstance(provenance, dict):
            ref_keys = compute_provenance_ref_keys(provenance)
            if ref_keys:
                provenance["normalized_ref_keys"] = ref_keys

        result = AnalysisResult(
            _id=file_id,
            owner_id=user.id,
            case_id=clean_case_id,
            filename=filename,
            file_type=metadata.get("mime_type") or declared_content_type,
            upload_timestamp=uploaded_at,
            trust_score=trust_score,
            processed_time=processed_time,
            verdict=verdict,
            evidence_chain=evidence_chain,
            transformations=[],
            metadata=metadata,
            ingestion=ingestion,
            artifacts=stored_artifacts,
            correlation=correlation,
            provenance=provenance,
            discovery=discovery_configuration(),
        )

        # Verify active worker lease fence immediately before publishing to db.analyses (C1/C2).
        if pre_persist_fence is not None:
            await pre_persist_fence()

        recovered_canonical_doc: dict[str, Any] | None = None
        try:
            insert_result = await db.analyses.insert_one(result.model_dump(by_alias=True))
        except DuplicateKeyError:
            # M1/C4: A prior attempt already persisted this deterministic investigation_id.
            # Roll back ONLY this attempt's newly written vault objects (never canonical artifacts),
            # load and validate the canonical record, and continue into idempotent side effects.
            await rollback_stored_refs(attempt_written_refs)
            attempt_written_refs.clear()
            existing = await db.analyses.find_one({"_id": file_id})
            if existing is None or existing.get("owner_id") != user.id:
                raise HTTPException(
                    status_code=409,
                    detail="Canonical investigation record could not be validated during duplicate recovery.",
                )
            recovered_canonical_doc = existing
            insert_result = None
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)

        if (
            recovered_canonical_doc is None
            and insert_result is not None
            and getattr(insert_result, "acknowledged", True) is False
        ):
            raise HTTPException(
                status_code=503,
                detail="Investigation record could not be durably persisted by the database.",
            )
    except Exception:
        await rollback_stored_refs(attempt_written_refs)
        raise

    checkpoints = completion_checkpoints or {}
    canonical_doc = recovered_canonical_doc or result.model_dump(by_alias=True)
    canonical_filename = str(canonical_doc.get("filename") or filename)
    canonical_detected_type = str(
        (canonical_doc.get("ingestion") or {}).get("detected_mime_type") or detected_type
    )
    canonical_sha256 = str(
        (canonical_doc.get("ingestion") or {}).get("original_sha256") or hashes["sha256"]
    )
    canonical_provenance_state = (canonical_doc.get("provenance") or {}).get("state")

    if linked_case is not None and clean_case_id and not checkpoints.get("case_history_recorded"):
        action_entry: dict[str, Any] = {
            "timestamp": utc_now(),
            "actor_id": user.id,
            "actor_email": user.email,
            "action": "investigation_uploaded",
            "detail": f"Uploaded '{canonical_filename}' ({file_id}) into case."[:500],
        }
        if case_history_event_id:
            action_entry["event_id"] = case_history_event_id
            try:
                await db.cases.update_one(
                    {
                        "_id": clean_case_id,
                        "owner_id": user.id,
                        "history.event_id": {"$ne": case_history_event_id},
                    },
                    {
                        "$push": {"history": {"$each": [action_entry], "$slice": -200}},
                        "$set": {"updated_at": analyzed_at},
                    },
                )
            except DB_EXCEPTIONS:
                pass
        elif recovered_canonical_doc is None:
            history = list(linked_case.get("history") or [])
            history.append(action_entry)
            try:
                await db.cases.update_one(
                    {"_id": clean_case_id, "owner_id": user.id},
                    {"$set": {"history": history[-200:], "updated_at": analyzed_at}},
                )
            except DB_EXCEPTIONS:
                pass

    if linked_case is not None and clean_case_id:
        from app.services.relationship_lifecycle import invalidate_case_relationships_for_evidence_added

        await invalidate_case_relationships_for_evidence_added(
            db, user.id, clean_case_id, file_id, reason="evidence_uploaded"
        )

    if not checkpoints.get("audit_recorded") and (
        recovered_canonical_doc is None or bool(audit_dedupe_key)
    ):
        audit_kwargs: dict[str, Any] = {
            "action": "investigation.create",
            "resource_type": "investigation",
            "resource_id": file_id,
            "actor": user,
            "request": request,
            "details": {
                "filename": canonical_filename,
                "detected_mime_type": canonical_detected_type,
                "original_sha256": canonical_sha256,
                "provenance_state": canonical_provenance_state,
                "case_id": clean_case_id,
            },
        }
        if audit_dedupe_key:
            audit_kwargs["dedupe_key"] = audit_dedupe_key
        await record_audit_event(**audit_kwargs)

    logger.info(
        "Forensic pipeline execution completed",
        extra={
            "event": "pipeline.forensic_completed",
            "investigation_id": file_id,
            "actor_id": user.id,
            "duration_ms": round(processed_time * 1000.0, 2),
            "outcome": "success",
        },
    )
    sanitized_payload = sanitize_analysis_doc_for_response(
        canonical_doc,
        hydrated_visualizations=response_visualizations,
    )
    return AnalysisResult(**sanitized_payload)
