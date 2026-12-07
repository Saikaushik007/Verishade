from datetime import datetime, timezone
import logging
from pathlib import Path
import time
import uuid

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response

from app.core.config import get_settings
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.models.analysis import AnalysisResult, EvidenceItem
from app.models.security import UserPublic
from app.routers.auth import get_current_user
from app.routers.cases import make_case_action
from app.services.access_control import fetch_authorized_investigation
from app.services.artifact_vault import (
    ALLOWED_ARTIFACT_KINDS,
    decode_data_uri,
    delete_investigation_artifacts,
    encode_data_uri,
    list_artifact_descriptors,
    public_artifacts_map,
    resolve_visualizations_for_doc,
    retrieve_verified_artifact,
    rollback_stored_refs,
    sanitize_analysis_doc_for_response,
    store_artifact,
)
from app.services.audit_logger import record_audit_event
from app.services.image_forensics import analyze_image
from app.services.pagination import (
    apply_keyset_filter,
    build_descending_keyset_clause,
    compute_filter_fingerprint,
    decode_cursor,
    encode_cursor,
    format_sort_spec,
    set_next_cursor_header,
)
from app.services.rate_limiter import enforce_rate_limit
from app.services.retention_hold import ensure_investigation_not_under_hold
from app.services.upload_stream import stream_upload_with_hashes

router = APIRouter()
logger = logging.getLogger(__name__)

SUPPORTED_IMAGE_MIME_TYPES: tuple[str, ...] = (
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
)


@router.post("/scan", response_model=AnalysisResult)
async def scan_file(
    request: Request,
    file: UploadFile = File(...),
    case_id: str | None = Form(default=None),
    user: UserPublic = Depends(get_current_user),
):
    if not file:
        raise HTTPException(status_code=400, detail="No file uploaded")

    cfg = get_settings()
    await enforce_rate_limit(
        scope="scan_user",
        subject=user.id,
        limit=cfg.VERISHADE_SCAN_RATE_LIMIT_PER_MINUTE,
        window_seconds=60,
        detail="Upload rate limit reached. Please wait briefly before starting another investigation.",
    )

    # Validate by filename and size before running any parsers.
    allowed_extensions = {
        ".jpg", ".jpeg", ".png", ".webp", ".gif",
        ".mp4", ".mov", ".webm",
        ".mp3", ".wav", ".m4a",
        ".pdf", ".docx",
    }
    filename = Path((file.filename or "uploaded-file").replace("\\", "/")).name[:255]
    suffix = Path(filename).suffix.lower()
    if suffix not in allowed_extensions:
        raise HTTPException(status_code=415, detail="Unsupported file extension")

    # Require active persistence before accepting an upload.
    db = await mongodb.require_db()
    clean_case_id = (case_id or "").strip()[:120] or None
    linked_case = None
    if clean_case_id:
        try:
            linked_case = await db.cases.find_one({"_id": clean_case_id})
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        if not linked_case or linked_case.get("owner_id") != user.id:
            raise HTTPException(status_code=404, detail="Selected investigation case was not found.")
        if linked_case.get("status") == "archived":
            raise HTTPException(
                status_code=400,
                detail="Reopen an archived case before uploading new evidence into it.",
            )

    max_upload_bytes = cfg.VERISHADE_MAX_UPLOAD_BYTES
    file_id = str(uuid.uuid4())
    content_type = file.content_type
    uploaded_at = datetime.now(timezone.utc)

    start_time = time.time()
    content, hashes, _upload_size = await stream_upload_with_hashes(
        file,
        max_bytes=max_upload_bytes,
    )

    # Extract Metadata
    from app.services.metadata import metadata_extractor
    try:
        metadata = metadata_extractor.extract(content, filename)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="The file could not be safely parsed") from exc
    detected_type = metadata.get("mime_type", "application/octet-stream")
    if suffix in {".jpg", ".jpeg", ".png", ".webp", ".gif"} and not detected_type.startswith("image/"):
        raise HTTPException(status_code=415, detail="The file contents do not match an image format")
    if suffix in {".mp4", ".mov", ".webm"} and not detected_type.startswith("video/"):
        raise HTTPException(status_code=415, detail="The file contents do not match a video format")
    if suffix in {".mp3", ".wav", ".m4a"} and not detected_type.startswith("audio/"):
        raise HTTPException(status_code=415, detail="The file contents do not match an audio format")
    if suffix == ".pdf" and detected_type != "application/pdf":
        raise HTTPException(status_code=415, detail="The file contents do not match a PDF")
    if suffix == ".docx":
        import zipfile
        from io import BytesIO
        if not zipfile.is_zipfile(BytesIO(content)):
            raise HTTPException(status_code=415, detail="The file contents do not match a DOCX document")
        with zipfile.ZipFile(BytesIO(content)) as docx:
            names = set(docx.namelist())
        if "[Content_Types].xml" not in names or "word/document.xml" not in names:
            raise HTTPException(status_code=415, detail="The uploaded ZIP file is not a valid DOCX document")
    metadata["hashes"] = hashes

    # Provenance is a separate assessment. It never raises the factual trust score.
    from app.services.provenance_verifier import verify_provenance
    provenance = await verify_provenance(content, detected_type)

    observations = None
    correlation = {}
    artifact_hashes: dict[str, str | None] = {"preview_sha256": None, "ela_sha256": None}
    raw_artifact_bytes: dict[str, bytes | None] | None = None
    if detected_type.startswith("image/"):
        # Scope local similarity strictly to the authenticated owner's investigations
        # so cross-user filenames and investigation IDs can never leak.
        try:
            cursor = db.analyses.find(
                {"owner_id": user.id, "file_type": {"$in": list(SUPPORTED_IMAGE_MIME_TYPES)}},
                {"_id": 1, "filename": 1, "metadata.hashes.sha256": 1, "metadata.forensics.perceptual_hash": 1},
            ).sort([("upload_timestamp", -1), ("_id", -1)]).limit(300)
            prior_records = await cursor.to_list(length=300)
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        try:
            image_result = await run_in_threadpool(
                analyze_image,
                content,
                hashes["sha256"],
                prior_records,
                include_data_uris=False,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=422, detail="Image forensic analysis failed safely") from exc
        observations = image_result.pop("findings")
        raw_artifact_bytes = image_result.pop("artifact_bytes", None)
        artifact_hashes = image_result.get("artifact_hashes") or artifact_hashes
        metadata["forensics"] = image_result

    # Trust Engine Evaluation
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
    processed_time = time.time() - start_time

    # Stage 6.2 — Persist binary artifacts in the Evidence Artifact Vault outside MongoDB.
    # Original uploads are retained only when VERISHADE_RETAIN_ORIGINALS=true.
    retain_original = bool(cfg.VERISHADE_RETAIN_ORIGINALS)
    stored_artifacts: dict[str, dict] = {}
    stored_refs_for_rollback: list[dict] = []
    response_visualizations: dict[str, str | None] | None = None

    try:
        if retain_original:
            original_ref = await store_artifact(
                content,
                content_type=detected_type or (content_type or "application/octet-stream"),
                artifact_kind="original",
            )
            stored_artifacts["original"] = original_ref
            stored_refs_for_rollback.append(original_ref)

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
                stored_refs_for_rollback.append(preview_ref)
            if ela_raw:
                ela_ref = await store_artifact(
                    ela_raw,
                    content_type="image/png",
                    artifact_kind="ela",
                )
                stored_artifacts["ela"] = ela_ref
                stored_refs_for_rollback.append(ela_ref)
        elif isinstance(forensics_block, dict) and isinstance(forensics_block.get("visualizations"), dict):
            viz_block = forensics_block.pop("visualizations")
            response_visualizations = dict(viz_block)

            preview_uri = viz_block.get("image_preview")
            if isinstance(preview_uri, str) and preview_uri.startswith("data:"):
                preview_raw, preview_mime = decode_data_uri(preview_uri)
                preview_ref = await store_artifact(
                    preview_raw,
                    content_type=preview_mime,
                    artifact_kind="preview",
                )
                stored_artifacts["preview"] = preview_ref
                stored_refs_for_rollback.append(preview_ref)

            ela_uri = viz_block.get("ela_heatmap")
            if isinstance(ela_uri, str) and ela_uri.startswith("data:"):
                ela_raw, ela_mime = decode_data_uri(ela_uri)
                ela_ref = await store_artifact(
                    ela_raw,
                    content_type=ela_mime,
                    artifact_kind="ela",
                )
                stored_artifacts["ela"] = ela_ref
                stored_refs_for_rollback.append(ela_ref)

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

        from app.services.web_image_discovery import discovery_configuration
        result = AnalysisResult(
            _id=file_id,
            owner_id=user.id,
            case_id=clean_case_id,
            filename=filename,
            file_type=metadata.get("mime_type") or content_type,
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

        try:
            insert_result = await db.analyses.insert_one(result.model_dump(by_alias=True))
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        if insert_result is not None and getattr(insert_result, "acknowledged", True) is False:
            raise HTTPException(
                status_code=503,
                detail="Investigation record could not be durably persisted by the database.",
            )
    except Exception:
        await rollback_stored_refs(stored_refs_for_rollback)
        raise

    if linked_case is not None and clean_case_id:
        history = list(linked_case.get("history") or [])
        history.append(
            make_case_action(
                user,
                "investigation_uploaded",
                f"Uploaded '{filename}' ({file_id}) into case.",
            )
        )
        try:
            await db.cases.update_one(
                {"_id": clean_case_id, "owner_id": user.id},
                {"$set": {"history": history[-200:], "updated_at": analyzed_at}},
            )
        except DB_EXCEPTIONS:
            pass

    await record_audit_event(
        action="investigation.create",
        resource_type="investigation",
        resource_id=file_id,
        actor=user,
        request=request,
        details={
            "filename": filename,
            "detected_mime_type": detected_type,
            "original_sha256": hashes["sha256"],
            "provenance_state": provenance.get("state"),
            "case_id": clean_case_id,
        },
    )
    logger.info(
        "Forensic investigation scan completed",
        extra={
            "event": "route.scan_completed",
            "investigation_id": file_id,
            "actor_id": user.id,
            "duration_ms": round(processed_time * 1000.0, 2),
            "outcome": "success",
        },
    )
    sanitized_payload = sanitize_analysis_doc_for_response(
        result.model_dump(by_alias=True),
        hydrated_visualizations=response_visualizations,
    )
    return AnalysisResult(**sanitized_payload)


@router.get("/scan/{scan_id}", response_model=AnalysisResult)
async def get_scan_result(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="read",
    )
    hydrated_viz = await resolve_visualizations_for_doc(doc, request=request, actor=user)
    sanitized = sanitize_analysis_doc_for_response(doc, hydrated_visualizations=hydrated_viz)
    return AnalysisResult(**sanitized)


@router.get("/scans", response_model=list[AnalysisResult])
async def list_scans(
    response: Response,
    limit: int = 10,
    case_id: str | None = None,
    cursor: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    db = await mongodb.require_db()
    limit = max(1, min(limit, 100))
    base_query: dict[str, object] = {"owner_id": user.id}
    cleaned_case_id: str | None = None
    if case_id is not None:
        cleaned = case_id.strip()[:120]
        cleaned_case_id = cleaned if cleaned else None
        base_query["case_id"] = cleaned_case_id

    sort_fields = [("upload_timestamp", -1), ("_id", -1)]
    sort_spec = format_sort_spec(sort_fields)
    flt = compute_filter_fingerprint(
        {"case_id_filter_set": case_id is not None, "case_id": cleaned_case_id}
    )

    query: dict[str, object] = base_query
    if cursor is not None:
        decoded = decode_cursor(
            cursor,
            user_id=user.id,
            endpoint="scans",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
            allow_legacy_id=True,
        )
        query = apply_keyset_filter(
            base_query,
            build_descending_keyset_clause("upload_timestamp", decoded),
        )

    try:
        db_cursor = db.analyses.find(query, {
            "metadata.forensics.visualizations": 0,
            "provenance.assertions": 0,
            "provenance.validation_entries": 0,
            "discovery.sources": 0,
            "discovery.matches": 0,
            "discovery.timeline": 0,
            "discovery.context_analysis": 0,
            "discovery.cross_source_correlation": 0,
        }).sort(sort_fields).limit(limit + 1)
        docs = await db_cursor.to_list(length=limit + 1)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    has_more = len(docs) > limit
    page_docs = docs[:limit]
    if has_more and page_docs:
        last_doc = page_docs[-1]
        next_cursor = encode_cursor(
            user_id=user.id,
            endpoint="scans",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
            timestamp=last_doc["upload_timestamp"],
            record_id=str(last_doc["_id"]),
            allow_legacy_id=True,
        )
        set_next_cursor_header(response, next_cursor)

    return [AnalysisResult(**sanitize_analysis_doc_for_response(doc)) for doc in page_docs]


@router.delete("/scan/{scan_id}")
async def delete_scan(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="delete",
        allow_elevated_admin=False,
    )
    db = await mongodb.require_db()
    await ensure_investigation_not_under_hold(
        db,
        doc,
        action="delete_investigation",
        actor=user,
        request=request,
    )
    try:
        del_res = await db.analyses.delete_one({"_id": scan_id, "owner_id": user.id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if del_res is not None and getattr(del_res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Evidence deletion was not acknowledged.")

    removed_vault_objects = await delete_investigation_artifacts(doc)

    linked_case_id = doc.get("case_id")
    if linked_case_id and getattr(db, "cases", None) is not None:
        try:
            case_doc = await db.cases.find_one({"_id": linked_case_id, "owner_id": user.id})
            if case_doc:
                history = list(case_doc.get("history") or [])
                history.append(
                    make_case_action(
                        user,
                        "investigation_deleted",
                        f"Deleted investigation '{doc.get('filename', scan_id)}' ({scan_id}).",
                    )
                )
                await db.cases.update_one(
                    {"_id": linked_case_id, "owner_id": user.id},
                    {"$set": {"history": history[-200:], "updated_at": datetime.now(timezone.utc)}},
                )
        except DB_EXCEPTIONS:
            pass

    await record_audit_event(
        action="investigation.delete",
        resource_type="investigation",
        resource_id=scan_id,
        actor=user,
        request=request,
        details={
            "filename": doc.get("filename"),
            "original_sha256": doc.get("ingestion", {}).get("original_sha256")
            or doc.get("metadata", {}).get("hashes", {}).get("sha256"),
            "removed_vault_objects": removed_vault_objects,
        },
        require_acknowledged=True,
    )
    return {"id": scan_id, "state": "deleted"}


@router.get("/scan/{scan_id}/status")
async def get_scan_status(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="status",
    )
    return {"id": scan_id, "status": "completed"}


@router.get("/scan/{scan_id}/evidence")
async def get_scan_evidence(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="evidence",
    )
    result = AnalysisResult(**doc)
    return {"id": scan_id, "evidence_chain": result.evidence_chain, "correlation": result.correlation}


@router.get("/provenance/{scan_id}")
async def get_provenance(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="provenance_read",
    )
    result = AnalysisResult(**doc)
    return {"id": scan_id, "provenance": result.provenance}


@router.get("/provenance/{scan_id}/manifest")
async def get_provenance_manifest(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="provenance_manifest",
    )
    provenance = doc.get("provenance") or {}
    return {
        "id": scan_id,
        "state": provenance.get("state"),
        "active_manifest": provenance.get("active_manifest"),
        "manifest_count": provenance.get("manifest_count", 0),
        "spec_version": provenance.get("spec_version"),
        "signature": provenance.get("signature", {}),
        "creators": provenance.get("creators", []),
        "assertions": provenance.get("assertions", []),
        "ingredients": provenance.get("ingredients", []),
    }


@router.get("/provenance/{scan_id}/timeline")
async def get_provenance_timeline(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="provenance_timeline",
    )
    provenance = doc.get("provenance") or {}
    return {"id": scan_id, "timeline": provenance.get("timeline", [])}


@router.get("/provenance/{scan_id}/validation")
async def get_provenance_validation(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="provenance_validation",
    )
    provenance = doc.get("provenance") or {}
    return {
        "id": scan_id,
        "state": provenance.get("state"),
        "validation_state": provenance.get("validation_state"),
        "signature_status": provenance.get("signature_status", "not_reported"),
        "spec_version": provenance.get("spec_version"),
        "signer_trust": provenance.get("signer_trust", "unknown"),
        "certificate_status": provenance.get("certificate_status", "not_reported"),
        "timestamp_status": provenance.get("timestamp_status", "not_reported"),
        "binding_status": provenance.get("binding_status", "unknown"),
        "validation_entries": provenance.get("validation_entries", []),
        "limitations": provenance.get("limitations", []),
        "message": provenance.get("message"),
    }


@router.get("/scan/{scan_id}/similarity")
async def get_scan_similarity(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="similarity",
    )
    return {"id": scan_id, "matches": doc.get("metadata", {}).get("forensics", {}).get("similarity_matches", [])}


@router.get("/scan/{scan_id}/visualizations")
async def get_scan_visualizations(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="visualizations",
    )
    visualizations = await resolve_visualizations_for_doc(doc, request=request, actor=user)
    if not visualizations:
        raise HTTPException(status_code=404, detail="No image visualizations are available for this investigation")
    return visualizations


@router.get("/scan/{scan_id}/artifacts")
async def list_scan_artifacts(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="artifacts_list",
    )
    return {
        "id": scan_id,
        "artifacts": list_artifact_descriptors(doc),
    }


@router.get("/scan/{scan_id}/artifacts/{artifact_kind}")
async def download_scan_artifact(
    scan_id: str,
    artifact_kind: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    normalized_kind = (artifact_kind or "").strip().lower()
    if normalized_kind not in ALLOWED_ARTIFACT_KINDS:
        raise HTTPException(
            status_code=400,
            detail="Invalid artifact kind. Expected one of: original, preview, ela.",
        )

    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action=f"artifact_download.{normalized_kind}",
    )
    raw_bytes, meta = await retrieve_verified_artifact(
        doc,
        normalized_kind,  # type: ignore[arg-type]
        request=request,
        actor=user,
    )
    ext_map = {
        "image/jpeg": "jpg",
        "image/png": "png",
        "image/webp": "webp",
        "image/gif": "gif",
        "application/pdf": "pdf",
    }
    ext = ext_map.get(meta["content_type"], "bin")
    safe_download_name = f"verishade-{normalized_kind}.{ext}"

    return Response(
        content=raw_bytes,
        media_type=meta["content_type"],
        headers={
            "Content-Disposition": f'attachment; filename="{safe_download_name}"',
            "X-Artifact-SHA256": meta["sha256"],
            "X-Storage-Mode": meta["storage_mode"],
            "Cache-Control": "private, no-store",
        },
    )


@router.get("/scan/{scan_id}/report")
async def generate_report(
    scan_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="report_download",
    )
    result = AnalysisResult(**doc)

    from app.services.report import create_pdf_report
    pdf_content = create_pdf_report(result)

    await record_audit_event(
        action="report.download",
        resource_type="investigation",
        resource_id=scan_id,
        actor=user,
        request=request,
        details={"filename": result.filename},
    )
    return Response(
        content=pdf_content,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=report_{scan_id}.pdf"},
    )
