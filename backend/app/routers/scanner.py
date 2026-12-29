from datetime import datetime, timezone
import logging
import time
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import Response

from app.core.config import get_settings
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.models.analysis import AnalysisResult
from app.models.security import UserPublic
from app.routers.auth import get_current_user
from app.routers.cases import make_case_action
from app.services.access_control import (
    fetch_authorized_investigation,
    fetch_authorized_investigation_with_context,
)
from app.services.artifact_vault import (
    ALLOWED_ARTIFACT_KINDS,
    decode_data_uri,
    delete_investigation_artifacts,
    list_artifact_descriptors,
    resolve_visualizations_for_doc,
    retrieve_verified_artifact,
    sanitize_analysis_doc_for_response,
)
from app.services.audit_logger import record_audit_event
from app.services.forensic_pipeline import (
    SUPPORTED_IMAGE_MIME_TYPES,
    run_forensic_pipeline,
    sanitize_upload_filename,
)
from app.services.package_signing import (
    PackageSigningConfigError,
    PackageSigningStatusResponse,
    get_active_public_key_download,
    get_package_signing_status,
)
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
from app.services.validation_summary import (
    ForensicValidationSummaryResponse,
    get_forensic_validation_summary,
)

router = APIRouter()
logger = logging.getLogger(__name__)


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
    filename, suffix = sanitize_upload_filename(file.filename)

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
    uploaded_at = datetime.now(timezone.utc)
    start_time = time.time()
    content, hashes, _upload_size = await stream_upload_with_hashes(
        file,
        max_bytes=max_upload_bytes,
    )

    result = await run_forensic_pipeline(
        db=db,
        user=user,
        content=content,
        hashes=hashes,
        filename=filename,
        suffix=suffix,
        declared_content_type=file.content_type,
        clean_case_id=clean_case_id,
        linked_case=linked_case,
        uploaded_at=uploaded_at,
        request=request,
        start_time=start_time,
        decode_uri_fn=decode_data_uri,
    )
    logger.info(
        "Forensic investigation scan completed",
        extra={
            "event": "route.scan_completed",
            "investigation_id": result.id,
            "actor_id": user.id,
            "duration_ms": round(result.processed_time * 1000.0, 2),
            "outcome": "success",
        },
    )
    return result


async def _filter_case_scoped_similarity_matches(
    db: Any,
    raw_matches: Any,
    *,
    owner_id: str | None,
    case_id: str | None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Filter stored similarity matches to investigations strictly belonging to (owner_id, case_id) in one query."""
    if not isinstance(raw_matches, list) or not raw_matches or not owner_id or not case_id:
        return []
    bounded_limit = max(1, min(int(limit), 50))
    candidate_ids: list[str] = []
    seen: set[str] = set()
    for item in raw_matches:
        if not isinstance(item, dict):
            continue
        inv_id = item.get("investigation_id")
        if isinstance(inv_id, str) and inv_id and inv_id not in seen:
            seen.add(inv_id)
            candidate_ids.append(inv_id)
    if not candidate_ids:
        return []

    try:
        rows = (
            await db.analyses.find(
                {"_id": {"$in": candidate_ids}, "owner_id": owner_id, "case_id": case_id},
                {"_id": 1},
            )
            .limit(len(candidate_ids))
            .to_list(length=len(candidate_ids))
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    allowed_ids = {str(r["_id"]) for r in rows if isinstance(r, dict) and r.get("_id") is not None}
    filtered = [
        item
        for item in raw_matches
        if isinstance(item, dict) and str(item.get("investigation_id") or "") in allowed_ids
    ]
    return filtered[:bounded_limit]


@router.get("/scan/{scan_id}", response_model=AnalysisResult)
async def get_scan_result(
    scan_id: str,
    request: Request,
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    ctx = await fetch_authorized_investigation_with_context(
        scan_id,
        user=user,
        request=request,
        action="read",
        allow_case_collaborator=True,
        expected_case_id=case_id,
    )
    hydrated_viz = await resolve_visualizations_for_doc(ctx.doc, request=request, actor=user)
    sanitized = sanitize_analysis_doc_for_response(ctx.doc, hydrated_visualizations=hydrated_viz)
    if ctx.via_collaborator:
        forensics = sanitized.get("metadata", {}).get("forensics")
        if isinstance(forensics, dict) and isinstance(forensics.get("similarity_matches"), list):
            db = await mongodb.require_db()
            forensics["similarity_matches"] = await _filter_case_scoped_similarity_matches(
                db,
                forensics["similarity_matches"],
                owner_id=ctx.owner_id,
                case_id=ctx.case_id,
            )
    return AnalysisResult(**sanitized)


@router.post("/scan/{scan_id}/verify-integrity")
async def verify_scan_integrity(
    scan_id: str,
    request: Request,
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    """Re-verify stored vault artifact SHA-256 digests against ingestion records."""
    from datetime import datetime, timezone
    from app.services.artifact_vault import verify_artifact_integrity

    ctx = await fetch_authorized_investigation_with_context(
        scan_id,
        user=user,
        request=request,
        action="verify_integrity",
        allow_case_collaborator=True,
        expected_case_id=case_id,
    )
    doc = ctx.doc
    original_check = await verify_artifact_integrity(doc, "original")
    preview_check = await verify_artifact_integrity(doc, "preview")
    verified_at = datetime.now(timezone.utc).isoformat()

    statuses = {original_check["status"], preview_check["status"]}
    if "mismatch" in statuses:
        status = "mismatch"
    elif original_check["status"] == "verified" and preview_check["status"] in ("verified", "unavailable") and not preview_check["present"]:
        status = "verified"
    elif original_check["status"] == "verified" and preview_check["status"] == "verified":
        status = "verified"
    elif not original_check["present"] and preview_check["status"] == "verified":
        status = "original_not_retained_preview_verified"
    elif "unverifiable" in statuses and "verified" not in statuses:
        status = "unverifiable"
    else:
        status = "unavailable"

    await record_audit_event(
        action="investigation.verify_integrity",
        resource_type="investigation",
        resource_id=scan_id,
        actor=user,
        request=request,
        details={"status": status, "via_collaborator": ctx.via_collaborator, "case_id": ctx.case_id},
    )

    return {
        "investigation_id": scan_id,
        "status": status,
        "verified_at": verified_at,
        "original": original_check,
        "preview": preview_check,
        "epistemic_note": "Cryptographic hash verification establishes byte identity of stored artifacts, not image authenticity.",
    }


@router.get("/scan/{scan_id}/custody-ledger")
async def get_scan_custody_ledger(
    scan_id: str,
    request: Request,
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    """Return chronological chain-of-custody ledger and hash-chain verification status."""
    from app.services.audit_logger import verify_investigation_ledger

    await fetch_authorized_investigation_with_context(
        scan_id,
        user=user,
        request=request,
        action="read_custody_ledger",
        allow_case_collaborator=True,
        expected_case_id=case_id,
    )
    db = await mongodb.require_db()
    return await verify_investigation_ledger(db, scan_id)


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
    if linked_case_id:
        from app.services.relationship_lifecycle import invalidate_case_relationships_for_evidence_removed

        await invalidate_case_relationships_for_evidence_removed(
            db, user.id, str(linked_case_id), scan_id, reason="evidence_deleted"
        )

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
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="status",
        allow_case_collaborator=True,
        expected_case_id=case_id,
    )
    return {"id": scan_id, "status": "completed"}


@router.get("/scan/{scan_id}/evidence")
async def get_scan_evidence(
    scan_id: str,
    request: Request,
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    ctx = await fetch_authorized_investigation_with_context(
        scan_id,
        user=user,
        request=request,
        action="evidence",
        allow_case_collaborator=True,
        expected_case_id=case_id,
    )
    sanitized = sanitize_analysis_doc_for_response(ctx.doc)
    result = AnalysisResult(**sanitized)
    return {"id": scan_id, "evidence_chain": result.evidence_chain, "correlation": result.correlation}


@router.get("/provenance/{scan_id}")
async def get_provenance(
    scan_id: str,
    request: Request,
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    ctx = await fetch_authorized_investigation_with_context(
        scan_id,
        user=user,
        request=request,
        action="provenance_read",
        allow_case_collaborator=True,
        expected_case_id=case_id,
    )
    sanitized = sanitize_analysis_doc_for_response(ctx.doc)
    result = AnalysisResult(**sanitized)
    return {"id": scan_id, "provenance": result.provenance}


@router.get("/provenance/{scan_id}/manifest")
async def get_provenance_manifest(
    scan_id: str,
    request: Request,
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="provenance_manifest",
        allow_case_collaborator=True,
        expected_case_id=case_id,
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
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="provenance_timeline",
        allow_case_collaborator=True,
        expected_case_id=case_id,
    )
    provenance = doc.get("provenance") or {}
    return {"id": scan_id, "timeline": provenance.get("timeline", [])}


@router.get("/provenance/{scan_id}/validation")
async def get_provenance_validation(
    scan_id: str,
    request: Request,
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="provenance_validation",
        allow_case_collaborator=True,
        expected_case_id=case_id,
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
    case_id: str | None = None,
    limit: int = 50,
    user: UserPublic = Depends(get_current_user),
):
    ctx = await fetch_authorized_investigation_with_context(
        scan_id,
        user=user,
        request=request,
        action="similarity",
        allow_case_collaborator=True,
        expected_case_id=case_id,
    )
    bounded_limit = max(1, min(int(limit), 50))
    raw_matches = ctx.doc.get("metadata", {}).get("forensics", {}).get("similarity_matches", [])
    if ctx.via_collaborator or (case_id is not None and case_id.strip()):
        db = await mongodb.require_db()
        matches = await _filter_case_scoped_similarity_matches(
            db,
            raw_matches,
            owner_id=ctx.owner_id,
            case_id=ctx.case_id,
            limit=bounded_limit,
        )
    else:
        matches = list(raw_matches[:bounded_limit]) if isinstance(raw_matches, list) else []
    return {"id": scan_id, "matches": matches}


@router.get("/scan/{scan_id}/visualizations")
async def get_scan_visualizations(
    scan_id: str,
    request: Request,
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="visualizations",
        allow_case_collaborator=True,
        expected_case_id=case_id,
    )
    visualizations = await resolve_visualizations_for_doc(doc, request=request, actor=user)
    if not visualizations:
        raise HTTPException(status_code=404, detail="No image visualizations are available for this investigation")
    return visualizations


@router.get("/scan/{scan_id}/artifacts")
async def list_scan_artifacts(
    scan_id: str,
    request: Request,
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action="artifacts_list",
        allow_case_collaborator=True,
        expected_case_id=case_id,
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
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    normalized_kind = (artifact_kind or "").strip().lower()
    if normalized_kind not in ALLOWED_ARTIFACT_KINDS:
        allowed_list = ", ".join(sorted(ALLOWED_ARTIFACT_KINDS))
        raise HTTPException(
            status_code=400,
            detail=f"Invalid artifact kind. Expected one of: {allowed_list}.",
        )

    doc = await fetch_authorized_investigation(
        scan_id,
        user=user,
        request=request,
        action=f"artifact_download.{normalized_kind}",
        allow_case_collaborator=True,
        expected_case_id=case_id,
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
    case_id: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    ctx = await fetch_authorized_investigation_with_context(
        scan_id,
        user=user,
        request=request,
        action="report_download",
        allow_case_collaborator=True,
        expected_case_id=case_id,
    )
    sanitized = sanitize_analysis_doc_for_response(ctx.doc)
    result = AnalysisResult(**sanitized)

    from app.services.report import create_pdf_report
    pdf_content = create_pdf_report(result)

    safe_scan_id = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in str(scan_id))[:64] or "scan"
    await record_audit_event(
        action="report.download",
        resource_type="investigation",
        resource_id=scan_id,
        actor=user,
        target_user_id=ctx.owner_id,
        request=request,
        details={
            "filename": result.filename,
            "case_id": ctx.case_id,
            "actor_case_role": ctx.access_role,
        },
        require_acknowledged=True,
    )
    return Response(
        content=pdf_content,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="report_{safe_scan_id}.pdf"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/forensics/validation-summary", response_model=ForensicValidationSummaryResponse)
async def get_validation_summary(
    user: UserPublic = Depends(get_current_user),
):
    """Return the read-only forensic validation status, runtime flags, and documented limitations."""
    _ = user  # Enforces authenticated session via get_current_user
    return get_forensic_validation_summary()


@router.get("/forensics/package-signing", response_model=PackageSigningStatusResponse)
async def get_package_signing_configuration_status(
    user: UserPublic = Depends(get_current_user),
):
    """Return read-only Level 1/Level 2 package signing status without exposing secret key material."""
    _ = user  # Enforces authenticated session via get_current_user
    return get_package_signing_status()


@router.get("/forensics/package-signing/public-key")
async def download_package_signing_public_key(
    user: UserPublic = Depends(get_current_user),
):
    """Download the active RFC 8410 Ed25519 SPKI public key PEM when Level 2 signing is enabled."""
    _ = user  # Enforces authenticated session via get_current_user
    try:
        key_payload = get_active_public_key_download()
    except PackageSigningConfigError as exc:
        raise HTTPException(
            status_code=500,
            detail="Evidence package signing key configuration is invalid.",
        ) from exc

    if key_payload is None:
        raise HTTPException(
            status_code=404,
            detail="Level 2 Ed25519 package signing is not enabled.",
        )

    pem_bytes, safe_filename, safe_key_id, pub_sha256 = key_payload
    return Response(
        content=pem_bytes,
        media_type="application/x-pem-file; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-VeriShade-Signing-Key-Id": safe_key_id,
            "X-VeriShade-Signing-Key-SHA256": pub_sha256,
        },
    )
