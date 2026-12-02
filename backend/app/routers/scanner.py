from fastapi import APIRouter, UploadFile, File, HTTPException
from fastapi.concurrency import run_in_threadpool
from app.core.config import get_settings
from app.models.analysis import AnalysisResult, EvidenceItem
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from datetime import datetime, timezone
import uuid
from pathlib import Path

router = APIRouter()
from app.services.image_forensics import analyze_image

@router.post("/scan", response_model=AnalysisResult)
async def scan_file(file: UploadFile = File(...)):
    if not file:
        raise HTTPException(status_code=400, detail="No file uploaded")
    
    # Validate by filename and size before running any parsers. The server-side
    # limit protects direct API clients as well as the browser upload control.
    allowed_extensions = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".mp4", ".mov", ".webm", ".mp3", ".wav", ".m4a", ".pdf", ".docx"}
    filename = Path((file.filename or "uploaded-file").replace("\\", "/")).name[:255]
    suffix = Path(filename).suffix.lower()
    if suffix not in allowed_extensions:
        raise HTTPException(status_code=415, detail="Unsupported file extension")

    # Require active persistence before accepting an upload so VeriShade never
    # returns a 200 OK investigation whose record was silently dropped.
    db = await mongodb.require_db()
    max_upload_bytes = get_settings().VERISHADE_MAX_UPLOAD_BYTES

    # 1. Create initial record
    file_id = str(uuid.uuid4())
    content_type = file.content_type
    
    # Process file content
    import time
    start_time = time.time()
    content = await file.read(max_upload_bytes + 1)
    if not content:
        raise HTTPException(status_code=400, detail="The uploaded file is empty")
    if len(content) > max_upload_bytes:
        raise HTTPException(status_code=413, detail="Files must be 25 MB or smaller")
    
    # Calculate Hashes
    from app.services.fingerprint import calculate_hashes
    hashes = calculate_hashes(content)
    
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
    if detected_type.startswith("image/"):
        try:
            cursor = db.analyses.find(
                {"file_type": {"$regex": "^image/"}},
                {"_id": 1, "filename": 1, "metadata.hashes.sha256": 1, "metadata.forensics.perceptual_hash": 1},
            ).sort("upload_timestamp", -1).limit(300)
            prior_records = await cursor.to_list(length=300)
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        try:
            image_result = await run_in_threadpool(
                analyze_image, content, hashes["sha256"], prior_records
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=422, detail="Image forensic analysis failed safely") from exc
        observations = image_result.pop("findings")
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
    
    processed_time = time.time() - start_time
    
    # Build Analysis Result
    from app.services.web_image_discovery import discovery_configuration
    result = AnalysisResult(
        _id=file_id,
        filename=filename,
        file_type=metadata.get("mime_type") or content_type,
        upload_timestamp=datetime.now(timezone.utc),
        trust_score=trust_score,
        processed_time=processed_time,
        verdict=verdict,
        evidence_chain=evidence_chain,
        transformations=[],
        metadata=metadata,
        correlation=correlation,
        provenance=provenance,
        discovery=discovery_configuration(),
    )
    
    # Persist to MongoDB — never return success unless the write is acknowledged.
    try:
        insert_result = await db.analyses.insert_one(result.model_dump(by_alias=True))
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if insert_result is not None and getattr(insert_result, "acknowledged", True) is False:
        raise HTTPException(
            status_code=503,
            detail="Investigation record could not be durably persisted by the database.",
        )
    
    return result

@router.get("/scan/{scan_id}", response_model=AnalysisResult)
async def get_scan_result(scan_id: str):
    db = await mongodb.require_db()
    try:
        doc = await db.analyses.find_one({"_id": scan_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not doc:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return AnalysisResult(**doc)

@router.get("/scans", response_model=list[AnalysisResult])
async def list_scans(limit: int = 10):
    db = await mongodb.require_db()
    limit = max(1, min(limit, 100))
    try:
        cursor = db.analyses.find({}, {
            "metadata.forensics.visualizations": 0,
            "provenance.assertions": 0,
            "provenance.validation_entries": 0,
            "discovery.sources": 0,
            "discovery.matches": 0,
            "discovery.timeline": 0,
            "discovery.context_analysis": 0,
            "discovery.cross_source_correlation": 0,
        }).sort("upload_timestamp", -1).limit(limit)
        docs = await cursor.to_list(length=limit)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    return [AnalysisResult(**doc) for doc in docs]


@router.get("/scan/{scan_id}/status")
async def get_scan_status(scan_id: str):
    db = await mongodb.require_db()
    try:
        exists = await db.analyses.find_one({"_id": scan_id}, {"_id": 1})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not exists:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"id": scan_id, "status": "completed"}


@router.get("/scan/{scan_id}/evidence")
async def get_scan_evidence(scan_id: str):
    result = await get_scan_result(scan_id)
    return {"id": scan_id, "evidence_chain": result.evidence_chain, "correlation": result.correlation}


@router.get("/provenance/{scan_id}")
async def get_provenance(scan_id: str):
    result = await get_scan_result(scan_id)
    return {"id": scan_id, "provenance": result.provenance}


@router.get("/provenance/{scan_id}/manifest")
async def get_provenance_manifest(scan_id: str):
    result = await get_scan_result(scan_id)
    provenance = result.provenance
    return {"id": scan_id, "state": provenance.get("state"),
            "active_manifest": provenance.get("active_manifest"),
            "manifest_count": provenance.get("manifest_count", 0),
            "spec_version": provenance.get("spec_version"),
            "signature": provenance.get("signature", {}),
            "creators": provenance.get("creators", []),
            "assertions": provenance.get("assertions", []),
            "ingredients": provenance.get("ingredients", [])}


@router.get("/provenance/{scan_id}/timeline")
async def get_provenance_timeline(scan_id: str):
    result = await get_scan_result(scan_id)
    return {"id": scan_id, "timeline": result.provenance.get("timeline", [])}


@router.get("/provenance/{scan_id}/validation")
async def get_provenance_validation(scan_id: str):
    result = await get_scan_result(scan_id)
    provenance = result.provenance
    return {"id": scan_id, "state": provenance.get("state"),
            "validation_state": provenance.get("validation_state"),
            "signature_status": provenance.get("signature_status", "not_reported"),
            "spec_version": provenance.get("spec_version"),
            "signer_trust": provenance.get("signer_trust", "unknown"),
            "certificate_status": provenance.get("certificate_status", "not_reported"),
            "timestamp_status": provenance.get("timestamp_status", "not_reported"),
            "binding_status": provenance.get("binding_status", "unknown"),
            "validation_entries": provenance.get("validation_entries", []),
            "limitations": provenance.get("limitations", []),
            "message": provenance.get("message")}


@router.get("/scan/{scan_id}/similarity")
async def get_scan_similarity(scan_id: str):
    result = await get_scan_result(scan_id)
    return {"id": scan_id, "matches": result.metadata.get("forensics", {}).get("similarity_matches", [])}


@router.get("/scan/{scan_id}/visualizations")
async def get_scan_visualizations(scan_id: str):
    result = await get_scan_result(scan_id)
    visualizations = result.metadata.get("forensics", {}).get("visualizations")
    if not visualizations:
        raise HTTPException(status_code=404, detail="No image visualizations are available for this investigation")
    return visualizations

@router.get("/scan/{scan_id}/report")
async def generate_report(scan_id: str):
    result = await get_scan_result(scan_id)
    
    from app.services.report import create_pdf_report
    pdf_content = create_pdf_report(result)
    
    from fastapi.responses import Response
    return Response(content=pdf_content, media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=report_{scan_id}.pdf"})
