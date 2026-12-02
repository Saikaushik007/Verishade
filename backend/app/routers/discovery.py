"""Explicit, consent-gated public web image discovery endpoints."""

import base64
import binascii
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.core.config import get_settings
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.services.web_image_discovery import (
    discovery_configuration, discovery_enabled, run_external_discovery,
)

router = APIRouter()
MAX_PREVIEW_BYTES = 8 * 1024 * 1024


class DiscoveryRunRequest(BaseModel):
    consent_to_external_processing: bool = False
    investigator_claim: str | None = Field(default=None, max_length=1000)
    force_refresh: bool = False


def _empty_record() -> dict:
    config = discovery_configuration()
    return {**config, "sources": [], "matches": {"full": [], "partial": [], "visually_similar": []}}


def _preview_bytes(document: dict) -> bytes:
    preview = document.get("metadata", {}).get("forensics", {}).get("visualizations", {}).get("image_preview")
    if not isinstance(preview, str) or not preview.startswith("data:image/jpeg;base64,"):
        raise HTTPException(status_code=422, detail="No stored investigation image preview is available for external discovery")
    try:
        content = base64.b64decode(preview.split(",", 1)[1], validate=True)
    except (ValueError, binascii.Error) as exc:
        raise HTTPException(status_code=422, detail="The stored image preview could not be decoded") from exc
    if not content or len(content) > MAX_PREVIEW_BYTES:
        raise HTTPException(status_code=413, detail="The saved preview exceeds the external discovery size limit")
    return content


async def _get_document(investigation_id: str) -> dict:
    db = await mongodb.require_db()
    try:
        document = await db.analyses.find_one({"_id": investigation_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not document:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return document


@router.get("/config")
async def get_discovery_config():
    return discovery_configuration()


@router.get("/{investigation_id}")
async def get_discovery(investigation_id: str):
    document = await _get_document(investigation_id)
    return {"id": investigation_id, "discovery": document.get("discovery") or _empty_record()}


@router.get("/{investigation_id}/sources")
async def get_discovery_sources(investigation_id: str):
    document = await _get_document(investigation_id)
    discovery = document.get("discovery") or _empty_record()
    return {"id": investigation_id, "state": discovery.get("state", "disabled"),
            "provider": discovery.get("provider"), "sources": discovery.get("sources", [])}


@router.get("/{investigation_id}/timeline")
async def get_discovery_timeline(investigation_id: str):
    document = await _get_document(investigation_id)
    discovery = document.get("discovery") or _empty_record()
    return {"id": investigation_id, "state": discovery.get("state", "disabled"),
            "timeline": discovery.get("timeline", {}).get("timeline", []),
            "earliest_discovered_appearance": discovery.get("timeline", {}).get("earliest_discovered_appearance"),
            "limitations": discovery.get("timeline", {}).get("limitations", [])}


@router.get("/{investigation_id}/context")
async def get_discovery_context(investigation_id: str):
    document = await _get_document(investigation_id)
    discovery = document.get("discovery") or _empty_record()
    return {"id": investigation_id, "state": discovery.get("state", "disabled"),
            "investigator_claim": discovery.get("investigator_claim"),
            "context_analysis": discovery.get("context_analysis", {"state": "not_available", "findings": []}),
            "correlation": discovery.get("cross_source_correlation", {})}


@router.post("/{investigation_id}/run")
async def run_discovery(investigation_id: str, request: DiscoveryRunRequest):
    document = await _get_document(investigation_id)
    if not discovery_enabled():
        return {"id": investigation_id, "discovery": {**_empty_record(), "state": "disabled"}}
    if not request.consent_to_external_processing:
        raise HTTPException(status_code=400, detail="Explicit consent to send the saved image preview to the external provider is required")
    if not str(document.get("file_type", "")).startswith("image/"):
        raise HTTPException(status_code=415, detail="External web image discovery is available for supported images only")

    current = document.get("discovery") or {}
    provider = discovery_configuration().get("provider")
    if not request.force_refresh and current.get("state") == "completed" and current.get("provider") == provider:
        claim = (request.investigator_claim or "").strip()[:1000] or None
        import hashlib
        claim_hash = hashlib.sha256(claim.encode("utf-8")).hexdigest() if claim else None
        if claim_hash != current.get("claim_sha256"):
            from app.services.source_context_analyzer import analyze_source_context
            from app.services.cross_source_correlation import correlate_cross_source
            from app.services.evidence_correlation import correlate_evidence
            current["investigator_claim"] = claim
            current["claim_sha256"] = claim_hash
            current["context_analysis"] = analyze_source_context(claim, current.get("sources", []))
            current["cross_source_correlation"] = correlate_cross_source(
                discovery=current,
                local_matches=document.get("metadata", {}).get("forensics", {}).get("similarity_matches", []),
                provenance=document.get("provenance", {}),
                phase_evidence=document.get("evidence_chain", []),
            )
            correlation = correlate_evidence(document.get("evidence_chain", []),
                                             document.get("provenance", {}), current)
            db = await mongodb.require_db()
            try:
                await db.analyses.update_one({"_id": investigation_id},
                                             {"$set": {"discovery": current, "correlation": correlation}})
            except DB_EXCEPTIONS as exc:
                raise_db_unavailable(exc)
        return {"id": investigation_id, "cached": True, "discovery": current}
    if current.get("state") == "running":
        return {"id": investigation_id, "cached": False, "discovery": current}

    db = await mongodb.require_db()
    started_at = datetime.now(timezone.utc).isoformat()
    policy_version = get_settings().VERISHADE_CONSENT_POLICY_VERSION
    claim = (request.investigator_claim or "").strip()[:1000] or None
    claim_hash = None
    if claim:
        import hashlib
        claim_hash = hashlib.sha256(claim.encode("utf-8")).hexdigest()
    marker = {"state": "running", "provider": provider, "provider_name": discovery_configuration().get("provider_name"),
              "enabled": True, "consent_given": True, "consent_at": started_at,
              "consent_policy_version": policy_version,
              "investigator_claim": claim, "claim_sha256": claim_hash,
              "started_at": started_at, "sources": [],
              "matches": {"full": [], "partial": [], "visually_similar": []}}
    # Compare-and-set prevents two API workers from charging for the same investigation concurrently.
    try:
        update = await db.analyses.update_one(
            {"_id": investigation_id, "discovery.state": {"$ne": "running"}},
            {"$set": {"discovery": marker}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not getattr(update, "modified_count", getattr(update, "matched_count", 0)):
        latest = await _get_document(investigation_id)
        latest_discovery = latest.get("discovery") or _empty_record()
        if latest_discovery.get("state") == "completed" and latest_discovery.get("provider") == provider and not request.force_refresh:
            return {"id": investigation_id, "cached": True, "discovery": latest_discovery}
        if latest_discovery.get("state") == "running":
            return {"id": investigation_id, "cached": False, "discovery": latest_discovery}
        raise HTTPException(status_code=409, detail="Discovery request is already being processed")

    try:
        preview_bytes = _preview_bytes(document)
        discovery = await run_external_discovery(preview_bytes, claim)
    except HTTPException as exc:
        discovery = {**marker, "state": "failed", "error_code": f"request_error_{exc.status_code}",
                     "message": exc.detail, "executed_at": datetime.now(timezone.utc).isoformat()}
    except Exception:
        discovery = {**marker, "state": "failed", "error_code": "discovery_internal_error",
                     "message": "External discovery could not be completed."}

    discovery.update({"consent_given": True, "consent_at": started_at,
                      "consent_policy_version": policy_version,
                      "investigator_claim": claim, "claim_sha256": claim_hash,
                      "started_at": started_at})
    local_matches = document.get("metadata", {}).get("forensics", {}).get("similarity_matches", [])
    provenance = document.get("provenance", {})
    from app.services.cross_source_correlation import correlate_cross_source
    discovery["cross_source_correlation"] = correlate_cross_source(
        discovery=discovery, local_matches=local_matches, provenance=provenance,
        phase_evidence=document.get("evidence_chain", []))
    discovery["local_matches"] = local_matches
    from app.services.evidence_correlation import correlate_evidence
    evidence = document.get("evidence_chain", [])
    correlation = correlate_evidence(evidence, provenance, discovery)
    try:
        await db.analyses.update_one({"_id": investigation_id},
                                     {"$set": {"discovery": discovery, "correlation": correlation}})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    return {"id": investigation_id, "cached": False, "discovery": discovery}


@router.delete("/{investigation_id}")
async def delete_discovery(investigation_id: str):
    await _get_document(investigation_id)
    db = await mongodb.require_db()
    try:
        await db.analyses.update_one({"_id": investigation_id},
                                     {"$unset": {"discovery": "", "correlation.cross_source": ""}})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    return {"id": investigation_id, "state": "deleted"}
