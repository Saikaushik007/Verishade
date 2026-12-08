"""Explicit, consent-gated, quota-protected public web image discovery endpoints."""

import base64
import binascii
from datetime import datetime, timezone
import hashlib

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from app.core.config import get_settings
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.models.security import UserPublic
from app.routers.auth import get_current_user
from app.services.access_control import fetch_authorized_investigation
from app.services.artifact_vault import retrieve_verified_artifact
from app.services.audit_logger import record_audit_event
from app.services.rate_limiter import consume_paid_discovery_quota, discovery_quota_available
from app.services.retention_hold import ensure_investigation_not_under_hold
from app.services.web_image_discovery import (
    discovery_configuration,
    discovery_enabled,
    run_external_discovery,
)

router = APIRouter()
MAX_PREVIEW_BYTES = 8 * 1024 * 1024


class DiscoveryRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consent_to_external_processing: bool = False
    investigator_claim: str | None = Field(default=None, max_length=1000)
    force_refresh: bool = False


def _user_eligible_for_paid_discovery(user: UserPublic) -> bool:
    return bool(
        user.role in {"analyst", "admin"}
        or user.email_verified
        or user.discovery_approved
    )


def _empty_record() -> dict:
    config = discovery_configuration()
    return {
        **config,
        "sources": [],
        "matches": {"full": [], "partial": [], "visually_similar": []},
    }


async def _preview_bytes(
    document: dict,
    *,
    request: Request | None = None,
    actor: UserPublic | None = None,
) -> bytes:
    try:
        content, _meta = await retrieve_verified_artifact(
            document,
            "preview",
            request=request,
            actor=actor,
        )
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(
                status_code=422,
                detail="No stored investigation image preview is available for external discovery",
            ) from exc
        raise
    if not content or len(content) > MAX_PREVIEW_BYTES:
        raise HTTPException(status_code=413, detail="The saved preview exceeds the external discovery size limit")
    return content


@router.get("/config")
async def get_discovery_config(user: UserPublic = Depends(get_current_user)):
    cfg = get_settings()
    base = discovery_configuration()
    quota_ok, quota_reason = await discovery_quota_available()
    eligible = _user_eligible_for_paid_discovery(user)

    if base.get("enabled") and not quota_ok:
        base = {
            **base,
            "enabled": False,
            "state": "unavailable",
            "message": quota_reason or "External discovery is disabled because quota enforcement is unavailable.",
        }
    return {
        **base,
        "quota_enforcement_available": quota_ok,
        "account_eligible_for_paid_discovery": eligible,
        "daily_user_quota": cfg.VERISHADE_DISCOVERY_DAILY_QUOTA_PER_USER,
        "daily_global_quota": cfg.VERISHADE_DISCOVERY_DAILY_GLOBAL_QUOTA,
    }


@router.get("/{investigation_id}")
async def get_discovery(
    investigation_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    document = await fetch_authorized_investigation(
        investigation_id,
        user=user,
        request=request,
        action="discovery_read",
    )
    return {"id": investigation_id, "discovery": document.get("discovery") or _empty_record()}


@router.get("/{investigation_id}/sources")
async def get_discovery_sources(
    investigation_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    document = await fetch_authorized_investigation(
        investigation_id,
        user=user,
        request=request,
        action="discovery_sources",
    )
    discovery = document.get("discovery") or _empty_record()
    return {
        "id": investigation_id,
        "state": discovery.get("state", "disabled"),
        "provider": discovery.get("provider"),
        "sources": discovery.get("sources", []),
    }


@router.get("/{investigation_id}/timeline")
async def get_discovery_timeline(
    investigation_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    document = await fetch_authorized_investigation(
        investigation_id,
        user=user,
        request=request,
        action="discovery_timeline",
    )
    discovery = document.get("discovery") or _empty_record()
    return {
        "id": investigation_id,
        "state": discovery.get("state", "disabled"),
        "timeline": discovery.get("timeline", {}).get("timeline", []),
        "earliest_discovered_appearance": discovery.get("timeline", {}).get("earliest_discovered_appearance"),
        "limitations": discovery.get("timeline", {}).get("limitations", []),
    }


@router.get("/{investigation_id}/context")
async def get_discovery_context(
    investigation_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    document = await fetch_authorized_investigation(
        investigation_id,
        user=user,
        request=request,
        action="discovery_context",
    )
    discovery = document.get("discovery") or _empty_record()
    return {
        "id": investigation_id,
        "state": discovery.get("state", "disabled"),
        "investigator_claim": discovery.get("investigator_claim"),
        "context_analysis": discovery.get("context_analysis", {"state": "not_available", "findings": []}),
        "correlation": discovery.get("cross_source_correlation", {}),
    }


@router.post("/{investigation_id}/run")
async def run_discovery(
    investigation_id: str,
    request_body: DiscoveryRunRequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    # Only the owner can trigger external processing on an investigation.
    document = await fetch_authorized_investigation(
        investigation_id,
        user=user,
        request=request,
        action="discovery_run",
        allow_elevated_admin=False,
    )
    if not discovery_enabled():
        return {
            "id": investigation_id,
            "cached": False,
            "billable_call": False,
            "discovery": {**_empty_record(), "state": "disabled"},
        }
    if not request_body.consent_to_external_processing:
        raise HTTPException(
            status_code=400,
            detail="Explicit consent to send the saved image preview to the external provider is required",
        )
    if not str(document.get("file_type", "")).startswith("image/"):
        raise HTTPException(
            status_code=415,
            detail="External web image discovery is available for supported images only",
        )

    current = document.get("discovery") or {}
    provider = discovery_configuration().get("provider")
    claim = (request_body.investigator_claim or "").strip()[:1000] or None
    claim_hash = hashlib.sha256(claim.encode("utf-8")).hexdigest() if claim else None

    # Reuse cached completed result without incurring a new billable provider call.
    if not request_body.force_refresh and current.get("state") == "completed" and current.get("provider") == provider:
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
            correlation = correlate_evidence(
                document.get("evidence_chain", []),
                document.get("provenance", {}),
                current,
            )
            db = await mongodb.require_db()
            try:
                await db.analyses.update_one(
                    {"_id": investigation_id, "owner_id": user.id},
                    {"$set": {"discovery": current, "correlation": correlation}},
                )
            except DB_EXCEPTIONS as exc:
                raise_db_unavailable(exc)

        current["billable_call"] = False
        await record_audit_event(
            action="discovery.cached_access",
            resource_type="investigation",
            resource_id=investigation_id,
            actor=user,
            request=request,
            details={"provider": provider, "billable_call": False},
        )
        return {"id": investigation_id, "cached": True, "billable_call": False, "discovery": current}

    if current.get("state") == "running":
        return {"id": investigation_id, "cached": False, "billable_call": False, "discovery": current}

    # Fail closed if quota enforcement is unavailable in production before any provider call.
    quota_ok, quota_reason = await discovery_quota_available()
    if not quota_ok:
        raise HTTPException(
            status_code=503,
            detail=quota_reason or "External discovery is disabled because quota enforcement is unavailable.",
        )

    # Billable external discovery requires a verified or admin-approved account.
    if not _user_eligible_for_paid_discovery(user):
        await record_audit_event(
            action="discovery.denied_unverified_account",
            resource_type="investigation",
            resource_id=investigation_id,
            actor=user,
            outcome="denied",
            request=request,
            details={"provider": provider, "billable_call": False},
            require_acknowledged=True,
        )
        raise HTTPException(
            status_code=403,
            detail=(
                "Billable external web image discovery requires a verified email address "
                "or administrator discovery approval."
            ),
        )

    db = await mongodb.require_db()
    started_at = datetime.now(timezone.utc).isoformat()
    policy_version = get_settings().VERISHADE_CONSENT_POLICY_VERSION
    marker = {
        "state": "running",
        "provider": provider,
        "provider_name": discovery_configuration().get("provider_name"),
        "enabled": True,
        "consent_given": True,
        "consent_at": started_at,
        "consent_policy_version": policy_version,
        "investigator_claim": claim,
        "claim_sha256": claim_hash,
        "started_at": started_at,
        "sources": [],
        "matches": {"full": [], "partial": [], "visually_similar": []},
    }
    # Compare-and-set prevents two API workers from charging for the same investigation concurrently.
    try:
        update = await db.analyses.update_one(
            {"_id": investigation_id, "owner_id": user.id, "discovery.state": {"$ne": "running"}},
            {"$set": {"discovery": marker}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not getattr(update, "modified_count", getattr(update, "matched_count", 0)):
        latest = await fetch_authorized_investigation(
            investigation_id,
            user=user,
            request=request,
            action="discovery_read",
            allow_elevated_admin=False,
        )
        latest_discovery = latest.get("discovery") or _empty_record()
        if (
            latest_discovery.get("state") == "completed"
            and latest_discovery.get("provider") == provider
            and not request_body.force_refresh
        ):
            return {"id": investigation_id, "cached": True, "billable_call": False, "discovery": latest_discovery}
        if latest_discovery.get("state") == "running":
            return {"id": investigation_id, "cached": False, "billable_call": False, "discovery": latest_discovery}
        raise HTTPException(status_code=409, detail="Discovery request is already being processed")

    # Atomically enforce per-user + global project daily quotas right after acquiring the investigation lock.
    try:
        quota_info = await consume_paid_discovery_quota(user.id)
    except HTTPException as quota_exc:
        # Release the "running" lock cleanly if quota was exceeded or Redis failed.
        previous_state = current if current else {**_empty_record(), "state": "enabled"}
        try:
            await db.analyses.update_one(
                {"_id": investigation_id, "owner_id": user.id},
                {"$set": {"discovery": previous_state}},
            )
        except DB_EXCEPTIONS:
            pass
        await record_audit_event(
            action="discovery.quota_blocked",
            resource_type="investigation",
            resource_id=investigation_id,
            actor=user,
            outcome="denied",
            request=request,
            details={"status_code": quota_exc.status_code, "billable_call": False},
        )
        raise

    try:
        preview_bytes = await _preview_bytes(document, request=request, actor=user)
        discovery = await run_external_discovery(preview_bytes, claim)
    except HTTPException as exc:
        discovery = {
            **marker,
            "state": "failed",
            "error_code": f"request_error_{exc.status_code}",
            "message": exc.detail,
            "executed_at": datetime.now(timezone.utc).isoformat(),
        }
    except Exception:
        discovery = {
            **marker,
            "state": "failed",
            "error_code": "discovery_internal_error",
            "message": "External discovery could not be completed.",
        }

    discovery.update({
        "consent_given": True,
        "consent_at": started_at,
        "consent_policy_version": policy_version,
        "investigator_claim": claim,
        "claim_sha256": claim_hash,
        "started_at": started_at,
        "billable_call": True,
    })
    local_matches = document.get("metadata", {}).get("forensics", {}).get("similarity_matches", [])
    provenance = document.get("provenance", {})
    from app.services.cross_source_correlation import correlate_cross_source
    discovery["cross_source_correlation"] = correlate_cross_source(
        discovery=discovery,
        local_matches=local_matches,
        provenance=provenance,
        phase_evidence=document.get("evidence_chain", []),
    )
    discovery["local_matches"] = local_matches
    from app.services.evidence_correlation import correlate_evidence
    evidence = document.get("evidence_chain", [])
    correlation = correlate_evidence(evidence, provenance, discovery)

    ingestion = dict(document.get("ingestion") or {})
    ingestion["external_discovery"] = {
        "provider": provider,
        "consent_at": started_at,
        "consent_policy_version": policy_version,
        "searched_artifact": "derived_1200px_jpeg_preview",
        "billable_call": True,
        "executed_at": discovery.get("executed_at"),
    }

    try:
        await db.analyses.update_one(
            {"_id": investigation_id, "owner_id": user.id},
            {"$set": {"discovery": discovery, "correlation": correlation, "ingestion": ingestion}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    await record_audit_event(
        action="discovery.paid_run",
        resource_type="investigation",
        resource_id=investigation_id,
        actor=user,
        request=request,
        details={
            "provider": provider,
            "billable_call": True,
            "consent_policy_version": policy_version,
            "result_state": discovery.get("state"),
            "quota": quota_info,
        },
        require_acknowledged=True,
    )
    return {"id": investigation_id, "cached": False, "billable_call": True, "discovery": discovery}


@router.delete("/{investigation_id}")
async def delete_discovery(
    investigation_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    doc = await fetch_authorized_investigation(
        investigation_id,
        user=user,
        request=request,
        action="discovery_delete",
        allow_elevated_admin=False,
    )
    db = await mongodb.require_db()
    await ensure_investigation_not_under_hold(
        db,
        doc,
        action="delete_discovery",
        actor=user,
        request=request,
    )
    try:
        await db.analyses.update_one(
            {"_id": investigation_id, "owner_id": user.id},
            {"$unset": {"discovery": "", "correlation.cross_source": ""}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    await record_audit_event(
        action="discovery.delete",
        resource_type="investigation",
        resource_id=investigation_id,
        actor=user,
        request=request,
        require_acknowledged=True,
    )
    return {"id": investigation_id, "state": "deleted"}
