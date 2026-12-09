"""On-demand, owner-scoped, case-scoped Forensic Timeline Aggregation service (Stage 8.4).

Aggregates temporal signals across a single active case while strictly separating
system-recorded platform events from declared provenance claims, unauthenticated EXIF
metadata, and external discovery dates. Never persists timeline records, never modifies
trust scores (`trust_score_impact = 0.0`), and uses bounded indexed MongoDB queries.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import re
from typing import Any

from fastapi import HTTPException, Request

from app.core.security import utc_now
from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.models.security import UserPublic
from app.models.timeline import (
    CaseTimelineResponse,
    TimelineChronologyNote,
    TimelineEvent,
    TimelineEventType,
    TimelineSummary,
    TimelineTruncation,
    TimestampAuthority,
    TimestampPrecision,
)
from app.services.audit_logger import record_audit_event
from app.services.evidence_graph import ACTIVE_GRAPH_CASE_STATUSES, validate_case_id

MAX_TIMELINE_ANALYSES = 100
MAX_TIMELINE_BATCHES = 50
MAX_TIMELINE_EVENTS = 1000

_AUTHORITY_RANK: dict[TimestampAuthority, int] = {
    "system_recorded": 1,
    "declared_provenance": 2,
    "external_index": 3,
    "unauthenticated_metadata": 4,
}

_DATE_ONLY_RE = re.compile(r"^\d{4}[-:]\d{2}[-:]\d{2}$")
_EXIF_DT_RE = re.compile(r"^(\d{4}):(\d{2}):(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(.*)$")

TIMELINE_ANALYSIS_PROJECTION: dict[str, int] = {
    "_id": 1,
    "owner_id": 1,
    "case_id": 1,
    "filename": 1,
    "upload_timestamp": 1,
    "metadata.exif": 1,
    "metadata.forensics.exif": 1,
    "provenance.manifest_found": 1,
    "provenance.signature_status": 1,
    "provenance.timestamp_status": 1,
    "provenance.signature": 1,
    "provenance.creation_actions": 1,
    "discovery.executed_at": 1,
    "discovery.provider": 1,
    "discovery.sources": 1,
}

TIMELINE_BATCH_PROJECTION: dict[str, int] = {
    "_id": 1,
    "owner_id": 1,
    "case_id": 1,
    "status": 1,
    "created_at": 1,
    "expected_job_ids": 1,
    "rejected_files": 1,
}

TIMELINE_GLOBAL_LIMITATIONS: list[str] = [
    "System-recorded timestamps reflect VeriShade server clock observations only; they do not establish when media was captured or first published.",
    "EXIF timestamps are unauthenticated, editable, and frequently lack timezone offsets; chronological anomalies are review cues only, not proof of manipulation.",
    "C2PA declared actions and signing times represent signed provenance claims under the active SDK policy and do not prove factual truth.",
    "External web discovery dates are provider-supplied metadata and do not establish first public appearance or creation time.",
    "Timeline aggregation has zero impact on forensic trust scores or verdicts.",
]


def make_deterministic_event_id(
    *,
    event_type: str,
    source_collection: str,
    source_id: str,
    source_event_key: str,
) -> str:
    """Derive a collision-free deterministic event ID incorporating a stable source-event key."""
    material = f"{event_type}|{source_collection}|{source_id}|{source_event_key}".encode("utf-8")
    return "evt_" + hashlib.sha256(material).hexdigest()[:24]


def parse_timestamp_preserving_precision(
    raw_value: Any,
) -> tuple[str | None, datetime | None, str | None, TimestampPrecision, bool]:
    """Parse a datetime or timestamp string while preserving original raw value and precision.

    Returns `(timestamp_raw, timestamp_utc, sort_key_iso, precision, timezone_known)`.
    """
    if raw_value is None:
        return None, None, None, "missing", False

    if isinstance(raw_value, datetime):
        if raw_value.tzinfo is not None:
            utc_dt = raw_value.astimezone(timezone.utc)
            iso = utc_dt.isoformat()
            return iso, utc_dt, iso, "exact_utc", True
        # Treat naive Python datetimes from MongoDB Motor as UTC (PyMongo returns naive UTC by default).
        utc_dt = raw_value.replace(tzinfo=timezone.utc)
        iso = utc_dt.isoformat()
        return iso, utc_dt, iso, "exact_utc", True

    if not isinstance(raw_value, str):
        raw_str = str(raw_value).strip()
        return (raw_str or None), None, None, ("unparseable" if raw_str else "missing"), False

    cleaned = raw_value.strip()
    if not cleaned:
        return None, None, None, "missing", False

    # Date-only (YYYY-MM-DD or YYYY:MM:DD)
    if _DATE_ONLY_RE.match(cleaned):
        iso_date = cleaned.replace(":", "-")
        try:
            dt = datetime.strptime(iso_date, "%Y-%m-%d")
            return cleaned, None, f"{dt.strftime('%Y-%m-%d')}T00:00:00+00:00", "date_only", False
        except ValueError:
            return cleaned, None, None, "unparseable", False

    # EXIF standard format: YYYY:MM:DD HH:MM:SS (optionally with offset)
    exif_match = _EXIF_DT_RE.match(cleaned)
    if exif_match:
        y, mo, d, hh, mm, ss, tail = exif_match.groups()
        iso_candidate = f"{y}-{mo}-{d}T{hh}:{mm}:{ss}{tail.strip()}"
        try:
            parsed = datetime.fromisoformat(iso_candidate.replace("Z", "+00:00"))
            if parsed.tzinfo is not None:
                utc_dt = parsed.astimezone(timezone.utc)
                return cleaned, utc_dt, utc_dt.isoformat(), "exact_utc", True
            return cleaned, None, parsed.strftime("%Y-%m-%dT%H:%M:%S+00:00"), "local_naive", False
        except ValueError:
            return cleaned, None, None, "unparseable", False

    # Standard ISO-8601
    try:
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            utc_dt = parsed.astimezone(timezone.utc)
            return cleaned, utc_dt, utc_dt.isoformat(), "exact_utc", True
        return cleaned, None, parsed.strftime("%Y-%m-%dT%H:%M:%S+00:00"), "local_naive", False
    except ValueError:
        return cleaned, None, None, "unparseable", False


def _extract_exif_timestamp(doc: dict[str, Any], pillow_key: str, exifread_key: str) -> str | None:
    metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    forensics = metadata.get("forensics") if isinstance(metadata.get("forensics"), dict) else {}
    for block in (forensics.get("exif"), metadata.get("exif")):
        if not isinstance(block, dict):
            continue
        for key in (pillow_key, exifread_key):
            val = block.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def build_case_timeline_from_documents(
    *,
    case_doc: dict[str, Any],
    analysis_docs: list[dict[str, Any]],
    batch_docs: list[dict[str, Any]] | None = None,
    authority_filter: TimestampAuthority | None = None,
    analyses_truncated: bool = False,
    batches_truncated: bool = False,
    max_analyses: int = MAX_TIMELINE_ANALYSES,
    max_batches: int = MAX_TIMELINE_BATCHES,
    max_events: int = MAX_TIMELINE_EVENTS,
) -> CaseTimelineResponse:
    """Pure, deterministic Case-Level Forensic Timeline derivation from bounded documents."""
    case_id = str(case_doc["_id"])
    selected_analyses = analysis_docs[:max_analyses]
    selected_batches = (batch_docs or [])[:max_batches]
    eff_analyses_trunc = bool(analyses_truncated or len(analysis_docs) > max_analyses)
    eff_batches_trunc = bool(batches_truncated or len(batch_docs or []) > max_batches)

    dated: list[TimelineEvent] = []
    undated: list[TimelineEvent] = []
    notes: list[TimelineChronologyNote] = []
    seen_ids: set[str] = set()

    def _emit(
        *,
        event_type: TimelineEventType,
        authority: TimestampAuthority,
        raw_ts: Any,
        source_collection: str,
        source_id: str,
        source_event_key: str,
        label: str,
        description: str,
        limitations: str,
        investigation_id: str | None = None,
        filename: str | None = None,
        cryptographically_validated: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        if authority_filter is not None and authority != authority_filter:
            return
        eid = make_deterministic_event_id(
            event_type=event_type,
            source_collection=source_collection,
            source_id=source_id,
            source_event_key=source_event_key,
        )
        if eid in seen_ids:
            return
        seen_ids.add(eid)

        ts_raw, ts_utc, sort_iso, precision, tz_known = parse_timestamp_preserving_precision(raw_ts)
        evt = TimelineEvent(
            id=eid,
            event_type=event_type,
            timestamp_authority=authority,
            timestamp_raw=ts_raw,
            timestamp_utc=ts_utc,
            sort_key_iso=sort_iso,
            precision=precision,
            timezone_known=tz_known,
            cryptographically_validated=cryptographically_validated,
            source_collection=source_collection,  # type: ignore[arg-type]
            source_id=source_id,
            source_event_key=source_event_key,
            investigation_id=investigation_id,
            filename=filename,
            label=label,
            description=description,
            limitations=limitations,
            score_impact=0.0,
            details=details or {},
        )
        if sort_iso is not None:
            dated.append(evt)
        else:
            undated.append(evt)

    # 1. Case lifecycle & chain-of-custody history (system_recorded)
    history = case_doc.get("history") if isinstance(case_doc.get("history"), list) else []
    if history:
        for idx, entry in enumerate(history):
            if not isinstance(entry, dict):
                continue
            action = str(entry.get("action") or "case_action")
            detail = str(entry.get("detail") or action)
            _emit(
                event_type="case_action",
                authority="system_recorded",
                raw_ts=entry.get("timestamp"),
                source_collection="cases",
                source_id=case_id,
                source_event_key=f"history:{idx}:{action}",
                label=f"Case {action.replace('_', ' ')}",
                description=detail,
                limitations="Recorded by the VeriShade server clock during case management operations.",
                details={"action": action},
            )
    elif case_doc.get("created_at") is not None:
        _emit(
            event_type="case_action",
            authority="system_recorded",
            raw_ts=case_doc.get("created_at"),
            source_collection="cases",
            source_id=case_id,
            source_event_key="case:created",
            label="Case created",
            description=f"Case '{case_doc.get('title') or case_id}' created.",
            limitations="Recorded by the VeriShade server clock during case creation.",
            details={"action": "case_created"},
        )

    # 2. Batch investigation orchestration records (system_recorded)
    for batch in selected_batches:
        batch_id = str(batch.get("_id") or "")
        if not batch_id:
            continue
        expected_count = len(batch.get("expected_job_ids") or [])
        rejected_count = len(batch.get("rejected_files") or [])
        _emit(
            event_type="batch_created",
            authority="system_recorded",
            raw_ts=batch.get("created_at"),
            source_collection="case_batches",
            source_id=batch_id,
            source_event_key="batch:created",
            label="Batch upload created",
            description=(
                f"Batch {batch_id} submitted ({expected_count} accepted file(s), "
                f"{rejected_count} rejected file(s); status={batch.get('status', 'unknown')})."
            ),
            limitations="Recorded by the VeriShade server clock at batch intake.",
            details={
                "batch_id": batch_id,
                "status": batch.get("status"),
                "accepted_count": expected_count,
                "rejected_count": rejected_count,
            },
        )

    # 3. Evidence analyses attached to the case
    for doc in selected_analyses:
        inv_id = str(doc.get("_id") or "")
        if not inv_id:
            continue
        filename = str(doc.get("filename") or "Unknown file")
        upload_ts = doc.get("upload_timestamp")
        _, upload_utc, _, _, _ = parse_timestamp_preserving_precision(upload_ts)

        # 3a. System upload event
        _emit(
            event_type="evidence_uploaded",
            authority="system_recorded",
            raw_ts=upload_ts,
            source_collection="analyses",
            source_id=inv_id,
            source_event_key="upload",
            investigation_id=inv_id,
            filename=filename,
            label=f"Uploaded {filename}",
            description=f"Evidence item '{filename}' ({inv_id}) ingested into VeriShade.",
            limitations="Ingestion timestamp reflects server receipt time, not media creation or publication time.",
        )

        # 3b. Declared C2PA provenance timestamps
        provenance = doc.get("provenance") if isinstance(doc.get("provenance"), dict) else {}
        sig_validated = provenance.get("signature_status") == "validated"
        ts_validated = provenance.get("timestamp_status") == "validated"
        sig_block = provenance.get("signature") if isinstance(provenance.get("signature"), dict) else {}
        if sig_block.get("time"):
            _emit(
                event_type="c2pa_signature",
                authority="declared_provenance",
                raw_ts=sig_block.get("time"),
                source_collection="analyses",
                source_id=inv_id,
                source_event_key="c2pa:signature_time",
                investigation_id=inv_id,
                filename=filename,
                label=f"C2PA manifest signed ({filename})",
                description=(
                    f"C2PA manifest signature timestamp for '{filename}' "
                    f"(signer={sig_block.get('common_name') or 'unreported'}, "
                    f"timestamp_status={provenance.get('timestamp_status') or 'not_reported'})."
                ),
                limitations="Signing timestamp reflects when the C2PA manifest was signed; it does not prove factual truth or that earlier edits were disclosed.",
                cryptographically_validated=ts_validated,
                details={
                    "common_name": sig_block.get("common_name"),
                    "issuer": sig_block.get("issuer"),
                    "signature_status": provenance.get("signature_status"),
                    "timestamp_status": provenance.get("timestamp_status"),
                },
            )

        actions = provenance.get("creation_actions") if isinstance(provenance.get("creation_actions"), list) else []
        for idx, act in enumerate(actions):
            if not isinstance(act, dict):
                continue
            act_name = str(act.get("action") or "declared_action")
            _emit(
                event_type="c2pa_action",
                authority="declared_provenance",
                raw_ts=act.get("when"),
                source_collection="analyses",
                source_id=inv_id,
                source_event_key=f"c2pa:action:{idx}",
                investigation_id=inv_id,
                filename=filename,
                label=f"C2PA action: {act_name}",
                description=(
                    f"Declared C2PA action '{act_name}' on '{filename}'"
                    + (f" via {act.get('softwareAgent')}" if act.get("softwareAgent") else "")
                    + "."
                ),
                limitations="C2PA action timestamps are declared claims; missing actions or unrecorded edits cannot be ruled out.",
                cryptographically_validated=sig_validated,
                details={
                    "action": act_name,
                    "software_agent": act.get("softwareAgent"),
                    "digital_source_type": act.get("digitalSourceType"),
                },
            )

        # 3c. Unauthenticated EXIF timestamps
        exif_specs: tuple[tuple[TimelineEventType, str, str, str], ...] = (
            ("exif_datetime_original", "DateTimeOriginal", "EXIF DateTimeOriginal", "EXIF DateTimeOriginal"),
            ("exif_datetime_digitized", "DateTimeDigitized", "EXIF DateTimeDigitized", "EXIF DateTimeDigitized"),
            ("exif_datetime", "DateTime", "Image DateTime", "EXIF DateTime"),
        )
        for evt_type, p_key, e_key, pretty in exif_specs:
            raw_exif_ts = _extract_exif_timestamp(doc, p_key, e_key)
            if raw_exif_ts is None:
                continue
            _emit(
                event_type=evt_type,
                authority="unauthenticated_metadata",
                raw_ts=raw_exif_ts,
                source_collection="analyses",
                source_id=inv_id,
                source_event_key=f"exif:{p_key}",
                investigation_id=inv_id,
                filename=filename,
                label=f"{pretty} ({filename})",
                description=f"Embedded {pretty} value '{raw_exif_ts}' in '{filename}'.",
                limitations="EXIF timestamps are unauthenticated, easily edited, and often omit timezone offsets; they do not establish true capture time.",
                details={"exif_tag": p_key},
            )
            # Chronological review cue if parsed EXIF timestamp is >24h after system upload_timestamp
            _, exif_utc, exif_sort, _, exif_tz_known = parse_timestamp_preserving_precision(raw_exif_ts)
            if upload_utc is not None and exif_sort is not None:
                cmp_dt = exif_utc if exif_utc is not None else datetime.fromisoformat(exif_sort)
                if (cmp_dt - upload_utc).total_seconds() > 86400:
                    notes.append(
                        TimelineChronologyNote(
                            code="exif_after_upload",
                            severity="review",
                            investigation_id=inv_id,
                            description=(
                                f"{pretty} ('{raw_exif_ts}') in '{filename}' appears more than 24 hours "
                                f"after system upload ({upload_utc.isoformat()})."
                            ),
                            limitations=(
                                "Incorrect camera clocks, timezone offsets"
                                + ("" if exif_tz_known else " (EXIF timezone unknown)")
                                + ", or export tools can cause future-dated EXIF values; this is a review cue, not proof of manipulation."
                            ),
                            score_impact=0.0,
                        )
                    )

        # 3d. External web discovery timestamps
        discovery = doc.get("discovery") if isinstance(doc.get("discovery"), dict) else {}
        if discovery.get("executed_at"):
            _emit(
                event_type="discovery_executed",
                authority="system_recorded",
                raw_ts=discovery.get("executed_at"),
                source_collection="analyses",
                source_id=inv_id,
                source_event_key="discovery:executed_at",
                investigation_id=inv_id,
                filename=filename,
                label=f"External discovery run ({filename})",
                description=(
                    f"External web discovery executed for '{filename}' via provider "
                    f"'{discovery.get('provider') or 'unknown'}'."
                ),
                limitations="System retrieval timestamp reflects when the external search ran, not when sources were published.",
                details={"provider": discovery.get("provider")},
            )

        sources = discovery.get("sources") if isinstance(discovery.get("sources"), list) else []
        for idx, src in enumerate(sources):
            if not isinstance(src, dict):
                continue
            domain = src.get("domain") or "external source"
            if src.get("published_at"):
                _emit(
                    event_type="discovery_source_published",
                    authority="external_index",
                    raw_ts=src.get("published_at"),
                    source_collection="analyses",
                    source_id=inv_id,
                    source_event_key=f"discovery:source:{idx}:published_at",
                    investigation_id=inv_id,
                    filename=filename,
                    label=f"External source published ({domain})",
                    description=f"Provider-reported publication date for '{src.get('title') or domain}' matching '{filename}'.",
                    limitations="External discovery publication dates come from third-party search metadata and do not establish first public appearance or image origin.",
                    details={"domain": domain, "page_url": src.get("page_url")},
                )
            if src.get("modified_at"):
                _emit(
                    event_type="discovery_source_modified",
                    authority="external_index",
                    raw_ts=src.get("modified_at"),
                    source_collection="analyses",
                    source_id=inv_id,
                    source_event_key=f"discovery:source:{idx}:modified_at",
                    investigation_id=inv_id,
                    filename=filename,
                    label=f"External source modified ({domain})",
                    description=f"Provider-reported modification date for '{src.get('title') or domain}' matching '{filename}'.",
                    limitations="External discovery modification dates come from third-party search metadata and do not establish image editing history.",
                    details={"domain": domain, "page_url": src.get("page_url")},
                )

    dated.sort(
        key=lambda e: (
            e.sort_key_iso or "",
            _AUTHORITY_RANK[e.timestamp_authority],
            e.event_type,
            e.source_id,
            e.source_event_key,
            e.id,
        )
    )
    undated.sort(
        key=lambda e: (
            _AUTHORITY_RANK[e.timestamp_authority],
            e.event_type,
            e.source_id,
            e.source_event_key,
            e.id,
        )
    )

    total_evaluated = len(dated) + len(undated)
    events_truncated = total_evaluated > max_events
    returned_dated = dated[:max_events]
    remaining_slot = max(0, max_events - len(returned_dated))
    returned_undated = undated[:remaining_slot]

    all_returned = returned_dated + returned_undated
    by_authority: Counter[str] = Counter(e.timestamp_authority for e in all_returned)
    by_event_type: Counter[str] = Counter(e.event_type for e in all_returned)

    system_utcs = [
        e.timestamp_utc
        for e in returned_dated
        if e.timestamp_authority == "system_recorded" and e.timestamp_utc is not None
    ]

    disclosures: list[str] = []
    if eff_analyses_trunc:
        disclosures.append(
            f"Case contains more than {max_analyses} attached investigations; timeline includes only the {max_analyses} most recent uploads."
        )
    if eff_batches_trunc:
        disclosures.append(
            f"Case contains more than {max_batches} batches; timeline includes only the {max_batches} most recent batches."
        )
    if events_truncated:
        disclosures.append(
            f"Evaluated {total_evaluated} timeline events; output was deterministically capped at {max_events} events."
        )

    return CaseTimelineResponse(
        case_id=case_id,
        case_title=str(case_doc.get("title") or ""),
        case_status=str(case_doc.get("status") or "open"),
        authority_filter=authority_filter,
        derived_on_demand=True,
        trust_score_impact=0.0,
        generated_at=utc_now(),
        events=returned_dated,
        undated_events=returned_undated,
        chronology_notes=notes,
        summary=TimelineSummary(
            total_events=len(all_returned),
            dated_events=len(returned_dated),
            undated_events=len(returned_undated),
            by_authority=dict(sorted(by_authority.items())),
            by_event_type=dict(sorted(by_event_type.items())),
            earliest_system_utc=min(system_utcs) if system_utcs else None,
            latest_system_utc=max(system_utcs) if system_utcs else None,
        ),
        truncation=TimelineTruncation(
            analyses_truncated=eff_analyses_trunc,
            batches_truncated=eff_batches_trunc,
            events_truncated=events_truncated,
            max_analyses=max_analyses,
            max_batches=max_batches,
            max_events=max_events,
            returned_events=len(returned_dated),
            returned_undated_events=len(returned_undated),
            total_events_evaluated=total_evaluated,
            disclosure=" ".join(disclosures) if disclosures else None,
        ),
        limitations=list(TIMELINE_GLOBAL_LIMITATIONS),
    )


async def build_case_timeline(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
    authority: TimestampAuthority | None = None,
    max_analyses: int = MAX_TIMELINE_ANALYSES,
    max_batches: int = MAX_TIMELINE_BATCHES,
    max_events: int = MAX_TIMELINE_EVENTS,
) -> CaseTimelineResponse:
    """Fetch bounded owned case evidence & batches and derive the Forensic Timeline on demand."""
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
            detail="Forensic timeline is only available for active (non-archived) cases.",
        )

    try:
        analyses_cursor = (
            db.analyses.find(
                {"owner_id": user.id, "case_id": clean_case_id},
                TIMELINE_ANALYSIS_PROJECTION,
            )
            .sort([("upload_timestamp", -1), ("_id", -1)])
            .limit(max_analyses + 1)
        )
        analysis_docs = await analyses_cursor.to_list(length=max_analyses + 1)

        batch_docs: list[dict[str, Any]] = []
        if getattr(db, "case_batches", None) is not None:
            batch_cursor = (
                db.case_batches.find(
                    {"owner_id": user.id, "case_id": clean_case_id},
                    TIMELINE_BATCH_PROJECTION,
                )
                .sort([("created_at", -1), ("_id", -1)])
                .limit(max_batches + 1)
            )
            batch_docs = await batch_cursor.to_list(length=max_batches + 1)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    return build_case_timeline_from_documents(
        case_doc=case_doc,
        analysis_docs=analysis_docs[:max_analyses],
        batch_docs=batch_docs[:max_batches],
        authority_filter=authority,
        analyses_truncated=len(analysis_docs) > max_analyses,
        batches_truncated=len(batch_docs) > max_batches,
        max_analyses=max_analyses,
        max_batches=max_batches,
        max_events=max_events,
    )
