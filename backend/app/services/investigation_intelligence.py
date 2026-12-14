"""Stage 10.7 Explainable Investigation Intelligence & Evidence Relationship Engine.

Design & scientific invariants:
  - Derived strictly on demand from persisted evidence belonging to a single authorized case
    (scoped by `(access.owner_id, access.case_id)`). Never mutates evidence, hashes, verdicts,
    or trust scores (`trust_score_impact = 0.0`).
  - Uses a single bounded MongoDB query (`MAX_INTELLIGENCE_EVIDENCE = 100`) with a sanitized
    projection excluding all internal vault storage keys/paths. Zero N+1 queries.
  - Keeps heterogeneous signals strictly separated into four distinct categories:
    1. `exact_hash` (`verified_fact`): byte-identical SHA-256 digests.
    2. `perceptual_similarity` (`analytical_observation`): stored 64-bit pHash Hamming distance
       or stored same-case similarity observations.
    3. `provenance_relation` (`declared_provenance`): shared offline C2PA signer or shared
       offline C2PA assertion/ingredient labels.
    4. `temporal_correlation` (`unverified_hypothesis`): upload or parsed EXIF timestamps
       within the configured temporal window (explicitly disclosed as proximity, not causation).
  - Never combines heterogeneous signals into an arbitrary authenticity score, never claims
    authorship or legal chain of custody, and never treats missing provenance as manipulation.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import re
from typing import Any

from fastapi import HTTPException, Request

from app.core.security import utc_now
from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.models.intelligence import (
    CaseIntelligenceSummary,
    CaseRelationshipInsightsResponse,
    EvidenceRelationshipInsight,
    RelationshipCategory,
    RelationshipLifecycleMetadata,
    RelationshipPagination,
    RelationshipRecomputeResponse,
    SupportingObservation,
)
from app.models.security import UserPublic
from app.services.audit_logger import record_audit_event
from app.services.case_collaboration import authorize_case_access
from app.services.evidence_graph import ACTIVE_GRAPH_CASE_STATUSES
from app.services.image_similarity import (
    SIMILARITY_HAMMING_THRESHOLD,
    hamming_distance,
    is_valid_phash,
    normalize_phash,
)
from app.services.relationship_lifecycle import (
    RELATIONSHIP_ALGORITHM_VERSION,
    has_persistent_intelligence_collections,
    read_persistent_case_relationships,
    schedule_case_relationship_recompute,
    state_doc_to_lifecycle_metadata,
)

MAX_INTELLIGENCE_EVIDENCE = 100
MAX_RELATIONSHIPS_EVALUATED = 500
DEFAULT_TEMPORAL_WINDOW_SECONDS = 3600
MIN_TEMPORAL_WINDOW_SECONDS = 60
MAX_TEMPORAL_WINDOW_SECONDS = 86400

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CATEGORY_PRIORITY: dict[RelationshipCategory, int] = {
    "exact_hash": 1,
    "perceptual_similarity": 2,
    "provenance_relation": 3,
    "temporal_correlation": 4,
}

# Sanitized projection — explicitly excludes `artifacts` storage keys and internal paths.
INTELLIGENCE_ANALYSIS_PROJECTION: dict[str, int] = {
    "_id": 1,
    "owner_id": 1,
    "case_id": 1,
    "filename": 1,
    "file_type": 1,
    "upload_timestamp": 1,
    "verdict": 1,
    "trust_score": 1,
    "ingestion.original_sha256": 1,
    "metadata.hashes.sha256": 1,
    "metadata.exif": 1,
    "metadata.forensics.perceptual_hash": 1,
    "metadata.forensics.similarity_matches": 1,
    "provenance.manifest_found": 1,
    "provenance.state": 1,
    "provenance.signature": 1,
    "provenance.assertions": 1,
    "provenance.ingredients": 1,
}

INTELLIGENCE_GLOBAL_LIMITATIONS: tuple[str, ...] = (
    "Derived relationships summarize persisted case observations and never modify forensic trust scores or automated verdicts.",
    "Exact SHA-256 matches establish byte identity between recorded files, not original media authenticity or creator identity.",
    "Perceptual similarity (pHash) is an analytical indicator and does not prove identical origin or editing relationship.",
    "Offline C2PA provenance relations reflect declared manifest references; absence of provenance is informational and does NOT indicate manipulation.",
    "Temporal proximity is an unverified hypothesis and does NOT establish causation, shared origin, or legal chain of custody.",
)


def _normalize_dt(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S"):
            try:
                parsed = datetime.strptime(raw.replace("Z", "+0000"), fmt)
                return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        try:
            parsed_iso = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return parsed_iso.astimezone(timezone.utc) if parsed_iso.tzinfo else parsed_iso.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _extract_sha256(doc: dict[str, Any]) -> str | None:
    for candidate in (
        (doc.get("ingestion") or {}).get("original_sha256") if isinstance(doc.get("ingestion"), dict) else None,
        ((doc.get("metadata") or {}).get("hashes") or {}).get("sha256")
        if isinstance(doc.get("metadata"), dict) and isinstance((doc.get("metadata") or {}).get("hashes"), dict)
        else None,
    ):
        if isinstance(candidate, str) and _SHA256_RE.match(candidate.strip()):
            return candidate.strip().lower()
    return None


def _extract_phash(doc: dict[str, Any]) -> str | None:
    forensics = (doc.get("metadata") or {}).get("forensics") if isinstance(doc.get("metadata"), dict) else None
    raw = forensics.get("perceptual_hash") if isinstance(forensics, dict) else None
    if is_valid_phash(raw):
        return normalize_phash(raw)
    return None


def _extract_stored_sim_map(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    forensics = (doc.get("metadata") or {}).get("forensics") if isinstance(doc.get("metadata"), dict) else None
    matches = forensics.get("similarity_matches") if isinstance(forensics, dict) else None
    out: dict[str, dict[str, Any]] = {}
    if isinstance(matches, list):
        for item in matches:
            if isinstance(item, dict) and isinstance(item.get("investigation_id"), str):
                out[item["investigation_id"]] = item
    return out


def _extract_provenance_signals(doc: dict[str, Any]) -> tuple[str | None, set[str]]:
    prov = doc.get("provenance") if isinstance(doc.get("provenance"), dict) else {}
    if not prov or not prov.get("manifest_found"):
        return None, set()
    sig = prov.get("signature") if isinstance(prov.get("signature"), dict) else {}
    signer_raw = sig.get("common_name") or sig.get("issuer") or sig.get("signer")
    signer = " ".join(str(signer_raw).strip().split())[:160] if isinstance(signer_raw, str) and signer_raw.strip() else None

    refs: set[str] = set()
    assertions = prov.get("assertions") if isinstance(prov.get("assertions"), list) else []
    for item in assertions[:30]:
        if isinstance(item, dict):
            label = item.get("label") or item.get("type")
            if isinstance(label, str) and label.strip():
                refs.add(f"assertion:{label.strip()[:120]}")
        elif isinstance(item, str) and item.strip():
            refs.add(f"assertion:{item.strip()[:120]}")
    ingredients = prov.get("ingredients") if isinstance(prov.get("ingredients"), list) else []
    for ing in ingredients[:20]:
        if isinstance(ing, dict):
            title = ing.get("title") or ing.get("instance_id") or ing.get("document_id")
            if isinstance(title, str) and title.strip():
                refs.add(f"ingredient:{title.strip()[:120]}")
    return signer, refs


def _extract_exif_timestamp(doc: dict[str, Any]) -> datetime | None:
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    exif = meta.get("exif") if isinstance(meta.get("exif"), dict) else {}
    for key in ("DateTimeOriginal", "CreateDate", "DateTime", "ModifyDate"):
        if key in exif:
            dt = _normalize_dt(exif[key])
            if dt is not None:
                return dt
    return None


def derive_case_relationship_insights_from_documents(
    *,
    case_doc: dict[str, Any],
    analysis_docs: list[dict[str, Any]],
    access_role: str = "case_owner",
    temporal_window_seconds: int = DEFAULT_TEMPORAL_WINDOW_SECONDS,
    category_filter: RelationshipCategory | None = None,
    limit: int = 50,
    offset: int = 0,
    analyses_truncated: bool = False,
) -> CaseRelationshipInsightsResponse:
    """Deterministically derive explainable case-scoped relationships from persisted analysis documents."""
    clean_window = max(MIN_TEMPORAL_WINDOW_SECONDS, min(int(temporal_window_seconds), MAX_TEMPORAL_WINDOW_SECONDS))
    bounded_limit = max(1, min(int(limit), 100))
    bounded_offset = max(0, int(offset))

    # Extract normalized signals per evidence item (handling legacy/incomplete docs safely)
    items: list[dict[str, Any]] = []
    missing_sha_count = 0
    missing_phash_count = 0
    missing_prov_count = 0
    incomplete_evidence_count = 0

    for doc in analysis_docs:
        if not isinstance(doc, dict) or not doc.get("_id"):
            continue
        inv_id = str(doc["_id"])
        filename = str(doc.get("filename") or "unknown")
        file_type = str(doc.get("file_type") or "")
        is_image = file_type.startswith("image/")
        sha = _extract_sha256(doc)
        phash = _extract_phash(doc) if is_image else None
        sim_map = _extract_stored_sim_map(doc)
        signer, prov_refs = _extract_provenance_signals(doc)
        upload_ts = _normalize_dt(doc.get("upload_timestamp"))
        exif_ts = _extract_exif_timestamp(doc)

        missing_parts: list[str] = []
        if not sha:
            missing_sha_count += 1
            missing_parts.append("SHA-256 digest")
        if is_image and not phash:
            missing_phash_count += 1
            missing_parts.append("perceptual hash")
        if not signer and not prov_refs:
            missing_prov_count += 1
            missing_parts.append("C2PA provenance manifest")
        if missing_parts:
            incomplete_evidence_count += 1

        items.append(
            {
                "id": inv_id,
                "filename": filename,
                "sha256": sha,
                "phash": phash,
                "sim_map": sim_map,
                "signer": signer,
                "prov_refs": prov_refs,
                "upload_ts": upload_ts,
                "exif_ts": exif_ts,
                "missing_parts": missing_parts,
            }
        )

    # Sort canonically by id so pairs (a, b) always satisfy a["id"] < b["id"] (zero duplicates)
    items.sort(key=lambda x: x["id"])

    all_insights: list[EvidenceRelationshipInsight] = []
    seen_ids: set[str] = set()

    def _add(insight: EvidenceRelationshipInsight) -> None:
        if insight.id not in seen_ids:
            seen_ids.add(insight.id)
            all_insights.append(insight)

    for i in range(len(items)):
        a = items[i]
        for j in range(i + 1, len(items)):
            b = items[j]
            pair_missing = sorted(set(a["missing_parts"]) | set(b["missing_parts"]))
            ts_meta = {
                "source_upload_utc": a["upload_ts"].isoformat() if a["upload_ts"] else None,
                "target_upload_utc": b["upload_ts"].isoformat() if b["upload_ts"] else None,
                "source_exif_utc": a["exif_ts"].isoformat() if a["exif_ts"] else None,
                "target_exif_utc": b["exif_ts"].isoformat() if b["exif_ts"] else None,
            }

            # 1. Exact SHA-256 match (verified_fact)
            if a["sha256"] and b["sha256"] and a["sha256"] == b["sha256"]:
                _add(
                    EvidenceRelationshipInsight(
                        id=f"exact_hash:{a['id']}:{b['id']}",
                        source_id=a["id"],
                        source_filename=a["filename"],
                        target_id=b["id"],
                        target_filename=b["filename"],
                        category="exact_hash",
                        epistemic_class="verified_fact",
                        explanation="These two files have identical SHA-256 hashes.",
                        supporting_observations=[
                            SupportingObservation(
                                signal_type="sha256",
                                field_path="metadata.hashes.sha256",
                                source_value=a["sha256"],
                                target_value=b["sha256"],
                                detail=f"Identical 256-bit cryptographic digest ({a['sha256'][:16]}...).",
                            )
                        ],
                        strength={"exact_match": True, "hash_algorithm": "sha256"},
                        timestamps=ts_meta,
                        limitations="Identical SHA-256 proves byte-level equality between the recorded files, not original authenticity or authorship.",
                        missing_information=pair_missing,
                    )
                )

            # 2. Perceptual similarity (analytical_observation)
            distance: int | None = None
            sim_source = ""
            if a["phash"] and b["phash"]:
                d = hamming_distance(a["phash"], b["phash"])
                if d <= SIMILARITY_HAMMING_THRESHOLD:
                    distance = d
                    sim_source = "perceptual_hash"
            if distance is None:
                stored = a["sim_map"].get(b["id"]) or b["sim_map"].get(a["id"])
                if stored is not None and isinstance(stored.get("hamming_distance"), int):
                    if stored["hamming_distance"] <= SIMILARITY_HAMMING_THRESHOLD:
                        distance = int(stored["hamming_distance"])
                        sim_source = "stored_similarity_matches"

            if distance is not None:
                _add(
                    EvidenceRelationshipInsight(
                        id=f"perceptual_similarity:{a['id']}:{b['id']}",
                        source_id=a["id"],
                        source_filename=a["filename"],
                        target_id=b["id"],
                        target_filename=b["filename"],
                        category="perceptual_similarity",
                        epistemic_class="analytical_observation",
                        explanation=(
                            f"These images have high perceptual similarity according to the stored pHash comparison "
                            f"(Hamming distance {distance} of 64 bits, threshold <= {SIMILARITY_HAMMING_THRESHOLD})."
                        ),
                        supporting_observations=[
                            SupportingObservation(
                                signal_type=sim_source,
                                field_path="metadata.forensics.perceptual_hash",
                                source_value=a["phash"],
                                target_value=b["phash"],
                                detail=f"64-bit DCT pHash Hamming distance = {distance}.",
                            )
                        ],
                        strength={
                            "hamming_distance": distance,
                            "hash_bits": 64,
                            "threshold": SIMILARITY_HAMMING_THRESHOLD,
                        },
                        timestamps=ts_meta,
                        limitations="Perceptual similarity does not prove identical origin, derivative editing, or common authorship.",
                        missing_information=pair_missing,
                    )
                )

            # 3. Offline C2PA Provenance relation (declared_provenance)
            shared_signer = a["signer"] if (a["signer"] and b["signer"] and a["signer"].lower() == b["signer"].lower()) else None
            shared_refs = sorted(a["prov_refs"] & b["prov_refs"])
            if shared_signer or shared_refs:
                obs_list: list[SupportingObservation] = []
                refs_out: list[str] = []
                if shared_signer:
                    refs_out.append(f"signer:{shared_signer}")
                    obs_list.append(
                        SupportingObservation(
                            signal_type="c2pa_signer",
                            field_path="provenance.signature",
                            source_value=shared_signer,
                            target_value=shared_signer,
                            detail=f"Both offline C2PA manifests declare signer '{shared_signer}'.",
                        )
                    )
                for ref in shared_refs[:10]:
                    refs_out.append(ref)
                    obs_list.append(
                        SupportingObservation(
                            signal_type="c2pa_assertion",
                            field_path="provenance.assertions",
                            source_value=ref,
                            target_value=ref,
                            detail=f"Both evidence items reference offline C2PA entry '{ref}'.",
                        )
                    )
                _add(
                    EvidenceRelationshipInsight(
                        id=f"provenance_relation:{a['id']}:{b['id']}",
                        source_id=a["id"],
                        source_filename=a["filename"],
                        target_id=b["id"],
                        target_filename=b["filename"],
                        category="provenance_relation",
                        epistemic_class="declared_provenance",
                        explanation="Both evidence items contain a reference to the same offline C2PA provenance assertion or signer.",
                        supporting_observations=obs_list,
                        strength={
                            "shared_signer": bool(shared_signer),
                            "shared_assertion_count": len(shared_refs),
                        },
                        timestamps=ts_meta,
                        provenance_refs=refs_out,
                        limitations="Shared C2PA manifest metadata reflects offline declared assertions and does not independently establish creator identity or authenticity.",
                        missing_information=pair_missing,
                    )
                )

            # 4. Temporal correlation (unverified_hypothesis)
            if a["upload_ts"] and b["upload_ts"]:
                delta_seconds = abs((a["upload_ts"] - b["upload_ts"]).total_seconds())
                if delta_seconds <= clean_window:
                    _add(
                        EvidenceRelationshipInsight(
                            id=f"temporal_correlation:{a['id']}:{b['id']}",
                            source_id=a["id"],
                            source_filename=a["filename"],
                            target_id=b["id"],
                            target_filename=b["filename"],
                            category="temporal_correlation",
                            epistemic_class="unverified_hypothesis",
                            explanation=(
                                f"These observations occurred within the configured temporal window "
                                f"({int(round(delta_seconds))}s apart, window <= {clean_window}s)."
                            ),
                            supporting_observations=[
                                SupportingObservation(
                                    signal_type="upload_timestamp",
                                    field_path="upload_timestamp",
                                    source_value=a["upload_ts"].isoformat(),
                                    target_value=b["upload_ts"].isoformat(),
                                    detail=f"System-recorded upload timestamps differ by {int(round(delta_seconds))} seconds.",
                                )
                            ],
                            strength={
                                "delta_seconds": int(round(delta_seconds)),
                                "window_seconds": clean_window,
                                "timestamp_authority": "system_recorded",
                            },
                            timestamps=ts_meta,
                            limitations="Temporal proximity reflects system upload timing only and does NOT imply causation, simultaneous capture, or common origin.",
                            missing_information=pair_missing,
                        )
                    )

    # Deterministic ordering across all relationships
    all_insights.sort(key=lambda r: (_CATEGORY_PRIORITY[r.category], r.source_id, r.target_id, r.id))

    disclosures: list[str] = []
    if analyses_truncated:
        disclosures.append(
            f"Case exceeds {MAX_INTELLIGENCE_EVIDENCE} investigations; insights evaluated the newest {MAX_INTELLIGENCE_EVIDENCE} items."
        )
    if len(all_insights) > MAX_RELATIONSHIPS_EVALUATED:
        disclosures.append(
            f"Evaluated {len(all_insights)} relationships; capped at top {MAX_RELATIONSHIPS_EVALUATED} deterministically ordered items."
        )
        all_insights = all_insights[:MAX_RELATIONSHIPS_EVALUATED]

    by_category = dict(sorted(Counter(r.category for r in all_insights).items()))
    by_epistemic = dict(sorted(Counter(r.epistemic_class for r in all_insights).items()))

    filtered = [r for r in all_insights if r.category == category_filter] if category_filter else all_insights
    total_filtered = len(filtered)
    page = filtered[bounded_offset : bounded_offset + bounded_limit]
    has_more = (bounded_offset + len(page)) < total_filtered

    warnings: list[str] = []
    if missing_sha_count:
        warnings.append(f"{missing_sha_count} evidence item(s) lack a SHA-256 digest; exact-hash matching is incomplete.")
    if missing_phash_count:
        warnings.append(f"{missing_phash_count} image item(s) lack a stored perceptual hash; similarity coverage is partial.")
    if missing_prov_count:
        warnings.append(
            f"{missing_prov_count} evidence item(s) have no embedded C2PA provenance manifest (informational only; not evidence of tampering)."
        )

    return CaseRelationshipInsightsResponse(
        case_id=str(case_doc["_id"]),
        case_title=str(case_doc.get("title") or ""),
        case_status=str(case_doc.get("status") or "open"),
        access_role=access_role,
        derived_on_demand=True,
        trust_score_impact=0.0,
        temporal_window_seconds=clean_window,
        category_filter=category_filter,
        generated_at=utc_now(),
        relationships=page,
        summary=CaseIntelligenceSummary(
            total_evidence_evaluated=len(items),
            total_relationships=len(all_insights),
            returned_relationships=len(page),
            by_category=by_category,
            by_epistemic_class=by_epistemic,
            incomplete_evidence_count=incomplete_evidence_count,
            incomplete_warnings=warnings,
        ),
        pagination=RelationshipPagination(
            limit=bounded_limit,
            offset=bounded_offset,
            total=total_filtered,
            has_more=has_more,
        ),
        truncation_disclosure=" ".join(disclosures) if disclosures else None,
        limitations=list(INTELLIGENCE_GLOBAL_LIMITATIONS),
    )


async def get_case_relationship_insights(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
    category: RelationshipCategory | None = None,
    temporal_window_seconds: int = DEFAULT_TEMPORAL_WINDOW_SECONDS,
    limit: int = 50,
    offset: int = 0,
) -> CaseRelationshipInsightsResponse:
    """Authorize case access and return explainable evidence relationship insights.

    Stage 10.8 behavior:
    - When persistent `case_evidence_relationships` and `case_intelligence_states` exist and
      have been initialized for the case, serves directly from indexed persistent records
      without full-case O(N^2) recomputation on page load, disclosing exact lifecycle/freshness
      state (`complete`, `partial`, `stale`, `pending`, `failed`).
    - When an algorithm version upgrade is detected on persisted state, marks results stale and
      enqueues a deduplicated background recomputation.
    - When no persistent state exists yet (legacy or first-read case), falls back cleanly to
      bounded Stage 10.7 on-demand derivation for cases <= 100 items, or enqueues a background
      persistent build for cases > 100 items.
    """
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_viewer",
        action="view_relationship_insights",
    )
    clean_case_id = access.case_id
    case_doc = access.case_doc

    if case_doc.get("status") not in ACTIVE_GRAPH_CASE_STATUSES:
        raise HTTPException(
            status_code=400,
            detail="Relationship intelligence is only available for active (non-archived) cases.",
        )

    clean_window = max(MIN_TEMPORAL_WINDOW_SECONDS, min(int(temporal_window_seconds), MAX_TEMPORAL_WINDOW_SECONDS))
    bounded_limit = max(1, min(int(limit), 100))
    bounded_offset = max(0, int(offset))

    response: CaseRelationshipInsightsResponse | None = None

    if has_persistent_intelligence_collections(db):
        try:
            state_doc = await db.case_intelligence_states.find_one(
                {"_id": clean_case_id, "owner_id": access.owner_id}
            )
            if state_doc is not None:
                # Algorithm version drift detection: trigger automatic deduplicated background upgrade
                if str(state_doc.get("algorithm_version") or "") != RELATIONSHIP_ALGORITHM_VERSION:
                    state_doc, _ = await schedule_case_relationship_recompute(
                        db,
                        access.owner_id,
                        clean_case_id,
                        reason="algorithm_version_upgrade",
                        force_full=True,
                    )

                if state_doc.get("last_computed_at") is not None or state_doc.get("status") in (
                    "complete",
                    "partial",
                    "stale",
                    "failed",
                ):
                    insights, summary, total_filtered, has_more, lifecycle = await read_persistent_case_relationships(
                        db,
                        owner_id=access.owner_id,
                        case_id=clean_case_id,
                        state_doc=state_doc,
                        temporal_window_seconds=clean_window,
                        category_filter=category,
                        limit=bounded_limit,
                        offset=bounded_offset,
                    )
                    response = CaseRelationshipInsightsResponse(
                        case_id=clean_case_id,
                        case_title=str(case_doc.get("title") or ""),
                        case_status=str(case_doc.get("status") or "open"),
                        access_role=access.role,
                        derived_on_demand=False,
                        trust_score_impact=0.0,
                        temporal_window_seconds=clean_window,
                        category_filter=category,
                        generated_at=utc_now(),
                        lifecycle=lifecycle,
                        relationships=insights,
                        summary=summary,
                        pagination=RelationshipPagination(
                            limit=bounded_limit,
                            offset=bounded_offset,
                            total=total_filtered,
                            has_more=has_more,
                        ),
                        truncation_disclosure=state_doc.get("truncation_disclosure"),
                        limitations=list(INTELLIGENCE_GLOBAL_LIMITATIONS),
                    )
                else:
                    # Initial build is pending in background; disclose clearly without fabricating results
                    lifecycle = state_doc_to_lifecycle_metadata(state_doc, is_persistent=True)
                    response = CaseRelationshipInsightsResponse(
                        case_id=clean_case_id,
                        case_title=str(case_doc.get("title") or ""),
                        case_status=str(case_doc.get("status") or "open"),
                        access_role=access.role,
                        derived_on_demand=False,
                        trust_score_impact=0.0,
                        temporal_window_seconds=clean_window,
                        category_filter=category,
                        generated_at=utc_now(),
                        lifecycle=lifecycle,
                        relationships=[],
                        summary=CaseIntelligenceSummary(
                            total_evidence_evaluated=0,
                            total_relationships=0,
                            returned_relationships=0,
                        ),
                        pagination=RelationshipPagination(
                            limit=bounded_limit,
                            offset=bounded_offset,
                            total=0,
                            has_more=False,
                        ),
                        truncation_disclosure="Initial persistent relationship computation is pending in the background worker.",
                        limitations=list(INTELLIGENCE_GLOBAL_LIMITATIONS),
                    )
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)

    if response is None:
        fetch_limit = MAX_INTELLIGENCE_EVIDENCE + 1
        try:
            cursor = (
                db.analyses.find(
                    {"owner_id": access.owner_id, "case_id": clean_case_id},
                    INTELLIGENCE_ANALYSIS_PROJECTION,
                )
                .sort([("upload_timestamp", -1), ("_id", -1)])
                .limit(fetch_limit)
            )
            docs = await cursor.to_list(length=fetch_limit)
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)

        truncated = len(docs) > MAX_INTELLIGENCE_EVIDENCE
        response = derive_case_relationship_insights_from_documents(
            case_doc=case_doc,
            analysis_docs=docs[:MAX_INTELLIGENCE_EVIDENCE],
            access_role=access.role,
            temporal_window_seconds=clean_window,
            category_filter=category,
            limit=bounded_limit,
            offset=bounded_offset,
            analyses_truncated=truncated,
        )
        response.lifecycle = RelationshipLifecycleMetadata(
            status="partial" if truncated else "complete",
            job_status="queued" if (truncated and has_persistent_intelligence_collections(db)) else "idle",
            algorithm_version=RELATIONSHIP_ALGORITHM_VERSION,
            last_computed_at=response.generated_at,
            recompute_pending=bool(truncated and has_persistent_intelligence_collections(db)),
            is_persistent=False,
        )
        if truncated and has_persistent_intelligence_collections(db):
            try:
                await schedule_case_relationship_recompute(
                    db,
                    access.owner_id,
                    clean_case_id,
                    reason="large_case_initial_backfill",
                    force_full=True,
                )
            except DB_EXCEPTIONS:
                pass

    await record_audit_event(
        action="case.view_relationship_insights",
        resource_type="case",
        resource_id=clean_case_id,
        actor=user,
        target_user_id=access.owner_id,
        request=request,
        details={
            "actor_case_role": access.role,
            "category_filter": category,
            "temporal_window_seconds": response.temporal_window_seconds,
            "returned_relationships": response.summary.returned_relationships,
            "lifecycle_status": response.lifecycle.status,
            "is_persistent": response.lifecycle.is_persistent,
        },
    )
    return response


async def trigger_case_relationship_recompute(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
) -> RelationshipRecomputeResponse:
    """Authorize owner/investigator and enqueue a deduplicated background relationship recomputation."""
    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_investigator",
        action="recompute_relationship_insights",
    )
    clean_case_id = access.case_id
    if access.case_doc.get("status") not in ACTIVE_GRAPH_CASE_STATUSES:
        raise HTTPException(
            status_code=400,
            detail="Relationship recomputation is only available for active (non-archived) cases.",
        )
    if not has_persistent_intelligence_collections(db):
        raise HTTPException(
            status_code=503,
            detail="Persistent relationship intelligence storage is not initialized.",
        )

    try:
        state_doc, deduplicated = await schedule_case_relationship_recompute(
            db,
            access.owner_id,
            clean_case_id,
            reason="manual_recompute",
            force_full=True,
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    lifecycle = state_doc_to_lifecycle_metadata(state_doc, is_persistent=True)
    await record_audit_event(
        action="case.recompute_relationship_insights",
        resource_type="case",
        resource_id=clean_case_id,
        actor=user,
        target_user_id=access.owner_id,
        request=request,
        details={
            "actor_case_role": access.role,
            "deduplicated": deduplicated,
            "job_status": lifecycle.job_status,
        },
    )
    return RelationshipRecomputeResponse(
        case_id=clean_case_id,
        accepted=True,
        deduplicated=deduplicated,
        lifecycle=lifecycle,
    )
