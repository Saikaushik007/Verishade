"""Stage 10.8 Scalable Investigation Intelligence & Persistent Relationship Lifecycle.

Architecture & safety invariants:
- Standalone MongoDB compatible (zero multi-document transactions; no false cross-document
  atomicity claims). Every state mutation is single-document atomic and idempotent.
- Persistent derived relationship records in `case_evidence_relationships` are strictly
  scoped by `(owner_id, case_id)` and keyed deterministically by
  `(owner_id, case_id, category, source_id, target_id)` with `source_id < target_id`.
- Per-case computation lifecycle, invalidation queues, and worker leases live in
  `case_intelligence_states` (unique on `(owner_id, case_id)`), providing structural
  duplicate-job suppression and four-predicate worker lease fencing.
- Incremental computation uses case-scoped indexed candidate queries (SHA-256, 4x16-bit
  pHash bands + persisted similarity matches + bounded legacy fallback, C2PA
  `provenance.manifest_found`, and bounded 24h `upload_timestamp` window) instead of
  full-case O(N^2) recomputation on every page load or evidence addition.
- Failed or interrupted updates NEVER erase previously valid relationships; stale
  relationships are explicitly disclosed in lifecycle metadata until revalidated.
- Preserves the four epistemically distinct categories (`exact_hash`,
  `perceptual_similarity`, `provenance_relation`, `temporal_correlation`) and
  `trust_score_impact = 0.0`.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import re
import secrets
from typing import Any

from pymongo import ReturnDocument, UpdateOne

from app.core.security import utc_now
from app.db.mongodb import DB_EXCEPTIONS
from app.models.intelligence import (
    CaseIntelligenceSummary,
    EvidenceRelationshipInsight,
    RelationshipCategory,
    RelationshipLifecycleMetadata,
    SupportingObservation,
)
from app.services.image_similarity import (
    SIMILARITY_HAMMING_THRESHOLD,
    hamming_distance,
    is_valid_phash,
    normalize_phash,
    safe_phash_bands,
)
from app.services.telemetry import intelligence_metrics

logger = logging.getLogger(__name__)

RELATIONSHIP_ALGORITHM_VERSION = "10.8.1"
MAX_PERSISTENT_CASE_EVIDENCE = 2000
INCREMENTAL_BATCH_SIZE = 50
MAX_CANDIDATES_PER_SIGNAL = 200
LEGACY_CASE_PHASH_FALLBACK_LIMIT = 100
LEGACY_CASE_PROV_FALLBACK_LIMIT = 100
MAX_PERSISTED_TEMPORAL_WINDOW_SECONDS = 86400
INTELLIGENCE_JOB_LEASE_SECONDS = 60
INTELLIGENCE_JOB_MAX_ATTEMPTS = 5
INTELLIGENCE_RETRY_BASE_SECONDS = 10
INTELLIGENCE_RETRY_MAX_SECONDS = 300

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

CATEGORY_PRIORITY: dict[RelationshipCategory, int] = {
    "exact_hash": 1,
    "perceptual_similarity": 2,
    "provenance_relation": 3,
    "temporal_correlation": 4,
}

# Sanitized projection — explicitly excludes `artifacts` storage keys and internal paths.
LIFECYCLE_ANALYSIS_PROJECTION: dict[str, int] = {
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
    "metadata.forensics.phash_bands": 1,
    "metadata.forensics.similarity_matches": 1,
    "provenance.manifest_found": 1,
    "provenance.normalized_ref_keys": 1,
    "provenance.state": 1,
    "provenance.signature": 1,
    "provenance.assertions": 1,
    "provenance.ingredients": 1,
}


def has_persistent_intelligence_collections(db: Any) -> bool:
    """Return True iff `db` exposes both Stage 10.8 persistent collections."""
    return (
        db is not None
        and getattr(db, "case_evidence_relationships", None) is not None
        and getattr(db, "case_intelligence_states", None) is not None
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


def _extract_phash_bands(doc: dict[str, Any], phash: str | None) -> list[str]:
    forensics = (doc.get("metadata") or {}).get("forensics") if isinstance(doc.get("metadata"), dict) else None
    raw_bands = forensics.get("phash_bands") if isinstance(forensics, dict) else None
    if isinstance(raw_bands, list) and len(raw_bands) == 4 and all(isinstance(b, str) for b in raw_bands):
        return raw_bands
    computed = safe_phash_bands(phash)
    return computed or []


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


def compute_provenance_ref_keys(provenance_doc: dict[str, Any] | None) -> list[str]:
    """Return deterministic, bounded normalized provenance reference keys for multikey indexing."""
    if not isinstance(provenance_doc, dict) or not provenance_doc.get("manifest_found"):
        return []
    signer, refs = _extract_provenance_signals({"provenance": provenance_doc})
    keys: list[str] = []
    if signer:
        keys.append(f"signer:{signer.lower()[:120]}")
    for ref in sorted(refs):
        keys.append(ref[:128])
    return keys[:50]


def _extract_exif_timestamp(doc: dict[str, Any]) -> datetime | None:
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    exif = meta.get("exif") if isinstance(meta.get("exif"), dict) else {}
    for key in ("DateTimeOriginal", "CreateDate", "DateTime", "ModifyDate"):
        if key in exif:
            dt = _normalize_dt(exif[key])
            if dt is not None:
                return dt
    return None


def extract_evidence_signal_record(doc: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize a persisted `analyses` document into a sanitized, fingerprinted signal record."""
    if not isinstance(doc, dict) or not doc.get("_id"):
        return None
    inv_id = str(doc["_id"])
    filename = str(doc.get("filename") or "unknown")
    file_type = str(doc.get("file_type") or "")
    is_image = file_type.startswith("image/")
    sha = _extract_sha256(doc)
    phash = _extract_phash(doc) if is_image else None
    phash_bands = _extract_phash_bands(doc, phash) if phash else []
    sim_map = _extract_stored_sim_map(doc)
    signer, prov_refs = _extract_provenance_signals(doc)
    raw_prov = doc.get("provenance") if isinstance(doc.get("provenance"), dict) else {}
    stored_ref_keys = raw_prov.get("normalized_ref_keys")
    prov_ref_keys = (
        [str(k) for k in stored_ref_keys[:50] if isinstance(k, str) and k]
        if isinstance(stored_ref_keys, list)
        else compute_provenance_ref_keys(raw_prov)
    )
    upload_ts = _normalize_dt(doc.get("upload_timestamp"))
    exif_ts = _extract_exif_timestamp(doc)

    missing_parts: list[str] = []
    if not sha:
        missing_parts.append("SHA-256 digest")
    if is_image and not phash:
        missing_parts.append("perceptual hash")
    if not signer and not prov_refs:
        missing_parts.append("C2PA provenance manifest")

    fp_payload = "|".join(
        [
            inv_id,
            filename,
            sha or "",
            phash or "",
            signer or "",
            ",".join(sorted(prov_refs)),
            upload_ts.isoformat() if upload_ts else "",
            exif_ts.isoformat() if exif_ts else "",
        ]
    )
    fingerprint = hashlib.sha256(fp_payload.encode("utf-8")).hexdigest()[:16]

    return {
        "id": inv_id,
        "filename": filename,
        "is_image": is_image,
        "sha256": sha,
        "phash": phash,
        "phash_bands": phash_bands,
        "sim_map": sim_map,
        "signer": signer,
        "prov_refs": prov_refs,
        "prov_ref_keys": prov_ref_keys,
        "upload_ts": upload_ts,
        "exif_ts": exif_ts,
        "missing_parts": missing_parts,
        "fingerprint": fingerprint,
    }


def make_relationship_doc_id(case_id: str, category: RelationshipCategory, source_id: str, target_id: str) -> str:
    """Deterministic MongoDB `_id` for a persisted relationship record."""
    left, right = (source_id, target_id) if source_id < target_id else (target_id, source_id)
    return f"{case_id}:{category}:{left}:{right}"


def derive_pair_relationships(
    item_x: dict[str, Any],
    item_y: dict[str, Any],
    *,
    temporal_window_seconds: int = MAX_PERSISTED_TEMPORAL_WINDOW_SECONDS,
) -> list[EvidenceRelationshipInsight]:
    """Deterministically derive all applicable relationships for a single evidence pair `(a, b)` with `a.id < b.id`."""
    if item_x["id"] == item_y["id"]:
        return []
    a, b = (item_x, item_y) if item_x["id"] < item_y["id"] else (item_y, item_x)
    pair_missing = sorted(set(a["missing_parts"]) | set(b["missing_parts"]))
    ts_meta = {
        "source_upload_utc": a["upload_ts"].isoformat() if a["upload_ts"] else None,
        "target_upload_utc": b["upload_ts"].isoformat() if b["upload_ts"] else None,
        "source_exif_utc": a["exif_ts"].isoformat() if a["exif_ts"] else None,
        "target_exif_utc": b["exif_ts"].isoformat() if b["exif_ts"] else None,
    }
    insights: list[EvidenceRelationshipInsight] = []

    # 1. Exact SHA-256 match (verified_fact)
    if a["sha256"] and b["sha256"] and a["sha256"] == b["sha256"]:
        insights.append(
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
                algorithm_version=RELATIONSHIP_ALGORITHM_VERSION,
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
        insights.append(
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
                algorithm_version=RELATIONSHIP_ALGORITHM_VERSION,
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
        insights.append(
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
                algorithm_version=RELATIONSHIP_ALGORITHM_VERSION,
            )
        )

    # 4. Temporal correlation (unverified_hypothesis)
    if a["upload_ts"] and b["upload_ts"]:
        delta_seconds = abs((a["upload_ts"] - b["upload_ts"]).total_seconds())
        if delta_seconds <= temporal_window_seconds:
            delta_int = int(round(delta_seconds))
            insights.append(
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
                        f"({delta_int}s apart, window <= {temporal_window_seconds}s)."
                    ),
                    supporting_observations=[
                        SupportingObservation(
                            signal_type="upload_timestamp",
                            field_path="upload_timestamp",
                            source_value=a["upload_ts"].isoformat(),
                            target_value=b["upload_ts"].isoformat(),
                            detail=f"System-recorded upload timestamps differ by {delta_int} seconds.",
                        )
                    ],
                    strength={
                        "delta_seconds": delta_int,
                        "window_seconds": temporal_window_seconds,
                        "timestamp_authority": "system_recorded",
                    },
                    timestamps=ts_meta,
                    limitations="Temporal proximity reflects system upload timing only and does NOT imply causation, simultaneous capture, or common origin.",
                    missing_information=pair_missing,
                    algorithm_version=RELATIONSHIP_ALGORITHM_VERSION,
                )
            )

    return insights


def _build_persisted_relationship_doc(
    *,
    owner_id: str,
    case_id: str,
    insight: EvidenceRelationshipInsight,
    source_fingerprint: str,
    target_fingerprint: str,
    now: datetime,
) -> dict[str, Any]:
    doc_id = make_relationship_doc_id(case_id, insight.category, insight.source_id, insight.target_id)
    return {
        "_id": doc_id,
        "relationship_id": insight.id,
        "owner_id": owner_id,
        "case_id": case_id,
        "source_id": insight.source_id,
        "target_id": insight.target_id,
        "source_filename": insight.source_filename,
        "target_filename": insight.target_filename,
        "category": insight.category,
        "category_priority": CATEGORY_PRIORITY[insight.category],
        "epistemic_class": insight.epistemic_class,
        "explanation": insight.explanation,
        "supporting_observations": [obs.model_dump() for obs in insight.supporting_observations],
        "strength": dict(insight.strength),
        "timestamps": dict(insight.timestamps),
        "provenance_refs": list(insight.provenance_refs),
        "limitations": insight.limitations,
        "missing_information": list(insight.missing_information),
        "score_impact": 0.0,
        "source_fingerprint": source_fingerprint,
        "target_fingerprint": target_fingerprint,
        "algorithm_version": RELATIONSHIP_ALGORITHM_VERSION,
        "freshness_state": "fresh",
        "last_validated_at": now,
    }


def _persisted_doc_to_insight(
    doc: dict[str, Any],
    *,
    temporal_window_seconds: int,
) -> EvidenceRelationshipInsight:
    strength = dict(doc.get("strength") or {})
    explanation = str(doc.get("explanation") or "")
    if doc.get("category") == "temporal_correlation":
        delta_int = int(strength.get("delta_seconds", 0))
        strength["window_seconds"] = temporal_window_seconds
        explanation = (
            f"These observations occurred within the configured temporal window "
            f"({delta_int}s apart, window <= {temporal_window_seconds}s)."
        )
    return EvidenceRelationshipInsight(
        id=str(doc.get("relationship_id") or f"{doc['category']}:{doc['source_id']}:{doc['target_id']}"),
        source_id=str(doc["source_id"]),
        source_filename=str(doc.get("source_filename") or "unknown"),
        target_id=str(doc["target_id"]),
        target_filename=str(doc.get("target_filename") or "unknown"),
        category=doc["category"],
        epistemic_class=doc["epistemic_class"],
        explanation=explanation,
        supporting_observations=[
            SupportingObservation(**obs)
            for obs in (doc.get("supporting_observations") or [])
            if isinstance(obs, dict)
        ],
        strength=strength,
        timestamps=dict(doc.get("timestamps") or {}),
        provenance_refs=list(doc.get("provenance_refs") or []),
        limitations=str(doc.get("limitations") or ""),
        missing_information=list(doc.get("missing_information") or []),
        score_impact=0.0,
        algorithm_version=str(doc.get("algorithm_version") or RELATIONSHIP_ALGORITHM_VERSION),
        freshness_state="stale" if doc.get("freshness_state") == "stale" else "fresh",
        last_validated_at=_normalize_dt(doc.get("last_validated_at")),
    )


def state_doc_to_lifecycle_metadata(
    state_doc: dict[str, Any] | None,
    *,
    stale_relationship_count: int = 0,
    is_persistent: bool = False,
) -> RelationshipLifecycleMetadata:
    """Convert a persisted `case_intelligence_states` document into sanitized API metadata."""
    if not isinstance(state_doc, dict):
        return RelationshipLifecycleMetadata(
            status="complete",
            job_status="idle",
            algorithm_version=RELATIONSHIP_ALGORITHM_VERSION,
            is_persistent=is_persistent,
            stale_relationship_count=stale_relationship_count,
        )
    pending_ids = state_doc.get("pending_evidence_ids") or []
    removed_ids = state_doc.get("removed_evidence_ids") or []
    job_status = str(state_doc.get("job_status") or "idle")
    status = str(state_doc.get("status") or "pending")
    alg_ver = str(state_doc.get("algorithm_version") or RELATIONSHIP_ALGORITHM_VERSION)
    if alg_ver != RELATIONSHIP_ALGORITHM_VERSION and status == "complete":
        status = "stale"
    if stale_relationship_count > 0 and status == "complete":
        status = "stale"
    recompute_pending = (
        job_status in ("queued", "processing", "retry_wait")
        or bool(state_doc.get("full_recompute_requested"))
        or bool(pending_ids)
        or bool(removed_ids)
    )
    last_err = state_doc.get("last_error")
    err_msg = str(last_err.get("message"))[:300] if isinstance(last_err, dict) and last_err.get("message") else None
    attempt = int(state_doc.get("attempt", 0))
    max_attempts = int(state_doc.get("max_attempts", INTELLIGENCE_JOB_MAX_ATTEMPTS))
    retries_exhausted = job_status == "failed" and attempt >= max_attempts
    last_computed = _normalize_dt(state_doc.get("last_computed_at"))
    total_rels = int(state_doc.get("total_relationships", 0))
    return RelationshipLifecycleMetadata(
        status=status,  # type: ignore[arg-type]
        job_status=job_status,  # type: ignore[arg-type]
        algorithm_version=alg_ver,
        last_computed_at=last_computed,
        last_invalidated_at=_normalize_dt(state_doc.get("last_invalidated_at")),
        invalidation_reason=state_doc.get("invalidation_reason"),
        pending_evidence_count=len(pending_ids),
        removed_evidence_count=len(removed_ids),
        stale_relationship_count=stale_relationship_count,
        recompute_pending=recompute_pending,
        is_persistent=is_persistent,
        last_error_message=err_msg,
        attempt=attempt,
        max_attempts=max_attempts,
        retries_exhausted=retries_exhausted,
        last_duration_ms=state_doc.get("last_duration_ms"),
        queue_wait_ms=state_doc.get("queue_wait_ms"),
        previous_results_available=bool(last_computed is not None or total_rels > 0),
    )


async def invalidate_case_relationships_for_evidence_added(
    db: Any,
    owner_id: str,
    case_id: str,
    investigation_id: str,
    *,
    reason: str = "evidence_added",
    now: datetime | None = None,
) -> bool:
    """Safely mark case relationship state stale and queue incremental evaluation for `investigation_id`.

    Never deletes previously valid relationships; suppresses duplicate active jobs via the
    single-document-per-case `case_intelligence_states` record.
    """
    if not has_persistent_intelligence_collections(db) or not owner_id or not case_id or not investigation_id:
        return False
    ts = now or utc_now()
    try:
        existing = await db.case_intelligence_states.find_one({"_id": case_id, "owner_id": owner_id})
        if existing is None:
            await db.case_intelligence_states.update_one(
                {"_id": case_id, "owner_id": owner_id},
                {
                    "$setOnInsert": {
                        "_id": case_id,
                        "owner_id": owner_id,
                        "case_id": case_id,
                        "status": "pending",
                        "algorithm_version": RELATIONSHIP_ALGORITHM_VERSION,
                        "full_recompute_requested": True,
                        "evidence_count_evaluated": 0,
                        "total_evidence_count": 0,
                        "total_relationships": 0,
                        "incomplete_evidence_count": 0,
                        "incomplete_warnings": [],
                        "truncation_disclosure": None,
                        "last_computed_at": None,
                        "job_status": "queued",
                        "worker_id": None,
                        "lease_token": None,
                        "lease_generation": 0,
                        "lease_expires_at": None,
                        "attempt": 0,
                        "max_attempts": INTELLIGENCE_JOB_MAX_ATTEMPTS,
                        "next_retry_at": ts,
                        "queued_at": ts,
                        "last_error": None,
                        "removed_evidence_ids": [],
                    },
                    "$addToSet": {"pending_evidence_ids": investigation_id},
                    "$set": {
                        "last_invalidated_at": ts,
                        "invalidation_reason": reason[:120],
                        "updated_at": ts,
                    },
                },
                upsert=True,
            )
            return True

        next_status = "pending" if existing.get("last_computed_at") is None else "stale"
        update_set: dict[str, Any] = {
            "status": next_status,
            "last_invalidated_at": ts,
            "invalidation_reason": reason[:120],
            "updated_at": ts,
        }
        if existing.get("job_status") not in ("queued", "processing"):
            update_set["job_status"] = "queued"
            update_set["queued_at"] = ts
            update_set["next_retry_at"] = ts
            update_set["attempt"] = 0
            update_set["last_error"] = None
        else:
            intelligence_metrics.record_duplicate_suppressed()

        await db.case_intelligence_states.update_one(
            {"_id": case_id, "owner_id": owner_id},
            {
                "$addToSet": {"pending_evidence_ids": investigation_id},
                "$pull": {"removed_evidence_ids": investigation_id},
                "$set": update_set,
            },
        )
        return True
    except DB_EXCEPTIONS as exc:
        logger.warning(
            "Could not enqueue incremental relationship update (%s)",
            type(exc).__name__,
            extra={"event": "intelligence.invalidate_add_warning", "case_id": case_id, "error_type": type(exc).__name__},
        )
        return False


async def invalidate_case_relationships_for_evidence_removed(
    db: Any,
    owner_id: str,
    case_id: str,
    investigation_id: str,
    *,
    reason: str = "evidence_removed",
    now: datetime | None = None,
) -> bool:
    """Mark persisted relationships touching `investigation_id` stale and queue cleanup.

    Ensures stale relationships are never silently presented as fresh after detachment or deletion.
    """
    if not has_persistent_intelligence_collections(db) or not owner_id or not case_id or not investigation_id:
        return False
    ts = now or utc_now()
    try:
        # Mark relationships referencing the removed evidence stale immediately (two indexed queries)
        await db.case_evidence_relationships.update_many(
            {"owner_id": owner_id, "case_id": case_id, "source_id": investigation_id},
            {"$set": {"freshness_state": "stale"}},
        )
        await db.case_evidence_relationships.update_many(
            {"owner_id": owner_id, "case_id": case_id, "target_id": investigation_id},
            {"$set": {"freshness_state": "stale"}},
        )

        existing = await db.case_intelligence_states.find_one({"_id": case_id, "owner_id": owner_id})
        if existing is None:
            return True

        update_set: dict[str, Any] = {
            "status": "stale",
            "last_invalidated_at": ts,
            "invalidation_reason": reason[:120],
            "updated_at": ts,
        }
        if existing.get("job_status") not in ("queued", "processing"):
            update_set["job_status"] = "queued"
            update_set["queued_at"] = ts
            update_set["next_retry_at"] = ts
            update_set["attempt"] = 0
            update_set["last_error"] = None
        else:
            intelligence_metrics.record_duplicate_suppressed()

        await db.case_intelligence_states.update_one(
            {"_id": case_id, "owner_id": owner_id},
            {
                "$addToSet": {"removed_evidence_ids": investigation_id},
                "$pull": {"pending_evidence_ids": investigation_id},
                "$set": update_set,
            },
        )
        return True
    except DB_EXCEPTIONS as exc:
        logger.warning(
            "Could not invalidate removed evidence relationships (%s)",
            type(exc).__name__,
            extra={"event": "intelligence.invalidate_remove_warning", "case_id": case_id, "error_type": type(exc).__name__},
        )
        return False


async def schedule_case_relationship_recompute(
    db: Any,
    owner_id: str,
    case_id: str,
    *,
    reason: str = "manual_recompute",
    force_full: bool = True,
    now: datetime | None = None,
) -> tuple[dict[str, Any], bool]:
    """Schedule a deduplicated relationship computation job for `(owner_id, case_id)`.

    Returns `(state_doc, deduplicated)` where `deduplicated=True` if a job for this case
    was already queued or processing.
    """
    ts = now or utc_now()
    existing = await db.case_intelligence_states.find_one({"_id": case_id, "owner_id": owner_id})
    if existing is None:
        doc = {
            "_id": case_id,
            "owner_id": owner_id,
            "case_id": case_id,
            "status": "pending",
            "algorithm_version": RELATIONSHIP_ALGORITHM_VERSION,
            "pending_evidence_ids": [],
            "removed_evidence_ids": [],
            "full_recompute_requested": bool(force_full),
            "evidence_count_evaluated": 0,
            "total_evidence_count": 0,
            "total_relationships": 0,
            "incomplete_evidence_count": 0,
            "incomplete_warnings": [],
            "truncation_disclosure": None,
            "last_computed_at": None,
            "last_invalidated_at": ts,
            "invalidation_reason": reason[:120],
            "updated_at": ts,
            "job_status": "queued",
            "worker_id": None,
            "lease_token": None,
            "lease_generation": 0,
            "lease_expires_at": None,
            "attempt": 0,
            "max_attempts": INTELLIGENCE_JOB_MAX_ATTEMPTS,
            "queued_at": ts,
            "next_retry_at": ts,
            "last_error": None,
        }
        await db.case_intelligence_states.update_one(
            {"_id": case_id, "owner_id": owner_id},
            {"$setOnInsert": doc},
            upsert=True,
        )
        created = await db.case_intelligence_states.find_one({"_id": case_id, "owner_id": owner_id})
        return (created or doc), False

    already_active = existing.get("job_status") in ("queued", "processing")
    update_set: dict[str, Any] = {
        "last_invalidated_at": ts,
        "invalidation_reason": reason[:120],
        "updated_at": ts,
    }
    if force_full:
        update_set["full_recompute_requested"] = True
    if existing.get("last_computed_at") is None:
        update_set["status"] = "pending"
    else:
        update_set["status"] = "stale"
    if not already_active:
        update_set["job_status"] = "queued"
        update_set["queued_at"] = ts
        update_set["next_retry_at"] = ts
        update_set["attempt"] = 0
        update_set["last_error"] = None
    else:
        intelligence_metrics.record_duplicate_suppressed()

    updated = await db.case_intelligence_states.find_one_and_update(
        {"_id": case_id, "owner_id": owner_id},
        {"$set": update_set},
        return_document=ReturnDocument.AFTER,
    )
    return (updated or existing), already_active


def _active_intel_lease_filter(
    case_id: str,
    *,
    worker_id: str,
    lease_token: str,
    lease_generation: int,
    now: datetime,
) -> dict[str, Any]:
    return {
        "_id": case_id,
        "job_status": "processing",
        "worker_id": worker_id,
        "lease_token": lease_token,
        "lease_generation": lease_generation,
        "lease_expires_at": {"$gt": now},
    }


async def reclaim_expired_intelligence_leases(
    db: Any,
    *,
    now: datetime | None = None,
    limit: int = 20,
) -> dict[str, int]:
    """Reclaim expired `processing` intelligence job leases, fencing out stale workers."""
    if not has_persistent_intelligence_collections(db):
        return {"reclaimed": 0, "failed": 0}
    ts = now or utc_now()
    reclaimed = 0
    failed = 0
    cursor = (
        db.case_intelligence_states.find(
            {"job_status": "processing", "lease_expires_at": {"$lte": ts}}
        )
        .sort([("lease_expires_at", 1)])
        .limit(limit)
    )
    stale_docs = await cursor.to_list(length=limit)
    for doc in stale_docs:
        cid = str(doc["_id"])
        gen = int(doc.get("lease_generation", 0))
        attempt = int(doc.get("attempt", 1))
        max_attempts = int(doc.get("max_attempts", INTELLIGENCE_JOB_MAX_ATTEMPTS))
        if attempt >= max_attempts:
            res = await db.case_intelligence_states.update_one(
                {"_id": cid, "job_status": "processing", "lease_generation": gen, "lease_expires_at": {"$lte": ts}},
                {
                    "$set": {
                        "status": "failed",
                        "job_status": "failed",
                        "worker_id": None,
                        "lease_token": None,
                        "lease_expires_at": None,
                        "updated_at": ts,
                        "last_error": {
                            "code": "LEASE_EXPIRED_MAX_ATTEMPTS",
                            "message": "Background relationship computation exceeded retry limit after worker interruption.",
                            "at": ts,
                        },
                    },
                    "$inc": {"lease_generation": 1},
                },
            )
            if getattr(res, "modified_count", 0) > 0:
                failed += 1
        else:
            backoff = min(INTELLIGENCE_RETRY_MAX_SECONDS, INTELLIGENCE_RETRY_BASE_SECONDS * (2 ** max(0, attempt - 1)))
            res = await db.case_intelligence_states.update_one(
                {"_id": cid, "job_status": "processing", "lease_generation": gen, "lease_expires_at": {"$lte": ts}},
                {
                    "$set": {
                        "status": "stale" if doc.get("last_computed_at") is not None else "pending",
                        "job_status": "retry_wait",
                        "worker_id": None,
                        "lease_token": None,
                        "lease_expires_at": None,
                        "next_retry_at": ts + timedelta(seconds=backoff),
                        "updated_at": ts,
                        "last_error": {
                            "code": "WORKER_LEASE_EXPIRED",
                            "message": "Previous worker lease expired; scheduled for automatic recovery.",
                            "at": ts,
                        },
                    },
                    "$inc": {"lease_generation": 1},
                },
            )
            if getattr(res, "modified_count", 0) > 0:
                reclaimed += 1
    if reclaimed or failed:
        intelligence_metrics.record_lease_reclaim(reclaimed=reclaimed, failed_exhausted=failed)
    return {"reclaimed": reclaimed, "failed": failed}


async def claim_next_intelligence_job(
    db: Any,
    worker_id: str,
    *,
    case_id: str | None = None,
    lease_seconds: int = INTELLIGENCE_JOB_LEASE_SECONDS,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Atomically claim one eligible `queued` or `retry_wait` case intelligence job (fair FIFO)."""
    if not has_persistent_intelligence_collections(db):
        return None
    ts = now or utc_now()
    lease_token = secrets.token_hex(16)
    query: dict[str, Any] = {
        "job_status": {"$in": ["queued", "retry_wait"]},
        "next_retry_at": {"$lte": ts},
    }
    if case_id is not None:
        query["_id"] = case_id

    claimed = await db.case_intelligence_states.find_one_and_update(
        query,
        {
            "$set": {
                "job_status": "processing",
                "worker_id": worker_id,
                "lease_token": lease_token,
                "lease_expires_at": ts + timedelta(seconds=max(5, int(lease_seconds))),
                "started_at": ts,
                "updated_at": ts,
            },
            "$inc": {"attempt": 1, "lease_generation": 1},
        },
        sort=[("next_retry_at", 1), ("updated_at", 1)],
        return_document=ReturnDocument.AFTER,
    )
    return claimed


async def _fetch_indexed_candidates_for_item(
    db: Any,
    *,
    owner_id: str,
    case_id: str,
    item: dict[str, Any],
    query_metrics: dict[str, int] | None = None,
    check_legacy_phash: bool = True,
    check_legacy_prov: bool = True,
) -> tuple[dict[str, dict[str, Any]], bool]:
    """Retrieve bounded same-case candidates for `item` using indexed queries per signal category.

    Returns `(candidates_by_id, truncated)`.
    """
    candidates: dict[str, dict[str, Any]] = {}
    truncated = False
    eid = item["id"]

    def _bump(key: str) -> None:
        if query_metrics is not None:
            query_metrics[key] = query_metrics.get(key, 0) + 1

    async def _ingest_cursor(query: dict[str, Any], limit: int, metric_key: str) -> None:
        nonlocal truncated
        _bump(metric_key)
        cursor = db.analyses.find(query, LIFECYCLE_ANALYSIS_PROJECTION).limit(limit + 1)
        docs = await cursor.to_list(length=limit + 1)
        if len(docs) > limit:
            truncated = True
            docs = docs[:limit]
        for doc in docs:
            rec = extract_evidence_signal_record(doc)
            if rec is not None and rec["id"] != eid:
                candidates[rec["id"]] = rec

    # 1. Exact SHA-256 candidate lookup (uses ix_analyses_owner_case_sha256)
    if item["sha256"]:
        await _ingest_cursor(
            {
                "owner_id": owner_id,
                "case_id": case_id,
                "metadata.hashes.sha256": item["sha256"],
                "_id": {"$ne": eid},
            },
            MAX_CANDIDATES_PER_SIGNAL,
            "exact_hash_queries",
        )

    # 2. Perceptual similarity candidates: 4x16-bit pHash bands + stored similarity matches + bounded legacy fallback
    if item["phash_bands"]:
        await _ingest_cursor(
            {
                "owner_id": owner_id,
                "case_id": case_id,
                "metadata.forensics.phash_bands": {"$in": item["phash_bands"]},
                "_id": {"$ne": eid},
            },
            MAX_CANDIDATES_PER_SIGNAL,
            "phash_band_queries",
        )
    if item["is_image"] and item["phash"] and check_legacy_phash:
        # Bounded legacy fallback for same-case images without persisted `phash_bands`
        await _ingest_cursor(
            {
                "owner_id": owner_id,
                "case_id": case_id,
                "metadata.forensics.phash_bands": {"$exists": False},
                "metadata.forensics.perceptual_hash": {"$exists": True},
                "_id": {"$ne": eid},
            },
            LEGACY_CASE_PHASH_FALLBACK_LIMIT,
            "legacy_phash_queries",
        )
    if item["sim_map"]:
        missing_sim_ids = [sid for sid in item["sim_map"].keys() if sid != eid and sid not in candidates]
        if missing_sim_ids:
            await _ingest_cursor(
                {
                    "owner_id": owner_id,
                    "case_id": case_id,
                    "_id": {"$in": missing_sim_ids[:MAX_CANDIDATES_PER_SIGNAL]},
                },
                MAX_CANDIDATES_PER_SIGNAL,
                "stored_sim_queries",
            )

    # 3. Offline C2PA Provenance candidates (uses ix_analyses_owner_case_prov_ref_keys + bounded legacy fallback)
    if item["prov_ref_keys"]:
        await _ingest_cursor(
            {
                "owner_id": owner_id,
                "case_id": case_id,
                "provenance.normalized_ref_keys": {"$in": item["prov_ref_keys"]},
                "_id": {"$ne": eid},
            },
            MAX_CANDIDATES_PER_SIGNAL,
            "provenance_queries",
        )
        if check_legacy_prov:
            await _ingest_cursor(
                {
                    "owner_id": owner_id,
                    "case_id": case_id,
                    "provenance.manifest_found": True,
                    "provenance.normalized_ref_keys": {"$exists": False},
                    "_id": {"$ne": eid},
                },
                LEGACY_CASE_PROV_FALLBACK_LIMIT,
                "legacy_provenance_queries",
            )

    # 4. Bounded temporal window candidates (uses ix_analyses_owner_case_uploaded_id)
    if item["upload_ts"] is not None:
        win = timedelta(seconds=MAX_PERSISTED_TEMPORAL_WINDOW_SECONDS)
        await _ingest_cursor(
            {
                "owner_id": owner_id,
                "case_id": case_id,
                "upload_timestamp": {
                    "$gte": item["upload_ts"] - win,
                    "$lte": item["upload_ts"] + win,
                },
                "_id": {"$ne": eid},
            },
            MAX_CANDIDATES_PER_SIGNAL,
            "temporal_queries",
        )

    return candidates, truncated


async def _upsert_relationships_for_item(
    db: Any,
    *,
    owner_id: str,
    case_id: str,
    item: dict[str, Any],
    candidates: dict[str, dict[str, Any]],
    now: datetime,
    only_canonical_forward: bool = False,
) -> int:
    """Derive and idempotently upsert persisted relationships between `item` and `candidates`."""
    upserted = 0
    valid_doc_ids: set[str] = set()
    bulk_ops: list[UpdateOne] = []
    fallback_docs: list[tuple[str, dict[str, Any]]] = []
    use_bulk = callable(getattr(db.case_evidence_relationships, "bulk_write", None))

    for cand in candidates.values():
        if only_canonical_forward and cand["id"] < item["id"]:
            # During full-case recomputation, (cand, item) is evaluated when `cand` is processed,
            # avoiding redundant 2x derivation and MongoDB writes per pair.
            continue
        pair_insights = derive_pair_relationships(
            item,
            cand,
            temporal_window_seconds=MAX_PERSISTED_TEMPORAL_WINDOW_SECONDS,
        )
        for insight in pair_insights:
            a_fp = item["fingerprint"] if insight.source_id == item["id"] else cand["fingerprint"]
            b_fp = cand["fingerprint"] if insight.target_id == cand["id"] else item["fingerprint"]
            doc = _build_persisted_relationship_doc(
                owner_id=owner_id,
                case_id=case_id,
                insight=insight,
                source_fingerprint=a_fp,
                target_fingerprint=b_fp,
                now=now,
            )
            valid_doc_ids.add(doc["_id"])
            doc_no_id = {k: v for k, v in doc.items() if k != "_id"}
            if use_bulk:
                bulk_ops.append(
                    UpdateOne(
                        {"_id": doc["_id"]},
                        {"$set": doc_no_id, "$setOnInsert": {"created_at": now}},
                        upsert=True,
                    )
                )
            else:
                fallback_docs.append((doc["_id"], doc_no_id))
            upserted += 1

    if use_bulk and bulk_ops:
        await db.case_evidence_relationships.bulk_write(bulk_ops, ordered=False)
    elif fallback_docs:
        for doc_id, doc_no_id in fallback_docs:
            await db.case_evidence_relationships.update_one(
                {"_id": doc_id},
                {"$set": doc_no_id, "$setOnInsert": {"created_at": now}},
                upsert=True,
            )

    if not only_canonical_forward:
        # Remove any previously persisted relationships for `item` that are no longer valid
        # (e.g., if source observations changed on incremental re-evaluation) without touching unrelated pairs.
        stale_ids: list[str] = []
        existing_cursor = db.case_evidence_relationships.find(
            {"owner_id": owner_id, "case_id": case_id, "source_id": item["id"]},
            {"_id": 1},
        )
        for row in await existing_cursor.to_list(length=MAX_CANDIDATES_PER_SIGNAL * 4):
            if row["_id"] not in valid_doc_ids:
                stale_ids.append(row["_id"])
        existing_target_cursor = db.case_evidence_relationships.find(
            {"owner_id": owner_id, "case_id": case_id, "target_id": item["id"]},
            {"_id": 1},
        )
        for row in await existing_target_cursor.to_list(length=MAX_CANDIDATES_PER_SIGNAL * 4):
            if row["_id"] not in valid_doc_ids:
                stale_ids.append(row["_id"])
        if stale_ids:
            await db.case_evidence_relationships.delete_many(
                {"_id": {"$in": stale_ids}, "owner_id": owner_id, "case_id": case_id}
            )

    return upserted


async def _compute_case_completeness_stats(
    db: Any,
    *,
    owner_id: str,
    case_id: str,
) -> tuple[int, int, int, list[str], bool]:
    """Compute bounded evidence completeness statistics for `(owner_id, case_id)`."""
    fetch_limit = MAX_PERSISTENT_CASE_EVIDENCE + 1
    cursor = (
        db.analyses.find(
            {"owner_id": owner_id, "case_id": case_id},
            {
                "_id": 1,
                "file_type": 1,
                "ingestion.original_sha256": 1,
                "metadata.hashes.sha256": 1,
                "metadata.forensics.perceptual_hash": 1,
                "provenance.manifest_found": 1,
            },
        )
        .sort([("upload_timestamp", -1), ("_id", -1)])
        .limit(fetch_limit)
    )
    docs = await cursor.to_list(length=fetch_limit)
    evidence_truncated = len(docs) > MAX_PERSISTENT_CASE_EVIDENCE
    evaluated_docs = docs[:MAX_PERSISTENT_CASE_EVIDENCE]
    missing_sha = 0
    missing_phash = 0
    missing_prov = 0
    incomplete = 0
    for doc in evaluated_docs:
        sha = _extract_sha256(doc)
        is_image = str(doc.get("file_type") or "").startswith("image/")
        phash = _extract_phash(doc) if is_image else None
        prov = doc.get("provenance") if isinstance(doc.get("provenance"), dict) else {}
        has_prov = bool(prov.get("manifest_found"))
        inc = False
        if not sha:
            missing_sha += 1
            inc = True
        if is_image and not phash:
            missing_phash += 1
            inc = True
        if not has_prov:
            missing_prov += 1
            inc = True
        if inc:
            incomplete += 1
    warnings: list[str] = []
    if missing_sha:
        warnings.append(f"{missing_sha} evidence item(s) lack a SHA-256 digest; exact-hash matching is incomplete.")
    if missing_phash:
        warnings.append(f"{missing_phash} image item(s) lack a stored perceptual hash; similarity coverage is partial.")
    if missing_prov:
        warnings.append(
            f"{missing_prov} evidence item(s) have no embedded C2PA provenance manifest (informational only; not evidence of tampering)."
        )
    return len(evaluated_docs), len(docs), incomplete, warnings, evidence_truncated


async def execute_claimed_intelligence_job(
    db: Any,
    state_doc: dict[str, Any],
    *,
    worker_id: str,
    lease_seconds: int = INTELLIGENCE_JOB_LEASE_SECONDS,
    now: datetime | None = None,
    query_metrics: dict[str, int] | None = None,
) -> str:
    """Execute a claimed case relationship computation job with fencing, recovery, and partial preservation.

    Returns one of: `"complete"`, `"partial"`, `"retry_wait"`, `"failed"`, `"lease_lost"`.
    """
    case_id = str(state_doc["_id"])
    owner_id = str(state_doc.get("owner_id") or "")
    lease_token = str(state_doc.get("lease_token") or "")
    lease_generation = int(state_doc.get("lease_generation", 0))
    attempt = int(state_doc.get("attempt", 1))
    max_attempts = int(state_doc.get("max_attempts", INTELLIGENCE_JOB_MAX_ATTEMPTS))
    ts = now or utc_now()

    async def _check_fence() -> bool:
        check_now = now or utc_now()
        active = await db.case_intelligence_states.find_one(
            _active_intel_lease_filter(
                case_id,
                worker_id=worker_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
                now=check_now,
            ),
            {"_id": 1},
        )
        return active is not None

    try:
        if not await _check_fence():
            return "lease_lost"

        # 1. Clean up removed / deleted evidence relationships via indexed queries
        removed_ids = list(state_doc.get("removed_evidence_ids") or [])[:INCREMENTAL_BATCH_SIZE]
        for rem_id in removed_ids:
            await db.case_evidence_relationships.delete_many(
                {"owner_id": owner_id, "case_id": case_id, "source_id": rem_id}
            )
            await db.case_evidence_relationships.delete_many(
                {"owner_id": owner_id, "case_id": case_id, "target_id": rem_id}
            )

        version_mismatch = str(state_doc.get("algorithm_version") or "") != RELATIONSHIP_ALGORITHM_VERSION
        do_full = bool(state_doc.get("full_recompute_requested")) or version_mismatch

        candidate_truncated = False
        processed_pending_ids: list[str] = []

        # Single bounded checks to skip legacy fallback scans when all case items have normalized keys
        has_legacy_phash = (
            await db.analyses.find_one(
                {
                    "owner_id": owner_id,
                    "case_id": case_id,
                    "metadata.forensics.phash_bands": {"$exists": False},
                    "metadata.forensics.perceptual_hash": {"$exists": True},
                },
                {"_id": 1},
            )
            is not None
        )
        has_legacy_prov = (
            await db.analyses.find_one(
                {
                    "owner_id": owner_id,
                    "case_id": case_id,
                    "provenance.manifest_found": True,
                    "provenance.normalized_ref_keys": {"$exists": False},
                },
                {"_id": 1},
            )
            is not None
        )

        if do_full:
            # Mark existing relationships stale BEFORE recomputing so failures never erase valid history.
            await db.case_evidence_relationships.update_many(
                {"owner_id": owner_id, "case_id": case_id},
                {"$set": {"freshness_state": "stale"}},
            )
            # Load bounded case evidence items and process incrementally using indexed candidates
            cursor = (
                db.analyses.find({"owner_id": owner_id, "case_id": case_id}, LIFECYCLE_ANALYSIS_PROJECTION)
                .sort([("upload_timestamp", -1), ("_id", -1)])
                .limit(MAX_PERSISTENT_CASE_EVIDENCE)
            )
            all_docs = await cursor.to_list(length=MAX_PERSISTENT_CASE_EVIDENCE)
            for doc in all_docs:
                if not await _check_fence():
                    return "lease_lost"
                rec = extract_evidence_signal_record(doc)
                if rec is None:
                    continue
                candidates, trunc = await _fetch_indexed_candidates_for_item(
                    db,
                    owner_id=owner_id,
                    case_id=case_id,
                    item=rec,
                    query_metrics=query_metrics,
                    check_legacy_phash=has_legacy_phash,
                    check_legacy_prov=has_legacy_prov,
                )
                if trunc:
                    candidate_truncated = True
                await _upsert_relationships_for_item(
                    db,
                    owner_id=owner_id,
                    case_id=case_id,
                    item=rec,
                    candidates=candidates,
                    now=ts,
                    only_canonical_forward=True,
                )
                processed_pending_ids.append(rec["id"])

            # Only after successful full recomputation, prune remaining stale/old-version relationships
            if not await _check_fence():
                return "lease_lost"
            await db.case_evidence_relationships.delete_many(
                {
                    "owner_id": owner_id,
                    "case_id": case_id,
                    "$or": [
                        {"freshness_state": "stale"},
                        {"algorithm_version": {"$ne": RELATIONSHIP_ALGORITHM_VERSION}},
                    ],
                }
            )
        else:
            # Incremental update ONLY for pending evidence IDs (bounded batch)
            pending_batch = list(state_doc.get("pending_evidence_ids") or [])[:INCREMENTAL_BATCH_SIZE]
            if pending_batch:
                docs_cursor = db.analyses.find(
                    {"owner_id": owner_id, "case_id": case_id, "_id": {"$in": pending_batch}},
                    LIFECYCLE_ANALYSIS_PROJECTION,
                )
                found_docs = await docs_cursor.to_list(length=len(pending_batch))
                found_by_id = {str(d["_id"]): d for d in found_docs}
                for eid in pending_batch:
                    if not await _check_fence():
                        return "lease_lost"
                    doc = found_by_id.get(eid)
                    if doc is None:
                        # Evidence was deleted or moved out of case before worker ran
                        await db.case_evidence_relationships.delete_many(
                            {"owner_id": owner_id, "case_id": case_id, "source_id": eid}
                        )
                        await db.case_evidence_relationships.delete_many(
                            {"owner_id": owner_id, "case_id": case_id, "target_id": eid}
                        )
                    else:
                        rec = extract_evidence_signal_record(doc)
                        if rec is not None:
                            candidates, trunc = await _fetch_indexed_candidates_for_item(
                                db,
                                owner_id=owner_id,
                                case_id=case_id,
                                item=rec,
                                query_metrics=query_metrics,
                                check_legacy_phash=has_legacy_phash,
                                check_legacy_prov=has_legacy_prov,
                            )
                            if trunc:
                                candidate_truncated = True
                            await _upsert_relationships_for_item(
                                db,
                                owner_id=owner_id,
                                case_id=case_id,
                                item=rec,
                                candidates=candidates,
                                now=ts,
                            )
                    processed_pending_ids.append(eid)

        # Compute summary metadata & truncation disclosure
        evaluated_count, total_seen, incomplete_count, warnings, evidence_truncated = await _compute_case_completeness_stats(
            db, owner_id=owner_id, case_id=case_id
        )
        total_rels = await db.case_evidence_relationships.count_documents({"owner_id": owner_id, "case_id": case_id})
        disclosures: list[str] = []
        if evidence_truncated:
            disclosures.append(
                f"Case exceeds {MAX_PERSISTENT_CASE_EVIDENCE} investigations; persistent intelligence evaluated the newest {MAX_PERSISTENT_CASE_EVIDENCE} items."
            )
        if candidate_truncated:
            disclosures.append(
                f"One or more signal candidate queries hit the per-signal cap ({MAX_CANDIDATES_PER_SIGNAL} candidates); coverage is partial."
            )
        trunc_text = " ".join(disclosures) if disclosures else None

        # Check if more pending/removed work remains (including concurrently added items)
        latest_state = await db.case_intelligence_states.find_one({"_id": case_id, "owner_id": owner_id})
        remaining_pending = [
            eid for eid in (latest_state.get("pending_evidence_ids") or []) if eid not in set(processed_pending_ids)
        ] if isinstance(latest_state, dict) else []
        remaining_removed = [
            eid for eid in (latest_state.get("removed_evidence_ids") or []) if eid not in set(removed_ids)
        ] if isinstance(latest_state, dict) else []

        more_work = bool(remaining_pending or remaining_removed)
        final_status = "partial" if (evidence_truncated or candidate_truncated or more_work) else "complete"
        next_job_status = "queued" if more_work else "idle"

        finished_at = now or utc_now()
        started_dt = _normalize_dt(state_doc.get("started_at")) or ts
        queued_dt = _normalize_dt(state_doc.get("queued_at"))
        duration_ms = round(max(0.0, (finished_at - started_dt).total_seconds() * 1000.0), 2)
        queue_wait_ms = (
            round(max(0.0, (started_dt - queued_dt).total_seconds() * 1000.0), 2)
            if queued_dt is not None
            else None
        )
        updated = await db.case_intelligence_states.find_one_and_update(
            _active_intel_lease_filter(
                case_id,
                worker_id=worker_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
                now=finished_at,
            ),
            {
                "$set": {
                    "status": final_status,
                    "job_status": next_job_status,
                    "algorithm_version": RELATIONSHIP_ALGORITHM_VERSION,
                    "full_recompute_requested": False,
                    "evidence_count_evaluated": evaluated_count,
                    "total_evidence_count": total_seen,
                    "total_relationships": int(total_rels),
                    "incomplete_evidence_count": incomplete_count,
                    "incomplete_warnings": warnings,
                    "truncation_disclosure": trunc_text,
                    "last_computed_at": finished_at,
                    "last_duration_ms": duration_ms,
                    "queue_wait_ms": queue_wait_ms,
                    "updated_at": finished_at,
                    "worker_id": None,
                    "lease_token": None,
                    "lease_expires_at": None,
                    "attempt": 0,
                    "next_retry_at": finished_at if more_work else None,
                    "queued_at": finished_at if more_work else None,
                    "last_error": None,
                },
                "$pull": {
                    "pending_evidence_ids": {"$in": processed_pending_ids},
                    "removed_evidence_ids": {"$in": removed_ids},
                },
                "$inc": {"lease_generation": 1},
            },
            return_document=ReturnDocument.AFTER,
        )
        if updated is None:
            return "lease_lost"
        intelligence_metrics.record_completion(
            outcome=final_status,
            queue_wait_ms=queue_wait_ms,
            processing_ms=duration_ms,
        )
        return final_status

    except Exception as exc:
        err_now = now or utc_now()
        started_dt = _normalize_dt(state_doc.get("started_at")) or ts
        duration_ms = round(max(0.0, (err_now - started_dt).total_seconds() * 1000.0), 2)
        sanitized_msg = "Temporary database error during relationship computation." if isinstance(exc, DB_EXCEPTIONS) else "Unexpected error during relationship computation."
        err_code = "DATABASE_UNAVAILABLE" if isinstance(exc, DB_EXCEPTIONS) else "COMPUTATION_ERROR"
        if attempt >= max_attempts:
            await db.case_intelligence_states.update_one(
                _active_intel_lease_filter(
                    case_id,
                    worker_id=worker_id,
                    lease_token=lease_token,
                    lease_generation=lease_generation,
                    now=err_now,
                ),
                {
                    "$set": {
                        "status": "failed",
                        "job_status": "failed",
                        "worker_id": None,
                        "lease_token": None,
                        "lease_expires_at": None,
                        "last_duration_ms": duration_ms,
                        "updated_at": err_now,
                        "last_error": {"code": err_code, "message": sanitized_msg, "at": err_now},
                    },
                    "$inc": {"lease_generation": 1},
                },
            )
            intelligence_metrics.record_completion(outcome="failed", processing_ms=duration_ms)
            return "failed"

        backoff = min(INTELLIGENCE_RETRY_MAX_SECONDS, INTELLIGENCE_RETRY_BASE_SECONDS * (2 ** max(0, attempt - 1)))
        await db.case_intelligence_states.update_one(
            _active_intel_lease_filter(
                case_id,
                worker_id=worker_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
                now=err_now,
            ),
            {
                "$set": {
                    "status": "stale" if state_doc.get("last_computed_at") is not None else "pending",
                    "job_status": "retry_wait",
                    "worker_id": None,
                    "lease_token": None,
                    "lease_expires_at": None,
                    "next_retry_at": err_now + timedelta(seconds=backoff),
                    "last_duration_ms": duration_ms,
                    "updated_at": err_now,
                    "last_error": {"code": err_code, "message": sanitized_msg, "at": err_now},
                },
                "$inc": {"lease_generation": 1},
            },
        )
        intelligence_metrics.record_completion(outcome="retry_wait", processing_ms=duration_ms)
        return "retry_wait"


async def read_persistent_case_relationships(
    db: Any,
    *,
    owner_id: str,
    case_id: str,
    state_doc: dict[str, Any],
    temporal_window_seconds: int,
    category_filter: RelationshipCategory | None,
    limit: int,
    offset: int,
) -> tuple[list[EvidenceRelationshipInsight], CaseIntelligenceSummary, int, bool, RelationshipLifecycleMetadata]:
    """Serve case-scoped relationships directly from `case_evidence_relationships` without recomputation."""
    base_query: dict[str, Any] = {
        "owner_id": owner_id,
        "case_id": case_id,
        "$or": [
            {"category": {"$ne": "temporal_correlation"}},
            {"strength.delta_seconds": {"$lte": temporal_window_seconds}},
        ],
    }

    # Fetch category/epistemic counts via a single bounded read of lightweight metadata fields
    meta_cursor = db.case_evidence_relationships.find(
        base_query,
        {"category": 1, "epistemic_class": 1, "freshness_state": 1, "algorithm_version": 1},
    )
    meta_rows = await meta_cursor.to_list(length=5000)
    by_category = dict(sorted(Counter(r["category"] for r in meta_rows if r.get("category")).items()))
    by_epistemic = dict(sorted(Counter(r["epistemic_class"] for r in meta_rows if r.get("epistemic_class")).items()))
    stale_count = sum(
        1
        for r in meta_rows
        if r.get("freshness_state") == "stale" or r.get("algorithm_version") != RELATIONSHIP_ALGORITHM_VERSION
    )
    total_all = len(meta_rows)

    filtered_query = dict(base_query)
    if category_filter is not None:
        filtered_query["category"] = category_filter
        total_filtered = by_category.get(category_filter, 0)
    else:
        total_filtered = total_all

    page_cursor = (
        db.case_evidence_relationships.find(filtered_query)
        .sort([("category_priority", 1), ("source_id", 1), ("target_id", 1)])
        .skip(offset)
        .limit(limit)
    )
    page_docs = await page_cursor.to_list(length=limit)
    insights = [_persisted_doc_to_insight(d, temporal_window_seconds=temporal_window_seconds) for d in page_docs]
    has_more = (offset + len(insights)) < total_filtered

    summary = CaseIntelligenceSummary(
        total_evidence_evaluated=int(state_doc.get("evidence_count_evaluated", 0)),
        total_relationships=total_all,
        returned_relationships=len(insights),
        by_category=by_category,
        by_epistemic_class=by_epistemic,
        incomplete_evidence_count=int(state_doc.get("incomplete_evidence_count", 0)),
        incomplete_warnings=list(state_doc.get("incomplete_warnings") or []),
    )
    lifecycle = state_doc_to_lifecycle_metadata(
        state_doc,
        stale_relationship_count=stale_count,
        is_persistent=True,
    )
    return insights, summary, total_filtered, has_more, lifecycle


async def get_intelligence_queue_metrics(db: Any) -> dict[str, Any]:
    """Return bounded, zero-PII operational diagnostics for relationship intelligence queues."""
    telemetry_snap = intelligence_metrics.snapshot()
    fallback = {
        "persistent_enabled": False,
        "queue_depth": {
            "queued": 0,
            "processing": 0,
            "retry_wait": 0,
            "failed_exhausted": 0,
        },
        "case_states": {
            "pending": 0,
            "complete": 0,
            "partial": 0,
            "stale": 0,
            "failed": 0,
        },
        "stale_relationships": 0,
        "last_successful_computation_at": None,
        "telemetry": telemetry_snap,
    }
    if not has_persistent_intelligence_collections(db):
        return fallback

    try:
        states = db.case_intelligence_states
        rels = db.case_evidence_relationships
        queued = await states.count_documents({"job_status": "queued"})
        processing = await states.count_documents({"job_status": "processing"})
        retry_wait = await states.count_documents({"job_status": "retry_wait"})
        failed_exhausted = await states.count_documents({"job_status": "failed"})

        pending_cases = await states.count_documents({"status": "pending"})
        complete_cases = await states.count_documents({"status": "complete"})
        partial_cases = await states.count_documents({"status": "partial"})
        stale_cases = await states.count_documents({"status": "stale"})
        failed_cases = await states.count_documents({"status": "failed"})

        stale_rels = await rels.count_documents({"freshness_state": "stale"})
        latest_row = await (
            states.find({"last_computed_at": {"$ne": None}}, {"last_computed_at": 1})
            .sort([("last_computed_at", -1)])
            .limit(1)
            .to_list(length=1)
        )
        latest_dt = _normalize_dt(latest_row[0].get("last_computed_at")) if latest_row else None
    except Exception:
        return fallback

    return {
        "persistent_enabled": True,
        "queue_depth": {
            "queued": int(queued),
            "processing": int(processing),
            "retry_wait": int(retry_wait),
            "failed_exhausted": int(failed_exhausted),
        },
        "case_states": {
            "pending": int(pending_cases),
            "complete": int(complete_cases),
            "partial": int(partial_cases),
            "stale": int(stale_cases),
            "failed": int(failed_cases),
        },
        "stale_relationships": int(stale_rels),
        "last_successful_computation_at": latest_dt.isoformat().replace("+00:00", "Z") if latest_dt else None,
        "telemetry": telemetry_snap,
    }
