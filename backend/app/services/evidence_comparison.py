"""On-demand, owner-scoped, case-scoped Pairwise Forensic Evidence Comparison service (Stage 8.5).

Reuses VeriShade's existing SHA-256, 64-bit pHash, EXIF, JPEG DQT/ELA, C2PA provenance,
Stage 8.4 timestamp authority models, and Evidence Artifact Vault retrieval without
duplicating forensic analyzers or modifying trust scores (`trust_score_impact = 0.0`).
"""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import datetime
import hashlib
import re
from typing import Any

from fastapi import HTTPException, Request

from app.core.security import utc_now
from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.models.comparison import (
    AnalyzerComparisonSection,
    ComparisonStatus,
    EvidenceFingerprint,
    PairwiseComparisonRequest,
    PairwiseComparisonResponse,
    PairwiseComparisonSummary,
)
from app.models.security import UserPublic
from app.services.artifact_vault import ALLOWED_ARTIFACT_KINDS, retrieve_verified_artifact
from app.services.audit_logger import record_audit_event
from app.services.case_timeline import parse_timestamp_preserving_precision
from app.services.evidence_graph import (
    ACTIVE_GRAPH_CASE_STATUSES,
    _extract_c2pa_signer,
    _extract_dqt_profile,
    _extract_phash,
    _extract_sha256,
    validate_case_id,
)
from app.services.image_similarity import SIMILARITY_HAMMING_THRESHOLD, hamming_distance

MAX_CONCURRENT_COMPARISONS = 8
COMPARISON_ACQUIRE_TIMEOUT_SECONDS = 5.0
MAX_EXIF_DIFF_KEYS = 100
MAX_VAULT_VERIFY_TOTAL_BYTES = 100 * 1024 * 1024  # 100 MiB cumulative per comparison

_COMPARISON_SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENT_COMPARISONS)
_INVESTIGATION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,127}$")

_COMPARISON_LIMITATIONS: list[str] = [
    "Pairwise comparison reports technical similarities and differences; it is not an authenticity verdict and does not prove manipulation or common origin.",
    "Comparison outputs are derived on demand and have zero impact on forensic trust scores.",
    "Missing metadata, missing provenance, or unavailable analyzer outputs are never treated as matches or as proof of tampering.",
    "This comparison is symmetric with respect to comparison_id, canonical_pair, status classifications, and unsigned numeric deltas.",
]

_EXIF_KEY_ALIASES: dict[str, str] = {
    "Image Make": "Make",
    "Image Model": "Model",
    "Image Software": "Software",
    "Image Orientation": "Orientation",
    "Image DateTime": "DateTime",
    "EXIF DateTimeOriginal": "DateTimeOriginal",
    "EXIF DateTimeDigitized": "DateTimeDigitized",
}

_KEY_EXIF_FIELDS: tuple[str, ...] = (
    "Make",
    "Model",
    "Software",
    "Orientation",
    "DateTimeOriginal",
    "DateTimeDigitized",
    "DateTime",
)


def validate_investigation_id(raw_id: str) -> str:
    if not isinstance(raw_id, str):
        raise HTTPException(status_code=422, detail="Invalid investigation identifier.")
    cleaned = raw_id.strip()
    if cleaned != raw_id or not _INVESTIGATION_ID_RE.match(cleaned):
        raise HTTPException(status_code=422, detail="Invalid investigation identifier.")
    return cleaned


def make_comparison_id(case_id: str, id_a: str, id_b: str) -> tuple[str, tuple[str, str]]:
    """Return deterministic, symmetric `(comparison_id, canonical_pair)` independent of (left, right) order."""
    canonical = (id_a, id_b) if id_a < id_b else (id_b, id_a)
    material = f"{case_id}|{canonical[0]}|{canonical[1]}".encode("utf-8")
    return "cmp_" + hashlib.sha256(material).hexdigest()[:24], canonical


def _is_image_doc(doc: dict[str, Any]) -> bool:
    return str(doc.get("file_type") or "").lower().startswith("image/")


def _extract_normalized_exif(doc: dict[str, Any]) -> dict[str, str]:
    """Merge Pillow and exifread EXIF dicts into canonical string key/value pairs (bounded)."""
    metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    forensics = metadata.get("forensics") if isinstance(metadata.get("forensics"), dict) else {}
    merged: dict[str, str] = {}
    for block in (metadata.get("exif"), forensics.get("exif")):
        if not isinstance(block, dict):
            continue
        for raw_k, raw_v in block.items():
            key = _EXIF_KEY_ALIASES.get(str(raw_k), str(raw_k)).strip()
            val = " ".join(str(raw_v).strip().split())
            if key and val:
                merged[key] = val[:300]
    return merged


def _build_fingerprint(doc: dict[str, Any]) -> EvidenceFingerprint:
    metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    forensics = metadata.get("forensics") if isinstance(metadata.get("forensics"), dict) else {}
    provenance = doc.get("provenance") if isinstance(doc.get("provenance"), dict) else {}
    raw_size = metadata.get("size")
    size_int = int(raw_size) if isinstance(raw_size, int) and not isinstance(raw_size, bool) else None
    width = forensics.get("width") if isinstance(forensics.get("width"), int) else None
    height = forensics.get("height") if isinstance(forensics.get("height"), int) else None
    return EvidenceFingerprint(
        investigation_id=str(doc["_id"]),
        filename=str(doc.get("filename") or "Unknown file"),
        file_type=str(doc.get("file_type") or "application/octet-stream"),
        upload_timestamp=doc["upload_timestamp"],
        sha256=_extract_sha256(doc),
        perceptual_hash=_extract_phash(doc),
        verdict=doc.get("verdict"),
        trust_score=doc.get("trust_score"),
        file_size_bytes=size_int,
        width=width,
        height=height,
        image_format=forensics.get("format"),
        has_provenance=bool(provenance.get("manifest_found")),
    )


def _compare_cryptographic_identity(left: dict[str, Any], right: dict[str, Any]) -> AnalyzerComparisonSection:
    sha_l = _extract_sha256(left)
    sha_r = _extract_sha256(right)
    missing: list[str] = []
    if not sha_l:
        missing.append(f"SHA-256 digest unavailable for {left['_id']}")
    if not sha_r:
        missing.append(f"SHA-256 digest unavailable for {right['_id']}")

    if missing:
        status: ComparisonStatus = "unavailable"
        summary = "SHA-256 cryptographic identity could not be compared because one or both digests are missing."
        exact = False
    elif sha_l == sha_r:
        status = "match"
        exact = True
        summary = f"Both evidence items have the identical SHA-256 digest ({sha_l[:16]}...), establishing byte-for-byte identical files."
    else:
        status = "difference"
        exact = False
        summary = "The two evidence items have different SHA-256 digests and are not byte-identical."

    return AnalyzerComparisonSection(
        analyzer="cryptographic_identity",
        status=status,
        evidence_class="observed_fact",
        symmetric=True,
        summary=summary,
        methodology="Exact 256-bit SHA-256 cryptographic digest comparison recorded at ingestion.",
        limitations="Byte equality establishes only identical files; different bytes do not imply manipulation (ordinary re-encoding, resizing, or metadata changes alter SHA-256).",
        missing_data=missing,
        details={"exact_byte_match": exact, "left_sha256": sha_l, "right_sha256": sha_r},
    )


def _compare_perceptual_similarity(left: dict[str, Any], right: dict[str, Any]) -> AnalyzerComparisonSection:
    if not (_is_image_doc(left) and _is_image_doc(right)):
        return AnalyzerComparisonSection(
            analyzer="perceptual_similarity",
            status="not_comparable",
            evidence_class="unknown",
            symmetric=True,
            summary="Perceptual image hashing applies only when both evidence items are supported images.",
            methodology="64-bit DCT perceptual hash Hamming distance (image-only).",
            limitations="Non-image formats (PDF, audio, video, documents) are not forced into image perceptual hashing.",
            missing_data=["Both items must be image MIME types for perceptual hash comparison."],
            details={"left_file_type": left.get("file_type"), "right_file_type": right.get("file_type")},
        )

    ph_l = _extract_phash(left)
    ph_r = _extract_phash(right)
    missing: list[str] = []
    if not ph_l:
        missing.append(f"Perceptual hash unavailable for {left['_id']}")
    if not ph_r:
        missing.append(f"Perceptual hash unavailable for {right['_id']}")

    if missing:
        return AnalyzerComparisonSection(
            analyzer="perceptual_similarity",
            status="unavailable",
            evidence_class="unknown",
            symmetric=True,
            summary="Perceptual similarity could not be computed because one or both items lack a valid 64-bit pHash.",
            methodology="64-bit DCT perceptual hash Hamming distance.",
            limitations="Missing perceptual hashes are never treated as visual similarity or dissimilarity.",
            missing_data=missing,
            details={},
        )

    dist = hamming_distance(ph_l, ph_r)
    within = dist <= SIMILARITY_HAMMING_THRESHOLD
    if dist == 0:
        status: ComparisonStatus = "match"
        summary = "64-bit perceptual hashes are identical (Hamming distance 0/64), indicating very close visual similarity."
    elif within:
        status = "partial_match"
        summary = f"64-bit perceptual hashes are within Hamming distance {dist}/64 (threshold <= {SIMILARITY_HAMMING_THRESHOLD}), indicating visual similarity."
    else:
        status = "difference"
        summary = f"64-bit perceptual hashes differ by Hamming distance {dist}/64 (above similarity threshold {SIMILARITY_HAMMING_THRESHOLD})."

    return AnalyzerComparisonSection(
        analyzer="perceptual_similarity",
        status=status,
        evidence_class="algorithmic_indicator",
        symmetric=True,
        summary=summary,
        methodology=f"Exact Hamming distance over 64-bit DCT perceptual hashes (threshold <= {SIMILARITY_HAMMING_THRESHOLD}).",
        limitations="Perceptual hashing is an algorithmic indicator susceptible to false positives on similar compositions and false negatives under heavy cropping or rotation; it never proves identical origin or shared source.",
        missing_data=[],
        details={
            "hamming_distance": dist,
            "hash_bits": 64,
            "threshold": SIMILARITY_HAMMING_THRESHOLD,
            "within_threshold": within,
        },
    )


def _compare_image_metadata(left: dict[str, Any], right: dict[str, Any]) -> AnalyzerComparisonSection:
    if not (_is_image_doc(left) and _is_image_doc(right)):
        return AnalyzerComparisonSection(
            analyzer="image_metadata",
            status="not_comparable",
            evidence_class="unknown",
            symmetric=True,
            summary="EXIF image metadata comparison applies only when both evidence items are images.",
            methodology="Field-by-field comparison of extracted EXIF metadata tags.",
            limitations="Non-image formats do not carry EXIF image metadata.",
            missing_data=["Both items must be image MIME types for EXIF comparison."],
            details={},
        )

    exif_l = _extract_normalized_exif(left)
    exif_r = _extract_normalized_exif(right)
    missing: list[str] = []
    if not exif_l:
        missing.append(f"No EXIF metadata present on {left['_id']}")
    if not exif_r:
        missing.append(f"No EXIF metadata present on {right['_id']}")

    if not exif_l and not exif_r:
        return AnalyzerComparisonSection(
            analyzer="image_metadata",
            status="unavailable",
            evidence_class="unknown",
            symmetric=True,
            summary="Neither image contains EXIF metadata. Missing metadata is not treated as a match or as evidence of editing.",
            methodology="Field-by-field comparison of extracted EXIF metadata tags.",
            limitations="EXIF metadata is unauthenticated, easily edited, and routinely stripped by messaging apps and export pipelines.",
            missing_data=missing,
            details={"matched_fields": [], "differing_fields": [], "left_only_fields": [], "right_only_fields": []},
        )

    all_keys = sorted(set(exif_l.keys()) | set(exif_r.keys()))[:MAX_EXIF_DIFF_KEYS]
    matched: list[str] = []
    differing: list[dict[str, Any]] = []
    left_only: list[str] = []
    right_only: list[str] = []

    for key in all_keys:
        in_l = key in exif_l
        in_r = key in exif_r
        if in_l and in_r:
            if exif_l[key].lower() == exif_r[key].lower():
                matched.append(key)
            else:
                differing.append({"field": key, "left": exif_l[key], "right": exif_r[key]})
        elif in_l:
            left_only.append(key)
        else:
            right_only.append(key)

    key_summary = {
        k: {"left": exif_l.get(k), "right": exif_r.get(k)}
        for k in _KEY_EXIF_FIELDS
        if k in exif_l or k in exif_r
    }

    if matched and not differing and not left_only and not right_only:
        status: ComparisonStatus = "match"
        summary = f"All {len(matched)} extracted EXIF tag(s) match between the two images."
    elif matched and (differing or left_only or right_only):
        status = "partial_match"
        summary = (
            f"EXIF metadata partially matches ({len(matched)} matching, {len(differing)} differing, "
            f"{len(left_only) + len(right_only)} present on only one image)."
        )
    else:
        status = "difference"
        summary = (
            f"Extracted EXIF metadata differs ({len(differing)} differing, "
            f"{len(left_only) + len(right_only)} present on only one image)."
        )

    return AnalyzerComparisonSection(
        analyzer="image_metadata",
        status=status,
        evidence_class="observed_fact",
        symmetric=True,
        summary=summary,
        methodology="Case-normalized comparison of extracted Pillow/exifread EXIF tags (Make, Model, Software, Orientation, timestamps, and other tags).",
        limitations="EXIF metadata is unauthenticated and trivially editable or stripped; matching EXIF tags do not establish shared device identity or common origin.",
        missing_data=missing,
        details={
            "matched_fields": matched,
            "differing_fields": differing,
            "left_only_fields": left_only,
            "right_only_fields": right_only,
            "asymmetric_field_count": len(left_only) + len(right_only),
            "key_fields": key_summary,
        },
    )


def _compare_image_structure(left: dict[str, Any], right: dict[str, Any]) -> AnalyzerComparisonSection:
    ft_l = str(left.get("file_type") or "")
    ft_r = str(right.get("file_type") or "")
    size_l = (left.get("metadata") or {}).get("size")
    size_r = (right.get("metadata") or {}).get("size")

    if not (_is_image_doc(left) and _is_image_doc(right)):
        same_type = bool(ft_l and ft_l == ft_r)
        return AnalyzerComparisonSection(
            analyzer="image_structure",
            status="not_comparable" if ft_l != ft_r else ("match" if size_l == size_r and size_l is not None else "difference"),
            evidence_class="observed_fact" if same_type else "unknown",
            symmetric=True,
            summary=(
                "Image-specific structure (dimensions, DQT) is not comparable for non-image formats; compared MIME type and file size only."
                if same_type
                else f"Different non-image file formats ({ft_l} vs {ft_r}); image structural metrics are not comparable."
            ),
            methodology="MIME type and file size comparison (image dimensions and JPEG DQT skipped for non-images).",
            limitations="Non-image containers require format-specific structural parsers not applied here.",
            missing_data=["Image dimensions and JPEG quantization tables are not applicable to non-image files."],
            details={"left_file_type": ft_l, "right_file_type": ft_r, "left_size_bytes": size_l, "right_size_bytes": size_r},
        )

    fl = (left.get("metadata") or {}).get("forensics") or {}
    fr = (right.get("metadata") or {}).get("forensics") or {}
    w_l, h_l, fmt_l = fl.get("width"), fl.get("height"), fl.get("format")
    w_r, h_r, fmt_r = fr.get("width"), fr.get("height"), fr.get("format")
    dqt_l = _extract_dqt_profile(left)
    dqt_r = _extract_dqt_profile(right)

    same_fmt = bool(fmt_l and fmt_r and fmt_l == fmt_r)
    same_dims = bool(w_l is not None and h_l is not None and (w_l, h_l) == (w_r, h_r))
    same_size = bool(size_l is not None and size_r is not None and size_l == size_r)
    dqt_status: str = "not_comparable"
    if fmt_l == "JPEG" and fmt_r == "JPEG":
        if dqt_l and dqt_r:
            dqt_status = "match" if dqt_l["key"] == dqt_r["key"] else "difference"
        else:
            dqt_status = "unavailable"

    missing: list[str] = []
    if w_l is None or h_l is None or w_r is None or h_r is None:
        missing.append("Image dimensions unavailable for one or both items.")
    if dqt_status == "unavailable":
        missing.append("JPEG DQT analyzer metadata unavailable for one or both JPEGs.")

    if same_fmt and same_dims and same_size and dqt_status in {"match", "not_comparable", "unavailable"}:
        status: ComparisonStatus = "match"
        summary = f"Images share format ({fmt_l}), dimensions ({w_l}x{h_l}), and file size ({size_l} B)."
    elif same_fmt or same_dims or dqt_status == "match":
        status = "partial_match"
        summary = f"Images share some structural properties (format_match={same_fmt}, dimensions_match={same_dims}, dqt_status={dqt_status})."
    else:
        status = "difference"
        summary = f"Images differ in format ({fmt_l} vs {fmt_r}) and dimensions ({w_l}x{h_l} vs {w_r}x{h_r})."

    size_delta = abs(size_l - size_r) if isinstance(size_l, int) and isinstance(size_r, int) else None
    return AnalyzerComparisonSection(
        analyzer="image_structure",
        status=status,
        evidence_class="observed_fact",
        symmetric=True,
        summary=summary,
        methodology="Comparison of decoded format, pixel dimensions, file size, and (for JPEGs) existing experimental DQT summary profiles.",
        limitations="Matching dimensions, format, or JPEG DQT tables are common across standard cameras and platforms and do not establish common origin. DQT comparison is an experimental indicator with 0.0 trust-score impact.",
        missing_data=missing,
        details={
            "format_match": same_fmt,
            "dimensions_match": same_dims,
            "size_match": same_size,
            "size_delta_bytes": size_delta,
            "left": {"format": fmt_l, "width": w_l, "height": h_l, "size_bytes": size_l},
            "right": {"format": fmt_r, "width": w_r, "height": h_r, "size_bytes": size_r},
            "dqt_profile_status": dqt_status,
            "dqt_experimental_score_impact": 0.0,
        },
    )


def _compare_ela(left: dict[str, Any], right: dict[str, Any]) -> AnalyzerComparisonSection:
    fl = (left.get("metadata") or {}).get("forensics") or {}
    fr = (right.get("metadata") or {}).get("forensics") or {}
    fmt_l = fl.get("format")
    fmt_r = fr.get("format")

    if not (_is_image_doc(left) and _is_image_doc(right) and fmt_l == "JPEG" and fmt_r == "JPEG"):
        return AnalyzerComparisonSection(
            analyzer="error_level_analysis",
            status="not_comparable",
            evidence_class="unknown",
            symmetric=True,
            summary="ELA comparison requires both evidence items to be JPEG images.",
            methodology="Comparison of stored JPEG Error Level Analysis (Q90) tile-outlier metrics.",
            limitations="ELA is only technically defined for JPEG inputs in this build; PNG, WebP, GIF, and non-image formats are not comparable via ELA.",
            missing_data=[f"Incompatible formats for ELA: left={fmt_l or left.get('file_type')}, right={fmt_r or right.get('file_type')}"],
            details={"left_format": fmt_l, "right_format": fmt_r},
        )

    ela_l = fl.get("ela") if isinstance(fl.get("ela"), dict) else {}
    ela_r = fr.get("ela") if isinstance(fr.get("ela"), dict) else {}
    if not (ela_l.get("available") and ela_r.get("available")):
        return AnalyzerComparisonSection(
            analyzer="error_level_analysis",
            status="unavailable",
            evidence_class="unknown",
            symmetric=True,
            summary="ELA results are unavailable for one or both JPEG images.",
            methodology="Comparison of stored JPEG Error Level Analysis (Q90) tile-outlier metrics.",
            limitations="Unavailable ELA metrics are never interpreted as a match or as evidence of editing.",
            missing_data=["Stored ELA metrics missing or unavailable for one or both items."],
            details={},
        )

    q_l, q_r = ela_l.get("quality"), ela_r.get("quality")
    if q_l != q_r:
        return AnalyzerComparisonSection(
            analyzer="error_level_analysis",
            status="not_comparable",
            evidence_class="unknown",
            symmetric=True,
            summary=f"ELA baselines use incompatible recompression qualities ({q_l} vs {q_r}).",
            methodology="Comparison of stored JPEG Error Level Analysis tile-outlier metrics.",
            limitations="ELA metrics generated at different reference JPEG qualities cannot be directly compared.",
            missing_data=["Mismatched ELA reference quality."],
            details={"left_quality": q_l, "right_quality": q_r},
        )

    ratio_l = float(ela_l.get("outlier_ratio", 0.0))
    ratio_r = float(ela_r.get("outlier_ratio", 0.0))
    delta_ratio = round(abs(ratio_l - ratio_r), 4)
    delta_tiles = abs(int(ela_l.get("outlier_tiles", 0)) - int(ela_r.get("outlier_tiles", 0)))

    if delta_ratio == 0.0 and delta_tiles == 0:
        status: ComparisonStatus = "match"
        summary = f"Both JPEGs exhibit identical ELA tile-outlier metrics (ratio={ratio_l:.4f} at Q{q_l})."
    elif delta_ratio <= 0.03:
        status = "partial_match"
        summary = f"Both JPEGs exhibit similar ELA outlier ratios (delta={delta_ratio:.4f} at Q{q_l})."
    else:
        status = "difference"
        summary = f"ELA outlier ratios differ by {delta_ratio:.4f} ({ratio_l:.4f} vs {ratio_r:.4f} at Q{q_l})."

    return AnalyzerComparisonSection(
        analyzer="error_level_analysis",
        status=status,
        evidence_class="algorithmic_indicator",
        symmetric=True,
        summary=summary,
        methodology=f"Symmetric comparison of stored Q{q_l} JPEG ELA tile-outlier counts and ratios.",
        limitations="ELA is highly sensitive to image texture, resizing, and social-media recompression; an isolated ELA difference never proves manipulation or editing.",
        missing_data=[],
        details={
            "quality": q_l,
            "delta_outlier_ratio": delta_ratio,
            "delta_outlier_tiles": delta_tiles,
            "left": {"outlier_tiles": ela_l.get("outlier_tiles"), "tile_count": ela_l.get("tile_count"), "outlier_ratio": ratio_l},
            "right": {"outlier_tiles": ela_r.get("outlier_tiles"), "tile_count": ela_r.get("tile_count"), "outlier_ratio": ratio_r},
        },
    )


def _compare_provenance(left: dict[str, Any], right: dict[str, Any]) -> AnalyzerComparisonSection:
    pl = left.get("provenance") if isinstance(left.get("provenance"), dict) else {}
    pr = right.get("provenance") if isinstance(right.get("provenance"), dict) else {}
    found_l = bool(pl.get("manifest_found"))
    found_r = bool(pr.get("manifest_found"))
    signer_l = _extract_c2pa_signer(left)
    signer_r = _extract_c2pa_signer(right)

    if not found_l and not found_r:
        return AnalyzerComparisonSection(
            analyzer="provenance",
            status="unavailable",
            evidence_class="unknown",
            symmetric=True,
            summary="Neither evidence item contains an embedded C2PA Content Credentials manifest. Missing provenance is neutral.",
            methodology="Offline C2PA signature validation status and signer identity comparison.",
            limitations="Absence of C2PA metadata is common for authentic images and is never evidence of manipulation.",
            missing_data=["No C2PA manifest found on either item."],
            details={"left_state": pl.get("state"), "right_state": pr.get("state")},
        )

    if signer_l and signer_r:
        same_signer = (
            signer_l["common_name"] == signer_r["common_name"]
            and signer_l["issuer"] == signer_r["issuer"]
        )
        status: ComparisonStatus = "match" if same_signer else "difference"
        summary = (
            f"Both items carry cryptographically validated C2PA signatures from the same signer "
            f"('{signer_l['common_name']}', issuer '{signer_l['issuer']}')."
            if same_signer
            else (
                f"Both items carry cryptographically validated C2PA signatures, but from different signers "
                f"('{signer_l['common_name']}' vs '{signer_r['common_name']}')."
            )
        )
        return AnalyzerComparisonSection(
            analyzer="provenance",
            status=status,
            evidence_class="declared_provenance",
            symmetric=True,
            summary=summary,
            methodology="Comparison of strictly validated C2PA signatures (signature_status == 'validated'), common_name, issuer, and signer_trust.",
            limitations="A shared validated C2PA signer is a declared provenance claim under the active SDK policy; it does not prove common origin, factual truth, or that all edits were disclosed.",
            missing_data=[],
            details={"left_validated_signer": signer_l, "right_validated_signer": signer_r},
        )

    # At least one has a manifest, but not both cryptographically validated with nonempty signer
    missing = []
    if not signer_l:
        missing.append(f"No cryptographically validated C2PA signer on {left['_id']} (signature_status={pl.get('signature_status')!r}).")
    if not signer_r:
        missing.append(f"No cryptographically validated C2PA signer on {right['_id']} (signature_status={pr.get('signature_status')!r}).")

    return AnalyzerComparisonSection(
        analyzer="provenance",
        status="difference" if (found_l != found_r or bool(signer_l) != bool(signer_r)) else "unavailable",
        evidence_class="declared_provenance" if (signer_l or signer_r) else "unknown",
        symmetric=True,
        summary="C2PA provenance differs or lacks cryptographically validated signatures on one or both items.",
        methodology="Strict separation of cryptographically validated C2PA signatures from unverified or failed declarations.",
        limitations="Unverified or failed C2PA declarations are never promoted to validated provenance; missing credentials are neutral.",
        missing_data=missing,
        details={
            "left": {"manifest_found": found_l, "state": pl.get("state"), "signature_status": pl.get("signature_status"), "validated_signer": signer_l},
            "right": {"manifest_found": found_r, "state": pr.get("state"), "signature_status": pr.get("signature_status"), "validated_signer": signer_r},
        },
    )


def _compare_temporal_context(left: dict[str, Any], right: dict[str, Any]) -> AnalyzerComparisonSection:
    """Compare timestamps strictly within each Stage 8.4 timestamp authority."""
    _, ul_utc, _, ul_prec, _ = parse_timestamp_preserving_precision(left.get("upload_timestamp"))
    _, ur_utc, _, ur_prec, _ = parse_timestamp_preserving_precision(right.get("upload_timestamp"))
    sys_delta_s = round(abs((ul_utc - ur_utc).total_seconds()), 3) if (ul_utc and ur_utc) else None

    # Declared provenance signing time
    pl_time = ((left.get("provenance") or {}).get("signature") or {}).get("time")
    pr_time = ((right.get("provenance") or {}).get("signature") or {}).get("time")
    pl_raw, pl_utc, _, pl_prec, _ = parse_timestamp_preserving_precision(pl_time)
    pr_raw, pr_utc, _, pr_prec, _ = parse_timestamp_preserving_precision(pr_time)
    c2pa_delta_s = round(abs((pl_utc - pr_utc).total_seconds()), 3) if (pl_utc and pr_utc) else None

    # Unauthenticated EXIF DateTimeOriginal
    exif_l = _extract_normalized_exif(left).get("DateTimeOriginal")
    exif_r = _extract_normalized_exif(right).get("DateTimeOriginal")
    el_raw, el_utc, el_sort, el_prec, el_tz = parse_timestamp_preserving_precision(exif_l)
    er_raw, er_utc, er_sort, er_prec, er_tz = parse_timestamp_preserving_precision(exif_r)
    exif_delta_s: float | None = None
    if el_sort and er_sort:
        dt_l = el_utc or datetime.fromisoformat(el_sort)
        dt_r = er_utc or datetime.fromisoformat(er_sort)
        exif_delta_s = round(abs((dt_l - dt_r).total_seconds()), 3)

    # External index earliest published_at
    def _earliest_pub(doc: dict[str, Any]) -> str | None:
        sources = (doc.get("discovery") or {}).get("sources") or []
        dates = [s.get("published_at") for s in sources if isinstance(s, dict) and s.get("published_at")]
        return min(dates) if dates else None

    ext_l = _earliest_pub(left)
    ext_r = _earliest_pub(right)

    missing: list[str] = []
    if not (pl_raw and pr_raw):
        missing.append("Declared C2PA signing time unavailable on one or both items.")
    if not (el_raw and er_raw):
        missing.append("Unauthenticated EXIF DateTimeOriginal unavailable on one or both items.")
    if not (ext_l and ext_r):
        missing.append("External discovery publication dates unavailable on one or both items.")

    status: ComparisonStatus = "match" if sys_delta_s == 0.0 and (exif_delta_s in {None, 0.0}) else "difference"
    summary = (
        f"System upload timestamps differ by {sys_delta_s} seconds"
        if sys_delta_s is not None
        else "System upload timestamps could not be compared"
    )
    if exif_delta_s is not None:
        summary += f"; unauthenticated EXIF DateTimeOriginal values differ by {exif_delta_s} seconds."
    else:
        summary += "."

    return AnalyzerComparisonSection(
        analyzer="temporal_context",
        status=status,
        evidence_class="observed_fact",
        symmetric=True,
        summary=summary,
        methodology="Stage 8.4 authority-separated timestamp comparison (system_recorded, declared_provenance, unauthenticated_metadata, external_index).",
        limitations="Timestamps from different authorities are never conflated. System upload times reflect server receipt only; EXIF dates are editable and often lack timezone offsets.",
        missing_data=missing,
        details={
            "system_recorded": {
                "left_upload_utc": ul_utc.isoformat() if ul_utc else None,
                "right_upload_utc": ur_utc.isoformat() if ur_utc else None,
                "precision": {"left": ul_prec, "right": ur_prec},
                "delta_seconds": sys_delta_s,
            },
            "declared_provenance": {
                "left_raw": pl_raw,
                "right_raw": pr_raw,
                "precision": {"left": pl_prec, "right": pr_prec},
                "delta_seconds": c2pa_delta_s,
            },
            "unauthenticated_metadata": {
                "left_raw": el_raw,
                "right_raw": er_raw,
                "precision": {"left": el_prec, "right": er_prec},
                "timezone_known": {"left": el_tz, "right": er_tz},
                "delta_seconds": exif_delta_s,
            },
            "external_index": {
                "left_earliest_published_raw": ext_l,
                "right_earliest_published_raw": ext_r,
            },
        },
    )


def build_pairwise_comparison_from_documents(
    *,
    case_doc: dict[str, Any],
    left_doc: dict[str, Any],
    right_doc: dict[str, Any],
    vault_artifacts_verified: bool = False,
    compared_at: datetime | None = None,
) -> PairwiseComparisonResponse:
    """Pure, deterministic pairwise comparison across all 7 explainable forensic sections."""
    case_id = str(case_doc["_id"])
    left_id = str(left_doc["_id"])
    right_id = str(right_doc["_id"])
    comparison_id, canonical_pair = make_comparison_id(case_id, left_id, right_id)

    sections = [
        _compare_cryptographic_identity(left_doc, right_doc),
        _compare_perceptual_similarity(left_doc, right_doc),
        _compare_image_metadata(left_doc, right_doc),
        _compare_image_structure(left_doc, right_doc),
        _compare_ela(left_doc, right_doc),
        _compare_provenance(left_doc, right_doc),
        _compare_temporal_context(left_doc, right_doc),
    ]

    by_status = Counter(s.status for s in sections)
    by_class = Counter(s.evidence_class for s in sections)
    exact_byte_match = bool(sections[0].details.get("exact_byte_match"))

    missing_disclosures: list[str] = []
    for sec in sections:
        for item in sec.missing_data:
            missing_disclosures.append(f"[{sec.analyzer}] {item}")

    narrative = (
        "Byte-identical files (identical SHA-256 digests). "
        if exact_byte_match
        else "Files are not byte-identical (different SHA-256 digests). "
    ) + (
        f"Across {len(sections)} comparison dimensions: "
        f"{by_status.get('match', 0)} match, {by_status.get('partial_match', 0)} partial match, "
        f"{by_status.get('difference', 0)} difference, {by_status.get('unavailable', 0)} unavailable, "
        f"{by_status.get('not_comparable', 0)} not comparable. "
        "This differential summary is for investigator review and is not an authenticity verdict."
    )

    return PairwiseComparisonResponse(
        comparison_id=comparison_id,
        case_id=case_id,
        case_title=str(case_doc.get("title") or ""),
        case_status=str(case_doc.get("status") or "open"),
        compared_at=compared_at or utc_now(),
        derived_on_demand=True,
        symmetric=True,
        canonical_pair=canonical_pair,
        trust_score_impact=0.0,
        left=_build_fingerprint(left_doc),
        right=_build_fingerprint(right_doc),
        sections=sections,
        missing_data_disclosures=missing_disclosures,
        summary=PairwiseComparisonSummary(
            total_sections=len(sections),
            by_status=dict(sorted(by_status.items())),
            by_evidence_class=dict(sorted(by_class.items())),
            exact_byte_match=exact_byte_match,
            vault_artifacts_verified=vault_artifacts_verified,
            narrative=narrative,
        ),
        limitations=list(_COMPARISON_LIMITATIONS),
    )


async def _verify_pair_vault_artifacts(
    docs: tuple[dict[str, Any], dict[str, Any]],
    *,
    user: UserPublic,
    request: Request,
    max_total_bytes: int = MAX_VAULT_VERIFY_TOTAL_BYTES,
) -> None:
    """Verify stored vault artifacts for both items, failing closed on missing/corrupted or oversized bytes."""
    total_verified = 0
    for doc in docs:
        artifacts = doc.get("artifacts") if isinstance(doc.get("artifacts"), dict) else {}
        for kind in sorted(ALLOWED_ARTIFACT_KINDS):
            if not isinstance(artifacts.get(kind), dict):
                continue
            raw_bytes, _meta = await retrieve_verified_artifact(
                doc,
                kind,  # type: ignore[arg-type]
                request=request,
                actor=user,
            )
            total_verified += len(raw_bytes)
            if total_verified > max_total_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=f"Vault artifact verification exceeded comparison byte budget ({max_total_bytes} bytes).",
                )


async def compare_case_evidence_pair(
    db: Any,
    case_id: str,
    payload: PairwiseComparisonRequest,
    *,
    user: UserPublic,
    request: Request,
) -> PairwiseComparisonResponse:
    """Validate ownership, case membership, concurrency limits, and compare two case evidence items."""
    clean_case_id = validate_case_id(case_id)
    left_id = validate_investigation_id(payload.left_investigation_id)
    right_id = validate_investigation_id(payload.right_investigation_id)

    if left_id == right_id:
        raise HTTPException(
            status_code=422,
            detail="Pairwise comparison requires two distinct investigation identifiers.",
        )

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
            detail="Evidence comparison is only available for active (non-archived) cases.",
        )

    try:
        await asyncio.wait_for(
            _COMPARISON_SEMAPHORE.acquire(),
            timeout=COMPARISON_ACQUIRE_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError as exc:
        raise HTTPException(
            status_code=503,
            detail="Evidence comparison capacity is temporarily saturated. Please retry shortly.",
        ) from exc

    try:
        try:
            rows = (
                await db.analyses.find(
                    {
                        "_id": {"$in": [left_id, right_id]},
                        "owner_id": user.id,
                        "case_id": clean_case_id,
                    }
                )
                .limit(2)
                .to_list(length=2)
            )
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)

        docs_by_id = {str(d["_id"]): d for d in rows if isinstance(d, dict) and d.get("_id") is not None}
        left_doc = docs_by_id.get(left_id)
        right_doc = docs_by_id.get(right_id)

        if left_doc is None or right_doc is None:
            await record_audit_event(
                action="case.comparison_denied",
                resource_type="case",
                resource_id=clean_case_id,
                actor=user,
                outcome="denied",
                request=request,
                details={"reason": "evidence_not_in_owned_case"},
            )
            raise HTTPException(
                status_code=404,
                detail="Both evidence items must exist, belong to you, and be attached to this active case.",
            )

        if payload.verify_vault_artifacts:
            await _verify_pair_vault_artifacts((left_doc, right_doc), user=user, request=request)

        report = build_pairwise_comparison_from_documents(
            case_doc=case_doc,
            left_doc=left_doc,
            right_doc=right_doc,
            vault_artifacts_verified=bool(payload.verify_vault_artifacts),
        )

        await record_audit_event(
            action="case.compare_evidence",
            resource_type="case",
            resource_id=clean_case_id,
            actor=user,
            request=request,
            details={
                "comparison_id": report.comparison_id,
                "canonical_pair": list(report.canonical_pair),
                "verify_vault_artifacts": bool(payload.verify_vault_artifacts),
                "exact_byte_match": report.summary.exact_byte_match,
            },
        )
        return report
    finally:
        _COMPARISON_SEMAPHORE.release()
