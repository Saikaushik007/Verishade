"""On-demand, owner-scoped, case-scoped Evidence Graph Intelligence service (Stage 8.2).

Derives explainable relationships strictly from persisted evidence attached to a single
active case. Never persists graph edges, never performs cross-case discovery, and never
modifies forensic trust scores (`trust_score_impact = 0.0`).
"""

from __future__ import annotations

from collections import Counter
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException, Request

from app.core.security import utc_now
from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.models.graph import (
    CaseEvidenceGraphResponse,
    EvidenceGraphEdge,
    EvidenceGraphNode,
    EvidenceGraphStrength,
    EvidenceGraphSummary,
    EvidenceGraphTruncation,
    GraphEdgeClassification,
    GraphRelationshipType,
)
from app.models.security import UserPublic
from app.services.image_similarity import (
    SIMILARITY_HAMMING_THRESHOLD,
    hamming_distance,
    is_valid_phash,
    normalize_phash,
)

MAX_GRAPH_NODES = 100
MAX_GRAPH_EDGES = 500

ACTIVE_GRAPH_CASE_STATUSES: frozenset[str] = frozenset({"open", "in_review", "closed"})

_CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,127}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

RELATIONSHIP_PRIORITY: dict[GraphRelationshipType, int] = {
    "exact_sha256": 1,
    "perceptual_similarity": 2,
    "shared_c2pa_signer": 3,
    "shared_camera_metadata": 4,
    "shared_dqt_profile": 5,
    "shared_discovery_domain": 6,
}

GRAPH_ANALYSIS_PROJECTION: dict[str, int] = {
    "_id": 1,
    "owner_id": 1,
    "case_id": 1,
    "filename": 1,
    "file_type": 1,
    "upload_timestamp": 1,
    "verdict": 1,
    "trust_score": 1,
    "metadata.hashes.sha256": 1,
    "metadata.exif": 1,
    "metadata.forensics.exif": 1,
    "metadata.forensics.perceptual_hash": 1,
    "metadata.forensics.analyzers.jpeg_dqt_ghost": 1,
    "provenance.manifest_found": 1,
    "provenance.signature_status": 1,
    "provenance.signature": 1,
    "provenance.signer_trust": 1,
    "discovery.sources": 1,
}

GRAPH_GLOBAL_LIMITATIONS: list[str] = [
    "Graph relationships are derived on demand solely from evidence currently attached to this case and owned by the authenticated user.",
    "Correlations do not establish authenticity, manipulation, common authorship, or malicious intent.",
    "Evidence graph relationships have zero impact on forensic trust scores or verdicts.",
]


def validate_case_id(case_id: str) -> str:
    """Validate case identifier format before querying MongoDB."""
    if not isinstance(case_id, str):
        raise HTTPException(status_code=422, detail="Invalid case identifier.")
    cleaned = case_id.strip()
    if cleaned != case_id or not _CASE_ID_RE.match(cleaned):
        raise HTTPException(status_code=422, detail="Invalid case identifier.")
    return cleaned


def _clean_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.strip().split())
    return cleaned or None


def _extract_sha256(doc: dict[str, Any]) -> str | None:
    metadata = doc.get("metadata")
    if not isinstance(metadata, dict):
        return None
    hashes = metadata.get("hashes")
    if not isinstance(hashes, dict):
        return None
    raw = hashes.get("sha256")
    if isinstance(raw, str) and _SHA256_HEX_RE.match(raw.strip()):
        return raw.strip().lower()
    return None


def _extract_phash(doc: dict[str, Any]) -> str | None:
    metadata = doc.get("metadata")
    if not isinstance(metadata, dict):
        return None
    forensics = metadata.get("forensics")
    if not isinstance(forensics, dict):
        return None
    raw = forensics.get("perceptual_hash")
    if is_valid_phash(raw):
        return normalize_phash(raw)
    return None


def _extract_c2pa_signer(doc: dict[str, Any]) -> dict[str, str | None] | None:
    """Extract validated C2PA signer identity strictly requiring signature_status == 'validated'."""
    provenance = doc.get("provenance")
    if not isinstance(provenance, dict):
        return None
    if provenance.get("signature_status") != "validated":
        return None
    signature = provenance.get("signature")
    if not isinstance(signature, dict):
        return None
    common_name = _clean_text(signature.get("common_name"))
    issuer = _clean_text(signature.get("issuer"))
    if not common_name or not issuer:
        return None
    signer_trust = _clean_text(provenance.get("signer_trust"))
    return {
        "common_name": common_name,
        "issuer": issuer,
        "signer_trust": signer_trust,
    }


def _extract_camera_metadata(doc: dict[str, Any]) -> tuple[str, str, str, str] | None:
    """Extract nonempty EXIF camera Make and Model from Pillow or exifread metadata blocks.

    Returns `(norm_make, norm_model, display_make, display_model)` or `None`.
    """
    metadata = doc.get("metadata")
    if not isinstance(metadata, dict):
        return None

    exif_sources: list[dict[str, Any]] = []
    forensics = metadata.get("forensics")
    if isinstance(forensics, dict) and isinstance(forensics.get("exif"), dict):
        exif_sources.append(forensics["exif"])
    if isinstance(metadata.get("exif"), dict):
        exif_sources.append(metadata["exif"])

    make_val: str | None = None
    model_val: str | None = None
    for exif in exif_sources:
        if make_val is None:
            make_val = _clean_text(exif.get("Make")) or _clean_text(exif.get("Image Make"))
        if model_val is None:
            model_val = _clean_text(exif.get("Model")) or _clean_text(exif.get("Image Model"))
        if make_val and model_val:
            break

    if not make_val or not model_val:
        return None
    return (make_val.lower(), model_val.lower(), make_val, model_val)


def _extract_dqt_profile(doc: dict[str, Any]) -> dict[str, Any] | None:
    """Extract canonical DQT profile signature from existing `jpeg_dqt_ghost` analyzer metadata."""
    metadata = doc.get("metadata")
    if not isinstance(metadata, dict):
        return None
    forensics = metadata.get("forensics")
    if not isinstance(forensics, dict):
        return None
    analyzers = forensics.get("analyzers")
    if not isinstance(analyzers, dict):
        return None
    jpeg_info = analyzers.get("jpeg_dqt_ghost")
    if not isinstance(jpeg_info, dict) or jpeg_info.get("status") != "ok":
        return None
    metrics = jpeg_info.get("metrics")
    if not isinstance(metrics, dict):
        return None

    dqt_tables = metrics.get("dqt_tables")
    if not isinstance(dqt_tables, dict) or not dqt_tables:
        return None

    signature_parts: list[tuple[str, float, float, float]] = []
    for tid in sorted(dqt_tables.keys(), key=lambda key: str(key)):
        entry = dqt_tables.get(tid)
        if not isinstance(entry, dict):
            return None
        try:
            t_min = round(float(entry["min"]), 2)
            t_max = round(float(entry["max"]), 2)
            t_mean = round(float(entry["mean"]), 2)
        except (KeyError, TypeError, ValueError):
            return None
        if t_min < 0 or t_max < 0 or t_mean <= 0 or t_min > t_max:
            return None
        signature_parts.append((str(tid), t_min, t_max, t_mean))

    if not signature_parts:
        return None

    raw_luma = metrics.get("luma_mean_q_step")
    try:
        luma_mean = round(float(raw_luma), 2) if raw_luma is not None else signature_parts[0][3]
    except (TypeError, ValueError):
        luma_mean = signature_parts[0][3]

    q_profile = _clean_text(metrics.get("estimated_quality_profile")) or "unknown"
    return {
        "key": tuple(signature_parts),
        "table_count": len(signature_parts),
        "luma_mean_q_step": luma_mean,
        "estimated_quality_profile": q_profile,
    }


def _normalize_domain(raw_value: Any) -> str | None:
    if not isinstance(raw_value, str):
        return None
    candidate = raw_value.strip().lower()
    if not candidate or len(candidate) > 255:
        return None
    if "://" in candidate:
        try:
            parsed = urlparse(candidate)
            candidate = (parsed.hostname or "").lower()
        except ValueError:
            return None
    candidate = candidate.rstrip(".")
    if not candidate or "/" in candidate or " " in candidate or ":" in candidate:
        return None
    if candidate in {"localhost", "localhost.localdomain"} or candidate.endswith(
        (".localhost", ".local", ".internal")
    ):
        return None
    try:
        ipaddress.ip_address(candidate)
        return None
    except ValueError:
        pass
    labels = candidate.split(".")
    if len(labels) < 2:
        return None
    if any(not _DOMAIN_LABEL_RE.match(label) for label in labels):
        return None
    if labels[0] == "www" and len(labels) >= 3:
        candidate = ".".join(labels[1:])
    return candidate


def _extract_discovery_domains(doc: dict[str, Any]) -> frozenset[str]:
    """Extract normalized, nonempty public hosting domains from persisted external discovery sources."""
    discovery = doc.get("discovery")
    if not isinstance(discovery, dict):
        return frozenset()
    sources = discovery.get("sources")
    if not isinstance(sources, list):
        return frozenset()
    domains: set[str] = set()
    for src in sources:
        if not isinstance(src, dict):
            continue
        dom = _normalize_domain(src.get("domain"))
        if dom is None:
            dom = _normalize_domain(src.get("page_url"))
        if dom:
            domains.add(dom)
    return frozenset(domains)


def build_evidence_graph_from_documents(
    *,
    case_doc: dict[str, Any],
    analysis_docs: list[dict[str, Any]],
    nodes_truncated: bool = False,
    max_nodes: int = MAX_GRAPH_NODES,
    max_edges: int = MAX_GRAPH_EDGES,
) -> CaseEvidenceGraphResponse:
    """Pure, deterministic graph derivation from bounded, already-authorized analysis documents."""
    selected_docs = analysis_docs[:max_nodes]
    effective_nodes_truncated = bool(nodes_truncated or len(analysis_docs) > max_nodes)

    nodes: list[EvidenceGraphNode] = []
    features: list[dict[str, Any]] = []
    node_ids_seen: set[str] = set()

    for doc in selected_docs:
        node_id = str(doc.get("_id") or "").strip()
        if not node_id or node_id in node_ids_seen:
            continue
        node_ids_seen.add(node_id)

        sha256 = _extract_sha256(doc)
        provenance = doc.get("provenance") if isinstance(doc.get("provenance"), dict) else {}
        nodes.append(
            EvidenceGraphNode(
                id=node_id,
                filename=str(doc.get("filename") or "Unknown file"),
                file_type=str(doc.get("file_type") or "application/octet-stream"),
                upload_timestamp=doc["upload_timestamp"],
                verdict=doc.get("verdict"),
                trust_score=doc.get("trust_score"),
                sha256=sha256,
                has_provenance=bool(provenance.get("manifest_found")),
            )
        )
        features.append(
            {
                "id": node_id,
                "sha256": sha256,
                "phash": _extract_phash(doc),
                "c2pa": _extract_c2pa_signer(doc),
                "camera": _extract_camera_metadata(doc),
                "dqt": _extract_dqt_profile(doc),
                "domains": _extract_discovery_domains(doc),
            }
        )

    candidate_edges: list[tuple[tuple[Any, ...], EvidenceGraphEdge]] = []
    seen_edge_keys: set[tuple[str, str, GraphRelationshipType]] = set()

    def _add_edge(
        *,
        left_id: str,
        right_id: str,
        relationship_type: GraphRelationshipType,
        classification: GraphEdgeClassification,
        strength: EvidenceGraphStrength,
        strength_sort_key: Any,
        explanation: str,
        limitations: str,
        details: dict[str, Any],
    ) -> None:
        source_id, target_id = (left_id, right_id) if left_id < right_id else (right_id, left_id)
        dedupe_key = (source_id, target_id, relationship_type)
        if dedupe_key in seen_edge_keys:
            return
        seen_edge_keys.add(dedupe_key)
        edge = EvidenceGraphEdge(
            id=f"{relationship_type}:{source_id}:{target_id}",
            source=source_id,
            target=target_id,
            relationship_type=relationship_type,
            classification=classification,
            strength=strength,
            explanation=explanation,
            limitations=limitations,
            score_impact=0.0,
            details=details,
        )
        sort_key = (
            RELATIONSHIP_PRIORITY[relationship_type],
            strength_sort_key,
            source_id,
            target_id,
            relationship_type,
        )
        candidate_edges.append((sort_key, edge))

    count = len(features)
    for i in range(count):
        left = features[i]
        for j in range(i + 1, count):
            right = features[j]
            left_id = left["id"]
            right_id = right["id"]

            # A. exact_sha256 (observed_fact)
            same_sha = bool(left["sha256"] and right["sha256"] and left["sha256"] == right["sha256"])
            if same_sha:
                digest = left["sha256"]
                _add_edge(
                    left_id=left_id,
                    right_id=right_id,
                    relationship_type="exact_sha256",
                    classification="observed_fact",
                    strength=EvidenceGraphStrength(
                        kind="exact_digest",
                        distance=0,
                        matched_fields=["metadata.hashes.sha256"],
                    ),
                    strength_sort_key=0,
                    explanation=(
                        f"Both evidence items have the identical SHA-256 cryptographic digest "
                        f"({digest[:16]}...), establishing byte-for-byte identical files."
                    ),
                    limitations=(
                        "Identical bytes establish only file equality; they do not establish provenance, "
                        "authorship, authenticity, or how the files were obtained."
                    ),
                    details={"sha256": digest},
                )

            # B. perceptual_similarity (algorithmic_indicator, d <= 8, distinct bytes)
            if not same_sha and left["phash"] and right["phash"]:
                dist = hamming_distance(left["phash"], right["phash"])
                if dist <= SIMILARITY_HAMMING_THRESHOLD:
                    _add_edge(
                        left_id=left_id,
                        right_id=right_id,
                        relationship_type="perceptual_similarity",
                        classification="algorithmic_indicator",
                        strength=EvidenceGraphStrength(
                            kind="hamming_distance",
                            distance=dist,
                            threshold=SIMILARITY_HAMMING_THRESHOLD,
                            hash_bits=64,
                            matched_fields=["metadata.forensics.perceptual_hash"],
                        ),
                        strength_sort_key=dist,
                        explanation=(
                            f"64-bit perceptual hashes are within Hamming distance {dist} "
                            f"(threshold <= {SIMILARITY_HAMMING_THRESHOLD}), indicating visual similarity."
                        ),
                        limitations=(
                            "Perceptual hashing is an algorithmic indicator that can produce false positives "
                            "on unrelated images with similar layout or tone; it does not prove that two "
                            "images depict the same scene or share a common source."
                        ),
                        details={
                            "hamming_distance": dist,
                            "threshold": SIMILARITY_HAMMING_THRESHOLD,
                        },
                    )

            # C. shared_c2pa_signer (declared_provenance, strictly signature_status == 'validated')
            if left["c2pa"] and right["c2pa"]:
                if (
                    left["c2pa"]["common_name"] == right["c2pa"]["common_name"]
                    and left["c2pa"]["issuer"] == right["c2pa"]["issuer"]
                ):
                    cn = left["c2pa"]["common_name"]
                    issuer = left["c2pa"]["issuer"]
                    src_is_left = left_id < right_id
                    src_trust = left["c2pa"]["signer_trust"] if src_is_left else right["c2pa"]["signer_trust"]
                    tgt_trust = right["c2pa"]["signer_trust"] if src_is_left else left["c2pa"]["signer_trust"]
                    trust_note = (
                        f" (signer trust: source={src_trust or 'unreported'}, "
                        f"target={tgt_trust or 'unreported'})"
                    )
                    _add_edge(
                        left_id=left_id,
                        right_id=right_id,
                        relationship_type="shared_c2pa_signer",
                        classification="declared_provenance",
                        strength=EvidenceGraphStrength(
                            kind="exact_field_match",
                            matched_fields=[
                                "provenance.signature_status",
                                "provenance.signature.common_name",
                                "provenance.signature.issuer",
                            ],
                        ),
                        strength_sort_key=0,
                        explanation=(
                            f"Both evidence items carry cryptographically validated C2PA signatures "
                            f"sharing signer '{cn}' issued by '{issuer}'{trust_note}."
                        ),
                        limitations=(
                            "A shared C2PA signer reflects a declared provenance claim under the active "
                            "SDK policy; it does not prove that either image is authentic, unedited, "
                            "or factually accurate."
                        ),
                        details={
                            "common_name": cn,
                            "issuer": issuer,
                            "signer_trust": {
                                "source": src_trust,
                                "target": tgt_trust,
                            },
                        },
                    )

            # D. shared_camera_metadata (observed_fact, nonempty Make + Model)
            if left["camera"] and right["camera"]:
                if left["camera"][0] == right["camera"][0] and left["camera"][1] == right["camera"][1]:
                    display_make = left["camera"][2]
                    display_model = left["camera"][3]
                    _add_edge(
                        left_id=left_id,
                        right_id=right_id,
                        relationship_type="shared_camera_metadata",
                        classification="observed_fact",
                        strength=EvidenceGraphStrength(
                            kind="exact_field_match",
                            matched_fields=["exif.Make", "exif.Model"],
                        ),
                        strength_sort_key=0,
                        explanation=(
                            f"Both evidence items record the same EXIF camera Make and Model "
                            f"('{display_make} {display_model}')."
                        ),
                        limitations=(
                            "EXIF metadata is unauthenticated, easily edited or copied, and shared across "
                            "many devices of the same model; it does not establish device identity or common origin."
                        ),
                        details={
                            "make": display_make,
                            "model": display_model,
                        },
                    )

            # E. shared_dqt_profile (experimental_indicator, zero trust-score impact)
            if left["dqt"] and right["dqt"] and left["dqt"]["key"] == right["dqt"]["key"]:
                dqt_info = left["dqt"]
                _add_edge(
                    left_id=left_id,
                    right_id=right_id,
                    relationship_type="shared_dqt_profile",
                    classification="experimental_indicator",
                    strength=EvidenceGraphStrength(
                        kind="exact_field_match",
                        matched_fields=["metadata.forensics.analyzers.jpeg_dqt_ghost.metrics.dqt_tables"],
                    ),
                    strength_sort_key=0,
                    explanation=(
                        f"Both JPEG evidence items share the same extracted quantization-table (DQT) "
                        f"summary profile ({dqt_info['table_count']} table(s), luma mean step "
                        f"{dqt_info['luma_mean_q_step']:.2f}, profile '{dqt_info['estimated_quality_profile']}')."
                    ),
                    limitations=(
                        "Experimental indicator with zero trust-score impact. Quantization tables are "
                        "widely reused across camera models, software libraries, and social-media "
                        "recompression pipelines; a shared DQT profile is not unique to a camera or editing tool."
                    ),
                    details={
                        "dqt_table_count": dqt_info["table_count"],
                        "luma_mean_q_step": dqt_info["luma_mean_q_step"],
                        "estimated_quality_profile": dqt_info["estimated_quality_profile"],
                    },
                )

            # F. shared_discovery_domain (external_index)
            if left["domains"] and right["domains"]:
                shared_domains = sorted(left["domains"].intersection(right["domains"]))
                if shared_domains:
                    domain_preview = ", ".join(shared_domains[:5])
                    if len(shared_domains) > 5:
                        domain_preview += f" (+{len(shared_domains) - 5} more)"
                    _add_edge(
                        left_id=left_id,
                        right_id=right_id,
                        relationship_type="shared_discovery_domain",
                        classification="external_index",
                        strength=EvidenceGraphStrength(
                            kind="shared_domain_count",
                            shared_domain_count=len(shared_domains),
                            matched_fields=["discovery.sources[].domain"],
                        ),
                        # More shared domains sorts earlier within shared_discovery_domain priority.
                        strength_sort_key=-len(shared_domains),
                        explanation=(
                            f"Both evidence items appeared in external discovery results referencing "
                            f"{len(shared_domains)} shared hosting domain(s): {domain_preview}."
                        ),
                        limitations=(
                            "Shared hosting infrastructure, CDNs, news aggregators, and social platforms "
                            "are generic and do not establish common origin, authorship, or relationship "
                            "between uploads."
                        ),
                        details={
                            "shared_domains": shared_domains,
                            "shared_domain_count": len(shared_domains),
                        },
                    )

    candidate_edges.sort(key=lambda item: item[0])
    total_edges_evaluated = len(candidate_edges)
    edges_truncated = total_edges_evaluated > max_edges
    returned_edges = [edge for _, edge in candidate_edges[:max_edges]]

    connected_ids: set[str] = set()
    by_rel_type: Counter[str] = Counter()
    by_class: Counter[str] = Counter()
    for edge in returned_edges:
        connected_ids.add(edge.source)
        connected_ids.add(edge.target)
        by_rel_type[edge.relationship_type] += 1
        by_class[edge.classification] += 1

    isolated_count = sum(1 for node in nodes if node.id not in connected_ids)

    disclosure_parts: list[str] = []
    if effective_nodes_truncated:
        disclosure_parts.append(
            f"Case contains more than {max_nodes} evidence items; only the {max_nodes} most recently "
            f"uploaded items (sorted by upload_timestamp DESC, _id DESC) were included."
        )
    if edges_truncated:
        disclosure_parts.append(
            f"Derived {total_edges_evaluated} candidate relationships; output was deterministically capped "
            f"at {max_edges} edges by relationship priority and grounded strength."
        )

    return CaseEvidenceGraphResponse(
        case_id=str(case_doc["_id"]),
        case_title=str(case_doc.get("title") or ""),
        case_status=str(case_doc.get("status") or "open"),
        derived_on_demand=True,
        trust_score_impact=0.0,
        generated_at=utc_now(),
        nodes=nodes,
        edges=returned_edges,
        summary=EvidenceGraphSummary(
            node_count=len(nodes),
            edge_count=len(returned_edges),
            isolated_node_count=isolated_count,
            by_relationship_type=dict(sorted(by_rel_type.items())),
            by_classification=dict(sorted(by_class.items())),
        ),
        truncation=EvidenceGraphTruncation(
            nodes_truncated=effective_nodes_truncated,
            edges_truncated=edges_truncated,
            max_nodes=max_nodes,
            max_edges=max_edges,
            returned_nodes=len(nodes),
            returned_edges=len(returned_edges),
            total_edges_evaluated=total_edges_evaluated,
            disclosure=" ".join(disclosure_parts) if disclosure_parts else None,
        ),
        limitations=list(GRAPH_GLOBAL_LIMITATIONS),
    )


async def build_case_evidence_graph(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
    max_nodes: int = MAX_GRAPH_NODES,
    max_edges: int = MAX_GRAPH_EDGES,
) -> CaseEvidenceGraphResponse:
    """Fetch bounded owned case evidence in a single query and derive the Evidence Graph on demand."""
    clean_case_id = validate_case_id(case_id)

    try:
        case_doc = await db.cases.find_one({"_id": clean_case_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not case_doc or case_doc.get("owner_id") != user.id:
        if case_doc:
            from app.services.audit_logger import record_audit_event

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
            detail="Evidence graph is only available for active (non-archived) cases.",
        )

    fetch_limit = max_nodes + 1
    try:
        cursor = (
            db.analyses.find(
                {"owner_id": user.id, "case_id": clean_case_id},
                GRAPH_ANALYSIS_PROJECTION,
            )
            .sort([("upload_timestamp", -1), ("_id", -1)])
            .limit(fetch_limit)
        )
        docs = await cursor.to_list(length=fetch_limit)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    nodes_truncated = len(docs) > max_nodes
    return build_evidence_graph_from_documents(
        case_doc=case_doc,
        analysis_docs=docs[:max_nodes],
        nodes_truncated=nodes_truncated,
        max_nodes=max_nodes,
        max_edges=max_edges,
    )
