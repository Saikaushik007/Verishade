"""Pydantic schemas for Stage 8.2 Case-Scoped Evidence Graph Intelligence."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

GraphRelationshipType = Literal[
    "exact_sha256",
    "perceptual_similarity",
    "shared_c2pa_signer",
    "shared_camera_metadata",
    "shared_dqt_profile",
    "shared_discovery_domain",
]

GraphEdgeClassification = Literal[
    "observed_fact",
    "algorithmic_indicator",
    "declared_provenance",
    "experimental_indicator",
    "external_index",
]


class EvidenceGraphNode(BaseModel):
    """Summary representation of an evidence item attached to the active case."""

    id: str
    filename: str
    file_type: str
    upload_timestamp: datetime
    verdict: str | None = None
    trust_score: float | None = None
    sha256: str | None = None
    has_provenance: bool = False


class EvidenceGraphStrength(BaseModel):
    """Grounded, non-fabricated strength/distance metadata for an edge."""

    kind: str
    distance: int | None = None
    threshold: int | None = None
    hash_bits: int | None = None
    shared_domain_count: int | None = None
    matched_fields: list[str] = Field(default_factory=list)


class EvidenceGraphEdge(BaseModel):
    """Explainable, deterministically ordered relationship between two case evidence nodes."""

    id: str
    source: str
    target: str
    relationship_type: GraphRelationshipType
    classification: GraphEdgeClassification
    strength: EvidenceGraphStrength
    explanation: str
    limitations: str
    score_impact: float = 0.0
    details: dict[str, Any] = Field(default_factory=dict)


class EvidenceGraphTruncation(BaseModel):
    """Explicit disclosure of hard node and edge cap enforcement."""

    nodes_truncated: bool = False
    edges_truncated: bool = False
    max_nodes: int
    max_edges: int
    returned_nodes: int
    returned_edges: int
    total_edges_evaluated: int
    disclosure: str | None = None


class EvidenceGraphSummary(BaseModel):
    """Aggregate counts by relationship type and epistemic classification."""

    node_count: int
    edge_count: int
    isolated_node_count: int
    by_relationship_type: dict[str, int] = Field(default_factory=dict)
    by_classification: dict[str, int] = Field(default_factory=dict)


class CaseEvidenceGraphResponse(BaseModel):
    """On-demand, owner-scoped, case-scoped Evidence Graph response."""

    case_id: str
    case_title: str
    case_status: str
    derived_on_demand: bool = True
    trust_score_impact: float = 0.0
    generated_at: datetime
    nodes: list[EvidenceGraphNode] = Field(default_factory=list)
    edges: list[EvidenceGraphEdge] = Field(default_factory=list)
    summary: EvidenceGraphSummary
    truncation: EvidenceGraphTruncation
    limitations: list[str] = Field(default_factory=list)
