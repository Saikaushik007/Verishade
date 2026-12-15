"""Pydantic schemas for Stage 10.7 & Stage 10.8 Scalable Investigation Intelligence."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.models.case import CaseAccessRole

RelationshipCategory = Literal[
    "exact_hash",
    "perceptual_similarity",
    "provenance_relation",
    "temporal_correlation",
]

EpistemicClass = Literal[
    "verified_fact",
    "analytical_observation",
    "declared_provenance",
    "unverified_hypothesis",
]

RelationshipFreshnessState = Literal["fresh", "stale"]

IntelligenceLifecycleStatus = Literal[
    "pending",
    "complete",
    "partial",
    "stale",
    "failed",
]

IntelligenceJobStatus = Literal[
    "idle",
    "queued",
    "processing",
    "retry_wait",
    "failed",
]


class SupportingObservation(BaseModel):
    """Single persisted observation grounding a derived relationship."""

    signal_type: str
    field_path: str
    source_value: str | None = None
    target_value: str | None = None
    detail: str


class EvidenceRelationshipInsight(BaseModel):
    """Explainable, traceable relationship between two evidence items in the same authorized case."""

    id: str
    source_id: str
    source_filename: str
    target_id: str
    target_filename: str
    category: RelationshipCategory
    epistemic_class: EpistemicClass
    explanation: str
    supporting_observations: list[SupportingObservation] = Field(default_factory=list)
    strength: dict[str, Any] = Field(default_factory=dict)
    timestamps: dict[str, Any] = Field(default_factory=dict)
    provenance_refs: list[str] = Field(default_factory=list)
    limitations: str
    missing_information: list[str] = Field(default_factory=list)
    score_impact: float = 0.0
    algorithm_version: str = "10.8.1"
    freshness_state: RelationshipFreshnessState = "fresh"
    last_validated_at: datetime | None = None


class RelationshipLifecycleMetadata(BaseModel):
    """Explicit computation, freshness, and recovery lifecycle metadata for a case."""

    status: IntelligenceLifecycleStatus = "complete"
    job_status: IntelligenceJobStatus = "idle"
    algorithm_version: str = "10.8.1"
    last_computed_at: datetime | None = None
    last_invalidated_at: datetime | None = None
    invalidation_reason: str | None = None
    pending_evidence_count: int = 0
    removed_evidence_count: int = 0
    stale_relationship_count: int = 0
    recompute_pending: bool = False
    is_persistent: bool = False
    last_error_message: str | None = None
    attempt: int = 0
    max_attempts: int = 5
    retries_exhausted: bool = False
    last_duration_ms: float | None = None
    queue_wait_ms: float | None = None
    previous_results_available: bool = False


class RelationshipRecomputeResponse(BaseModel):
    """Response returned when scheduling a case relationship recomputation."""

    case_id: str
    accepted: bool = True
    deduplicated: bool = False
    lifecycle: RelationshipLifecycleMetadata


class CaseIntelligenceSummary(BaseModel):
    """Aggregate relationship counts and data-completeness disclosures."""

    total_evidence_evaluated: int = 0
    total_relationships: int = 0
    returned_relationships: int = 0
    by_category: dict[str, int] = Field(default_factory=dict)
    by_epistemic_class: dict[str, int] = Field(default_factory=dict)
    incomplete_evidence_count: int = 0
    incomplete_warnings: list[str] = Field(default_factory=list)


class RelationshipPagination(BaseModel):
    limit: int
    offset: int
    total: int
    has_more: bool = False


class CaseRelationshipInsightsResponse(BaseModel):
    """Case-scoped explainable relationship insights response (persistent or on-demand fallback)."""

    case_id: str
    case_title: str
    case_status: str
    access_role: CaseAccessRole = "case_owner"
    derived_on_demand: bool = True
    trust_score_impact: float = 0.0
    temporal_window_seconds: int = 3600
    category_filter: RelationshipCategory | None = None
    generated_at: datetime
    lifecycle: RelationshipLifecycleMetadata = Field(default_factory=RelationshipLifecycleMetadata)
    relationships: list[EvidenceRelationshipInsight] = Field(default_factory=list)
    summary: CaseIntelligenceSummary
    pagination: RelationshipPagination
    truncation_disclosure: str | None = None
    limitations: list[str] = Field(default_factory=list)
