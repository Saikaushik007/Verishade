"""Pydantic schemas for Stage 8.5 Pairwise Forensic Evidence Comparison."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ComparisonStatus = Literal[
    "match",
    "difference",
    "partial_match",
    "not_comparable",
    "unavailable",
]

ComparisonEvidenceClass = Literal[
    "observed_fact",
    "algorithmic_indicator",
    "declared_provenance",
    "experimental_indicator",
    "external_index",
    "unknown",
]


class PairwiseComparisonRequest(BaseModel):
    """Request payload for comparing two evidence items within an active owned case."""

    model_config = ConfigDict(extra="forbid")

    left_investigation_id: str = Field(..., min_length=2, max_length=128)
    right_investigation_id: str = Field(..., min_length=2, max_length=128)
    verify_vault_artifacts: bool = False


class EvidenceFingerprint(BaseModel):
    """Sanitized technical fingerprint of one compared evidence item (no secrets or storage keys)."""

    investigation_id: str
    filename: str
    file_type: str
    upload_timestamp: datetime
    sha256: str | None = None
    perceptual_hash: str | None = None
    verdict: str | None = None
    trust_score: float | None = None
    file_size_bytes: int | None = None
    width: int | None = None
    height: int | None = None
    image_format: str | None = None
    has_provenance: bool = False


class AnalyzerComparisonSection(BaseModel):
    """Per-analyzer structured differential finding with methodology and limitations."""

    analyzer: str
    status: ComparisonStatus
    evidence_class: ComparisonEvidenceClass
    symmetric: bool = True
    summary: str
    methodology: str
    limitations: str
    missing_data: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
    score_impact: float = 0.0


class PairwiseComparisonSummary(BaseModel):
    """Aggregate status counts and non-verdict investigative summary."""

    total_sections: int
    by_status: dict[str, int] = Field(default_factory=dict)
    by_evidence_class: dict[str, int] = Field(default_factory=dict)
    exact_byte_match: bool = False
    vault_artifacts_verified: bool = False
    narrative: str


class PairwiseComparisonResponse(BaseModel):
    """Deterministic, explainable, on-demand pairwise evidence comparison report."""

    comparison_id: str
    case_id: str
    case_title: str
    case_status: str
    compared_at: datetime
    derived_on_demand: bool = True
    symmetric: bool = True
    canonical_pair: tuple[str, str]
    trust_score_impact: float = 0.0
    left: EvidenceFingerprint
    right: EvidenceFingerprint
    sections: list[AnalyzerComparisonSection] = Field(default_factory=list)
    missing_data_disclosures: list[str] = Field(default_factory=list)
    summary: PairwiseComparisonSummary
    limitations: list[str] = Field(default_factory=list)
