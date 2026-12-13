"""Pydantic models for Phase 5 Case Management and Quarantine transfers."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CaseStatus = Literal["open", "in_review", "closed", "archived"]
ReviewStatus = Literal["not_started", "in_progress", "awaiting_review", "reviewed", "completed"]
CaseAccessRole = Literal["case_owner", "case_investigator", "case_viewer"]
CaseCollaboratorRole = Literal["case_investigator", "case_viewer"]


class CaseReviewState(BaseModel):
    status: ReviewStatus = "not_started"
    version: int = 0
    updated_at: datetime | None = None
    updated_by_id: str | None = None
    updated_by_email: str | None = None
    summary: str | None = None


class CaseCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=2, max_length=160)
    description: str | None = Field(default=None, max_length=2000)


class CaseUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=2, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    status: CaseStatus | None = None


class CaseActionEntry(BaseModel):
    timestamp: datetime
    actor_id: str
    actor_email: str
    action: str
    detail: str


class CaseRetentionHold(BaseModel):
    active: bool = False
    reason: str | None = None
    placed_by_id: str | None = None
    placed_by_email: str | None = None
    placed_by_role: str | None = None
    placed_at: datetime | None = None
    released_by_id: str | None = None
    released_by_email: str | None = None
    released_at: datetime | None = None
    release_reason: str | None = None


class RetentionHoldRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=12, max_length=500)


class LegacyArtifactMigrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=12, max_length=500)
    keep_legacy_inline: bool = True


class CaseSummary(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str = Field(..., alias="_id")
    owner_id: str
    title: str
    description: str | None = None
    status: CaseStatus = "open"
    review_status: ReviewStatus = "not_started"
    review_state: CaseReviewState | None = None
    retention_hold: CaseRetentionHold | None = None
    access_role: CaseAccessRole = "case_owner"
    collaborator_count: int = 0
    investigation_count: int = 0
    created_at: datetime
    updated_at: datetime


class CaseDetail(CaseSummary):
    history: list[CaseActionEntry] = Field(default_factory=list)
    investigations: list[dict[str, Any]] = Field(default_factory=list)


class QuarantineAssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_user_id: str = Field(..., min_length=2, max_length=120)
    reason: str = Field(..., min_length=12, max_length=500)
