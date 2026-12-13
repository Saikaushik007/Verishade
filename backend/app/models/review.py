"""Pydantic models for Stage 10.0 Investigator Review Workflow, Notes, and Derived Tasks."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.case import CaseReviewState, CaseStatus, ReviewStatus

NoteCategory = Literal[
    "observation",
    "context",
    "question",
    "hypothesis",
    "decision",
    "limitation",
]

ReviewTaskType = Literal[
    "evidence_unreviewed",
    "unresolved_concerns",
    "missing_context",
    "graph_relationship_review",
    "chronology_review_cue",
]

ReviewTaskStatus = Literal["open", "completed", "dismissed"]
ReviewTaskPriority = Literal["high", "medium", "info"]


class CaseReviewTransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    review_status: ReviewStatus
    expected_version: int | None = Field(default=None, ge=0)
    summary: str | None = Field(default=None, max_length=500)


class CaseNoteCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str = Field(..., min_length=2, max_length=2000)
    category: NoteCategory = "observation"
    investigation_id: str | None = Field(default=None, max_length=128)


class CaseNoteUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str | None = Field(default=None, min_length=2, max_length=2000)
    category: NoteCategory | None = None


class CaseNoteItem(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str = Field(..., alias="_id")
    case_id: str
    owner_id: str
    investigation_id: str | None = None
    investigation_filename: str | None = None
    category: NoteCategory = "observation"
    content: str
    author_id: str
    author_email: str
    author_role: str = "analyst"
    entered_by_human: bool = True
    created_at: datetime
    updated_at: datetime


class ReviewTaskDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: ReviewTaskStatus
    resolution_note: str | None = Field(default=None, max_length=500)


class DerivedReviewTask(BaseModel):
    task_key: str
    task_type: ReviewTaskType
    priority: ReviewTaskPriority
    status: ReviewTaskStatus = "open"
    title: str
    description: str
    limitation: str
    source_kind: Literal["machine_signal", "workflow_gap"] = "machine_signal"
    investigation_id: str | None = None
    filename: str | None = None
    target_tab: Literal["overview", "graph", "timeline"] = "overview"
    resolution_note: str | None = None
    updated_at: datetime | None = None
    updated_by_email: str | None = None


class ReviewTaskSummary(BaseModel):
    total: int = 0
    open: int = 0
    completed: int = 0
    dismissed: int = 0


class CaseReviewWorkspaceResponse(BaseModel):
    case_id: str
    case_title: str
    case_status: CaseStatus
    read_only: bool = False
    retention_hold_active: bool = False
    review_state: CaseReviewState
    allowed_transitions: list[ReviewStatus] = Field(default_factory=list)
    trust_score_impact: float = 0.0
    note_count: int = 0
    recent_notes: list[CaseNoteItem] = Field(default_factory=list)
    tasks: list[DerivedReviewTask] = Field(default_factory=list)
    task_summary: ReviewTaskSummary
    truncation_disclosure: str | None = None
    scientific_disclosures: list[str] = Field(default_factory=list)
