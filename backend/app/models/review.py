"""Pydantic models for Stage 10.0 Investigator Review Workflow, Notes, and Derived Tasks."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.case import (
    CaseAccessRole,
    CaseCollaboratorRole,
    CaseReviewState,
    CaseStatus,
    ReviewStatus,
)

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
TaskAssignmentStatus = Literal["unassigned", "assigned"]


class CaseCollaboratorGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=254)
    role: CaseCollaboratorRole = "case_investigator"


class CaseCollaboratorUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: CaseCollaboratorRole


class CaseCollaboratorItem(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str = Field(..., alias="_id")
    case_id: str
    owner_id: str
    user_id: str
    user_email: str
    user_full_name: str | None = None
    role: CaseCollaboratorRole
    status: Literal["active", "revoked"] = "active"
    granted_by_id: str
    granted_by_email: str
    granted_at: datetime
    updated_at: datetime
    revoked_at: datetime | None = None
    revoked_by_id: str | None = None
    revoked_by_email: str | None = None


class CaseCollaboratorsResponse(BaseModel):
    case_id: str
    owner_id: str
    owner_email: str | None = None
    owner_full_name: str | None = None
    access_role: CaseAccessRole = "case_owner"
    can_manage_collaborators: bool = False
    collaborators: list[CaseCollaboratorItem] = Field(default_factory=list)


class ReviewTaskAssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assigned_to_id: str | None = Field(default=None, max_length=128)


class ReviewTaskAssignmentResponse(BaseModel):
    case_id: str
    task_key: str
    assignment_status: TaskAssignmentStatus = "unassigned"
    assigned_to_id: str | None = None
    assigned_to_email: str | None = None
    assigned_to_name: str | None = None
    assigned_by_id: str | None = None
    assigned_by_email: str | None = None
    assigned_at: datetime | None = None
    updated_at: datetime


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
    author_full_name: str | None = None
    author_role: str = "analyst"
    author_case_role: CaseAccessRole = "case_owner"
    case_owner_id: str | None = None
    case_owner_email: str | None = None
    assigned_investigator_id: str | None = None
    assigned_investigator_email: str | None = None
    updated_by_id: str | None = None
    updated_by_email: str | None = None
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
    assigned_to_id: str | None = None
    assigned_to_email: str | None = None
    assigned_to_name: str | None = None
    assigned_by_id: str | None = None
    assigned_by_email: str | None = None
    assigned_at: datetime | None = None
    assignment_status: TaskAssignmentStatus = "unassigned"
    completed_at: datetime | None = None
    completed_by_id: str | None = None
    completed_by_email: str | None = None
    updated_at: datetime | None = None
    updated_by_id: str | None = None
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
    case_owner_id: str | None = None
    case_owner_email: str | None = None
    access_role: CaseAccessRole = "case_owner"
    can_write_review: bool = True
    can_manage_collaborators: bool = True
    can_assign_tasks: bool = True
    read_only: bool = False
    retention_hold_active: bool = False
    review_state: CaseReviewState
    allowed_transitions: list[ReviewStatus] = Field(default_factory=list)
    trust_score_impact: float = 0.0
    note_count: int = 0
    recent_notes: list[CaseNoteItem] = Field(default_factory=list)
    tasks: list[DerivedReviewTask] = Field(default_factory=list)
    task_summary: ReviewTaskSummary
    collaborators: list[CaseCollaboratorItem] = Field(default_factory=list)
    truncation_disclosure: str | None = None
    scientific_disclosures: list[str] = Field(default_factory=list)
