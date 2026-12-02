"""Pydantic models for Phase 5 Case Management and Quarantine transfers."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CaseStatus = Literal["open", "in_review", "closed", "archived"]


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


class CaseSummary(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str = Field(..., alias="_id")
    owner_id: str
    title: str
    description: str | None = None
    status: CaseStatus = "open"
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
