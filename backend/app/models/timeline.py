"""Pydantic schemas for Stage 8.4 Case-Level Forensic Timeline Aggregation."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

TimestampAuthority = Literal[
    "system_recorded",
    "declared_provenance",
    "unauthenticated_metadata",
    "external_index",
]

TimestampPrecision = Literal[
    "exact_utc",
    "local_naive",
    "date_only",
    "unparseable",
    "missing",
]

TimelineEventType = Literal[
    "case_action",
    "evidence_uploaded",
    "batch_created",
    "discovery_executed",
    "c2pa_signature",
    "c2pa_action",
    "exif_datetime_original",
    "exif_datetime_digitized",
    "exif_datetime",
    "discovery_source_published",
    "discovery_source_modified",
]


class TimelineEvent(BaseModel):
    """Single provenance-tagged, collision-free forensic timeline event."""

    id: str
    event_type: TimelineEventType
    timestamp_authority: TimestampAuthority
    timestamp_raw: str | None = None
    timestamp_utc: datetime | None = None
    sort_key_iso: str | None = None
    precision: TimestampPrecision
    timezone_known: bool = False
    cryptographically_validated: bool = False
    source_collection: Literal["cases", "analyses", "case_batches"]
    source_id: str
    source_event_key: str
    investigation_id: str | None = None
    filename: str | None = None
    label: str
    description: str
    limitations: str
    score_impact: float = 0.0
    details: dict[str, Any] = Field(default_factory=dict)


class TimelineChronologyNote(BaseModel):
    """Non-scoring chronological review cue (e.g. EXIF timestamp later than system upload)."""

    code: str
    severity: Literal["info", "review"] = "review"
    investigation_id: str | None = None
    description: str
    limitations: str
    score_impact: float = 0.0


class TimelineTruncation(BaseModel):
    """Explicit disclosure of bounded read and event caps."""

    analyses_truncated: bool = False
    batches_truncated: bool = False
    events_truncated: bool = False
    max_analyses: int
    max_batches: int
    max_events: int
    returned_events: int
    returned_undated_events: int
    total_events_evaluated: int
    disclosure: str | None = None


class TimelineSummary(BaseModel):
    """Aggregate event counts split by timestamp authority and event type."""

    total_events: int
    dated_events: int
    undated_events: int
    by_authority: dict[str, int] = Field(default_factory=dict)
    by_event_type: dict[str, int] = Field(default_factory=dict)
    earliest_system_utc: datetime | None = None
    latest_system_utc: datetime | None = None


class CaseTimelineResponse(BaseModel):
    """On-demand, owner-scoped, case-scoped Forensic Timeline response."""

    case_id: str
    case_title: str
    case_status: str
    authority_filter: TimestampAuthority | None = None
    derived_on_demand: bool = True
    trust_score_impact: float = 0.0
    generated_at: datetime
    events: list[TimelineEvent] = Field(default_factory=list)
    undated_events: list[TimelineEvent] = Field(default_factory=list)
    chronology_notes: list[TimelineChronologyNote] = Field(default_factory=list)
    summary: TimelineSummary
    truncation: TimelineTruncation
    limitations: list[str] = Field(default_factory=list)
