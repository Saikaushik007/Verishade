"""Pydantic response schemas for Stage 8.1 batch investigation orchestration."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

BatchAggregateStatus = Literal[
    "committing",
    "queued",
    "processing",
    "completed",
    "partial_failure",
    "failed",
    "cancelled",
]

BatchItemState = Literal[
    "committing",
    "queued",
    "processing",
    "retry_wait",
    "completed",
    "failed",
    "cancelled",
    "enqueue_failed",
]


class BatchRejectedFile(BaseModel):
    filename: str
    status_code: int
    error: str


class BatchItemStatus(BaseModel):
    job_id: str
    filename: str
    content_type: str | None = None
    file_size_bytes: int | None = None
    original_sha256: str | None = None
    status: BatchItemState
    stage: str | None = None
    result_investigation_id: str | None = None
    error_message: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    completed_at: datetime | None = None


class BatchCounts(BaseModel):
    total_submitted: int
    accepted: int
    rejected: int
    committing: int = 0
    queued: int = 0
    processing: int = 0
    retry_wait: int = 0
    completed: int = 0
    failed: int = 0
    cancelled: int = 0
    enqueue_failed: int = 0


class BatchCreateResponse(BaseModel):
    batch_id: str
    case_id: str | None = None
    status: BatchAggregateStatus
    schema_version: int = 1
    idempotency_key: str | None = None
    replayed: bool = False
    counts: BatchCounts
    items: list[BatchItemStatus] = Field(default_factory=list)
    rejected_files: list[BatchRejectedFile] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class BatchStatusResponse(BaseModel):
    batch_id: str
    case_id: str | None = None
    status: BatchAggregateStatus
    schema_version: int = 1
    idempotency_key: str | None = None
    reconciled: bool = False
    counts: BatchCounts
    items: list[BatchItemStatus] = Field(default_factory=list)
    rejected_files: list[BatchRejectedFile] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class BatchCancelResponse(BaseModel):
    batch_id: str
    case_id: str | None = None
    status: BatchAggregateStatus
    cancelled_count: int
    already_running_count: int
    already_terminal_count: int
    counts: BatchCounts
    items: list[BatchItemStatus] = Field(default_factory=list)
