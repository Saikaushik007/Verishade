"""Pydantic models for Stage 6.3C durable background forensic jobs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

JobStatus = Literal[
    "queued",
    "processing",
    "retry_wait",
    "completed",
    "failed",
    "cancelled",
]

JobStage = Literal[
    "queued",
    "verifying_input",
    "extracting_metadata",
    "verifying_provenance",
    "forensic_analysis",
    "persisting_artifacts",
    "completed",
    "failed",
    "cancelled",
]


class JobErrorPublic(BaseModel):
    """Sanitized public error descriptor for failed or retrying jobs."""

    code: str
    message: str
    retryable: bool = False


class JobPublic(BaseModel):
    """Owner-safe public projection of a durable forensic job record.

    Never exposes internal vault storage keys, local paths, lease tokens,
    worker identifiers, or cross-user metadata.
    """

    job_id: str
    status: JobStatus
    stage: JobStage
    filename: str
    case_id: str | None = None
    original_sha256: str
    attempt: int = Field(ge=0)
    max_attempts: int = Field(ge=1)
    result_investigation_id: str | None = None
    error: JobErrorPublic | None = None
    created_at: datetime
    started_at: datetime | None = None
    updated_at: datetime
    completed_at: datetime | None = None
    request_id: str | None = None


def job_doc_to_public(doc: dict[str, Any]) -> JobPublic:
    """Convert a MongoDB forensic_jobs document into a strictly whitelisted JobPublic."""
    raw_error = doc.get("error")
    public_error: JobErrorPublic | None = None
    if isinstance(raw_error, dict) and raw_error.get("code") and raw_error.get("message"):
        public_error = JobErrorPublic(
            code=str(raw_error["code"])[:80],
            message=str(raw_error["message"])[:500],
            retryable=bool(raw_error.get("retryable", False)),
        )

    status = str(doc.get("status") or "queued")
    result_id = doc.get("result_investigation_id") if status == "completed" else None

    return JobPublic(
        job_id=str(doc["_id"]),
        status=status,  # type: ignore[arg-type]
        stage=str(doc.get("stage") or "queued"),  # type: ignore[arg-type]
        filename=str(doc.get("filename") or "uploaded-file"),
        case_id=doc.get("case_id"),
        original_sha256=str(doc.get("original_sha256") or ""),
        attempt=int(doc.get("attempt", 0)),
        max_attempts=int(doc.get("max_attempts", 1)),
        result_investigation_id=str(result_id) if result_id else None,
        error=public_error,
        created_at=doc["created_at"],
        started_at=doc.get("started_at"),
        updated_at=doc["updated_at"],
        completed_at=doc.get("completed_at"),
        request_id=doc.get("request_id"),
    )
