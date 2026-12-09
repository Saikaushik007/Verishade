"""Authenticated Stage 6.3C durable background jobs API (`/api/v1/jobs`)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Request, Response, UploadFile

from app.core.config import get_settings
from app.db.mongodb import mongodb
from app.models.batch import BatchCancelResponse, BatchCreateResponse, BatchStatusResponse
from app.models.job import JobPublic
from app.models.security import UserPublic
from app.routers.auth import get_current_user
from app.services.batch_service import (
    cancel_owned_batch,
    enqueue_batch_jobs,
    get_owned_batch_status,
)
from app.services.job_service import (
    cancel_owned_job,
    enqueue_forensic_job,
    get_owned_job,
    list_owned_jobs,
)
from app.services.rate_limiter import enforce_rate_limit

router = APIRouter()


@router.post("", response_model=JobPublic, status_code=202)
async def submit_forensic_job(
    request: Request,
    response: Response,
    file: UploadFile = File(...),
    case_id: str | None = Form(default=None),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    user: UserPublic = Depends(get_current_user),
):
    """Durably enqueue an asynchronous forensic scan job (202 Accepted, or 200 on idempotent replay)."""
    if not file:
        raise HTTPException(status_code=400, detail="No file uploaded")

    cfg = get_settings()
    await enforce_rate_limit(
        scope="scan_user",
        subject=user.id,
        limit=cfg.VERISHADE_SCAN_RATE_LIMIT_PER_MINUTE,
        window_seconds=60,
        detail="Upload rate limit reached. Please wait briefly before starting another investigation.",
    )

    db = await mongodb.require_db()
    job, created = await enqueue_forensic_job(
        db=db,
        user=user,
        file=file,
        case_id=case_id,
        idempotency_key_raw=idempotency_key,
        request=request,
    )
    response.status_code = 202 if created else 200
    return job


@router.get("", response_model=list[JobPublic])
async def list_jobs(
    response: Response,
    status: str | None = None,
    limit: int = 25,
    cursor: str | None = None,
    user: UserPublic = Depends(get_current_user),
):
    """List the authenticated user's durable background jobs with signed cursor pagination."""
    db = await mongodb.require_db()
    return await list_owned_jobs(
        db,
        user=user,
        response=response,
        status_filter=status,
        limit=limit,
        cursor=cursor,
    )


@router.post("/batch", response_model=BatchCreateResponse, status_code=202)
async def submit_batch_forensic_jobs(
    request: Request,
    response: Response,
    files: list[UploadFile] = File(...),
    case_id: str | None = Form(default=None),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    user: UserPublic = Depends(get_current_user),
):
    """Durably enqueue a multi-file batch of forensic jobs (202 Accepted, or 200 on idempotent replay)."""
    if not files:
        raise HTTPException(status_code=400, detail="No files uploaded in batch.")

    cfg = get_settings()
    await enforce_rate_limit(
        scope="scan_user",
        subject=user.id,
        limit=cfg.VERISHADE_SCAN_RATE_LIMIT_PER_MINUTE,
        window_seconds=60,
        detail="Upload rate limit reached. Please wait briefly before starting another batch.",
    )

    db = await mongodb.require_db()
    batch_resp, created = await enqueue_batch_jobs(
        db=db,
        user=user,
        files=files,
        case_id=case_id,
        idempotency_key_raw=idempotency_key,
        request=request,
    )
    response.status_code = 202 if created else 200
    return batch_resp


@router.get("/batch/{batch_id}", response_model=BatchStatusResponse)
async def get_batch_status(
    batch_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Return owner-scoped live batch status derived from durable forensic_jobs."""
    db = await mongodb.require_db()
    return await get_owned_batch_status(db, batch_id, user=user, request=request)


@router.post("/batch/{batch_id}/cancel", response_model=BatchCancelResponse)
async def cancel_batch(
    batch_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Idempotently cancel eligible (queued / retry_wait) jobs in an owned batch."""
    db = await mongodb.require_db()
    return await cancel_owned_batch(db, batch_id, user=user, request=request)


@router.get("/{job_id}", response_model=JobPublic)
async def get_job(
    job_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Return status and progress for a single background job owned by the caller."""
    db = await mongodb.require_db()
    return await get_owned_job(db, job_id, user=user, request=request)


@router.post("/{job_id}/cancel", response_model=JobPublic)
async def cancel_job(
    job_id: str,
    request: Request,
    user: UserPublic = Depends(get_current_user),
):
    """Cancel a queued or retry_wait background job owned by the caller."""
    db = await mongodb.require_db()
    return await cancel_owned_job(db, job_id, user=user, request=request)
