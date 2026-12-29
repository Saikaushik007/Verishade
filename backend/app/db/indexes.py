"""Idempotent MongoDB security, session, ownership, and TTL cleanup index definitions."""

from __future__ import annotations

import logging
from typing import Any

from pymongo import ASCENDING, DESCENDING

logger = logging.getLogger(__name__)


async def ensure_security_indexes(db: Any) -> bool:
    """Create required Phase 5 indexes when connected to a real MongoDB database."""
    if db is None:
        return False
    users = getattr(db, "users", None)
    if users is None or not callable(getattr(users, "create_index", None)):
        return False

    try:
        await db.users.create_index([("email_normalized", ASCENDING)], unique=True, name="uq_users_email_normalized")

        await db.sessions.create_index([("token_hash", ASCENDING)], unique=True, name="uq_sessions_token_hash")
        await db.sessions.create_index(
            [("user_id", ASCENDING), ("revoked_at", ASCENDING)],
            name="ix_sessions_user_revoked",
        )
        await db.sessions.create_index(
            [("expires_at", ASCENDING)],
            expireAfterSeconds=0,
            name="ttl_sessions_expires_at",
        )

        await db.password_reset_tokens.create_index(
            [("token_hash", ASCENDING)],
            unique=True,
            name="uq_password_reset_token_hash",
        )
        await db.password_reset_tokens.create_index(
            [("expires_at", ASCENDING)],
            expireAfterSeconds=0,
            name="ttl_password_reset_expires_at",
        )

        await db.analyses.create_index(
            [("owner_id", ASCENDING), ("upload_timestamp", DESCENDING)],
            name="ix_analyses_owner_uploaded",
        )
        await db.analyses.create_index(
            [("owner_id", ASCENDING), ("case_id", ASCENDING)],
            name="ix_analyses_owner_case",
        )
        # Stage 6.3B additive compound & partial indexes (existing Phase 5 indexes preserved)
        await db.analyses.create_index(
            [("owner_id", ASCENDING), ("upload_timestamp", DESCENDING), ("_id", DESCENDING)],
            name="ix_analyses_owner_uploaded_id",
        )
        await db.analyses.create_index(
            [
                ("owner_id", ASCENDING),
                ("case_id", ASCENDING),
                ("upload_timestamp", DESCENDING),
                ("_id", DESCENDING),
            ],
            name="ix_analyses_owner_case_uploaded_id",
        )
        await db.analyses.create_index(
            [
                ("owner_id", ASCENDING),
                ("upload_timestamp", DESCENDING),
                ("_id", DESCENDING),
                ("file_type", ASCENDING),
            ],
            name="ix_analyses_owner_images_uploaded",
            partialFilterExpression={
                "file_type": {"$in": ["image/jpeg", "image/png", "image/webp", "image/gif"]}
            },
        )
        # Stage 8.0 additive owner-scoped exact SHA-256 and 4x16-bit pHash band multikey indexes
        await db.analyses.create_index(
            [
                ("owner_id", ASCENDING),
                ("metadata.hashes.sha256", ASCENDING),
                ("upload_timestamp", DESCENDING),
                ("_id", DESCENDING),
            ],
            name="ix_analyses_owner_sha256",
        )
        await db.analyses.create_index(
            [
                ("owner_id", ASCENDING),
                ("metadata.forensics.phash_bands", ASCENDING),
                ("upload_timestamp", DESCENDING),
                ("_id", DESCENDING),
            ],
            name="ix_analyses_owner_phash_bands",
            partialFilterExpression={
                "metadata.forensics.phash_bands": {"$exists": True},
            },
        )
        # Stage 10.8 additive case-scoped candidate indexes for incremental relationship intelligence
        await db.analyses.create_index(
            [
                ("owner_id", ASCENDING),
                ("case_id", ASCENDING),
                ("metadata.hashes.sha256", ASCENDING),
                ("_id", ASCENDING),
            ],
            name="ix_analyses_owner_case_sha256",
            partialFilterExpression={"case_id": {"$type": "string"}},
        )
        await db.analyses.create_index(
            [
                ("owner_id", ASCENDING),
                ("case_id", ASCENDING),
                ("metadata.forensics.phash_bands", ASCENDING),
                ("_id", ASCENDING),
            ],
            name="ix_analyses_owner_case_phash_bands",
            partialFilterExpression={
                "case_id": {"$type": "string"},
                "metadata.forensics.phash_bands": {"$exists": True},
            },
        )
        await db.analyses.create_index(
            [
                ("owner_id", ASCENDING),
                ("case_id", ASCENDING),
                ("provenance.manifest_found", ASCENDING),
                ("_id", ASCENDING),
            ],
            name="ix_analyses_owner_case_prov_manifest",
            partialFilterExpression={
                "case_id": {"$type": "string"},
                "provenance.manifest_found": True,
            },
        )
        # Stage 10.10 selective multikey index on normalized provenance signer/assertion/ingredient keys
        await db.analyses.create_index(
            [
                ("owner_id", ASCENDING),
                ("case_id", ASCENDING),
                ("provenance.normalized_ref_keys", ASCENDING),
                ("_id", ASCENDING),
            ],
            name="ix_analyses_owner_case_prov_ref_keys",
            partialFilterExpression={
                "case_id": {"$type": "string"},
                "provenance.normalized_ref_keys": {"$exists": True},
            },
        )

        await db.cases.create_index(
            [("owner_id", ASCENDING), ("updated_at", DESCENDING)],
            name="ix_cases_owner_updated",
        )
        await db.cases.create_index(
            [("owner_id", ASCENDING), ("updated_at", DESCENDING), ("_id", DESCENDING)],
            name="ix_cases_owner_updated_id",
        )

        await db.audit_logs.create_index(
            [("timestamp", DESCENDING)],
            name="ix_audit_logs_timestamp",
        )
        await db.audit_logs.create_index(
            [("timestamp", DESCENDING), ("_id", DESCENDING)],
            name="ix_audit_logs_timestamp_id",
        )
        await db.audit_logs.create_index(
            [("action", ASCENDING), ("timestamp", DESCENDING), ("_id", DESCENDING)],
            name="ix_audit_logs_action_timestamp_id",
        )
        await db.audit_logs.create_index(
            [("actor_id", ASCENDING), ("timestamp", DESCENDING)],
            name="ix_audit_logs_actor_timestamp",
        )
        # Stage 6.3C additive durable job, worker heartbeat, and audit deduplication indexes
        await db.audit_logs.create_index(
            [("dedupe_key", ASCENDING)],
            unique=True,
            name="uq_audit_logs_dedupe_key",
            partialFilterExpression={"dedupe_key": {"$type": "string"}},
        )
        await db.audit_logs.create_index(
            [("resource_type", ASCENDING), ("resource_id", ASCENDING), ("chain_seq", ASCENDING)],
            unique=True,
            name="uq_audit_logs_investigation_chain_seq",
            partialFilterExpression={"ledger_version": 1},
        )

        forensic_jobs = getattr(db, "forensic_jobs", None)
        if forensic_jobs is not None and callable(getattr(forensic_jobs, "create_index", None)):
            await forensic_jobs.create_index(
                [("owner_id", ASCENDING), ("idempotency_key", ASCENDING)],
                unique=True,
                name="uq_jobs_owner_idempotency",
                partialFilterExpression={"idempotency_key": {"$type": "string"}},
            )
            await forensic_jobs.create_index(
                [("owner_id", ASCENDING), ("created_at", DESCENDING), ("_id", DESCENDING)],
                name="ix_jobs_owner_created_id",
            )
            await forensic_jobs.create_index(
                [("owner_id", ASCENDING), ("status", ASCENDING)],
                name="ix_jobs_owner_status",
            )
            await forensic_jobs.create_index(
                [("owner_id", ASCENDING), ("status", ASCENDING), ("created_at", DESCENDING), ("_id", DESCENDING)],
                name="ix_jobs_owner_status_created_id",
            )
            await forensic_jobs.create_index(
                [("status", ASCENDING), ("next_retry_at", ASCENDING), ("created_at", ASCENDING)],
                name="ix_jobs_dispatch_fifo",
            )
            await forensic_jobs.create_index(
                [("status", ASCENDING), ("lease_expires_at", ASCENDING)],
                name="ix_jobs_processing_lease",
                partialFilterExpression={"status": "processing"},
            )
            await forensic_jobs.create_index(
                [("expires_at", ASCENDING)],
                expireAfterSeconds=0,
                name="ttl_jobs_terminal_expires_at",
            )
            # Stage 8.1 additive batch-to-job lookup index
            await forensic_jobs.create_index(
                [("owner_id", ASCENDING), ("batch_id", ASCENDING), ("created_at", DESCENDING)],
                name="ix_jobs_owner_batch_created",
                partialFilterExpression={"batch_id": {"$type": "string"}},
            )

        case_batches = getattr(db, "case_batches", None)
        if case_batches is not None and callable(getattr(case_batches, "create_index", None)):
            await case_batches.create_index(
                [("owner_id", ASCENDING), ("idempotency_key", ASCENDING)],
                unique=True,
                name="uq_case_batches_owner_idempotency",
                partialFilterExpression={"idempotency_key": {"$type": "string"}},
            )
            await case_batches.create_index(
                [("owner_id", ASCENDING), ("case_id", ASCENDING), ("created_at", DESCENDING), ("_id", DESCENDING)],
                name="ix_case_batches_owner_case_created",
            )
            await case_batches.create_index(
                [("status", ASCENDING), ("created_at", ASCENDING)],
                name="ix_case_batches_committing_created",
                partialFilterExpression={"status": "committing"},
            )

        worker_heartbeats = getattr(db, "worker_heartbeats", None)
        if worker_heartbeats is not None and callable(getattr(worker_heartbeats, "create_index", None)):
            await worker_heartbeats.create_index(
                [("expires_at", ASCENDING)],
                expireAfterSeconds=0,
                name="ttl_worker_heartbeats_expires_at",
            )

        # Stage 10.0 additive investigator notes and review task decision indexes
        case_notes = getattr(db, "case_notes", None)
        if case_notes is not None and callable(getattr(case_notes, "create_index", None)):
            await case_notes.create_index(
                [("owner_id", ASCENDING), ("case_id", ASCENDING), ("created_at", DESCENDING), ("_id", DESCENDING)],
                name="ix_case_notes_owner_case_created_id",
            )
            await case_notes.create_index(
                [("owner_id", ASCENDING), ("case_id", ASCENDING), ("investigation_id", ASCENDING)],
                name="ix_case_notes_owner_case_investigation",
                partialFilterExpression={"investigation_id": {"$type": "string"}},
            )

        case_review_tasks = getattr(db, "case_review_tasks", None)
        if case_review_tasks is not None and callable(getattr(case_review_tasks, "create_index", None)):
            await case_review_tasks.create_index(
                [("owner_id", ASCENDING), ("case_id", ASCENDING), ("task_key", ASCENDING)],
                unique=True,
                name="uq_case_review_tasks_owner_case_key",
            )
            # Stage 10.6 additive partial index for indexed collaborator revocation task unassignment
            await case_review_tasks.create_index(
                [("owner_id", ASCENDING), ("case_id", ASCENDING), ("assigned_to_id", ASCENDING)],
                name="ix_case_review_tasks_owner_case_assignee",
                partialFilterExpression={"assigned_to_id": {"$type": "string"}},
            )

        # Stage 10.2 + Stage 10.6 additive case collaborator authorization & revocation cleanup indexes
        case_collaborators = getattr(db, "case_collaborators", None)
        if case_collaborators is not None and callable(getattr(case_collaborators, "create_index", None)):
            await case_collaborators.create_index(
                [("case_id", ASCENDING), ("user_id", ASCENDING)],
                unique=True,
                name="uq_case_collaborators_case_user",
            )
            await case_collaborators.create_index(
                [("user_id", ASCENDING), ("status", ASCENDING), ("case_id", ASCENDING)],
                name="ix_case_collaborators_user_status_case",
            )
            await case_collaborators.create_index(
                [("owner_id", ASCENDING), ("case_id", ASCENDING), ("status", ASCENDING)],
                name="ix_case_collaborators_owner_case_status",
            )
            await case_collaborators.create_index(
                [("revoked_at", ASCENDING), ("_id", ASCENDING)],
                name="ix_case_collaborators_pending_cleanup",
                partialFilterExpression={"status": "revoked", "cleanup_status": "pending"},
            )

        # Stage 10.8 additive persistent case relationship & lifecycle state indexes
        case_relationships = getattr(db, "case_evidence_relationships", None)
        if case_relationships is not None and callable(getattr(case_relationships, "create_index", None)):
            await case_relationships.create_index(
                [
                    ("owner_id", ASCENDING),
                    ("case_id", ASCENDING),
                    ("category", ASCENDING),
                    ("source_id", ASCENDING),
                    ("target_id", ASCENDING),
                ],
                unique=True,
                name="uq_case_rel_owner_case_cat_pair",
            )
            await case_relationships.create_index(
                [
                    ("owner_id", ASCENDING),
                    ("case_id", ASCENDING),
                    ("category_priority", ASCENDING),
                    ("source_id", ASCENDING),
                    ("target_id", ASCENDING),
                ],
                name="ix_case_rel_owner_case_order",
            )
            await case_relationships.create_index(
                [("owner_id", ASCENDING), ("case_id", ASCENDING), ("source_id", ASCENDING)],
                name="ix_case_rel_owner_case_source",
            )
            await case_relationships.create_index(
                [("owner_id", ASCENDING), ("case_id", ASCENDING), ("target_id", ASCENDING)],
                name="ix_case_rel_owner_case_target",
            )

        case_intel_states = getattr(db, "case_intelligence_states", None)
        if case_intel_states is not None and callable(getattr(case_intel_states, "create_index", None)):
            await case_intel_states.create_index(
                [("owner_id", ASCENDING), ("case_id", ASCENDING)],
                unique=True,
                name="uq_case_intel_owner_case",
            )
            await case_intel_states.create_index(
                [("job_status", ASCENDING), ("next_retry_at", ASCENDING), ("updated_at", ASCENDING)],
                name="ix_case_intel_dispatch",
            )
            await case_intel_states.create_index(
                [("job_status", ASCENDING), ("lease_expires_at", ASCENDING)],
                name="ix_case_intel_processing_lease",
                partialFilterExpression={"job_status": "processing"},
            )

        logger.info(
            "MongoDB Phase 5 + Stage 6.3B + Stage 6.3C + Stage 10.0 + Stage 10.2 + Stage 10.6 + Stage 10.8 indexes verified."
        )
        return True
    except Exception as exc:
        logger.warning("Could not ensure MongoDB indexes at startup (%s).", type(exc).__name__)
        return False
