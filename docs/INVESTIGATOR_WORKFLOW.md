# VeriShade AI — Investigator Workflow & Case Review Lifecycle (Stage 10.0)

## Overview

Stage 10.0 separates **administrative case status** from **investigative review progress**, adds structured, auditable **investigator notes**, and derives bounded **outstanding review work** directly from persisted forensic evidence, graph relationships, and timeline chronology cues.

## Administrative Case Status vs. Investigative Review Progress

- **Administrative Case Status** (`cases.status`): `open` | `in_review` | `closed` | `archived` (unchanged from Phase 5; `archived` makes a case read-only for intelligence and workflow mutations).
- **Investigative Review Status** (`cases.review_status` / `cases.review_state.status`):
  - `not_started` → `in_progress`
  - `in_progress` → `awaiting_review`, `reviewed`, `not_started`
  - `awaiting_review` → `in_progress`, `reviewed`
  - `reviewed` → `completed`, `in_progress`, `awaiting_review`
  - `completed` → `in_progress` (explicit reopen)
- **Legacy Compatibility:** Existing case documents without `review_state` or `review_status` default safely to `review_status = "not_started"` (`version = 0`) without requiring a database migration.
- **Optimistic Concurrency:** `PATCH /api/v1/cases/{case_id}/review` accepts optional `expected_version` and uses atomic single-document MongoDB updates (standalone compatible), returning HTTP `409` if modified concurrently.

## Investigator Notes (`case_notes` Collection)

Authorized case owners can record structured human notes categorized as `observation`, `context`, `question`, `hypothesis`, `decision`, or `limitation`, optionally linked to an attached `investigation_id`:
- **Case Isolation:** Linked `investigation_id` is strictly verified to belong to both the authenticated `owner_id` and the target `case_id` (`404` otherwise, preventing cross-case references).
- **Retention Hold Preservation:** While a case has an active retention hold (`retention_hold.active == true`), deleting investigator notes is blocked with HTTP `409` (`retention_hold.blocked.note_delete`).
- **Bounded Pagination:** `GET /api/v1/cases/{case_id}/notes` uses signed keyset pagination (`limit` capped at `100`, `X-Next-Cursor` header).

## Derived Outstanding Review Work (`case_review_tasks`)

Derived deterministically on demand from bounded persisted data (`analyses`, Stage 8.2 Evidence Graph, Stage 8.4 Forensic Timeline, `case_notes`):
- `evidence_unreviewed`: Attached investigation without an investigator note referencing it.
- `unresolved_concerns`: Investigation with pipeline-recorded `correlation.concerns` or `correlation.contradictory` signals.
- `missing_context`: Investigation lacking C2PA provenance or EXIF metadata (informational context only).
- `graph_relationship_review`: Derived case-scoped Evidence Graph relationship.
- `chronology_review_cue`: Derived case-scoped Forensic Timeline chronology review cue.

Investigator decisions (`completed`, `dismissed`, `open`) are stored durably in `case_review_tasks` (`(owner_id, case_id, task_key)` unique index).

## API Endpoints

All endpoints require authenticated session cookies (`Depends(get_current_user)`), owner-scoped authorization (`404` + `case.access_denied` on foreign access), and standard CSRF + Origin validation on mutating verbs:

- `GET /api/v1/cases/{case_id}/review` — Bounded review workspace state, allowed transitions, derived tasks, and recent notes.
- `PATCH /api/v1/cases/{case_id}/review` — Transition `review_status` (`expected_version`, optional `summary`).
- `GET /api/v1/cases/{case_id}/notes` — Keyset-paginated list of investigator notes (`limit`, `cursor`, `investigation_id`, `category`).
- `POST /api/v1/cases/{case_id}/notes` — Create a structured investigator note (`201`).
- `PATCH /api/v1/cases/{case_id}/notes/{note_id}` — Update note content or category.
- `DELETE /api/v1/cases/{case_id}/notes/{note_id}` — Delete note (blocked with `409` under retention hold, `400` when archived).
- `POST /api/v1/cases/{case_id}/review/tasks/{task_key}` — Mark a derived review task `completed`, `dismissed`, or `open`.

## Audit & Failure Policy

Every workflow mutation (`case.review_status_update`, `case.note_create`, `case.note_update`, `case.note_delete`, `case.review_task_update`) writes a `require_acknowledged=True` audit event. If audit persistence fails (`503`), the service performs a version-guarded compensating rollback (restoring exact pre-mutation document shape, including `$unset` of newly added `review_state`/`review_status` fields on legacy case documents) without overwriting newer concurrent updates, and never reports success.

Review task decisions (`case_review_tasks`) use atomic single-document MongoDB upserts (`$set` + `$setOnInsert`) with bounded `DuplicateKeyError` retry handling so concurrent first-time updates for the same `(owner_id, case_id, task_key)` converge cleanly without creating duplicate records or spurious `503` errors.

## Stage 10.2 Multi-Investigator Case Collaboration & Assignment

- **Case-Level Permission Model (`case_collaborators` collection):**
  - `case_owner`: Full case administration, collaborator authorization/revocation, task assignment/reassignment, archival, deletion, retention holds, and all review/note/task actions.
  - `case_investigator`: Read shared case details, add attributed investigator notes, edit/delete their own notes (unless archived or under retention hold), transition investigative review status, and complete/dismiss/reopen unassigned tasks or tasks assigned to themselves.
  - `case_viewer`: Read-only access to the shared case, review workspace, notes, and collaborator list.
- **Authorization & Zero-Leakage Isolation:**
  - Non-owners without an active collaborator grant receive `404 Case not found.` on all case, review, note, task, and collaborator endpoints (preventing case existence enumeration).
  - Authorized collaborators attempting actions above their role receive `403` and an audited `case.permission_denied` event.
  - Revocation updates `status="revoked"` immediately and automatically unassigns the revoked user's review tasks on that case; active sessions lose access on the very next request.
- **Collaborator & Assignment Endpoints:**
  - `GET /api/v1/cases/{case_id}/collaborators`
  - `POST /api/v1/cases/{case_id}/collaborators` (owner-only, authorizes existing active registered accounts by email)
  - `PATCH /api/v1/cases/{case_id}/collaborators/{target_user_id}` (owner-only role update)
  - `DELETE /api/v1/cases/{case_id}/collaborators/{target_user_id}` (owner-only immediate revocation)
  - `PATCH /api/v1/cases/{case_id}/review/tasks/{task_key}/assignment` (owner-only race-safe task assignment/unassignment with concurrent revocation guard)
- **Standalone MongoDB Compatibility:**
  - Additive indexes on `case_collaborators`: `uq_case_collaborators_case_user`, `ix_case_collaborators_user_status_case`, `ix_case_collaborators_owner_case_status`.
  - All collaboration and assignment writes are single-document atomic operations with fail-closed audit logging (`require_acknowledged=True`) and compensating rollback on audit failure; no multi-document transactions are required.

## Stage 10.3 Collaborator Intelligence Access & Case-Scoped Authorization

Stage 10.3 extends read-only forensic intelligence access to authorized case collaborators (`case_viewer` and `case_investigator`) while strictly retaining owner-only boundaries for administrative and export operations.

| Capability / Endpoint | `case_owner` | `case_investigator` | `case_viewer` | Unauthorized / Revoked |
|---|---|---|---|---|
| Case overview & review workspace (`GET /cases/{id}`, `GET /cases/{id}/review`, `GET /cases/{id}/notes`) | Allow | Allow | Allow (read-only) | `404` |
| Review mutations, own notes, assigned/unassigned task decisions | Allow | Allow | `403` | `404` |
| **Evidence Graph** (`GET /api/v1/cases/{case_id}/graph`) | Allow | Allow | Allow | `404` |
| **Forensic Timeline** (`GET /api/v1/cases/{case_id}/timeline`) | Allow | Allow | Allow | `404` |
| **Pairwise Evidence Comparison** (`POST /api/v1/cases/{case_id}/compare`) | Allow | Allow | Allow | `404` |
| **Case Forensic Dossier PDF** (`GET /api/v1/cases/{case_id}/report`) | Allow | Allow | Allow (audited) | `404` |
| Portable Evidence Package Export & Signing (`POST /cases/{id}/export-package`) | Allow | Denied (`404`) | Denied (`404`) | `404` |
| Batch Intake & Administration (`GET /cases/{id}/batches`, `/jobs/batch`) | Allow | Denied (`404`) | Denied (`404`) | `404` |
| Collaborator Management, Task Assignment, Case Admin, Retention Holds | Allow | `403` | `403` | `404` |

- **Cross-case comparison protection:** `POST /api/v1/cases/{case_id}/compare` verifies that both `left_investigation_id` and `right_investigation_id` belong to the authorized `case_id` and its `owner_id`; mixed-case or unrelated identifiers fail with `404` and an audited `case.comparison_denied` event.
- **Revocation & archival:** Revoking a collaborator immediately blocks all intelligence endpoints (`404`) on active sessions. Archived cases return `400` across graph, timeline, comparison, and dossier endpoints.
- **Audit trail:** Pairwise comparisons (`case.compare_evidence`) and fail-closed dossier downloads (`case.download_report`, `require_acknowledged=True`) record `actor`, `target_user_id` (case owner), and `actor_case_role`.
- **Known limitations:** Portable package export/signing, batch administration, evidence deletion, and external web discovery remain owner-only. Access to case intelligence does **not** establish media authenticity, authorship, or legal chain of custody.

## Stage 10.4 Case-Scoped Individual Evidence Access & Forensic Drill-Down

Stage 10.4 enables authorized case collaborators (`case_viewer` and `case_investigator`) to drill down from a shared case into individual forensic investigations and PDF reports strictly belonging to that case:

- **Newly authorized read-only endpoints (case-scoped):**
  - `GET /api/v1/scan/{scan_id}` (optional `?case_id=<case_id>`)
  - `GET /api/v1/scan/{scan_id}/report` (optional `?case_id=<case_id>`, fail-closed `report.download` audit with `case_id`, `target_user_id`, `actor_case_role`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`)
  - `GET /api/v1/scan/{scan_id}/visualizations`, `/artifacts`, `/artifacts/{artifact_kind}` (optional `?case_id=<case_id>`, SHA-256 vault integrity verification preserved, internal storage keys/paths stripped)
- **Strict membership & isolation guarantees:**
  - Collaborator access requires BOTH an active `case_collaborators` record AND an authoritative persisted `case_id` + `owner_id` link matching an existing case in `db.cases`.
  - Standalone scans (missing `case_id`), legacy unowned scans, scans in other unshared cases, dangling `case_id`s, mismatched `?case_id` parameters, and revoked collaborators all fail closed with `404 Investigation not found.`.
- **Explicitly retained owner-only boundaries:** `DELETE /api/v1/scan/{scan_id}`, new uploads/scans, external web discovery mutations, portable package export/signing, batch administration, collaborator management, and retention-hold administration remain owner-only.

## Stage 10.5 Case-Scoped Secondary Forensic Intelligence & Provenance Access

Stage 10.5 completes read-only case-scoped collaborator access across the secondary individual evidence, similarity, and offline C2PA provenance routes:

- **Newly authorized read-only endpoints (case-scoped, optional `?case_id=<case_id>`):**
  - `GET /api/v1/scan/{scan_id}/status`
  - `GET /api/v1/scan/{scan_id}/evidence`
  - `GET /api/v1/scan/{scan_id}/similarity` (optional `limit`, capped at 50)
  - `GET /api/v1/provenance/{scan_id}`, `/manifest`, `/timeline`, `/validation`
- **Similarity side-channel isolation:** For collaborators (and whenever `?case_id` is supplied), stored `similarity_matches` are filtered in a single batched query against `db.analyses` (`owner_id`, `case_id`) on both `/scan/{id}/similarity` and `/scan/{id}` so cross-case and standalone owner scans are never disclosed.
- **Offline C2PA provenance boundaries:** All provenance endpoints operate strictly on persisted offline C2PA data and preserve existing forensic limitations; external web discovery (`/api/v1/discovery/*`) remains strictly owner-only.

## Stage 10.6 Collaboration Transaction Safety & Durable Revocation Reconciliation

Stage 10.6 hardens concurrent task mutations and collaborator revocation cleanup for standalone MongoDB deployments (without requiring multi-document transactions):

- **Atomic Pre-Image Capture & Write-Token Rollback (`case_review.py`):**
  - `update_case_review_task` and `assign_case_review_task` execute a single atomic `find_one_and_update(..., upsert=True, return_document=ReturnDocument.BEFORE)` (with a bounded `DuplicateKeyError` non-upsert retry) while incrementing `revision` and stamping a unique UUID `write_token`.
  - Compensating rollbacks (on audit failure or concurrent reassignment/revocation) filter strictly by `{owner_id, case_id, task_key, write_token}` so a newer concurrent write — even within the same BSON millisecond — is never clobbered, and newly added fields are `$unset` when restoring legacy documents.
- **Durable Revocation Cleanup & Worker Reconciliation (`case_collaboration.py`, `worker.py`, `indexes.py`):**
  - `revoke_case_collaborator` atomically sets `status="revoked"` and `cleanup_status="pending"` on `case_collaborators`; authorization is revoked immediately (`404`) regardless of cleanup progress.
  - Immediate task unassignment runs right after the acknowledged `case.collaborator_revoke` audit event; if interrupted by a process crash or transient DB error, `ForensicWorkerRunner.run_periodic_batch_reconciliation` sweeps pending revocations via `reconcile_pending_revocation_cleanups` using partial index `ix_case_collaborators_pending_cleanup` and task assignee index `ix_case_review_tasks_owner_case_assignee`.
  - Retries are bounded (`MAX_REVOCATION_CLEANUP_ATTEMPTS = 10`) with sanitized error recording (`cleanup_last_error`), transitioning to `cleanup_status="failed_exhausted"` with an audited `case.collaborator_revoke_cleanup_exhausted` event on exhaustion.

## Stage 10.7 Investigation Intelligence & Explainable Evidence Relationships

Stage 10.7 adds on-demand, case-scoped explainable relationship insights (`GET /api/v1/cases/{case_id}/intelligence/relationships`) accessible to `case_owner`, `case_investigator`, and `case_viewer` (revoked/unauthorized users receive `404`; archived cases return `400`):

- **Four distinct, non-combined relationship categories:**
  1. `exact_hash` (`verified_fact`): byte-identical SHA-256 digests.
  2. `perceptual_similarity` (`analytical_observation`): stored 64-bit pHash Hamming distance (<= 8) or stored same-case similarity observations.
  3. `provenance_relation` (`declared_provenance`): shared offline C2PA signer or shared offline C2PA assertion/ingredient references.
  4. `temporal_correlation` (`unverified_hypothesis`): system-recorded upload timestamps within the configurable `temporal_window_seconds` (`60..86400`, default `3600`).
- **Freshness, performance & privacy:** Derived on demand from a single bounded query (`MAX_INTELLIGENCE_EVIDENCE = 100`, capped at `500` deterministically ordered relationships, offset/limit paginated) using a sanitized projection excluding internal vault storage keys/paths. Always reflects current persisted case evidence without stale caches or N+1 queries.
- **Scientific limitations:** `trust_score_impact = 0.0`. Heterogeneous signals are never merged into an authenticity score; missing provenance is surfaced as informational completeness context (never as tampering); temporal proximity does not imply causation or common origin.

## Scalable Relationship Lifecycle & Persistent Intelligence (Stage 10.8)

Stage 10.8 evolves relationship intelligence into a persistent, incremental, recoverable subsystem supporting cases larger than the Stage 10.7 on-demand evaluation cap (`MAX_PERSISTENT_CASE_EVIDENCE = 2000`, `INCREMENTAL_BATCH_SIZE = 50`) while preserving full backward compatibility with `GET /api/v1/cases/{case_id}/intelligence/relationships`.

- **Persistent Collections & Index Design (`backend/app/db/indexes.py`):**
  - `case_evidence_relationships`: Stores sanitized, canonically ordered (`source_id < target_id`) derived relationships with deterministic `_id` (`{case_id}:{category}:{source_id}:{target_id}`), `source_fingerprint`/`target_fingerprint`, `algorithm_version` (`10.8.1`), `freshness_state` (`fresh` | `stale`), `created_at`, and `last_validated_at`. Never stores internal vault storage paths or artifact keys. Indexed by `uq_case_rel_owner_case_cat_pair`, `ix_case_rel_owner_case_order`, `ix_case_rel_owner_case_source`, and `ix_case_rel_owner_case_target`.
  - `case_intelligence_states`: One document per `(owner_id, case_id)` (`uq_case_intel_owner_case`) tracking computation lifecycle (`pending` | `complete` | `partial` | `stale` | `failed`), worker job state (`idle` | `queued` | `processing` | `retry_wait` | `failed`), bounded invalidation queues (`pending_evidence_ids`, `removed_evidence_ids`), and four-predicate worker lease fencing (`ix_case_intel_dispatch`, `ix_case_intel_processing_lease`). Structurally suppresses duplicate active jobs per case.
  - Additive case-scoped candidate indexes on `analyses`: `ix_analyses_owner_case_sha256`, `ix_analyses_owner_case_phash_bands` (4x16-bit pigeonhole bands), `ix_analyses_owner_case_prov_manifest` (`provenance.manifest_found == True`), alongside existing `ix_analyses_owner_case_uploaded_id` for bounded 24h temporal window queries.
- **Incremental Computation & Invalidation Rules:**
  - Uploading, attaching, detaching, reassigning, or deleting case evidence enqueues only the affected `investigation_id` without full-case recomputation.
  - Removed/deleted evidence immediately marks referencing persisted relationships `freshness_state = "stale"` until the worker removes them via indexed `source_id`/`target_id` queries.
  - Algorithm version drift (`algorithm_version != 10.8.1`) automatically flags state `stale` and schedules a deduplicated background upgrade.
  - Failed or interrupted updates never erase previously valid relationships; stale or partial states are explicitly disclosed via `lifecycle` metadata in API responses and the Case Workspace UI.
  - Note on category limitations: C2PA `assertions`/`ingredients` are nested variable arrays, so provenance candidate retrieval narrows to `provenance.manifest_found == True` (capped at `MAX_CANDIDATES_PER_SIGNAL = 200`); legacy images lacking `phash_bands` use a bounded fallback (`LEGACY_CASE_PHASH_FALLBACK_LIMIT = 100`).
- **Durable Worker Integration & Recovery:**
  - Integrated directly into `ForensicWorkerRunner` (no competing queue; standalone MongoDB compatible without multi-document transactions).
  - Enforces four-predicate lease fencing (`_id`, `job_status="processing"`, `worker_id`, `lease_token`, `lease_generation`, `lease_expires_at > now`), expired-lease reclamation (`reclaim_expired_intelligence_leases`), bounded exponential backoff (`max_attempts = 5`), and fair FIFO dispatch across cases.
- **API & Role Boundaries:**
  - `GET /api/v1/cases/{case_id}/intelligence/relationships` (`case_viewer` minimum): Serves persisted relationships with `lifecycle` metadata and query-time temporal window filtering (`60..86400`s) without recomputation; falls back cleanly to Stage 10.7 on-demand derivation for legacy uninitialized cases <= 100 items.
  - `POST /api/v1/cases/{case_id}/intelligence/relationships/recompute` (`case_investigator` minimum; `case_viewer` receives `403`, revoked/outsiders `404`, archived `400`): Enqueues a deduplicated background recomputation (`202 Accepted`) and records `case.recompute_relationship_insights` audit events.
- **Reproducible Scalability Benchmark (`backend/benchmarks/relationship_scalability_benchmark.py`):**
  - **In-memory synthetic mode** (`N = 50, 100, 250, 500`): Stage 10.7 truncates at 100 items (`107` relationships at `N=250`/`500`), whereas Stage 10.9 evaluates all `250`/`500` items (`1,140` / `3,480` persisted relationships). Stage 10.9 optimizations (`only_canonical_forward` in full builds, single-check `has_legacy_phash` skip, `delete_many` batching) reduced `N=500` in-memory initial build from `161,807 ms` to `39,115 ms` (~4.1x faster) and single-item incremental update from `3,564 ms` (5 queries) to `1,931 ms` (4 bounded queries, `485 KB` peak memory).
  - **Real MongoDB mode** (`--mongodb-url`, also exercised in CI via `TestStage109LiveMongoObservabilityAndBenchmark`): Uses `AsyncIOMotorClient`, `ensure_security_indexes()`, `bulk_write` (`UpdateOne` upserts), and `explain("executionStats")` to verify bounded `totalDocsExamined` and index usage on live MongoDB 7. Measured in CI at `N=250`: `7,698.86 ms` initial build (`1,140` persisted relationships, `1,955.3 KB` peak memory), **`68.48 ms`** single-item incremental add-one (`560.9 KB` peak memory, 4 bounded queries), and `explain` stats confirming `total_docs_examined = 2` (`exact_hash`, `0 ms`), `26` (`phash_bands`, `1 ms`), and `2` (`temporal_window`, `0 ms`). In-memory synthetic timings are never treated as production MongoDB latency evidence.

## Operational Observability & Recovery (Stage 10.9)

- **Worker & Queue Metrics (`get_intelligence_queue_metrics` / `GET /api/v1/admin/system-health`):**
  - Exposed under `async_jobs.intelligence_queue` with zero cross-case leakage or PII: `queue_depth` (`queued`, `processing`, `retry_wait`, `failed_exhausted`), `case_states` (`pending`, `complete`, `partial`, `stale`, `failed`), `stale_relationships`, `last_successful_computation_at`, and bounded in-process `telemetry` (`jobs_completed`, `jobs_partial`, `jobs_failed`, `retries_scheduled`, `retries_exhausted`, `reclaimed_leases`, `duplicate_suppressed`, `queue_wait_ms`, `processing_duration_ms`).
- **Investigator Lifecycle Visibility & Safe Retry Recovery:**
  - `RelationshipLifecycleMetadata` surfaces `attempt`, `max_attempts`, `retries_exhausted`, `last_duration_ms`, `queue_wait_ms`, and `previous_results_available`.
  - When retries are exhausted (`status = "failed"`, `retries_exhausted = true`), previously valid relationships remain visible with explicit warning that they are **not** marked current; `case_owner` / `case_investigator` users can trigger safe recovery via `POST /api/v1/cases/{case_id}/intelligence/relationships/recompute` (resets `attempt = 0` and re-queues cleanly), while `case_viewer` remains read-only (`403`).

## Provenance Indexing, Scale Validation & Observation Drill-Down (Stage 10.10)

- **Selective Provenance Candidate Retrieval (`ix_analyses_owner_case_prov_ref_keys`):**
  - `compute_provenance_ref_keys` deterministically normalizes offline C2PA `signer` (`signer:<lowercase_trimmed_120>`), `assertions` (`assertion:<label>`), and `ingredients` (`ingredient:<title_or_id>`) into `provenance.normalized_ref_keys` (capped at 50 keys).
  - Queries use the partial multikey index `ix_analyses_owner_case_prov_ref_keys` (`(owner_id, case_id, provenance.normalized_ref_keys, _id)`) rather than scanning all `manifest_found == True` documents, followed by exact signer/assertion intersection in `derive_pair_relationships`.
  - Legacy records lacking `normalized_ref_keys` are handled via a bounded fallback (`LEGACY_CASE_PROV_FALLBACK_LIMIT = 100`), which is automatically skipped when all case records have normalized keys.
- **Scale & Concurrency Validation (`TestStage1010LiveMongoScaleAndConcurrency`):**
  - Live MongoDB 7 benchmarks validate `N = 250, 500, 1000` with `explain("executionStats")` comparing `provenance_ref_keys_selective` vs `provenance_manifest_legacy`, plus concurrent evidence invalidations, duplicate recompute suppression, and sustained multi-case worker throughput.
- **Supporting-Observation Drill-Down:**
  - Each relationship card in `CaseEvidenceGraphPanel` displays its `Fresh`/`Stale` pill and an `Inspect observations` toggle revealing exact compared `field_path`, `source_value` vs `target_value`, `detail`, and `missing_information` caveats without exposing internal storage keys.

## Legacy Provenance Backfill CLI & Dossier Lifecycle Alignment (Stage 10.11)

- **Backfill CLI (`backend/scripts/backfill_provenance_ref_keys.py`):**
  - Dry-run by default; requires `--apply` for writes. Reuses `compute_provenance_ref_keys()` and modifies **only** `provenance.normalized_ref_keys` (never overwrites existing normalized keys, verdicts, hashes, trust scores, or original provenance metadata).
  - Supports `--batch-size` (1..500), `--max-records` (1..50000), and `--checkpoint-file` for deterministic `_id`-ordered restart/resume. Improves indexed provenance lookup coverage; does **not** establish the truth of provenance claims.
  - Examples:
    - `PYTHONPATH=backend python backend/scripts/backfill_provenance_ref_keys.py`
    - `PYTHONPATH=backend python backend/scripts/backfill_provenance_ref_keys.py --apply --batch-size 100 --max-records 1000 --checkpoint-file /tmp/prov_backfill.json`
- **Case Forensic Dossier PDF (`case_report.py`):**
  - Section 3 now includes a bounded **Persisted Relationship Lifecycle** summary (`status`, `job_status`, `last_computed_at`, `stale_relationship_count`, `pending_evidence_count`, `previous_results_available`, `retries_exhausted`, sanitized `last_error_message`, and `truncation_disclosure`), or explicitly reports `Unavailable` on legacy cases without persisted lifecycle metadata.

## Scientific Limitations

- Machine-generated signals and derived tasks are investigative aids, not investigator conclusions.
- Investigator notes are human-entered observations, not independently verified facts.
- Advancing or completing a review does **not** establish media authenticity, authorship, or legal chain of custody.
- Collaboration roles, task assignments, and human notes never alter evidence hashes, trust scores, or automated forensic verdicts.
- Missing provenance or EXIF metadata does **not** prove manipulation.
- Review status, notes, and task decisions have **zero** impact on forensic `trust_score`, verdicts, or stored artifacts.
