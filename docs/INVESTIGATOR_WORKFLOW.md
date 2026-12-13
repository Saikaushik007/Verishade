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

## Scientific Limitations

- Machine-generated signals and derived tasks are investigative aids, not investigator conclusions.
- Investigator notes are human-entered observations, not independently verified facts.
- Advancing or completing a review does **not** establish media authenticity, authorship, or legal chain of custody.
- Collaboration roles, task assignments, and human notes never alter evidence hashes, trust scores, or automated forensic verdicts.
- Missing provenance or EXIF metadata does **not** prove manipulation.
- Review status, notes, and task decisions have **zero** impact on forensic `trust_score`, verdicts, or stored artifacts.
