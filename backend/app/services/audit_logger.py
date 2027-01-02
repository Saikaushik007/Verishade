"""Structured, secret-safe audit logging service for VeriShade Phase 5."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import uuid
from typing import Any, Literal

from fastapi import HTTPException, Request
from pymongo.errors import DuplicateKeyError

from app.core.logging_config import get_request_id, redact_sensitive_data
from app.core.security import client_ip, client_user_agent, utc_now
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.models.security import UserPublic

logger = logging.getLogger(__name__)
_MAX_LEDGER_APPEND_ATTEMPTS = 5


def _canonical_event_payload(entry: dict[str, Any], prev_hash: str) -> bytes:
    ts = entry.get("timestamp")
    ts_iso = ts.isoformat() if hasattr(ts, "isoformat") else str(ts or "")
    payload = {
        "id": entry.get("_id"),
        "timestamp": ts_iso,
        "actor_id": entry.get("actor_id"),
        "action": entry.get("action"),
        "resource_type": entry.get("resource_type"),
        "resource_id": entry.get("resource_id"),
        "outcome": entry.get("outcome"),
        "details": entry.get("details") or {},
        "chain_seq": entry.get("chain_seq"),
        "prev_event_hash": prev_hash,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sanitize_details(value: Any, depth: int = 0) -> Any:
    return redact_sensitive_data(value, depth=depth)


async def record_audit_event(
    *,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    actor: UserPublic | None = None,
    actor_email_override: str | None = None,
    target_user_id: str | None = None,
    outcome: Literal["success", "denied", "failure"] = "success",
    reason: str | None = None,
    request: Request | None = None,
    details: dict[str, Any] | None = None,
    require_acknowledged: bool = False,
    dedupe_key: str | None = None,
) -> str | None:
    """Persist an audit log record; fails closed when require_acknowledged=True."""
    db = await mongodb.require_db() if require_acknowledged else mongodb.db
    audit_collection = getattr(db, "audit_logs", None) if db is not None else None
    if audit_collection is None:
        if require_acknowledged:
            raise HTTPException(
                status_code=503,
                detail="Audit logging store is unavailable; privileged operation aborted.",
            )
        return None

    audit_id = str(uuid.uuid4())
    req_id = (
        getattr(getattr(request, "state", None), "request_id", None)
        if request is not None
        else None
    ) or get_request_id()
    cleaned_reason = " ".join(reason.strip().split())[:500] if isinstance(reason, str) and reason.strip() else None
    entry = {
        "_id": audit_id,
        "timestamp": utc_now(),
        "request_id": str(req_id)[:128] if req_id else None,
        "actor_id": actor.id if actor else None,
        "actor_email": actor.email if actor else (actor_email_override[:254] if actor_email_override else None),
        "actor_role": actor.role if actor else None,
        "action": str(action)[:120],
        "resource_type": str(resource_type)[:80],
        "resource_id": str(resource_id)[:120] if resource_id else None,
        "target_user_id": str(target_user_id)[:120] if target_user_id else None,
        "outcome": outcome,
        "reason": cleaned_reason,
        "ip_address": client_ip(request) if request is not None else None,
        "user_agent": client_user_agent(request) if request is not None else None,
        "details": _sanitize_details(details or {}),
    }
    if isinstance(dedupe_key, str) and dedupe_key.strip():
        entry["dedupe_key"] = dedupe_key.strip()[:160]
    try:
        if entry["resource_type"] == "investigation" and entry["resource_id"]:
            res = None
            for attempt in range(_MAX_LEDGER_APPEND_ATTEMPTS):
                prev_cursor = audit_collection.find(
                    {
                        "resource_type": "investigation",
                        "resource_id": entry["resource_id"],
                        "ledger_version": 1,
                    }
                ).sort("chain_seq", -1).limit(1)
                prev_docs = await prev_cursor.to_list(length=1)
                prev_doc = prev_docs[0] if prev_docs else None
                prev_seq = int(prev_doc.get("chain_seq") or 0) if prev_doc else 0
                prev_hash = prev_doc["event_hash"] if prev_doc and prev_doc.get("event_hash") else "GENESIS"
                entry["ledger_version"] = 1
                entry["chain_seq"] = prev_seq + 1
                entry["prev_event_hash"] = prev_hash
                entry["event_hash"] = hashlib.sha256(_canonical_event_payload(entry, prev_hash)).hexdigest()
                try:
                    res = await audit_collection.insert_one(entry)
                    break
                except DuplicateKeyError as exc:
                    err_msg = str(exc)
                    if "dedupe_key" in err_msg or (attempt + 1 >= _MAX_LEDGER_APPEND_ATTEMPTS):
                        raise
            if res is None:
                return None
        else:
            res = await audit_collection.insert_one(entry)
    except DuplicateKeyError:
        logger.info(
            "Audit event deduplicated by dedupe_key",
            extra={
                "event": "service.audit_deduplicated",
                "action": entry["action"],
                "outcome": outcome,
                "actor_id": entry["actor_id"],
            },
        )
        return None
    except DB_EXCEPTIONS as exc:
        if require_acknowledged:
            raise_db_unavailable(exc)
        logger.warning("Audit event write failed (%s)", type(exc).__name__)
        return None

    if require_acknowledged and res is not None and getattr(res, "acknowledged", True) is False:
        raise HTTPException(
            status_code=503,
            detail="Audit log entry was not acknowledged; privileged operation aborted.",
        )
    logger.info(
        "Audit event persisted",
        extra={
            "event": "service.audit_recorded",
            "action": entry["action"],
            "outcome": outcome,
            "actor_id": entry["actor_id"],
        },
    )
    return audit_id


async def verify_investigation_ledger(db: Any, investigation_id: str) -> dict[str, Any]:
    """Return chronological chain-of-custody events and verify all hash-chained records."""
    audit_collection = getattr(db, "audit_logs", None) if db is not None else None
    if audit_collection is None:
        return {
            "investigation_id": investigation_id,
            "status": "empty",
            "chained_count": 0,
            "legacy_count": 0,
            "tampered_event_ids": [],
            "events": [],
            "epistemic_note": "Hash-chained ledger detects modifications to protected records, but does not prevent a privileged database administrator from rewriting the entire chain.",
        }

    try:
        docs: list[dict[str, Any]] = await (
            audit_collection.find({"resource_type": "investigation", "resource_id": investigation_id})
            .sort("chain_seq", 1)
            .to_list(length=None)
        )
    except DB_EXCEPTIONS:
        return {
            "investigation_id": investigation_id,
            "status": "verification_failed",
            "chained_count": 0,
            "legacy_count": 0,
            "tampered_event_ids": [],
            "events": [],
            "epistemic_note": "Hash-chained ledger detects modifications to protected records, but does not prevent a privileged database administrator from rewriting the entire chain.",
        }

    chained_docs = [d for d in docs if d.get("ledger_version") == 1 and isinstance(d.get("event_hash"), str)]
    legacy_docs = [d for d in docs if not (d.get("ledger_version") == 1 and isinstance(d.get("event_hash"), str))]

    def _seq_sort_key(d: dict[str, Any]) -> tuple[int, int, str]:
        s = d.get("chain_seq")
        if type(s) is int and s >= 1:
            return (0, s, str(d.get("timestamp") or ""))
        return (1, 0, str(d.get("timestamp") or ""))

    chained_docs.sort(key=_seq_sort_key)

    expected_prev = "GENESIS"
    expected_seq = 1
    seen_seqs: set[int] = set()
    tampered_ids: list[str] = []
    events: list[dict[str, Any]] = []

    for doc in chained_docs:
        ev_id = str(doc.get("_id") or "")
        ts = doc.get("timestamp")
        ts_iso = ts.isoformat() if hasattr(ts, "isoformat") else str(ts or "")
        seq = doc.get("chain_seq")
        prev_hash = str(doc.get("prev_event_hash") or "")
        recorded_hash = str(doc.get("event_hash") or "")
        expected_hash = hashlib.sha256(_canonical_event_payload(doc, prev_hash)).hexdigest()

        seq_ok = type(seq) is int and seq == expected_seq and seq not in seen_seqs
        if type(seq) is int and seq >= 1:
            seen_seqs.add(seq)
            expected_seq = max(expected_seq + 1, seq + 1)
        else:
            expected_seq += 1

        chain_ok = (
            seq_ok
            and hmac.compare_digest(prev_hash, expected_prev)
            and hmac.compare_digest(recorded_hash, expected_hash)
        )
        if not chain_ok:
            tampered_ids.append(ev_id)
        expected_prev = recorded_hash

        events.append({
            "id": ev_id,
            "timestamp": ts_iso,
            "actor_id": doc.get("actor_id"),
            "actor_role": doc.get("actor_role"),
            "action": doc.get("action"),
            "outcome": doc.get("outcome"),
            "details": doc.get("details") or {},
            "ledger_protected": True,
            "chain_seq": seq,
            "event_hash": recorded_hash,
            "prev_event_hash": prev_hash,
        })

    for doc in legacy_docs:
        ev_id = str(doc.get("_id") or "")
        ts = doc.get("timestamp")
        ts_iso = ts.isoformat() if hasattr(ts, "isoformat") else str(ts or "")
        events.append({
            "id": ev_id,
            "timestamp": ts_iso,
            "actor_id": doc.get("actor_id"),
            "actor_role": doc.get("actor_role"),
            "action": doc.get("action"),
            "outcome": doc.get("outcome"),
            "details": doc.get("details") or {},
            "ledger_protected": False,
            "chain_seq": None,
            "event_hash": None,
            "prev_event_hash": None,
        })

    events.sort(key=lambda e: e.get("timestamp") or "")

    chained_count = len(chained_docs)
    legacy_count = len(legacy_docs)
    if not events:
        status = "empty"
    elif tampered_ids:
        status = "tampered"
    elif chained_count > 0:
        status = "verified"
    else:
        status = "legacy_only"

    return {
        "investigation_id": investigation_id,
        "status": status,
        "chained_count": chained_count,
        "legacy_count": legacy_count,
        "tampered_event_ids": tampered_ids,
        "events": events,
        "epistemic_note": "Hash-chained ledger detects modifications to protected records, but does not prevent a privileged database administrator from rewriting the entire chain.",
    }
