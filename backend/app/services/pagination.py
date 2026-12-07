"""Opaque, HMAC-signed, scope-bound keyset pagination cursors (Stage 6.3B)."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from typing import Any
import uuid

from fastapi import HTTPException, Response

from app.core.config import get_settings
from app.core.security import coerce_utc

logger = logging.getLogger(__name__)

_CURSOR_DOMAIN = b"verishade-cursor-v1:"
_CURSOR_VERSION = 1
_MAX_CURSOR_LENGTH = 1024
_ALLOWED_PAYLOAD_KEYS = frozenset({"v", "uid", "ep", "flt", "srt", "ts", "id", "exp"})
_SAFE_LEGACY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_GENERIC_CURSOR_ERROR = "Invalid or expired pagination cursor."

_DEV_EPHEMERAL_CURSOR_SECRET = secrets.token_bytes(32)


@dataclass(frozen=True)
class DecodedCursor:
    timestamp: datetime
    record_id: str
    expires_at: int


def _cursor_hmac_key() -> bytes:
    cfg = get_settings()
    configured = cfg.VERISHADE_SECRET_KEY.get_secret_value().strip()
    if configured:
        return hashlib.sha256(f"verishade-cursor-v1:{configured}".encode("utf-8")).digest()
    if cfg.is_production:
        raise RuntimeError("VERISHADE_SECRET_KEY is required in production.")
    return _DEV_EPHEMERAL_CURSOR_SECRET


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode_strict(encoded: str) -> bytes:
    if not encoded or not encoded.isascii():
        raise ValueError("Non-ASCII or empty base64url segment.")
    if "=" in encoded:
        raise ValueError("Unexpected padding in unpadded base64url token.")
    pad_len = (-len(encoded)) % 4
    if pad_len == 3:
        raise ValueError("Invalid base64url length.")
    padded = encoded + ("=" * pad_len)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Malformed base64url encoding.") from exc
    if _b64url_encode(decoded) != encoded:
        raise ValueError("Non-canonical base64url encoding.")
    return decoded


def compute_filter_fingerprint(filters: dict[str, Any]) -> str:
    """Compute a deterministic 32-char hex digest of canonicalized active query filters."""
    canonical = json.dumps(filters, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def format_sort_spec(sort_fields: list[tuple[str, int]]) -> str:
    return ",".join(f"{field}:{direction}" for field, direction in sort_fields)


def _validate_record_id(raw_id: Any, *, allow_legacy_id: bool) -> str:
    """Validate tie-breaker record ID (strict UUID by default; safe ASCII opaque ID when legacy mode enabled)."""
    if not isinstance(raw_id, str) or not raw_id:
        raise ValueError("Record ID must be a non-empty string.")
    try:
        return str(uuid.UUID(raw_id))
    except ValueError:
        if not allow_legacy_id:
            raise
    if not _SAFE_LEGACY_ID_RE.fullmatch(raw_id):
        raise ValueError("Legacy record ID contains unsafe characters or exceeds length limit.")
    return raw_id


def encode_cursor(
    *,
    user_id: str,
    endpoint: str,
    filter_fingerprint: str,
    sort_spec: str,
    timestamp: datetime | str,
    record_id: str,
    ttl_seconds: int | None = None,
    allow_legacy_id: bool = False,
) -> str:
    """Mint an opaque HMAC-signed cursor bound to user, endpoint, filters, sort order, and UTC expiry."""
    utc_ts = coerce_utc(timestamp)
    if utc_ts is None:
        raise ValueError("Cursor timestamp must be a valid UTC datetime.")
    canonical_id = _validate_record_id(str(record_id), allow_legacy_id=allow_legacy_id)
    ttl = int(ttl_seconds if ttl_seconds is not None else get_settings().VERISHADE_CURSOR_TTL_SECONDS)
    now_epoch = int(time.time())

    payload = {
        "v": _CURSOR_VERSION,
        "uid": str(user_id),
        "ep": str(endpoint),
        "flt": str(filter_fingerprint),
        "srt": str(sort_spec),
        "ts": utc_ts.astimezone(timezone.utc).isoformat(),
        "id": canonical_id,
        "exp": now_epoch + ttl,
    }
    payload_bytes = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(
        _cursor_hmac_key(),
        _CURSOR_DOMAIN + payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def _reject_cursor(reason: str) -> None:
    logger.warning(
        "Pagination cursor rejected",
        extra={
            "event": "pagination.cursor_rejected",
            "action": reason,
            "outcome": "denied",
        },
    )
    raise HTTPException(status_code=400, detail=_GENERIC_CURSOR_ERROR)


def decode_cursor(
    raw_cursor: str,
    *,
    user_id: str,
    endpoint: str,
    filter_fingerprint: str,
    sort_spec: str,
    now_epoch: int | None = None,
    allow_legacy_id: bool = False,
) -> DecodedCursor:
    """Strictly verify HMAC signature, schema, expiry, user scope, endpoint, filters, and sort order."""
    if not isinstance(raw_cursor, str):
        _reject_cursor("non_string")
    token = raw_cursor.strip()
    if not token or len(token) > _MAX_CURSOR_LENGTH or not token.isascii():
        _reject_cursor("invalid_length_or_charset")

    parts = token.split(".")
    if len(parts) != 2:
        _reject_cursor("invalid_segment_count")
    payload_b64, sig_b64 = parts

    try:
        provided_sig = _b64url_decode_strict(sig_b64)
        payload_bytes = _b64url_decode_strict(payload_b64)
    except ValueError:
        _reject_cursor("malformed_base64")

    expected_sig = hmac.new(
        _cursor_hmac_key(),
        _CURSOR_DOMAIN + payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        _reject_cursor("invalid_signature")

    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        _reject_cursor("malformed_json")

    if not isinstance(payload, dict) or set(payload.keys()) != _ALLOWED_PAYLOAD_KEYS:
        _reject_cursor("invalid_schema_keys")

    version = payload["v"]
    uid = payload["uid"]
    ep = payload["ep"]
    flt = payload["flt"]
    srt = payload["srt"]
    ts_raw = payload["ts"]
    rec_id = payload["id"]
    exp = payload["exp"]

    id_min_len = 1 if allow_legacy_id else 32
    id_max_len = 128 if allow_legacy_id else 64
    if (
        type(version) is not int
        or version != _CURSOR_VERSION
        or not isinstance(uid, str)
        or not (1 <= len(uid) <= 128)
        or not isinstance(ep, str)
        or not (1 <= len(ep) <= 40)
        or not isinstance(flt, str)
        or len(flt) != 32
        or not isinstance(srt, str)
        or not (1 <= len(srt) <= 80)
        or not isinstance(ts_raw, str)
        or not (10 <= len(ts_raw) <= 64)
        or not isinstance(rec_id, str)
        or not (id_min_len <= len(rec_id) <= id_max_len)
        or type(exp) is not int
    ):
        _reject_cursor("invalid_field_types")

    current_time = int(time.time()) if now_epoch is None else int(now_epoch)
    if exp <= current_time:
        _reject_cursor("expired")

    if not hmac.compare_digest(uid, str(user_id)):
        _reject_cursor("cross_user_mismatch")

    if ep != endpoint:
        _reject_cursor("endpoint_mismatch")

    if not hmac.compare_digest(flt, str(filter_fingerprint)):
        _reject_cursor("filter_mismatch")

    if srt != sort_spec:
        _reject_cursor("sort_mismatch")

    try:
        parsed_id = _validate_record_id(rec_id, allow_legacy_id=allow_legacy_id)
    except ValueError:
        _reject_cursor("invalid_record_id")

    try:
        parsed_ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
    except ValueError:
        _reject_cursor("invalid_timestamp")
    if parsed_ts.tzinfo is None:
        _reject_cursor("naive_timestamp")
    utc_ts = parsed_ts.astimezone(timezone.utc)

    return DecodedCursor(timestamp=utc_ts, record_id=parsed_id, expires_at=exp)


def build_descending_keyset_clause(
    timestamp_field: str,
    decoded: DecodedCursor,
) -> dict[str, Any]:
    """Build deterministic descending MongoDB keyset continuation predicate `(ts DESC, _id DESC)`."""
    return {
        "$or": [
            {timestamp_field: {"$lt": decoded.timestamp}},
            {timestamp_field: decoded.timestamp, "_id": {"$lt": decoded.record_id}},
        ]
    }


def apply_keyset_filter(base_query: dict[str, Any], keyset_clause: dict[str, Any]) -> dict[str, Any]:
    if not base_query:
        return keyset_clause
    return {"$and": [base_query, keyset_clause]}


def set_next_cursor_header(response: Response, next_cursor: str | None) -> None:
    if next_cursor:
        response.headers["X-Next-Cursor"] = next_cursor
