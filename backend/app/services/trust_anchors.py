"""Cryptographic Trust Anchors & Signing Key Lifecycle (Phase 12.13).

Manages trusted Ed25519 public-key anchors for verifying VeriShade closure
certificates and distinguishing mathematical signature validity from
independently established issuer trust.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

from app.services.package_signing import PACKAGE_SIGNING_ALGORITHM


class TrustAnchorError(ValueError):
    """Raised when a trust anchor operation is invalid or conflicts with existing state."""


def parse_ed25519_public_key_pem(pem_bytes: bytes) -> tuple[Ed25519PublicKey, str]:
    """Validate an Ed25519 SubjectPublicKeyInfo PEM and return (key, raw_sha256_hex)."""
    try:
        loaded = load_pem_public_key(pem_bytes)
    except Exception as exc:
        raise TrustAnchorError("Invalid public key PEM.") from exc
    if not isinstance(loaded, Ed25519PublicKey):
        raise TrustAnchorError("Only Ed25519 public keys are supported as trust anchors.")
    raw = loaded.public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw)
    sha256_hex = hashlib.sha256(raw).hexdigest()
    return loaded, sha256_hex


async def register_trust_anchor(
    db: Any,
    *,
    key_id: str,
    public_key_pem: str,
    issuer_name: str,
    created_by_id: str,
) -> dict[str, Any]:
    """Register a new active Ed25519 trust anchor."""
    clean_id = str(key_id or "").strip()
    if not clean_id:
        raise TrustAnchorError("key_id is required.")
    _, sha256_hex = parse_ed25519_public_key_pem(public_key_pem.encode("utf-8"))

    col = getattr(db, "trust_anchors", None)
    if col is None:
        raise TrustAnchorError("Trust anchor store is unavailable.")

    existing = await col.find_one({"_id": clean_id})
    if existing is not None:
        raise TrustAnchorError(f"Trust anchor '{clean_id}' already exists.")

    now = datetime.now(timezone.utc).isoformat()
    doc = {
        "_id": clean_id,
        "key_id": clean_id,
        "algorithm": PACKAGE_SIGNING_ALGORITHM,
        "public_key_pem": public_key_pem.strip(),
        "public_key_sha256": sha256_hex,
        "issuer_name": str(issuer_name or "VeriShade Issuer").strip(),
        "status": "active",
        "activated_at": now,
        "retired_at": None,
        "revoked_at": None,
        "revocation_reason": None,
        "created_by_id": created_by_id,
    }
    await col.insert_one(doc)
    return doc


async def rotate_trust_anchor(
    db: Any,
    *,
    retire_key_id: str,
    new_key_id: str,
    new_public_key_pem: str,
    issuer_name: str,
    actor_id: str,
) -> dict[str, Any]:
    """Retire an existing active key and register a replacement active key."""
    col = getattr(db, "trust_anchors", None)
    if col is None:
        raise TrustAnchorError("Trust anchor store is unavailable.")

    old_doc = await col.find_one({"_id": retire_key_id})
    if old_doc is None:
        raise TrustAnchorError(f"Trust anchor '{retire_key_id}' not found.")
    if old_doc.get("status") == "revoked":
        raise TrustAnchorError("Cannot rotate a revoked trust anchor.")

    new_doc = await register_trust_anchor(
        db,
        key_id=new_key_id,
        public_key_pem=new_public_key_pem,
        issuer_name=issuer_name,
        created_by_id=actor_id,
    )
    now = datetime.now(timezone.utc).isoformat()
    await col.update_one(
        {"_id": retire_key_id},
        {"$set": {"status": "retired", "retired_at": now}},
    )
    return {"retired_key_id": retire_key_id, "new_anchor": new_doc}


async def revoke_trust_anchor(
    db: Any,
    *,
    key_id: str,
    reason: str,
) -> dict[str, Any]:
    """Revoke a trust anchor with an explicit reason and timestamp."""
    clean_reason = str(reason or "").strip()
    if not clean_reason:
        raise TrustAnchorError("A written revocation reason is required.")
    col = getattr(db, "trust_anchors", None)
    if col is None:
        raise TrustAnchorError("Trust anchor store is unavailable.")

    doc = await col.find_one({"_id": key_id})
    if doc is None:
        raise TrustAnchorError(f"Trust anchor '{key_id}' not found.")
    if doc.get("status") == "revoked":
        raise TrustAnchorError(f"Trust anchor '{key_id}' is already revoked.")

    now = datetime.now(timezone.utc).isoformat()
    await col.update_one(
        {"_id": key_id},
        {"$set": {"status": "revoked", "revoked_at": now, "revocation_reason": clean_reason}},
    )
    doc["status"] = "revoked"
    doc["revoked_at"] = now
    doc["revocation_reason"] = clean_reason
    return doc


async def resolve_trust_anchor(db: Any, key_id: str) -> dict[str, Any] | None:
    """Look up a trust anchor by key_id."""
    if db is None or not key_id:
        return None
    col = getattr(db, "trust_anchors", None)
    if col is None:
        return None
    return await col.find_one({"_id": key_id})
