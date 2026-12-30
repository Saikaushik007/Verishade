"""Portable Forensic Closure Certificate & Independent Verification (Phase 12.12).

Provides deterministic, versioned closure certificates that bind a finalized
case decision (Phase 12.10/12.11 canonical snapshot) and its evidence digests
into a portable JSON artifact, optionally signed with the server's configured
Ed25519 key (reusing `app.services.package_signing`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from datetime import datetime, timezone
from app.services.package_signing import (
    PACKAGE_SIGNING_ALGORITHM,
    PackageSigningConfigError,
    load_configured_signing_context,
)

CERTIFICATE_VERSION = 1
MAX_CERTIFICATE_BYTES = 2 * 1024 * 1024  # 2 MiB

_EPISTEMIC_LIMITATIONS = [
    "Cryptographic hashes (SHA-256) establish byte identity of recorded artifacts and snapshots, not image authenticity.",
    "C2PA provenance establishes validity of provenance declarations and signature chains, not content truth.",
    "ELA and noise-residual outputs remain analytical visualizations.",
    "Perceptual similarity does not prove manipulation or authorship; temporal correlation does not prove causation.",
    "AI-generation detection remains probabilistic.",
]


class ClosureCertificateError(ValueError):
    """Raised when a closure certificate cannot be generated or parsed."""


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _extract_evidence_sha256(doc: dict[str, Any]) -> str | None:
    for key in ("sha256", "file_sha256", "ingestion_sha256"):
        val = doc.get(key)
        if isinstance(val, str) and len(val) == 64:
            return val
    artifacts = doc.get("artifacts")
    if isinstance(artifacts, dict):
        orig = artifacts.get("original")
        if isinstance(orig, dict) and isinstance(orig.get("sha256"), str) and len(orig["sha256"]) == 64:
            return orig["sha256"]
    return None


def build_closure_certificate(
    *,
    case_doc: dict[str, Any],
    closure_index: int,
    evidence_docs: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a deterministic, optionally Ed25519-signed portable closure certificate."""
    history = list(case_doc.get("closure_history") or [])
    if closure_index < 0 or closure_index >= len(history):
        raise ClosureCertificateError("Requested closure record does not exist.")

    entry = history[closure_index]
    if entry.get("snapshot_version") != 1 or not isinstance(entry.get("snapshot"), dict):
        raise ClosureCertificateError("Closure record does not contain a supported canonical snapshot.")

    snapshot = entry["snapshot"]
    snapshot_sha256 = str(entry.get("snapshot_sha256") or "")
    computed_snap_sha = hashlib.sha256(_canonical_json_bytes(snapshot)).hexdigest()
    if len(snapshot_sha256) != 64 or not hmac.compare_digest(computed_snap_sha, snapshot_sha256):
        raise ClosureCertificateError("Stored closure snapshot failed integrity check; refusing to issue certificate.")

    case_id = str(case_doc.get("_id") or snapshot.get("case_id") or "")
    ev_by_id = {str(e.get("_id") or ""): e for e in evidence_docs if e.get("_id")}
    evidence_references = []
    for ev_id in sorted(snapshot.get("evidence_ids") or []):
        doc = ev_by_id.get(ev_id)
        if doc is None:
            evidence_references.append({
                "evidence_id": ev_id,
                "sha256": None,
                "integrity_state": "missing",
            })
        else:
            digest = _extract_evidence_sha256(doc)
            evidence_references.append({
                "evidence_id": ev_id,
                "sha256": digest,
                "integrity_state": "recorded" if digest else "unrecorded",
            })

    payload = {
        "certificate_version": CERTIFICATE_VERSION,
        "certificate_id": f"cert-{case_id}-{closure_index}-{snapshot_sha256[:16]}",
        "case_id": case_id,
        "case_title": str(case_doc.get("title") or "Untitled Case"),
        "closure_index": closure_index,
        "closed_at": str(snapshot.get("closed_at") or ""),
        "closed_by_id": str(snapshot.get("closed_by") or entry.get("closed_by_id") or ""),
        "snapshot_version": 1,
        "snapshot": snapshot,
        "snapshot_sha256": snapshot_sha256,
        "signoff_note_id": str(snapshot.get("signoff_note_id") or ""),
        "evidence_references": evidence_references,
        "unresolved_limitations": list(_EPISTEMIC_LIMITATIONS),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }

    # Fail closed if signing is misconfigured; otherwise sign if enabled, or remain honestly unsigned.
    signing_ctx = load_configured_signing_context()
    signature_block: dict[str, Any] | None = None
    if signing_ctx is not None:
        raw_sig = signing_ctx.private_key.sign(_canonical_json_bytes(payload))
        signature_block = {
            "algorithm": PACKAGE_SIGNING_ALGORITHM,
            "key_id": signing_ctx.key_id,
            "public_key_sha256": signing_ctx.public_key_sha256,
            "signature_b64": base64.b64encode(raw_sig).decode("ascii"),
        }

    return {
        "payload": payload,
        "signature": signature_block,
    }


def verify_closure_certificate(
    raw_bytes: bytes,
    *,
    public_key_pem: bytes | None = None,
    trust_anchor: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Independently verify a portable closure certificate without trusting frontend state."""
    if len(raw_bytes) > MAX_CERTIFICATE_BYTES:
        return {
            "status": "verification_unavailable",
            "reason": "Certificate exceeds maximum allowed size.",
            "signed": False,
        }

    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {
            "status": "verification_unavailable",
            "reason": "Malformed JSON certificate.",
            "signed": False,
        }

    if not isinstance(doc, dict) or not isinstance(doc.get("payload"), dict):
        return {
            "status": "verification_unavailable",
            "reason": "Missing certificate payload.",
            "signed": False,
        }

    payload = doc["payload"]
    if payload.get("certificate_version") != CERTIFICATE_VERSION:
        return {
            "status": "unsupported_version",
            "reason": f"Unsupported certificate version: {payload.get('certificate_version')!r}",
            "signed": doc.get("signature") is not None,
        }

    snapshot = payload.get("snapshot")
    recorded_sha = str(payload.get("snapshot_sha256") or "")
    if payload.get("snapshot_version") != 1 or not isinstance(snapshot, dict) or len(recorded_sha) != 64:
        return {
            "status": "snapshot_mismatch",
            "reason": "Missing or invalid canonical snapshot.",
            "signed": doc.get("signature") is not None,
        }

    computed_sha = hashlib.sha256(_canonical_json_bytes(snapshot)).hexdigest()
    if not hmac.compare_digest(computed_sha, recorded_sha):
        return {
            "status": "snapshot_mismatch",
            "reason": "Canonical snapshot SHA-256 mismatch.",
            "snapshot_sha256": recorded_sha,
            "computed_sha256": computed_sha,
            "signed": doc.get("signature") is not None,
        }

    # Internal consistency between certificate fields and snapshot
    if (
        payload.get("case_id") != snapshot.get("case_id")
        or payload.get("closed_at") != snapshot.get("closed_at")
        or payload.get("signoff_note_id") != snapshot.get("signoff_note_id")
    ):
        return {
            "status": "snapshot_mismatch",
            "reason": "Certificate metadata is inconsistent with canonical snapshot.",
            "signed": doc.get("signature") is not None,
        }

    # Evidence reference completeness
    ev_refs = payload.get("evidence_references")
    snap_ev_ids = set(snapshot.get("evidence_ids") or [])
    incomplete_evidence = False
    if not isinstance(ev_refs, list):
        incomplete_evidence = True
    else:
        ref_ids = {r.get("evidence_id") for r in ev_refs if isinstance(r, dict)}
        if not snap_ev_ids.issubset(ref_ids):
            incomplete_evidence = True
        for r in ev_refs:
            if not isinstance(r, dict) or r.get("integrity_state") != "recorded" or not isinstance(r.get("sha256"), str) or len(r["sha256"]) != 64:
                incomplete_evidence = True

    # Cryptographic signature verification when present
    sig_block = doc.get("signature")
    if sig_block is not None:
        if not isinstance(sig_block, dict) or sig_block.get("algorithm") != PACKAGE_SIGNING_ALGORITHM:
            return {
                "status": "verification_unavailable",
                "reason": "Unsupported or malformed signature algorithm.",
                "signed": True,
            }

        pub_key: Ed25519PublicKey | None = None
        trust_status = "unknown_key"
        issuer_name = None
        anchor_status = None

        if trust_anchor is not None:
            anchor_status = trust_anchor.get("status")
            issuer_name = trust_anchor.get("issuer_name")
            if anchor_status == "revoked":
                return {
                    "status": "signature_revoked_key",
                    "trust_status": "revoked",
                    "reason": trust_anchor.get("revocation_reason") or "Signing key has been revoked.",
                    "signed": True,
                    "key_id": sig_block.get("key_id"),
                    "issuer_name": issuer_name,
                }
            try:
                loaded = load_pem_public_key(str(trust_anchor.get("public_key_pem") or "").encode("utf-8"))
                if isinstance(loaded, Ed25519PublicKey):
                    pub_key = loaded
                    trust_status = "trusted_retired" if anchor_status == "retired" else "trusted_active"
            except Exception:
                pub_key = None

        if pub_key is None and public_key_pem is not None:
            try:
                loaded = load_pem_public_key(public_key_pem)
                if isinstance(loaded, Ed25519PublicKey):
                    pub_key = loaded
                    trust_status = "untrusted_supplied_key"
            except Exception:
                return {
                    "status": "verification_unavailable",
                    "trust_status": "unknown_key",
                    "reason": "Provided public key PEM is invalid.",
                    "signed": True,
                }
        elif pub_key is None:
            try:
                ctx = load_configured_signing_context()
                if ctx is not None and ctx.key_id == sig_block.get("key_id"):
                    pub_key = ctx.private_key.public_key()
                    trust_status = "trusted_active"
            except PackageSigningConfigError:
                pub_key = None

        if pub_key is None:
            return {
                "status": "verification_unavailable",
                "trust_status": "unknown_key",
                "reason": "No matching Ed25519 public key available to verify signature.",
                "signed": True,
                "key_id": sig_block.get("key_id"),
            }

        try:
            sig_bytes = base64.b64decode(str(sig_block.get("signature_b64") or ""), validate=True)
            pub_key.verify(sig_bytes, _canonical_json_bytes(payload))
        except (InvalidSignature, ValueError):
            return {
                "status": "signature_invalid",
                "trust_status": "invalid",
                "reason": "Ed25519 signature verification failed.",
                "signed": True,
                "key_id": sig_block.get("key_id"),
            }

        if incomplete_evidence:
            status = "incomplete_evidence_references"
        elif trust_status == "untrusted_supplied_key":
            status = "signature_valid_untrusted_key"
        elif trust_status == "trusted_retired":
            status = "signature_valid_retired_key"
        else:
            status = "verified"

        return {
            "status": status,
            "trust_status": trust_status,
            "signed": True,
            "key_id": sig_block.get("key_id"),
            "issuer_name": issuer_name,
            "case_id": payload.get("case_id"),
            "certificate_id": payload.get("certificate_id"),
            "snapshot_sha256": recorded_sha,
        }

    status = "incomplete_evidence_references" if incomplete_evidence else "verified_integrity_unsigned"
    return {
        "status": status,
        "trust_status": "unsigned",
        "signed": False,
        "case_id": payload.get("case_id"),
        "certificate_id": payload.get("certificate_id"),
        "snapshot_sha256": recorded_sha,
    }
