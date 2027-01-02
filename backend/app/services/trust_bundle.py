"""Offline Trust Bundle Distribution & Standalone Certificate Verification (Phase 12.14).

Enables external/offline verifiers to validate VeriShade closure certificates
against a signed, versioned trust bundle without depending on the live backend,
while preserving strict separation between signature validity, issuer trust
(established via out-of-band root fingerprint), and evidence byte identity.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from app.services.closure_certificate import verify_closure_certificate
from app.services.package_signing import (
    PACKAGE_SIGNING_ALGORITHM,
    PackageSigningConfigError,
    load_configured_signing_context,
)
from app.services.trust_anchors import TrustAnchorError, parse_ed25519_public_key_pem

TRUST_BUNDLE_VERSION = 1
MAX_BUNDLE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_EVIDENCE_FILE_BYTES = 100 * 1024 * 1024  # 100 MiB
MAX_EVIDENCE_TOTAL_BYTES = 500 * 1024 * 1024  # 500 MiB


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


async def build_trust_bundle(db: Any, *, issuer_id: str = "verishade-deployment") -> dict[str, Any]:
    """Build a deterministic, optionally Ed25519-signed portable trust bundle."""
    col = getattr(db, "trust_anchors", None)
    raw_docs = await col.find({}).to_list(length=None) if col is not None else []
    anchors = []
    for d in sorted(raw_docs, key=lambda x: str(x.get("key_id") or "")):
        anchors.append({
            "key_id": d.get("key_id"),
            "algorithm": d.get("algorithm", PACKAGE_SIGNING_ALGORITHM),
            "public_key_pem": d.get("public_key_pem"),
            "public_key_sha256": d.get("public_key_sha256"),
            "issuer_name": d.get("issuer_name"),
            "status": d.get("status"),
            "activated_at": d.get("activated_at"),
            "retired_at": d.get("retired_at"),
            "revoked_at": d.get("revoked_at"),
            "revocation_reason": d.get("revocation_reason"),
        })

    manifest = {
        "bundle_version": TRUST_BUNDLE_VERSION,
        "issuer_id": issuer_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "anchors": anchors,
    }
    manifest_sha256 = hashlib.sha256(_canonical_json_bytes(manifest)).hexdigest()

    signing_ctx = load_configured_signing_context()
    signature_block: dict[str, Any] | None = None
    if signing_ctx is not None:
        raw_sig = signing_ctx.private_key.sign(_canonical_json_bytes(manifest))
        signature_block = {
            "algorithm": PACKAGE_SIGNING_ALGORITHM,
            "key_id": signing_ctx.key_id,
            "public_key_sha256": signing_ctx.public_key_sha256,
            "signature_b64": base64.b64encode(raw_sig).decode("ascii"),
        }

    return {
        "manifest": manifest,
        "manifest_sha256": manifest_sha256,
        "signature": signature_block,
    }


def verify_trust_bundle(
    raw_bytes: bytes,
    *,
    expected_root_fingerprint: str | None = None,
    public_key_pem: bytes | None = None,
) -> dict[str, Any]:
    """Verify a portable trust bundle without modifying any server state."""
    if len(raw_bytes) > MAX_BUNDLE_BYTES:
        return {"status": "verification_unavailable", "reason": "Trust bundle exceeds maximum size."}

    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"status": "verification_unavailable", "reason": "Malformed JSON trust bundle."}

    if not isinstance(doc, dict) or not isinstance(doc.get("manifest"), dict):
        return {"status": "verification_unavailable", "reason": "Missing bundle manifest."}

    manifest = doc["manifest"]
    if manifest.get("bundle_version") != TRUST_BUNDLE_VERSION:
        return {"status": "unsupported_bundle_version", "reason": f"Unsupported bundle version: {manifest.get('bundle_version')!r}"}

    recorded_sha = str(doc.get("manifest_sha256") or "")
    computed_sha = hashlib.sha256(_canonical_json_bytes(manifest)).hexdigest()
    if len(recorded_sha) == 64 and not hmac.compare_digest(computed_sha, recorded_sha):
        return {"status": "bundle_signature_invalid", "reason": "Manifest SHA-256 mismatch."}

    anchors = manifest.get("anchors")
    if not isinstance(anchors, list):
        return {"status": "verification_unavailable", "reason": "Invalid anchors list."}

    seen_ids: set[str] = set()
    anchors_by_id: dict[str, dict[str, Any]] = {}
    for a in anchors:
        if not isinstance(a, dict) or not a.get("key_id"):
            return {"status": "verification_unavailable", "reason": "Malformed anchor entry."}
        kid = str(a["key_id"])
        if kid in seen_ids:
            return {"status": "verification_unavailable", "reason": f"Duplicate key_id in bundle: {kid}"}
        seen_ids.add(kid)
        try:
            _, fp = parse_ed25519_public_key_pem(str(a.get("public_key_pem") or "").encode("utf-8"))
        except TrustAnchorError:
            return {"status": "verification_unavailable", "reason": f"Invalid Ed25519 PEM for key {kid}."}
        if a.get("public_key_sha256") and not hmac.compare_digest(fp, str(a["public_key_sha256"])):
            return {"status": "verification_unavailable", "reason": f"Fingerprint mismatch for key {kid}."}
        anchors_by_id[kid] = a

    sig_block = doc.get("signature")
    if sig_block is None:
        return {
            "status": "bundle_unsigned",
            "signed": False,
            "anchors_by_id": anchors_by_id,
            "manifest_sha256": computed_sha,
        }

    if not isinstance(sig_block, dict) or sig_block.get("algorithm") != PACKAGE_SIGNING_ALGORITHM:
        return {"status": "verification_unavailable", "reason": "Unsupported bundle signature algorithm."}

    signer_kid = str(sig_block.get("key_id") or "")
    signer_anchor = anchors_by_id.get(signer_kid)
    if signer_anchor and signer_anchor.get("status") == "revoked":
        return {"status": "bundle_signing_key_revoked", "signed": True, "key_id": signer_kid}

    pub_key: Ed25519PublicKey | None = None
    trusted_by_root = False

    if public_key_pem is not None:
        try:
            pub_key, fp = parse_ed25519_public_key_pem(public_key_pem)
            if expected_root_fingerprint and hmac.compare_digest(fp, expected_root_fingerprint.strip().lower()):
                trusted_by_root = True
        except TrustAnchorError:
            return {"status": "verification_unavailable", "reason": "Invalid supplied public key PEM."}
    elif expected_root_fingerprint and signer_anchor:
        if hmac.compare_digest(str(signer_anchor.get("public_key_sha256") or ""), expected_root_fingerprint.strip().lower()):
            pub_key, _ = parse_ed25519_public_key_pem(str(signer_anchor["public_key_pem"]).encode("utf-8"))
            trusted_by_root = True
    else:
        try:
            ctx = load_configured_signing_context()
            if ctx is not None and ctx.key_id == signer_kid:
                pub_key = ctx.private_key.public_key()
                trusted_by_root = True
        except PackageSigningConfigError:
            pub_key = None

    if pub_key is None:
        return {"status": "bundle_unknown_issuer", "signed": True, "key_id": signer_kid}

    try:
        sig_bytes = base64.b64decode(str(sig_block.get("signature_b64") or ""), validate=True)
        pub_key.verify(sig_bytes, _canonical_json_bytes(manifest))
    except (InvalidSignature, ValueError):
        return {"status": "bundle_signature_invalid", "signed": True, "key_id": signer_kid}

    return {
        "status": "bundle_verified_trusted" if trusted_by_root else "bundle_verified_untrusted_key",
        "signed": True,
        "key_id": signer_kid,
        "anchors_by_id": anchors_by_id,
        "manifest_sha256": computed_sha,
    }


def verify_certificate_offline(
    cert_bytes: bytes,
    bundle_bytes: bytes,
    *,
    expected_root_fingerprint: str | None = None,
    public_key_pem: bytes | None = None,
) -> dict[str, Any]:
    """Verify a closure certificate offline against an imported trust bundle."""
    bundle_res = verify_trust_bundle(
        bundle_bytes,
        expected_root_fingerprint=expected_root_fingerprint,
        public_key_pem=public_key_pem,
    )
    if bundle_res["status"] not in ("bundle_verified_trusted", "bundle_verified_untrusted_key", "bundle_unsigned"):
        return {
            "status": "verification_unavailable",
            "bundle_verification": bundle_res,
            "certificate_verification": None,
            "evidence_byte_verification": "not_supplied",
        }

    anchors_by_id = bundle_res.get("anchors_by_id") or {}
    resolved_anchor = None
    try:
        cert_doc = json.loads(cert_bytes.decode("utf-8"))
        sig = cert_doc.get("signature") if isinstance(cert_doc, dict) else None
        kid = sig.get("key_id") if isinstance(sig, dict) else None
        if isinstance(kid, str) and kid in anchors_by_id:
            resolved_anchor = anchors_by_id[kid]
    except Exception:
        resolved_anchor = None

    cert_res = verify_closure_certificate(cert_bytes, trust_anchor=resolved_anchor)
    return {
        "status": cert_res.get("status"),
        "bundle_verification": {k: v for k, v in bundle_res.items() if k != "anchors_by_id"},
        "certificate_verification": cert_res,
        "evidence_byte_verification": "not_supplied",
        "epistemic_note": "Offline verification checks signature, bundle trust, and snapshot digest; evidence bytes were not supplied.",
    }


def _stream_sha256(path: Path, max_bytes: int) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("File exceeds maximum allowed size.")
            h.update(chunk)
    return h.hexdigest(), total


def verify_evidence_directory(
    cert_bytes: bytes,
    evidence_dir: Path,
    *,
    manifest_path: Path | None = None,
    max_file_bytes: int = MAX_EVIDENCE_FILE_BYTES,
    max_total_bytes: int = MAX_EVIDENCE_TOTAL_BYTES,
) -> dict[str, Any]:
    """Stream-verify supplied evidence files against certificate evidence_references."""
    try:
        cert_doc = json.loads(cert_bytes.decode("utf-8"))
        refs = (cert_doc.get("payload") or {}).get("evidence_references") or []
    except Exception:
        return {"evidence_byte_verification": "incomplete", "evidence_items": [], "reason": "Invalid certificate payload."}

    if not evidence_dir.is_dir():
        return {"evidence_byte_verification": "incomplete", "evidence_items": [], "reason": "Evidence directory not found."}

    base_dir = evidence_dir.resolve(strict=True)
    m_path = manifest_path or (base_dir / "evidence_manifest.json")
    mappings: dict[str, str] = {}
    duplicate_ids: set[str] = set()
    if m_path.is_file():
        try:
            raw_m = json.loads(m_path.read_bytes().decode("utf-8"))
            raw_list = raw_m.get("mappings") if isinstance(raw_m, dict) else None
            if isinstance(raw_list, list):
                for item in raw_list:
                    if not isinstance(item, dict) or not item.get("evidence_id") or not item.get("path"):
                        continue
                    eid = str(item["evidence_id"])
                    if eid in mappings:
                        duplicate_ids.add(eid)
                    mappings[eid] = str(item["path"])
            elif isinstance(raw_m.get("files"), dict):
                mappings = {str(k): str(v) for k, v in raw_m["files"].items()}
        except Exception:
            return {"evidence_byte_verification": "incomplete", "evidence_items": [], "reason": "Malformed evidence_manifest.json."}

    items = []
    total_bytes = 0
    any_mismatch = False
    any_incomplete = False

    for ref in refs:
        eid = str(ref.get("evidence_id") or "")
        expected_sha = ref.get("sha256")
        if eid in duplicate_ids:
            any_incomplete = True
            items.append({"evidence_id": eid, "status": "invalid_mapping"})
            continue

        rel_path = mappings.get(eid)
        if not rel_path:
            any_incomplete = True
            items.append({"evidence_id": eid, "status": "missing"})
            continue

        p = Path(rel_path)
        if p.is_absolute() or ".." in p.parts:
            any_incomplete = True
            items.append({"evidence_id": eid, "status": "invalid_mapping"})
            continue

        candidate = base_dir / p
        if candidate.is_symlink():
            any_incomplete = True
            items.append({"evidence_id": eid, "status": "invalid_mapping"})
            continue
        try:
            resolved = candidate.resolve(strict=True)
            if not resolved.is_relative_to(base_dir) or not resolved.is_file():
                any_incomplete = True
                items.append({"evidence_id": eid, "status": "invalid_mapping"})
                continue
        except OSError:
            any_incomplete = True
            items.append({"evidence_id": eid, "status": "missing"})
            continue

        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            any_incomplete = True
            items.append({"evidence_id": eid, "status": "digest_unavailable"})
            continue

        try:
            computed_sha, size = _stream_sha256(resolved, max_file_bytes)
            total_bytes += size
            if total_bytes > max_total_bytes:
                raise ValueError("Aggregate evidence size exceeds limit.")
        except (OSError, ValueError):
            any_incomplete = True
            items.append({"evidence_id": eid, "status": "unreadable"})
            continue

        if hmac.compare_digest(computed_sha, expected_sha):
            items.append({"evidence_id": eid, "status": "verified", "sha256": computed_sha})
        else:
            any_mismatch = True
            items.append({"evidence_id": eid, "status": "digest_mismatch", "expected_sha256": expected_sha, "computed_sha256": computed_sha})

    if not refs:
        agg = "no_evidence_references"
    elif any_mismatch:
        agg = "mismatch"
    elif any_incomplete:
        agg = "incomplete"
    else:
        agg = "verified"

    return {
        "evidence_byte_verification": agg,
        "evidence_items": items,
    }
