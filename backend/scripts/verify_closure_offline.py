#!/usr/bin/env python3
"""Standalone Offline Closure Certificate Verifier (Phase 12.15).

Verifies a VeriShade portable closure certificate against a trust bundle
without requiring a running VeriShade server, MongoDB, Redis, or frontend.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from app.services.closure_certificate import MAX_CERTIFICATE_BYTES
from app.services.trust_bundle import MAX_BUNDLE_BYTES, verify_certificate_offline, verify_evidence_directory

_EXIT_CODES = {
    "verified": 0,
    "signature_valid_retired_key": 0,
    "verified_integrity_unsigned": 0,
    "signature_invalid": 2,
    "snapshot_mismatch": 2,
    "bundle_signature_invalid": 2,
    "signature_revoked_key": 3,
    "bundle_signing_key_revoked": 3,
    "signature_valid_untrusted_key": 4,
    "bundle_unknown_issuer": 4,
}


def _read_bounded(path: Path, max_bytes: int, label: str) -> bytes:
    if not path.is_file():
        raise FileNotFoundError(f"{label} file not found: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes).")
    return path.read_bytes()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a VeriShade closure certificate offline against a trust bundle."
    )
    parser.add_argument("--certificate", required=True, help="Path to closure certificate JSON file.")
    parser.add_argument("--trust-bundle", required=True, help="Path to trust bundle JSON file.")
    parser.add_argument(
        "--expected-root-fingerprint",
        default=None,
        help="Optional out-of-band SHA-256 fingerprint of the trusted root Ed25519 public key.",
    )
    parser.add_argument("--evidence-dir", default=None, help="Optional directory containing exported evidence files.")
    parser.add_argument("--evidence-manifest", default=None, help="Optional path to evidence_manifest.json.")
    parser.add_argument("--json", action="store_true", help="Output structured JSON report.")
    args = parser.parse_args(argv)

    try:
        cert_bytes = _read_bounded(Path(args.certificate), MAX_CERTIFICATE_BYTES, "Certificate")
        bundle_bytes = _read_bounded(Path(args.trust_bundle), MAX_BUNDLE_BYTES, "Trust bundle")
    except (FileNotFoundError, ValueError, OSError) as exc:
        err_report = {
            "status": "verification_unavailable",
            "reason": str(exc),
            "evidence_byte_verification": "not_supplied",
        }
        if args.json:
            print(json.dumps(err_report, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 5

    report = verify_certificate_offline(
        cert_bytes,
        bundle_bytes,
        expected_root_fingerprint=args.expected_root_fingerprint,
    )
    if args.evidence_dir:
        ev_res = verify_evidence_directory(
            cert_bytes,
            Path(args.evidence_dir),
            manifest_path=Path(args.evidence_manifest) if args.evidence_manifest else None,
        )
        report["evidence_byte_verification"] = ev_res["evidence_byte_verification"]
        report["evidence_items"] = ev_res["evidence_items"]
        if ev_res["evidence_byte_verification"] == "verified":
            report["epistemic_note"] = (
                "Offline verification checked signature, bundle trust, snapshot digest, and evidence-file SHA-256 bytes; "
                "hashes establish byte identity, not image authenticity."
            )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        cert_ver = report.get("certificate_verification") or {}
        bundle_ver = report.get("bundle_verification") or {}
        print("=== VeriShade Offline Closure Certificate Verification ===")
        print(f"Overall Status       : {report.get('status')}")
        print(f"Bundle Integrity     : {bundle_ver.get('status')}")
        print(f"Issuer Trust         : {cert_ver.get('trust_status', 'unknown')}")
        print(f"Signing Key ID       : {cert_ver.get('key_id') or 'none (unsigned)'}")
        print(f"Snapshot SHA-256     : {cert_ver.get('snapshot_sha256') or 'unavailable'}")
        print(f"Evidence Bytes       : {report.get('evidence_byte_verification')}")
        print(f"Epistemic Note       : {report.get('epistemic_note')}")

    status = str(report.get("status") or "verification_unavailable")
    if status == "verification_unavailable":
        bundle_status = str((report.get("bundle_verification") or {}).get("status") or "")
        if bundle_status in _EXIT_CODES:
            return _EXIT_CODES[bundle_status]
    code = _EXIT_CODES.get(status, 5)
    if code == 0 and args.evidence_dir:
        ev_agg = report.get("evidence_byte_verification")
        if ev_agg == "mismatch":
            return 2
        if ev_agg not in ("verified", "no_evidence_references"):
            return 5
    return code


if __name__ == "__main__":
    raise SystemExit(main())
