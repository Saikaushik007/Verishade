# Offline Closure Certificate Verification Guide

VeriShade supports standalone offline verification of exported case closure certificates (`certificate_version: 1`) against signed trust bundles (`bundle_version: 1`) without requiring a running VeriShade server, MongoDB, or Redis.

## 1. Exporting Artifacts
1. **Closure Certificate**: Export from the Case Briefing Workspace (**Download closure certificate**) or `GET /api/v1/cases/{case_id}/closure-certificate`.
2. **Trust Bundle**: Export from `GET /api/v1/cases/trust-bundle`.
3. **Out-of-Band Root Fingerprint**: Obtain the SHA-256 fingerprint of the trusted Ed25519 root key through an independent channel (e.g., published issuer documentation).

## 2. Running the Standalone Verifier
```bash
python backend/scripts/verify_closure_offline.py \
  --certificate verishade-closure-certificate.json \
  --trust-bundle verishade-trust-bundle.json \
  --expected-root-fingerprint <64-hex-sha256> \
  --evidence-dir ./evidence_handoff \
  --json
```

### Evidence Handoff Directory & Manifest (`evidence_manifest.json`)
Place `evidence_manifest.json` inside `--evidence-dir` mapping each certificate `evidence_id` to a relative file path:
```json
{
  "mappings": [
    { "evidence_id": "ev-1", "path": "evidence/sample.jpg" }
  ]
}
```
Individual evidence states: `verified`, `digest_mismatch`, `missing`, `digest_unavailable`, `unreadable`, `invalid_mapping`.
Aggregate `evidence_byte_verification` is `verified` only when every referenced evidence item is `verified`.

## 3. Exit Codes & Verification States
- `0`: `verified` (active trusted key), `signature_valid_retired_key` (historical retired key), or `verified_integrity_unsigned` (unsigned, valid snapshot & evidence digests).
- `2`: `signature_invalid`, `snapshot_mismatch`, or `bundle_signature_invalid` (tampering detected).
- `3`: `signature_revoked_key` or `bundle_signing_key_revoked` (signing key revoked).
- `4`: `signature_valid_untrusted_key` or `bundle_unknown_issuer` (key not pinned/trusted).
- `5`: `verification_unavailable`, `unsupported_version`, `incomplete_evidence_references`, or malformed/oversized input.

## 4. Epistemic Boundaries
- Cryptographic verification establishes **byte identity** of the closure snapshot and **key identity** under the pinned trust bundle.
- It does **not** prove image authenticity, content truth, or that every forensic conclusion is correct.
- Offline certificate verification reports `evidence_byte_verification: "not_supplied"` when raw evidence files are not provided.
