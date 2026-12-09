# VeriShade AI — Portable Forensic Evidence Package Specification (Stage 8.3)

## Overview

VeriShade AI exports active, owner-authorized cases into a self-contained **Portable Forensic Evidence Package** (`.zip`) that can be transferred outside VeriShade and verified offline using only the Python 3 standard library.

- **Format Identifier:** `verishade.evidence_package`
- **Schema Version:** `1.0`
- **Integrity Level:** `level_1_sha256` (mandatory Level 1 release)
- **Level 2 Signing:** Ed25519 detached signing is intentionally deferred (`signature: null` is reserved in `manifest.json` so signing can be added in a future schema version without breaking Level 1 packages).

## Package Structure

All paths are strictly relative, normalized POSIX paths. User-supplied uploaded filenames are never used as archive paths.

```text
verishade-case-<case_id>-evidence-package.zip
├── manifest.json
├── README_VERIFICATION.txt
├── case/
│   └── case.json
└── evidence/
    └── <investigation_id>/
        ├── analysis.json
        └── artifacts/
            ├── original.<ext>           (when retained in vault)
            ├── preview.jpg              (when present in vault)
            ├── ela.png                  (when present in vault)
            ├── noise_residual.png       (when present in vault)
            └── copy_move_overlay.png    (when present in vault)
```

### Canonical `manifest.json`

Serialized as UTF-8 JSON with `sort_keys=True` and compact separators (`(",", ":")`), listing every non-manifest file in sorted `path` order with:
- `path`: safe relative POSIX path
- `sha256`: 64-character lowercase SHA-256 hex digest
- `size_bytes`: exact uncompressed byte length
- `role`: semantic role (`verification_instructions`, `case_metadata`, `evidence_analysis`, `artifact_<kind>`)
- `content_type`: MIME type
- `investigation_id`: present on evidence and artifact entries

## API Endpoint

### `POST /api/v1/cases/{case_id}/export-package`

- **Authentication & Security:** Requires authenticated session cookie plus CSRF token (`X-CSRF-Token`) and trusted `Origin` header (standard VeriShade POST protections).
- **Authorization:** Verifies authenticated owner access (`404` + `case.access_denied` audit log for missing/non-owned cases) and active case status (`400` for `archived`/inactive cases; `422` for malformed `case_id`).
- **Vault Integrity:** Retrieves every recorded artifact strictly through `retrieve_verified_artifact` (verifying SHA-256 against the vault). Fails closed (`500`/`503`) on missing or tampered vault artifacts rather than silently omitting evidence.
- **Resource Limits:** Caps exports at `100` investigations, `500` archive entries, `50 MiB` per file, and `200 MiB` total uncompressed bytes (`413` if exceeded). Streams from a bounded temporary file that is deleted on both success and failure.
- **Response Headers:**
  - `Content-Type: application/zip`
  - `Content-Disposition: attachment; filename="verishade-case-<case_id>-evidence-package.zip"`
  - `Cache-Control: no-store`
  - `X-Content-Type-Options: nosniff`
  - `X-VeriShade-Package-Id: <uuid>`
  - `X-VeriShade-Manifest-SHA256: <64-hex-sha256>`

## Offline Verification

Run the standalone verifier with zero network access and zero third-party or VeriShade dependencies:

```bash
python scripts/verify_evidence_package.py path/to/package.zip
python scripts/verify_evidence_package.py path/to/package.zip --json
```

Exit codes:
- `0`: Package passed all structural, schema, size, and SHA-256 checks.
- `1`: One or more integrity, structural, schema, or resource-limit failures detected.

The verifier never extracts files to disk and rejects:
- Path traversal (`..`), absolute paths, backslashes, control characters, and directory entries.
- Symlinks and special files.
- Duplicate archive paths or duplicate manifest paths.
- ZIP bombs (entry count, single-file size, cumulative uncompressed size, and compression ratio limits enforced on both headers and streamed reads).
- Missing, modified (SHA-256 mismatch), size-mismatched, or unexpected archive files.

## Important Limitations

1. Level 1 verification establishes **internal consistency** between packaged files and `manifest.json` only.
2. Because Level 1 packages are unsigned, compare `manifest_sha256` against an independent record (such as the `X-VeriShade-Manifest-SHA256` response header or audit record) to detect coordinated modification of both files and `manifest.json`.
3. Package integrity does **not** prove media authenticity, authorship, or chain-of-custody validity.

## Rollback Boundary

Stage 8.3 is purely additive and read-only with respect to persisted evidence: zero MongoDB schema migrations, zero changes to trust scoring, and zero modifications to existing endpoints. Reverting the Stage 8.3 PR cleanly removes package export and the offline verifier without affecting persisted cases, analyses, or vault artifacts.
