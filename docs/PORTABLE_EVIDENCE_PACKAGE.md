# VeriShade AI — Portable Forensic Evidence Package Specification (Stages 8.3, 9.5, 9.6 & 9.7)

## Overview

VeriShade AI exports active, owner-authorized cases into a deterministic, self-contained **Portable Forensic Evidence Package** (`.zip`) that can be transferred outside VeriShade and verified completely offline using only the Python 3 standard library.

- **Format Identifier:** `verishade.evidence_package`
- **Schema Version:** `1.0`
- **Integrity Levels:**
  - `level_1_sha256` *(default when signing is not configured)*: Canonical SHA-256 digests and exact uncompressed byte lengths recorded in `manifest.json` (`signature: null`).
  - `level_2_ed25519` *(opt-in when an Ed25519 PKCS#8 private key is configured)*: Level 1 SHA-256 checks **plus** a detached RFC 8032 Ed25519 signature (`manifest.sig`) over the exact canonical UTF-8 bytes of `manifest.json`.

## Package Structure

All paths are strictly relative, normalized POSIX paths. User-supplied uploaded filenames are never used as archive paths.

```text
verishade-case-<case_id>-evidence-package.zip
├── manifest.json
├── manifest.sig                     (present ONLY when integrity_level = "level_2_ed25519")
├── README_VERIFICATION.txt
├── validation_disclosure.json       (Stage 9.5 scientific & calibration limitations disclosure)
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

### Canonical `manifest.json` & Optional Detached `manifest.sig`

- `manifest.json` is serialized as UTF-8 JSON with `sort_keys=True` and compact separators (`(",", ":")`), listing every non-manifest data file (`README_VERIFICATION.txt`, `case/case.json`, `validation_disclosure.json`, and evidence files) in sorted `path` order with `path`, `sha256`, `size_bytes`, `role`, `content_type`, and optional `investigation_id`.
- On Level 1 exports, `manifest.json` sets `"integrity_level": "level_1_sha256"` and `"signature": null`.
- On Level 2 exports, `manifest.json` sets `"integrity_level": "level_2_ed25519"` and embeds `"signature": {"algorithm": "Ed25519", "key_id": ..., "public_key_sha256": ..., "signature_file": "manifest.sig"}`. The detached `manifest.sig` envelope contains exact-key JSON metadata (`algorithm`, `key_id`, `manifest_sha256`, `public_key_sha256`, `signature_b64`, `signed_file: "manifest.json"`) signed over the exact raw bytes of `manifest.json`.

## API Endpoints

### `POST /api/v1/cases/{case_id}/export-package`

- **Authentication & Security:** Requires authenticated session cookie plus CSRF token (`X-CSRF-Token`) and trusted `Origin` header.
- **Authorization:** Verifies authenticated owner access (`404` + `case.access_denied` audit log for missing/non-owned cases) and active case status (`400` for `archived`/inactive cases; `422` for malformed `case_id`).
- **Vault & Key Integrity:** Retrieves every recorded artifact strictly through `retrieve_verified_artifact` (verifying SHA-256 against the vault) and loads any configured signing key fail-closed (`500` on malformed, encrypted, conflicting, or non-Ed25519 key configuration—never silently downgrading Level 2 to Level 1).
- **Resource Limits:** Caps exports at `100` investigations, `500` archive entries, `50 MiB` per file, and `200 MiB` total uncompressed bytes (`413` if exceeded). Streams from a bounded temporary file deleted on both success and failure.
- **Response Headers:**
  - `Content-Type: application/zip`
  - `Content-Disposition: attachment; filename="verishade-case-<case_id>-evidence-package.zip"`
  - `Cache-Control: no-store`
  - `X-Content-Type-Options: nosniff`
  - `X-VeriShade-Package-Id: <uuid>`
  - `X-VeriShade-Manifest-SHA256: <64-hex-sha256>`
  - `X-VeriShade-Integrity-Level: level_1_sha256 | level_2_ed25519`
  - `X-VeriShade-Signing-Key-SHA256: <64-hex-sha256>` *(present on Level 2 exports)*

### `GET /api/v1/forensics/package-signing` *(Stage 9.7)*

- **Authentication:** Requires authenticated session (`Depends(get_current_user)`, `401` if unauthenticated).
- **Behavior:** Returns read-only signing status (`disabled`, `enabled`, or `misconfigured` with HTTP `200`), `integrity_level`, `algorithm`, `key_id`, `public_key_sha256`, `public_key_pem_available`, safe diagnostic summary when misconfigured, and boundary limitations. Never exposes private key material or filesystem paths.

### `GET /api/v1/forensics/package-signing/public-key` *(Stage 9.7)*

- **Authentication:** Requires authenticated session (`Depends(get_current_user)`, `401` if unauthenticated).
- **Behavior:**
  - When Level 2 signing is enabled: returns RFC 8410 Ed25519 SubjectPublicKeyInfo PEM (`Content-Type: application/x-pem-file; charset=utf-8`), safe `Content-Disposition` attachment filename, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-VeriShade-Signing-Key-Id`, and `X-VeriShade-Signing-Key-SHA256`.
  - When signing is disabled: returns HTTP `404`.
  - When signing is misconfigured: fails closed with HTTP `500` and a static non-sensitive error message.

## Offline Verification (`scripts/verify_evidence_package.py`)

Run the standalone stdlib-only verifier with zero network access and zero third-party or VeriShade imports (works under `python -S`):

```bash
# Level 1 (or inspecting Level 1 consistency)
python scripts/verify_evidence_package.py path/to/package.zip
python scripts/verify_evidence_package.py path/to/package.zip --json

# Level 2 Ed25519 signature verification (with downloaded/pinned SPKI public key PEM)
python scripts/verify_evidence_package.py path/to/package.zip --public-key pubkey.pem --require-signature --json
```

Exit codes:
- `0`: Package passed all structural, schema, size, SHA-256, and (when Level 2 / requested) Ed25519 signature checks.
- `1`: One or more structural, schema, archive-safety, SHA-256, downgrade, or signature failures detected.

### Verifier Safety & Strict Ed25519 Acceptance Policy

- **Never extracts to disk:** Streams archive entries strictly in memory, rejecting traversal (`..`), absolute paths, backslashes, control characters, symlinks/special files, directory entries, duplicate archive/manifest paths, and ZIP bombs.
- **Strict JSON & PEM parsing:** Rejects duplicate JSON object keys, `NaN`/`Infinity`, unexpected envelope fields, non-canonical base64 padding, `signature != null` on Level 1 manifests, and multi-block / trailing-garbage PEM files.
- **Downgrade protection:** Supplying `--public-key` or `--require-signature` against an unsigned `level_1_sha256` package fails closed (`status="unsigned_package"`, exit `1`). Supplying `--public-key` is mandatory for `level_2_ed25519` packages (`status="unverified_no_public_key"` if omitted).
- **Strict Ed25519 mathematical checks:** Enforces RFC 8032 Section 5.1.7 (`[S]B == R + [h]A`), canonical scalar `0 <= S < L`, canonical coordinates (`y < p`, rejecting negative-zero `x = 0, sign = 1` and off-curve points), and strict small-order/identity rejection (`[8]P == O`) for **both** public key `A` and commitment `R`.

## Deployment Configuration & Secret Mounting

Configure opt-in Level 2 signing via:
- `VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE` *(recommended for Docker/production)*: Mount an unencrypted PKCS#8 Ed25519 private key PEM file read-only into the backend container (e.g., `/run/secrets/package_signing_ed25519.pem`) and set `VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE` to that container-visible path. Never mount private keys into the frontend container or bake keys into Docker images or Git.
- `VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM`: Alternative inline PKCS#8 PEM via secret manager / runtime env var (mutually exclusive with `_FILE`).
- `VERISHADE_PACKAGE_SIGNING_KEY_ID`: Optional safe identifier (`^[A-Za-z0-9._:@/-]{1,64}$`; defaults to `ed25519-<first-16-hex-of-public-key-sha256>`).

## Trust Boundaries & Documented Limitations

1. **Package integrity ≠ Media authenticity:** Neither Level 1 SHA-256 consistency nor Level 2 Ed25519 signing proves original media authenticity, authorship, unedited capture, legal admissibility, or legal chain-of-custody validity.
2. **Out-of-band public-key provenance:** A Level 2 signature attests only that `manifest.json` has not changed since signing by the holder of the corresponding private key. Investigators must establish public-key ownership and compare `X-VeriShade-Signing-Key-SHA256` out of band.
3. **Key rotation & revocation scope:** VeriShade currently supports one active server signing key per deployment and does not include automated key rotation history logs, revocation lists (CRL/OCSP), HSM/KMS integration, or RFC 3161 trusted timestamping. Re-verifying historical Level 2 packages after a key rotation requires archiving the prior public key PEM separately.

## Rollback Boundary

Stages 8.3, 9.5, 9.6, and 9.7 are additive and read-only with respect to persisted forensic evidence: zero MongoDB schema migrations, zero changes to trust-scoring or analyzer algorithms, and zero breaking changes to existing case/investigation endpoints. Disabling `VERISHADE_PACKAGE_SIGNING_*` immediately restores unsigned Level 1 exports without affecting persisted cases, analyses, or vault artifacts.
