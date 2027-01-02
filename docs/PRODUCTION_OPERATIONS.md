# VeriShade Production Operations Runbook

This runbook documents the verified operational controls and recommended manual procedures for a **controlled single-tenant** production deployment of VeriShade.

## 1. Environment Provisioning
- Provision dedicated host/VM or container orchestration with:
  - Python 3.11+ backend + background worker
  - MongoDB (with persistent volume and authentication enabled)
  - Redis (with persistent AOF/RDB if job durability is required)
  - Nginx reverse proxy terminating TLS

## 2. Secure Initial Configuration
Enforced by `Settings.validate_runtime()` in `backend/app/core/config.py` when `VERISHADE_ENV=production`:
- `VERISHADE_SECRET_KEY`: minimum 32 non-placeholder characters (fail-closed on startup if missing/weak).
- `CORS_ORIGINS`: explicit origin list; wildcard `*` is rejected.
- `VERISHADE_COOKIE_SECURE`: must be `true` (effective default in production).
- `VERISHADE_VAULT_BACKEND=s3`: requires `VERISHADE_S3_ACCESS_KEY_ID`, `VERISHADE_S3_SECRET_ACCESS_KEY`, and `VERISHADE_S3_VERIFY_TLS=true`.

## 3. Signing-Key Provisioning (Ed25519)
- Generate an Ed25519 private key in PKCS#8 PEM format offline or on the secure host:
  ```bash
  openssl genpkey -algorithm ED25519 -out verishade-signing-key.pem
  chmod 600 verishade-signing-key.pem
  ```
- Configure `VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE` (or `VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM`) on the backend only. Never expose private keys to the frontend or logs.
- Extract the public key and register it as an active trust anchor via `POST /api/v1/cases/trust-anchors` (requires `role="admin"`).
- Publish the SHA-256 fingerprint of the public key out-of-band to external verifiers.

## 4. Database Initialization & Indexes
- On startup, `MongoDB.connect()` runs `ensure_security_indexes()` (`backend/app/db/indexes.py`) and fails readiness if required unique/security indexes cannot be initialized.

## 5. Deployment Procedure
- Build and start services via `docker compose up -d --build`.
- Verify container healthchecks pass before routing external traffic.

## 6. Health Verification
- Liveness: `GET /health/live` (returns service status without secrets or credentials).
- Readiness: `GET /health/ready` and `GET /health` (verifies MongoDB/Redis readiness).

## 7. Backup and Restore
- **MongoDB Backup**:
  ```bash
  mongodump --uri="$MONGODB_URI" --archive=verishade-backup-$(date +%F).archive --gzip
  sha256sum verishade-backup-$(date +%F).archive > verishade-backup-$(date +%F).sha256
  ```
- **MongoDB Restore** (verify SHA-256 first):
  ```bash
  sha256sum -c verishade-backup-<date>.sha256
  mongorestore --uri="$MONGODB_URI" --archive=verishade-backup-<date>.archive --gzip
  ```
- **Artifact Vault**: back up the configured local vault directory or S3 bucket alongside MongoDB so `artifacts.original.sha256` references remain resolvable.

## 8. Key Rotation and Revocation
- **Rotation** (`POST /api/v1/cases/trust-anchors/rotate`, admin-only): retires the previous key (`status: "retired"`) and activates the new key, preserving verification of historical closure certificates.
- **Revocation** (`POST /api/v1/cases/trust-anchors/{key_id}/revoke`, admin-only): requires a written reason and marks the key `status: "revoked"`.

## 9. Incident Response
- If a signing key is suspected compromised:
  1. Immediately revoke the key via `POST /api/v1/cases/trust-anchors/{key_id}/revoke`.
  2. Remove/replace `VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_*` on the backend and restart.
  3. Export a fresh trust bundle (`GET /api/v1/cases/trust-bundle`) and notify external reviewers.

## 10. Recovery and Rollback
- Roll back application containers to the previous known-good image tag.
- Never rewrite or delete historical `closure_history` or `audit_logs` records during rollback.
