# VeriShade AI

**Investigate the evidence behind every digital image.**

VeriShade AI is an evidence-based digital media investigation workspace that combines cryptographic file integrity, image forensics, offline C2PA Content Credentials verification, and opt-in cross-source web discovery into an explainable brief and PDF report — protected by server-side authentication, strict resource ownership, case management, durable background forensic job processing, and structured audit logging.

> **Important Scope Notice**: VeriShade AI is an investigative support platform. Its trust indicator (`0–100`, where `50` is neutral `Inconclusive`) is an uncalibrated rule-based heuristic summary, **not** a calibrated probability of truth or court-certified forensic proof. Missing EXIF metadata, missing C2PA manifests, C2PA presence alone, and external web search counts contribute `0.0` to the indicator score.

---

## Implemented Capabilities (Phases 1–6)

| Phase | Module | Implementation Status | Details |
|---|---|---|---|
| **Phase 1** | Core Investigation Platform | **Implemented & Verified** | 25 MB upload limit, magic-byte + extension validation, authoritative SHA-256 fingerprinting, neutral-50 heuristic indicator, searchable archive, ReportLab PDF export |
| **Phase 2** | Image Forensic Intelligence | **Implemented & Verified** | Pillow decoder & 20 MP ceiling, EXIF inspection, JPEG Q90 Error Level Analysis (ELA), owner-scoped 64-bit DCT perceptual similarity, evidence correlation, optional local Hugging Face AI indicator (`requirements-ai.txt`) |
| **Phase 3** | Digital Provenance (C2PA) | **Implemented & Native-SDK Verified** | Official `c2pa-python==0.39.0` offline embedded-manifest validation (remote fetch & OCSP disabled), 12s deadline, 2-slot concurrency cap, distinct signature/trust/binding/expiry/revocation states ([backend/C2PA_PROVENANCE.md](backend/C2PA_PROVENANCE.md)) |
| **Phase 4** | Cross-Source Intelligence | **Implemented & Fixture-Verified** *(live Google Vision requires GCP credentials)* | Explicit per-run investigator consent, Google Cloud Vision Web Detection (`google-cloud-vision==3.16.0`) on derived 1200px preview, SSRF/local-IP URL filtering, cautious context review cues, appearance timeline ([backend/CROSS_SOURCE_INTELLIGENCE.md](backend/CROSS_SOURCE_INTELLIGENCE.md)) |
| **Phase 5** | Auth, Ownership, Cases & Security | **Release-Verified Complete** | Server-side opaque sessions (`SHA-256` hashed in MongoDB, `HttpOnly` cookies, 30m idle + 12h absolute timeouts, session rotation), session-bound hashed CSRF + Origin/Referer enforcement, Argon2id (`47,104 KiB`, `t=2`, `p=1`), RBAC (`user`/`analyst`/`admin`), legacy quarantine & reason-gated elevated admin access, atomic Redis Lua rate/cost quotas, evidence-ingestion hashes, case management, and secret-safe audit logging ([backend/AUTH_ARCHITECTURE.md](backend/AUTH_ARCHITECTURE.md)) |
| **Phase 6** | Production Hardening, Vault & Durable Jobs | **Implemented (Stages 6.1–6.3C.4)** | Structured JSON logging & security headers (6.1), pluggable Evidence Artifact Vault for local disk or S3/MinIO (6.2), single-pass image processing & HMAC-signed cursor pagination (6.3A/B), MongoDB-authoritative durable forensic job queue with lease fencing, crash recovery, and independent worker process (6.3C.1–3), hardened containers, Compose deployment, instance healthcheck CLI, and CI validation (6.3C.4) |

---

## Evidence Categories & Integrity Disclosures

1. **Observed facts**: Directly extracted file properties, SHA-256 digests, validated manifest records, or provider-returned page metadata.
2. **Algorithmic indicators**: Bounded analytical signals such as relative JPEG ELA tile outliers or large EXIF timestamp discrepancies.
3. **Inferences / Review cues**: Cautious cross-signal observations (e.g., capitalized-term differences between an investigator claim and a discovered page title) requiring human review.
4. **Unknowns**: Unavailable checks (missing EXIF, no C2PA manifest, unconfigured local AI model, unreturned publication dates) — kept explicitly neutral.

**Original vs. Derived Evidence Preservation**:
- Initial SHA-256 fingerprinting, MIME inspection, metadata extraction, C2PA verification, and ELA execute on the submitted original bytes during synchronous `POST /api/v1/scan` or asynchronous `POST /api/v1/jobs`.
- By default, raw original uploads are **not retained** (`VERISHADE_RETAIN_ORIGINALS=false`). For supported images, VeriShade stores a scaled `1200×1200` JPEG preview and PNG ELA artifact in the Evidence Artifact Vault and records `original_sha256`, `preview_sha256`, and `ela_sha256` in the `ingestion` record. External web discovery searches the derived preview only after explicit investigator consent.

---

## Prerequisites

- **Docker Deployment**: Docker Engine 24+ and Docker Compose v2 (`docker compose`).
- **Local Development (without Docker)**: Python 3.11+ (matching `python:3.11-slim`), Node.js 20+, MongoDB 7, and Redis 7.

---

## Environment Configuration (Development vs. Production)

Copy [.env.example](.env.example) to `.env` before starting:

```powershell
Copy-Item .env.example .env
```

Key differences between `VERISHADE_ENV=development` and `VERISHADE_ENV=production`:

| Setting | Development Default | Production Requirement |
|---|---|---|
| `VERISHADE_ENV` | `development` | `production` |
| `VERISHADE_SECRET_KEY` | Optional ephemeral dev key | **Required**, >= 32 random chars (no placeholders) |
| `VERISHADE_COOKIE_SECURE` | `false` (HTTP localhost) | `true` (HTTPS; default when unset in production) |
| `CORS_ORIGINS` | `localhost` origins | Explicit HTTPS origin(s); wildcards (`*`) rejected |
| `VERISHADE_TRUSTED_PROXIES` | Empty | Explicit reverse-proxy CIDR/IPs only (`0.0.0.0/0` forbidden) |
| `VERISHADE_VAULT_BACKEND` | `local` (shared `vault_data` volume) | `local` (shared volume) or `s3` (S3/MinIO) |
| `VERISHADE_S3_VERIFY_TLS` | `true` (may be disabled in dev) | **Must be `true`** when `VERISHADE_VAULT_BACKEND=s3` |
| Retry & Heartbeat Bounds | `RETRY_MAX >= RETRY_BASE`, `STALE > HEARTBEAT` | Enforced at startup in all environments |

Generate a production secret key:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

---

## Deployment Architecture (Docker Compose)

[docker-compose.yml](docker-compose.yml) runs five services with health-gated startup and pinned infrastructure images:

| Service | Image / Build | Role | Healthcheck |
|---|---|---|---|
| `backend` | `./backend` (`python:3.11-slim`, non-root `verishade`) | FastAPI HTTP API (`uvicorn main:app`, no `--reload`) | `GET http://127.0.0.1:8000/health/ready` |
| `worker` | `./backend` (`python -m app.worker`, non-root `verishade`) | Durable forensic job worker & stale-lease sweeper (`mem_limit: 1536m`, `stop_grace_period: 35s`) | `python -m app.worker --healthcheck` |
| `frontend` | `./frontend` (`node:20-alpine` -> `nginx:1.27-alpine`) | Static production SPA + reverse proxy (`/api/` and `/health` -> `backend:8000`) | `wget -q -O /dev/null http://127.0.0.1:80/` |
| `mongo` | `mongo:7` | Authoritative database & durable job store (`mongo_data` volume) | `mongosh --quiet --eval "db.adminCommand('ping')"` |
| `redis` | `redis:7-alpine` | Rate/cost quotas & best-effort worker wake-up notifications | `redis-cli ping` |

### Persistent Artifact Vault: `local` vs. `s3`

- **`VERISHADE_VAULT_BACKEND=local`** (default): Both `backend` and `worker` mount the shared Docker named volume `vault_data` at `/app/data/evidence_vault` (pre-created with `0700` permissions owned by non-root `verishade`). Staged uploads written by `backend` are immediately readable by `worker`, and derived preview/ELA artifacts persist across container restarts.
- **`VERISHADE_VAULT_BACKEND=s3`**: Configure `VERISHADE_S3_ENDPOINT_URL`, `VERISHADE_S3_BUCKET`, `VERISHADE_S3_REGION`, `VERISHADE_S3_ACCESS_KEY_ID`, `VERISHADE_S3_SECRET_ACCESS_KEY`, and `VERISHADE_S3_VERIFY_TLS=true` in `.env`. Both `backend` and `worker` receive identical S3 configuration automatically.

### Quick Start (Docker Compose)

```powershell
Copy-Item .env.example .env
docker compose up --build -d
docker compose ps
```

Open `http://localhost:5173` (Frontend, proxying `/api/` to `backend`) or `http://localhost:8000/docs` (API OpenAPI reference in development).

### Local Development Without Docker

Ensure MongoDB (`localhost:27017`) and Redis (`localhost:6379`) are running, then run the API, worker, and frontend in separate terminals:

```powershell
# Terminal 1: Backend API
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
cd backend
..\.venv\Scripts\python.exe -m uvicorn main:app --reload --port 8000
```

```powershell
# Terminal 2: Background Forensic Worker
cd backend
..\.venv\Scripts\python.exe -m app.worker
```

```powershell
# Terminal 3: Frontend Dev Server
cd frontend
npm install
npm run dev
```

---

## Operations Runbook

### Healthchecks & Monitoring
- **API Liveness**: `GET /health/live` (process alive).
- **API Readiness**: `GET /health/ready` (verifies MongoDB + Redis connectivity).
- **Worker Instance Healthcheck**: `python -m app.worker --healthcheck` reads the running worker's instance ID file (default `<tempdir>/verishade-worker.id`, override with `--worker-id` or `--worker-id-file`) and verifies **that specific worker instance** has a fresh heartbeat in MongoDB within `VERISHADE_WORKER_HEARTBEAT_STALE_SECONDS`. A healthy peer worker will never mask a dead or stalled container.

### Logs
```powershell
docker compose logs -f backend worker
```
Logs emit structured JSON by default (`VERISHADE_LOG_FORMAT=json`, `VERISHADE_LOG_LEVEL=INFO`) without exposing secrets or session tokens.

### Graceful Shutdown & Worker Crash Recovery
- `worker` is configured with `stop_grace_period: 35s`, exceeding `VERISHADE_WORKER_SHUTDOWN_GRACE_SECONDS=30.0`.
- On `SIGTERM`/`SIGINT`, the worker stops claiming new jobs, waits up to the grace window for in-flight jobs to finish, bumps the lease generation on any unfinished jobs so they re-enter the queue immediately, and closes Redis and MongoDB cleanly.
- If a worker crashes unexpectedly (`SIGKILL` / OOM), its lease expires after `VERISHADE_JOB_LEASE_SECONDS` (default `60s`), and surviving or restarted workers reclaim and safely retry the job using four-predicate lease fencing.
- Redis is strictly an optimization for low-latency wake-ups; if Redis is unavailable, workers continue polling MongoDB every `VERISHADE_WORKER_POLL_INTERVAL_SECONDS` (default `3.0s`).

### Backup & Restore
1. **MongoDB**:
   ```powershell
   # Backup
   docker compose exec -T mongo mongodump --archive --gzip > verishade-mongo-backup.archive.gz
   # Restore
   Get-Content -Encoding Byte verishade-mongo-backup.archive.gz | docker compose exec -T mongo mongorestore --archive --gzip --drop
   ```
2. **Evidence Artifact Vault**:
   - For `local` vault: back up the `vault_data` Docker volume alongside the MongoDB dump.
   - For `s3` vault: use your object store's bucket versioning and snapshot/replication policy.

### Safe Upgrade Procedure
1. Back up MongoDB and the Evidence Artifact Vault.
2. Pull the target release commit and verify `.env` against [.env.example](.env.example).
3. Validate Compose config and rebuild images:
   ```powershell
   docker compose config -q
   docker compose build
   ```
4. Restart `worker` and `backend` (`docker compose up -d worker backend frontend`) and confirm `docker compose ps` reports `healthy` for all five services.

---

## Reproducible End-to-End Deployment Smoke Test

Run this smoke test on any Docker-enabled host to verify full API + worker + vault + frontend integration:

```bash
# 1. Start full stack and wait for all services to become healthy
docker compose up --build -d
docker compose ps

# 2. Verify backend liveness/readiness and Nginx reverse proxy
curl -sf http://localhost:8000/health/live
curl -sf http://localhost:8000/health/ready
curl -sf http://localhost:5173/health/ready

# 3. Verify instance-specific worker healthcheck returns exit code 0
docker compose exec -T worker python -m app.worker --healthcheck

# 4. Register/login via http://localhost:5173 (or curl with cookie jar + X-CSRF-Token),
#    submit an async forensic job to POST /api/v1/jobs, poll GET /api/v1/jobs/{job_id}
#    until status == "completed", and verify GET /api/v1/scans/{scan_id} + PDF report export.

# 5. Verify graceful shutdown & clean exit
docker compose stop worker
docker compose up -d worker
docker compose exec -T worker python -m app.worker --healthcheck
```

---

## Running Verification & Security Tests

```powershell
# Backend bytecode compilation + full unit, API, worker, and security test suite
$env:PYTHONPATH = "backend"
.\.venv\Scripts\python.exe -m compileall -q backend\app backend\tests backend\main.py
.\.venv\Scripts\python.exe -m pytest backend\tests -v

# Frontend ESLint + production bundle build
cd frontend
npm run lint
npm run build
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs:
1. **Backend (`Python 3.11`)** against live **MongoDB 7** (`VERISHADE_REQUIRE_LIVE_MONGO=1`) and **Redis 7** (`VERISHADE_REQUIRE_LIVE_REDIS=1`).
2. **Frontend (`Node 20`)** ESLint and production Vite build.
3. **Deployment & Container Validation**: `docker compose config -q`, backend & frontend Docker image builds, non-root `uid != 0` check, `python -m app.worker --help`, and `nginx -t`.

---

## Key Documentation

- [backend/AUTH_ARCHITECTURE.md](backend/AUTH_ARCHITECTURE.md) — Phase 5 session, CSRF, Origin, Argon2id benchmark, RBAC, quarantine, and Lua quota specification.
- [backend/IMAGE_FORENSICS.md](backend/IMAGE_FORENSICS.md) — Phase 2 image forensics and optional local AI classifier adapter notes.
- [backend/C2PA_PROVENANCE.md](backend/C2PA_PROVENANCE.md) — Phase 3 offline C2PA Content Credentials verification and limitations.
- [backend/CROSS_SOURCE_INTELLIGENCE.md](backend/CROSS_SOURCE_INTELLIGENCE.md) — Phase 4 Google Cloud Vision Web Detection setup, pricing/privacy disclosures, and limitations.
- [.env.example](.env.example) — Complete reference of all Phase 2–6 configuration variables.
