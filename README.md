# VeriShade AI

**Investigate the evidence behind every digital image.**

VeriShade AI is an evidence-based digital media investigation workspace that combines cryptographic file integrity, image forensics, offline C2PA Content Credentials verification, and opt-in cross-source web discovery into an explainable brief and PDF report — protected by server-side authentication, strict resource ownership, case management, and structured audit logging.

> **Important Scope Notice**: VeriShade AI is an investigative support platform. Its trust indicator (`0–100`, where `50` is neutral `Inconclusive`) is an uncalibrated rule-based heuristic summary, **not** a calibrated probability of truth or court-certified forensic proof. Missing EXIF metadata, missing C2PA manifests, C2PA presence alone, and external web search counts contribute `0.0` to the indicator score.

---

## Implemented Capabilities (Phases 1–5)

| Phase | Module | Implementation Status | Details |
|---|---|---|---|
| **Phase 1** | Core Investigation Platform | **Implemented & Verified** | 25 MB upload limit, magic-byte + extension validation, authoritative SHA-256 fingerprinting, neutral-50 heuristic indicator, searchable archive, ReportLab PDF export |
| **Phase 2** | Image Forensic Intelligence | **Implemented & Verified** | Pillow decoder & 20 MP ceiling, EXIF inspection, JPEG Q90 Error Level Analysis (ELA), owner-scoped 64-bit DCT perceptual similarity, evidence correlation, optional local Hugging Face AI indicator (`requirements-ai.txt`) |
| **Phase 3** | Digital Provenance (C2PA) | **Implemented & Native-SDK Verified** | Official `c2pa-python==0.39.0` offline embedded-manifest validation (remote fetch & OCSP disabled), 12s deadline, 2-slot concurrency cap, distinct signature/trust/binding/expiry/revocation states ([backend/C2PA_PROVENANCE.md](backend/C2PA_PROVENANCE.md)) |
| **Phase 4** | Cross-Source Intelligence | **Implemented & Fixture-Verified** *(live Google Vision requires GCP credentials)* | Explicit per-run investigator consent, Google Cloud Vision Web Detection (`google-cloud-vision==3.16.0`) on derived 1200px preview, SSRF/local-IP URL filtering, cautious context review cues, appearance timeline ([backend/CROSS_SOURCE_INTELLIGENCE.md](backend/CROSS_SOURCE_INTELLIGENCE.md)) |
| **Phase 5** | Auth, Ownership, Cases & Security | **Release-Verified Complete (`b649d4c`)** | Server-side opaque sessions (`SHA-256` hashed in MongoDB, `HttpOnly` cookies, 30m idle + 12h absolute timeouts, session rotation), session-bound hashed CSRF + Origin/Referer enforcement, Argon2id (`47,104 KiB`, `t=2`, `p=1`), RBAC (`user`/`analyst`/`admin`), legacy quarantine & reason-gated elevated admin access, atomic Redis Lua rate/cost quotas, evidence-ingestion hashes, case management, and secret-safe audit logging ([backend/AUTH_ARCHITECTURE.md](backend/AUTH_ARCHITECTURE.md)) |

---

## Evidence Categories & Integrity Disclosures

1. **Observed facts**: Directly extracted file properties, SHA-256 digests, validated manifest records, or provider-returned page metadata.
2. **Algorithmic indicators**: Bounded analytical signals such as relative JPEG ELA tile outliers or large EXIF timestamp discrepancies.
3. **Inferences / Review cues**: Cautious cross-signal observations (e.g., capitalized-term differences between an investigator claim and a discovered page title) requiring human review.
4. **Unknowns**: Unavailable checks (missing EXIF, no C2PA manifest, unconfigured local AI model, unreturned publication dates) — kept explicitly neutral.

**Original vs. Derived Evidence Preservation**:
- Initial SHA-256 fingerprinting, MIME inspection, metadata extraction, C2PA verification, and ELA execute on the submitted original bytes during `POST /api/v1/scan`.
- Raw original uploads are **not retained** (`original_retained: false`). For supported images, VeriShade stores a scaled `1200×1200` JPEG preview and PNG ELA artifact and records `original_sha256`, `preview_sha256`, and `ela_sha256` in the `ingestion` record. External web discovery searches the derived preview only after explicit investigator consent.

---

## Quick Start

### 1. Docker Compose (Recommended Full Stack)

1. Copy `.env.example` to `.env` and customize as needed (set `VERISHADE_INITIAL_ADMIN_EMAIL` if you want your first matching registered account bootstrapped as `admin`):
   ```powershell
   Copy-Item .env.example .env
   docker compose up --build
   ```
2. Open `http://localhost:5173` (Frontend) and `http://localhost:8000/docs` (OpenAPI reference).
   - Liveness probe: `GET http://localhost:8000/health/live`
   - Readiness probe: `GET http://localhost:8000/health/ready`

### 2. Local Development Without Docker

Ensure MongoDB (`localhost:27017`) and Redis (`localhost:6379`) are running, then:

```powershell
# Backend (Python 3.11+ recommended; matches Dockerfile python:3.11-slim)
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
cd backend
..\.venv\Scripts\python.exe -m uvicorn main:app --reload --port 8000
```

```powershell
# Frontend (in a second terminal)
cd frontend
npm install
npm run dev
```

---

## Running Verification & Security Tests

```powershell
# Backend bytecode compilation + full unit, API, and security test suite
cd backend
..\.venv\Scripts\python.exe -m compileall -q app tests main.py
..\.venv\Scripts\python.exe -m unittest discover -s tests -v

# Frontend ESLint + production bundle build
cd ..\frontend
npm run lint
npm run build
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the full backend suite on **Python 3.11** against live **MongoDB 7** and **Redis 7** service containers (`VERISHADE_REQUIRE_LIVE_MONGO=1`, `VERISHADE_REQUIRE_LIVE_REDIS=1`), alongside frontend lint and production build checks.

### Official Phase 5 Release Verification Record

- **Status**: **COMPLETE**
- **Repository / Branch**: `Saikaushik007/Verishade` (`phase-5-security`)
- **Verified Commit**: `b649d4c` (`VeriShade CI` GitHub Actions workflow)
- **Backend Verification**: `71 / 71` tests passed (`0` skipped) on Python `3.11` with live `mongo:7` and `redis:7-alpine`, including `test_live_mongodb_scan_persistence_readiness_and_report_roundtrip`, live Redis Lua quota tests, Motor event-loop affinity regression checks, C2PA native SDK tests, and the full authentication/RBAC/ownership/case security matrix.
- **Frontend Verification**: `npm run lint` passed (`0` errors/warnings) and `npm run build` passed.

---

## Key Documentation

- [backend/AUTH_ARCHITECTURE.md](backend/AUTH_ARCHITECTURE.md) — Phase 5 session, CSRF, Origin, Argon2id benchmark, RBAC, quarantine, and Lua quota specification.
- [backend/IMAGE_FORENSICS.md](backend/IMAGE_FORENSICS.md) — Phase 2 image forensics and optional local AI classifier adapter notes.
- [backend/C2PA_PROVENANCE.md](backend/C2PA_PROVENANCE.md) — Phase 3 offline C2PA Content Credentials verification and limitations.
- [backend/CROSS_SOURCE_INTELLIGENCE.md](backend/CROSS_SOURCE_INTELLIGENCE.md) — Phase 4 Google Cloud Vision Web Detection setup, pricing/privacy disclosures, and limitations.
- [.env.example](.env.example) — Complete reference of all Phase 2–5 configuration variables.
