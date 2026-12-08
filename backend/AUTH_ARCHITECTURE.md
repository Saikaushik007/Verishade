# VeriShade AI — Phase 5 Authentication, Authorization & Evidence Security Architecture

This specification documents the approved Option A security model and incorporates all Phase 5.1 security refinements.

---

## 1. Browser Authentication, Session Lifetimes & Rotation (Option A)

VeriShade uses **server-side opaque sessions delivered via `HttpOnly` cookies paired with session-bound CSRF tokens and strict Origin/Referer validation**:

1. **Opaque session secret**:
   - On login or registration, the backend generates 32 bytes (`256 bits`) of cryptographic randomness (`secrets.token_urlsafe(32)`).
   - Only `SHA-256(raw_token)` (`token_hash`) is persisted in MongoDB (`sessions` collection). Raw session tokens are never stored in the database or written to logs.
   - Browser delivery uses `HttpOnly=True`, `SameSite=Lax` (`VERISHADE_COOKIE_SAMESITE`), and `Secure=True` in production (`cookie_secure_effective`). **No authentication tokens are stored in `localStorage` or `sessionStorage`.**
2. **Dual server-enforced timeouts (Absolute + Idle)**:
   - **Absolute lifetime**: `VERISHADE_SESSION_TTL_MINUTES` (default `720` minutes / 12 hours from `created_at`; never extended).
   - **Idle lifetime**: `VERISHADE_SESSION_IDLE_TTL_MINUTES` (default `30` minutes from `last_seen_at`).
   - Application logic checks `revoked_at is None`, `expires_at > now_utc`, and `last_seen_at + idle_ttl > now_utc` on every authenticated request before updating `last_seen_at`. Browser cookie attributes and MongoDB TTL indexes are cleanup aids only, never authorization controls.
3. **Session rotation, authoritative user lookup & revocation semantics**:
   - Login and registration always mint a brand-new session identifier and revoke any prior session cookie presented on the request.
   - Password changes, password resets, account deactivation, and any role or privilege change revoke existing sessions using acknowledged MongoDB writes.
   - Session documents store `user_id` without caching `role` or privileges; every request loads the authoritative user record from `users` (`is_active == True`, live `role`, live `email_verified`, live `discovery_approved`, live `elevated_evidence_access`).
   - **Revocation guarantee**: New requests fail after acknowledged session revocation; session lookups do not use positive caching, and database failures fail closed (`503`). Already-authorized requests currently in flight cannot necessarily be cancelled.
4. **Defense-in-depth CSRF & Origin/Referer enforcement**:
   - Each session derives a unique `csrf_token` (`HMAC-SHA256(csrf_key, f"{session_id}:{raw_session_token}")`) returned in JSON on `/auth/login`, `/auth/register`, and `/auth/me`, while only `csrf_token_hash = SHA-256(csrf_token)` is stored in MongoDB `sessions`.
   - Every authenticated state-changing request (`POST`, `PUT`, `PATCH`, `DELETE`) validates `X-CSRF-Token` against `csrf_token_hash` via `hmac.compare_digest`.
   - Additionally, all state-changing requests (including pre-session `/auth/login`, `/auth/register`, `/auth/forgot-password`, and `/auth/reset-password`) validate `Origin` (or `Referer` fallback when `Origin` is absent) against the explicit `CORS_ORIGINS` allowlist and reject `Origin: null`, wildcard CORS, or cross-site form submissions lacking trusted browser origin proof. `GET` endpoints never mutate application state.

---

## 2. Password Hashing (Argon2id Benchmark) & Recovery Policy

- **Argon2id configuration (`argon2-cffi==25.1.0`)**:
  - Configured parameters exceed OWASP's recommended floor (`19 MiB`, `t=2`, `p=1`):
    - `memory_cost = 47104 KiB` (~46 MiB), `time_cost = 2`, `parallelism = 1`, `hash_len = 32`, `salt_len = 16`.
  - Measured benchmark on the local development host (`.venv`, Python `3.14.2`, Windows x64):
    | Memory (`KiB`) | Time Cost (`t`) | Parallelism (`p`) | Hash Latency | Verify Latency |
    |---|---|---|---|---|
    | `19,456` (19 MiB) | `2` | `1` | `49.7 ms` | `48.2 ms` |
    | `32,768` (32 MiB) | `2` | `1` | `90.9 ms` | `92.2 ms` |
    | **`47,104` (46 MiB — Selected)** | **`2`** | **`1`** | **`125.4 ms`** | **`123.1 ms`** |
    | `65,536` (64 MiB) | `2` | `1` | `143.8 ms` | `169.1 ms` |
  - Password hashing and verification execute in worker threads guarded by a bounded `asyncio.Semaphore` (`VERISHADE_PASSWORD_VERIFY_CONCURRENCY=4`, peak ~184 MiB memory ceiling) plus per-IP/account login rate limiting and dummy-hash verification when an email is unknown.
- **Honest, non-enumerating password recovery**:
  - Explicitly unavailable (`503`) until `VERISHADE_SMTP_HOST` and `VERISHADE_SMTP_FROM_EMAIL` are configured.
  - Uses single-use 256-bit random tokens (`SHA-256` hashed in `password_reset_tokens`, 30m expiry), never logs tokens, returns uniform responses regardless of whether an email exists, prevents reuse via atomic `used_at` compare-and-set, and revokes all user sessions upon reset.

---

## 3. RBAC, Audited Admin Elevation & Legacy Quarantine

- **Least-privileged registration default**: Public registration unconditionally assigns `role="user"`, `email_verified=False`, `discovery_approved=False`, `elevated_evidence_access=False`. Clients cannot self-assign roles or privileges.
- **Separation of ordinary administration from private evidence access**:
  - Ordinary `admin` accounts manage user roles/privileges and system audit logs; they do **not** receive automatic unrestricted read access to other users' private investigations.
  - Accessing another user's investigation or assigning/reviewing a quarantined legacy record (`owner_id` missing/`null`) requires:
    1. `role == "admin"` **and** explicit `elevated_evidence_access == True` on the authoritative user record.
    2. A mandatory, non-empty justification (`X-Audit-Reason` / `reason`, 12–500 chars).
    3. An acknowledged `audit_logs` record capturing `actor_id`, `target_user_id`, `investigation_id`, `reason`, `action`, and UTC timestamp before data is returned or transferred.

---

## 4. Atomic Redis Lua Quotas & Billable Discovery Controls

- **Atomic Redis Lua execution**: Per-minute rate limits and dual-key daily external discovery quotas (`VERISHADE_DISCOVERY_DAILY_QUOTA_PER_USER` + `VERISHADE_DISCOVERY_DAILY_GLOBAL_QUOTA`) execute via atomic Redis `EVAL` Lua scripts so check-and-increment + `EXPIRE` cannot race across multiple API workers.
- **Anti-abuse & verification gates for paid Google Cloud Vision calls**:
  - Registration endpoints enforce per-IP hourly rate limits (`VERISHADE_REGISTRATION_RATE_LIMIT_PER_HOUR`).
  - Billable external discovery (`POST /api/v1/discovery/{id}/run` when not served from cache) requires an authenticated owner whose account has `email_verified == True`, `discovery_approved == True`, or `role in {"analyst", "admin"}`.
  - Cached result hits and local claim re-evaluations (`billable_call: false`) are distinguished from live provider invocations (`billable_call: true`) in both API responses and `audit_logs`.
  - In `production`, if Redis quota enforcement is unavailable, billable discovery fails closed (`503`).

---

## 5. MongoDB Security Indexes & Evidence Ingestion Record

- **Idempotent indexes (`app/db/indexes.py`)**:
  - `users.email_normalized` (`unique=True`)
  - `sessions.token_hash` (`unique=True`), `sessions(user_id, revoked_at)`, `sessions.expires_at` (TTL cleanup)
  - `password_reset_tokens.token_hash` (`unique=True`), `password_reset_tokens.expires_at` (TTL cleanup)
  - `analyses(owner_id, upload_timestamp)`, `analyses(owner_id, case_id)`
  - `cases(owner_id, updated_at)`, `audit_logs(timestamp)`, `audit_logs(actor_id, timestamp)`
- **Evidence ingestion metadata**: Records `original_sha256` (authoritative), `original_size_bytes`, `detected_mime_type`, `sanitized_filename`, `uploaded_at_utc`, `analyzed_at_utc`, `original_retained: false`, `preview_sha256`, `ela_sha256`, `engine_version`, and discovery consent/provider provenance, with explicit original-vs-preview disclosure in UI and PDF reports.

---

## 6. Phase 5 Release Verification Status

**Status: COMPLETE (Official GitHub Actions CI Verified)**

- **Repository**: `Saikaushik007/Verishade`
- **Branch**: `phase-5-security`
- **Verified Commit**: `b649d4c`
- **Workflow**: `VeriShade CI` (`.github/workflows/ci.yml`)
- **Confirmed CI Results**:
  - **Backend (`Python 3.11` + live `mongo:7` + live `redis:7-alpine`)**: `71` tests executed, `71` passed, `0` skipped — including `test_live_mongodb_scan_persistence_readiness_and_report_roundtrip`, live Redis ping and atomic Lua quota enforcement, Motor single-loop lifespan regression test, C2PA native SDK verification, and all authentication, session revocation, CSRF/Origin, RBAC, quarantine, case management, and audit logging suites.
  - **Frontend (`Node.js 20`)**: ESLint passed and production Vite build passed.

