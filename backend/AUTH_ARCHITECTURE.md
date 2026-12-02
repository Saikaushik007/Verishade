# VeriShade AI — Phase 5 Authentication, Authorization & Evidence Security Architecture

This specification documents the security model selected prior to implementing Stages 5.1–5.5, fulfilling the Phase 5 security amendments.

---

## 1. Selected Browser Authentication Model (Option A)

VeriShade uses **server-side opaque sessions delivered via `HttpOnly` cookies paired with session-bound CSRF tokens**:

1. **Opaque session secret**:
   - On login or registration, the backend generates 32 bytes (`256 bits`) of cryptographic randomness (`secrets.token_urlsafe(32)`).
   - Only `SHA-256(raw_token)` (`token_hash`) is persisted in MongoDB (`sessions` collection). Raw session tokens are never stored in the database or written to logs.
   - The browser receives the raw token solely in an `HttpOnly` cookie (`VERISHADE_SESSION_COOKIE_NAME`, default `verishade_session`) with:
     - `HttpOnly=True` (inaccessible to `document.cookie` / JavaScript; **no authentication tokens are stored in `localStorage` or `sessionStorage`**).
     - `SameSite=Lax` (`VERISHADE_COOKIE_SAMESITE`, configurable to `strict`).
     - `Secure=True` enforced automatically whenever `VERISHADE_ENV=production` (`cookie_secure_effective`).
     - Bounded server-side lifetime (`VERISHADE_SESSION_TTL_MINUTES`, default 12 hours) enforced both on lookup (`expires_at > now_utc`) and via a MongoDB TTL index.
2. **Immediate server-side revocation**:
   - Every authenticated request validates `token_hash` against the `sessions` collection (`revoked_at is None` and `expires_at > now_utc`) and checks that the owning user account is `is_active == True`.
   - `POST /api/v1/auth/logout`, password changes, password resets, and admin account suspension revoke active session document(s) immediately (`0s` stale-access window across all API workers).
3. **CSRF protection on all state-changing endpoints**:
   - Each session has a dedicated 256-bit `csrf_token` stored on the session record and returned in the JSON payload of `/auth/login`, `/auth/register`, and `/auth/csrf` / `/auth/me`.
   - The React Axios client holds `csrf_token` in memory and attaches `X-CSRF-Token` on every `POST`, `PUT`, `PATCH`, and `DELETE` request.
   - Backend CSRF dependency validates `X-CSRF-Token` against the active session's `csrf_token` using `hmac.compare_digest`, rejecting missing or mismatched headers with HTTP `403`.

---

## 2. Password Hashing & Recovery Policy

- **Password hashing**: `Argon2id` via `argon2-cffi==25.1.0` (`PasswordHasher` with memory-hard defaults and automatic rehash check on login). Minimum password length: 12 characters (`max 128`), normalized email validation, and generic `401 Invalid email or password` responses on login failure.
- **Honest, non-enumerating password recovery**:
  - Password recovery is **explicitly unavailable** (`503` with clear capability status exposed via `/api/v1/auth/config`) unless trusted SMTP delivery (`VERISHADE_SMTP_HOST` + `VERISHADE_SMTP_FROM_EMAIL`) is configured. No fake reset links or console-logged tokens are generated.
  - When SMTP is configured:
    - Generates a single-use random 256-bit token, stores only `SHA-256(token)` in `password_reset_tokens` with `expires_at` (`VERISHADE_PASSWORD_RESET_TTL_MINUTES`, default 30m) and `used_at: None`.
    - Delivers the reset URL solely over the configured SMTP channel; raw tokens are never logged or returned in HTTP responses.
    - `POST /api/v1/auth/forgot-password` returns an identical generic message regardless of whether the email address is registered.
    - Consuming a reset token atomically marks `used_at` (preventing token reuse) and revokes all existing sessions for that user.

---

## 3. Role-Based Access Control (RBAC) & Quarantine Matrix

- **Least-privileged registration default**: Public registration (`POST /api/v1/auth/register`) unconditionally assigns `role = "user"`. Any `role` field supplied by a client during registration or profile update is rejected or ignored; users can never self-elevate.
- **Authorized elevation**: Only an authenticated `admin` can change another user's role (`PATCH /api/v1/admin/users/{id}/role`), recorded in `audit_logs`. An initial administrator can be bootstrapped explicitly via `VERISHADE_INITIAL_ADMIN_EMAIL` or direct database/CLI administration.

| Capability | `user` (Default) | `analyst` | `admin` |
|---|---|---|---|
| Upload, view, export PDF, and delete **own** investigations | Allowed | Allowed | Allowed |
| Create, organize, update, and archive **own** cases | Allowed | Allowed | Allowed |
| Run consent-gated external discovery on **own** image investigations (within quota) | Allowed | Allowed | Allowed |
| Local perceptual/SHA-256 similarity lookup scope | Own records only | Own records only | Own records (or explicit admin quarantine view) |
| Access another user's investigation, report, provenance, or discovery | **Denied** | **Denied** (unless explicitly shared in future Phase 9) | Explicit admin audit/oversight only |
| Access legacy pre-Phase-5 records (`owner_id` missing / `null`) | **Denied (Quarantined)** | **Denied (Quarantined)** | Quarantined admin review / ownership assignment only |
| Change user roles, suspend users, or inspect global `audit_logs` | **Denied** | **Denied** | Allowed |

- **Legacy unowned record quarantine**: Existing MongoDB documents without a valid `owner_id` are treated as **quarantined legacy records**. Standard queries (`GET /scans`, `GET /scan/{id}`, similarity queries, provenance, discovery, PDF reports) always filter by `owner_id == current_user.id` for non-admin callers, returning `404` so unowned or cross-user UUIDs cannot be enumerated or accessed.

---

## 4. Redis Rate Limiting & Paid External Discovery Quotas

- **Production requirement**: When `VERISHADE_ENV=production`, rate limits and per-user daily external discovery quotas (`VERISHADE_DISCOVERY_DAILY_QUOTA_PER_USER`) use atomic Redis counters (`INCR` + `EXPIRE` Lua/pipeline) shared across all API workers.
- **Fail-closed paid operations**: If Redis is unreachable in `production` (or quota enforcement fails), `POST /api/v1/discovery/{id}/run` refuses to call Google Cloud Vision (`503 Paid discovery quota enforcement is unavailable`), and `GET /api/v1/discovery/config` reports discovery as temporarily unavailable.
- **Development/testing fallback**: An in-process sliding/fixed-window limiter is permitted **only** when `VERISHADE_ENV` is `development` or `testing` and Redis is unreachable, with an explicit warning logged.
- **Audit trail**: Every paid external discovery consent + execution attempt (including cached hits vs. billable provider calls) is recorded in `audit_logs`.

---

## 5. Evidence Ingestion & Derivative Disclosure Record

Because VeriShade does not retain raw original uploads by default, every new investigation stores a structured `evidence_ingestion` block recording:
- `original_sha256` (authoritative integrity fingerprint; MD5 is retained only in legacy `metadata.hashes.md5` for informational cross-reference and never used as a security control).
- `original_size_bytes` and `detected_mime_type`.
- `sanitized_filename`.
- `uploaded_at_utc` and `analyzed_at_utc` (timezone-aware ISO-8601 UTC).
- `original_retained: false`.
- `preview_sha256` (SHA-256 of the stored 1200px JPEG preview bytes, when generated) and `ela_sha256` (SHA-256 of the stored PNG ELA artifact bytes, when generated).
- `engine_version` (`VeriShade AI <VERSION>`, `c2pa-python` version).
- External discovery audit metadata (`provider`, `consent_at`, `consent_policy_version`, `searched_artifact: "derived_1200px_jpeg_preview"`).

Both the UI and generated PDF reports explicitly disclose which findings were computed on the original submitted bytes during upload versus which later operations (such as external web discovery) used the derived 1200px preview.
