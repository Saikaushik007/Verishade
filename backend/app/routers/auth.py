"""Authentication, session lifecycle, password recovery, and admin RBAC endpoints."""

from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pymongo.errors import DuplicateKeyError

from app.core.config import get_settings
from app.core.logging_config import get_request_id
from app.core.security import (
    AuthenticatedContext,
    authenticate_session_request,
    clear_session_cookie,
    client_ip,
    create_rotated_session,
    hash_password,
    normalize_email,
    revoke_all_user_sessions,
    revoke_session_by_raw_token,
    sha256_hex,
    utc_now,
    user_doc_to_public,
    validate_full_name,
    validate_request_origin,
    verify_dummy_password,
    verify_password,
)
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.models.case import LegacyArtifactMigrationRequest, QuarantineAssignRequest
from app.models.security import (
    AdminPrivilegeUpdateRequest,
    AdminRoleUpdateRequest,
    AuditLogEntry,
    AuthSessionResponse,
    ForgotPasswordRequest,
    LoginRequest,
    PasswordChangeRequest,
    ProfileUpdateRequest,
    RegisterRequest,
    ResetPasswordRequest,
    UserPublic,
)
from app.services.artifact_vault import (
    get_storage_backend,
    migrate_legacy_investigation_artifacts,
)
from app.services.audit_logger import record_audit_event
from app.services.job_service import get_async_pipeline_status
from app.services.pagination import (
    apply_keyset_filter,
    build_descending_keyset_clause,
    compute_filter_fingerprint,
    decode_cursor,
    encode_cursor,
    format_sort_spec,
    set_next_cursor_header,
)
from app.services.password_recovery import complete_password_reset, initiate_password_recovery
from app.services.rate_limiter import enforce_rate_limit
from app.services.telemetry import operational_metrics
from app.db.redis import redis_client

logger = logging.getLogger(__name__)

auth_router = APIRouter()
admin_router = APIRouter()


async def get_current_auth_context(request: Request) -> AuthenticatedContext:
    return await authenticate_session_request(request)


async def get_current_user(
    ctx: AuthenticatedContext = Depends(get_current_auth_context),
) -> UserPublic:
    return ctx.user


async def require_admin(user: UserPublic = Depends(get_current_user)) -> UserPublic:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator privileges are required.")
    return user


@auth_router.get("/config")
async def get_auth_config():
    cfg = get_settings()
    return {
        "password_recovery_enabled": cfg.password_recovery_enabled,
        "password_recovery_message": (
            "Password recovery via configured SMTP email is enabled."
            if cfg.password_recovery_enabled
            else "Password recovery is unavailable until trusted SMTP email delivery is configured."
        ),
        "password_min_length": 12,
        "session_ttl_minutes": cfg.VERISHADE_SESSION_TTL_MINUTES,
        "idle_timeout_minutes": cfg.VERISHADE_SESSION_IDLE_TTL_MINUTES,
    }


@auth_router.post(
    "/register",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_user(payload: RegisterRequest, request: Request, response: Response):
    validate_request_origin(request)
    cfg = get_settings()
    ip_addr = client_ip(request)
    await enforce_rate_limit(
        scope="register_ip",
        subject=ip_addr,
        limit=cfg.VERISHADE_REGISTRATION_RATE_LIMIT_PER_HOUR,
        window_seconds=3600,
        detail="Too many account registration attempts from this network. Try again later.",
    )

    email_norm = normalize_email(payload.email)
    full_name = validate_full_name(payload.full_name)
    pwd_hash = await hash_password(payload.password)

    db = await mongodb.require_db()
    try:
        existing = await db.users.find_one({"email_normalized": email_norm})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if existing:
        await record_audit_event(
            action="user.register_conflict",
            resource_type="user",
            outcome="denied",
            request=request,
        )
        raise HTTPException(
            status_code=409,
            detail="Registration could not be completed for the supplied email address.",
        )

    # Public registration always assigns least-privileged 'user' unless matching explicit bootstrap admin email.
    assigned_role = "user"
    email_verified = False
    discovery_approved = False
    bootstrap_email = cfg.VERISHADE_INITIAL_ADMIN_EMAIL.strip().lower()
    if bootstrap_email and email_norm == bootstrap_email:
        try:
            existing_admin = await db.users.find_one({"role": "admin"})
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)
        if existing_admin is None:
            assigned_role = "admin"
            email_verified = True
            discovery_approved = True

    now = utc_now()
    user_id = str(uuid.uuid4())
    user_doc = {
        "_id": user_id,
        "email": email_norm,
        "email_normalized": email_norm,
        "full_name": full_name,
        "password_hash": pwd_hash,
        "role": assigned_role,
        "is_active": True,
        "email_verified": email_verified,
        "discovery_approved": discovery_approved,
        "elevated_evidence_access": False,
        "created_at": now,
        "updated_at": now,
    }
    try:
        insert_res = await db.users.insert_one(user_doc)
    except DuplicateKeyError as exc:
        raise HTTPException(
            status_code=409,
            detail="Registration could not be completed for the supplied email address.",
        ) from exc
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if insert_res is not None and getattr(insert_res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="User account could not be durably persisted.")

    user_pub = user_doc_to_public(user_doc)
    _session_id, csrf_token, expires_at = await create_rotated_session(
        user_id=user_id,
        request=request,
        response=response,
    )
    await record_audit_event(
        action="user.register",
        resource_type="user",
        resource_id=user_id,
        actor=user_pub,
        request=request,
        details={"assigned_role": assigned_role, "bootstrap_admin": assigned_role == "admin"},
    )
    return AuthSessionResponse(
        user=user_pub,
        csrf_token=csrf_token,
        session_expires_at=expires_at,
        idle_timeout_minutes=cfg.VERISHADE_SESSION_IDLE_TTL_MINUTES,
    )


@auth_router.post("/login", response_model=AuthSessionResponse)
async def login_user(payload: LoginRequest, request: Request, response: Response):
    validate_request_origin(request)
    cfg = get_settings()
    ip_addr = client_ip(request)
    raw_email_trimmed = (payload.email or "").strip().lower()
    email_bucket = sha256_hex(raw_email_trimmed)[:32]

    await enforce_rate_limit(
        scope="login_ip",
        subject=ip_addr,
        limit=cfg.VERISHADE_AUTH_RATE_LIMIT_PER_MINUTE,
        window_seconds=60,
        detail="Too many sign-in attempts. Please wait a minute before trying again.",
    )
    await enforce_rate_limit(
        scope="login_account",
        subject=email_bucket,
        limit=cfg.VERISHADE_AUTH_RATE_LIMIT_PER_MINUTE,
        window_seconds=60,
        detail="Too many sign-in attempts for this account. Please wait a minute before trying again.",
    )

    try:
        email_norm = normalize_email(payload.email)
    except HTTPException:
        await verify_dummy_password(payload.password)
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    db = await mongodb.require_db()
    try:
        user_doc = await db.users.find_one({"email_normalized": email_norm})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not user_doc:
        await verify_dummy_password(payload.password)
        await record_audit_event(
            action="user.login_failed",
            resource_type="session",
            outcome="denied",
            request=request,
            details={"reason": "invalid_credentials"},
        )
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    ok, needs_rehash = await verify_password(str(user_doc.get("password_hash") or ""), payload.password)
    if not ok or not user_doc.get("is_active", True):
        await record_audit_event(
            action="user.login_failed",
            resource_type="session",
            target_user_id=str(user_doc["_id"]),
            outcome="denied",
            request=request,
            details={"reason": "inactive_account" if ok else "invalid_credentials"},
        )
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    if needs_rehash:
        try:
            upgraded_hash = await hash_password(payload.password)
            await db.users.update_one(
                {"_id": user_doc["_id"]},
                {"$set": {"password_hash": upgraded_hash, "updated_at": utc_now()}},
            )
        except Exception:
            pass

    user_pub = user_doc_to_public(user_doc)
    _session_id, csrf_token, expires_at = await create_rotated_session(
        user_id=user_pub.id,
        request=request,
        response=response,
    )
    await record_audit_event(
        action="user.login",
        resource_type="session",
        resource_id=_session_id,
        actor=user_pub,
        request=request,
    )
    logger.info(
        "User session authenticated",
        extra={
            "event": "route.auth_login",
            "actor_id": user_pub.id,
            "outcome": "success",
        },
    )
    return AuthSessionResponse(
        user=user_pub,
        csrf_token=csrf_token,
        session_expires_at=expires_at,
        idle_timeout_minutes=cfg.VERISHADE_SESSION_IDLE_TTL_MINUTES,
    )


@auth_router.post("/logout")
async def logout_user(
    request: Request,
    response: Response,
    ctx: AuthenticatedContext = Depends(get_current_auth_context),
):
    cfg = get_settings()
    raw_cookie = request.cookies.get(cfg.VERISHADE_SESSION_COOKIE_NAME)
    if raw_cookie:
        await revoke_session_by_raw_token(raw_cookie, reason="user_logout")
    clear_session_cookie(response)
    await record_audit_event(
        action="user.logout",
        resource_type="session",
        resource_id=ctx.session_id,
        actor=ctx.user,
        request=request,
    )
    return {"status": "logged_out"}


@auth_router.get("/me", response_model=AuthSessionResponse)
async def get_me(ctx: AuthenticatedContext = Depends(get_current_auth_context)):
    cfg = get_settings()
    return AuthSessionResponse(
        user=ctx.user,
        csrf_token=ctx.csrf_token,
        session_expires_at=ctx.session_expires_at,
        idle_timeout_minutes=cfg.VERISHADE_SESSION_IDLE_TTL_MINUTES,
    )


@auth_router.patch("/profile", response_model=UserPublic)
async def update_profile(
    payload: ProfileUpdateRequest,
    request: Request,
    ctx: AuthenticatedContext = Depends(get_current_auth_context),
):
    full_name = validate_full_name(payload.full_name)
    now = utc_now()
    db = await mongodb.require_db()
    try:
        await db.users.update_one(
            {"_id": ctx.user.id},
            {"$set": {"full_name": full_name, "updated_at": now}},
        )
        updated_doc = await db.users.find_one({"_id": ctx.user.id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not updated_doc:
        raise HTTPException(status_code=404, detail="User account not found.")

    updated_user = user_doc_to_public(updated_doc)
    await record_audit_event(
        action="user.profile_update",
        resource_type="user",
        resource_id=ctx.user.id,
        actor=updated_user,
        request=request,
    )
    return updated_user


@auth_router.post("/change-password", response_model=AuthSessionResponse)
async def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    response: Response,
    ctx: AuthenticatedContext = Depends(get_current_auth_context),
):
    cfg = get_settings()
    db = await mongodb.require_db()
    try:
        user_doc = await db.users.find_one({"_id": ctx.user.id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not user_doc:
        raise HTTPException(status_code=404, detail="User account not found.")

    ok, _ = await verify_password(str(user_doc.get("password_hash") or ""), payload.current_password)
    if not ok:
        await record_audit_event(
            action="user.password_change_failed",
            resource_type="user",
            resource_id=ctx.user.id,
            actor=ctx.user,
            outcome="denied",
            request=request,
        )
        raise HTTPException(status_code=400, detail="Current password is incorrect.")

    new_hash = await hash_password(payload.new_password)
    now = utc_now()
    try:
        await db.users.update_one(
            {"_id": ctx.user.id},
            {"$set": {"password_hash": new_hash, "updated_at": now}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    # Revoke all previous sessions and rotate into a brand-new session identifier.
    await revoke_all_user_sessions(ctx.user.id, reason="password_changed")
    new_sid, new_csrf, expires_at = await create_rotated_session(
        user_id=ctx.user.id,
        request=request,
        response=response,
    )
    await record_audit_event(
        action="user.password_change",
        resource_type="user",
        resource_id=ctx.user.id,
        actor=ctx.user,
        request=request,
        details={"new_session_id": new_sid},
        require_acknowledged=True,
    )
    return AuthSessionResponse(
        user=ctx.user,
        csrf_token=new_csrf,
        session_expires_at=expires_at,
        idle_timeout_minutes=cfg.VERISHADE_SESSION_IDLE_TTL_MINUTES,
    )


@auth_router.post("/forgot-password")
async def forgot_password(payload: ForgotPasswordRequest, request: Request):
    validate_request_origin(request)
    cfg = get_settings()
    await enforce_rate_limit(
        scope="forgot_password_ip",
        subject=client_ip(request),
        limit=5,
        window_seconds=600,
        detail="Too many password reset requests. Please try again later.",
    )
    result = await initiate_password_recovery(payload.email)
    await record_audit_event(
        action="user.password_reset_requested",
        resource_type="password_reset",
        request=request,
        details={"smtp_configured": cfg.password_recovery_enabled},
    )
    return result


@auth_router.post("/reset-password")
async def reset_password(payload: ResetPasswordRequest, request: Request):
    validate_request_origin(request)
    await enforce_rate_limit(
        scope="reset_password_ip",
        subject=client_ip(request),
        limit=10,
        window_seconds=600,
        detail="Too many password reset attempts. Please try again later.",
    )
    user_id = await complete_password_reset(
        raw_token=payload.token,
        new_password=payload.new_password,
    )
    await record_audit_event(
        action="user.password_reset_completed",
        resource_type="user",
        resource_id=user_id,
        target_user_id=user_id,
        request=request,
        require_acknowledged=True,
    )
    return {"status": "password_reset_complete", "message": "Password updated. Sign in with your new password."}


# --- Administrator RBAC, Privilege & Audit Routes ---


@admin_router.get("/users", response_model=list[UserPublic])
async def admin_list_users(
    limit: int = 100,
    _admin: UserPublic = Depends(require_admin),
):
    db = await mongodb.require_db()
    limit = max(1, min(limit, 200))
    try:
        cursor = db.users.find({}, {"password_hash": 0}).sort("created_at", -1).limit(limit)
        docs = await cursor.to_list(length=limit)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    return [user_doc_to_public(doc) for doc in docs]


@admin_router.patch("/users/{user_id}/role", response_model=UserPublic)
async def admin_update_user_role(
    user_id: str,
    payload: AdminRoleUpdateRequest,
    request: Request,
    admin: UserPublic = Depends(require_admin),
):
    if user_id == admin.id:
        raise HTTPException(
            status_code=400,
            detail="Administrators cannot modify their own role directly.",
        )
    db = await mongodb.require_db()
    try:
        target = await db.users.find_one({"_id": user_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not target:
        raise HTTPException(status_code=404, detail="Target user not found.")

    previous_role = str(target.get("role") or "user")
    now = utc_now()
    try:
        res = await db.users.update_one(
            {"_id": user_id},
            {"$set": {"role": payload.role, "updated_at": now}},
        )
        updated_doc = await db.users.find_one({"_id": user_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if res is not None and getattr(res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Role update was not acknowledged.")

    # Revoke active sessions whenever a user's role changes.
    revoked_count = await revoke_all_user_sessions(user_id, reason="role_changed_by_admin")
    await record_audit_event(
        action="admin.role_change",
        resource_type="user",
        resource_id=user_id,
        actor=admin,
        target_user_id=user_id,
        reason=payload.reason,
        request=request,
        details={
            "previous_role": previous_role,
            "new_role": payload.role,
            "sessions_revoked": revoked_count,
        },
        require_acknowledged=True,
    )
    return user_doc_to_public(updated_doc)


@admin_router.patch("/users/{user_id}/privileges", response_model=UserPublic)
async def admin_update_user_privileges(
    user_id: str,
    payload: AdminPrivilegeUpdateRequest,
    request: Request,
    admin: UserPublic = Depends(require_admin),
):
    if user_id == admin.id and payload.is_active is False:
        raise HTTPException(
            status_code=400,
            detail="Administrators cannot deactivate their own account.",
        )

    updates: dict[str, object] = {}
    for field in ("is_active", "email_verified", "discovery_approved", "elevated_evidence_access"):
        val = getattr(payload, field)
        if val is not None:
            updates[field] = bool(val)

    if not updates:
        raise HTTPException(status_code=400, detail="Specify at least one privilege field to update.")

    db = await mongodb.require_db()
    try:
        target = await db.users.find_one({"_id": user_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not target:
        raise HTTPException(status_code=404, detail="Target user not found.")

    if updates.get("elevated_evidence_access") is True and target.get("role") != "admin":
        raise HTTPException(
            status_code=400,
            detail="Elevated evidence access can only be granted to administrator accounts.",
        )

    updates["updated_at"] = utc_now()
    try:
        res = await db.users.update_one({"_id": user_id}, {"$set": updates})
        updated_doc = await db.users.find_one({"_id": user_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if res is not None and getattr(res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Privilege update was not acknowledged.")

    revoked_count = await revoke_all_user_sessions(user_id, reason="privileges_changed_by_admin")
    await record_audit_event(
        action="admin.privilege_change",
        resource_type="user",
        resource_id=user_id,
        actor=admin,
        target_user_id=user_id,
        reason=payload.reason,
        request=request,
        details={
            "changed_fields": {k: v for k, v in updates.items() if k != "updated_at"},
            "sessions_revoked": revoked_count,
        },
        require_acknowledged=True,
    )
    return user_doc_to_public(updated_doc)


@admin_router.post("/users/{user_id}/revoke-sessions")
async def admin_revoke_user_sessions(
    user_id: str,
    request: Request,
    admin: UserPublic = Depends(require_admin),
):
    revoked = await revoke_all_user_sessions(user_id, reason="revoked_by_admin")
    await record_audit_event(
        action="admin.sessions_revoke",
        resource_type="user",
        resource_id=user_id,
        actor=admin,
        target_user_id=user_id,
        request=request,
        details={"sessions_revoked": revoked},
        require_acknowledged=True,
    )
    return {"user_id": user_id, "sessions_revoked": revoked}


@admin_router.get("/audit-logs", response_model=list[AuditLogEntry])
async def admin_list_audit_logs(
    response: Response,
    limit: int = 100,
    action: str | None = None,
    cursor: str | None = None,
    admin: UserPublic = Depends(require_admin),
):
    db = await mongodb.require_db()
    limit = max(1, min(limit, 300))
    cleaned_action = action.strip()[:120] if isinstance(action, str) and action.strip() else None
    base_query: dict[str, object] = {"action": cleaned_action} if cleaned_action else {}

    sort_fields = [("timestamp", -1), ("_id", -1)]
    sort_spec = format_sort_spec(sort_fields)
    flt = compute_filter_fingerprint({"action": cleaned_action})

    query: dict[str, object] = base_query
    if cursor is not None:
        decoded = decode_cursor(
            cursor,
            user_id=admin.id,
            endpoint="audit_logs",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
        )
        query = apply_keyset_filter(
            base_query,
            build_descending_keyset_clause("timestamp", decoded),
        )

    try:
        db_cursor = db.audit_logs.find(query).sort(sort_fields).limit(limit + 1)
        docs = await db_cursor.to_list(length=limit + 1)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    has_more = len(docs) > limit
    page_docs = docs[:limit]
    if has_more and page_docs:
        last_doc = page_docs[-1]
        next_cursor = encode_cursor(
            user_id=admin.id,
            endpoint="audit_logs",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
            timestamp=last_doc["timestamp"],
            record_id=str(last_doc["_id"]),
        )
        set_next_cursor_header(response, next_cursor)

    return [AuditLogEntry(**doc) for doc in page_docs]


@admin_router.get("/telemetry")
async def admin_operational_telemetry(
    _admin: UserPublic = Depends(require_admin),
):
    """Return read-only operational latency, error, dependency, and security-posture telemetry."""
    cfg = get_settings()
    mongo_ok = await mongodb.ping()
    redis_ok = await redis_client.ping()
    try:
        vault_ok = await get_storage_backend().health_check()
    except Exception:
        vault_ok = False
    redis_required = cfg.is_production
    healthy = mongo_ok and vault_ok and (redis_ok or not redis_required)
    async_jobs_status = await get_async_pipeline_status(mongodb.db if mongo_ok else None)

    return {
        "status": "healthy" if healthy else "degraded",
        "generated_at": utc_now().isoformat().replace("+00:00", "Z"),
        "request_id": get_request_id(),
        "service": {
            "name": cfg.PROJECT_NAME,
            "version": cfg.VERSION,
            "environment": cfg.VERISHADE_ENV,
        },
        "dependencies": {
            "mongodb": {
                "status": "connected" if mongo_ok else "unavailable",
                "required": True,
            },
            "redis": {
                "status": "connected" if redis_ok else "unavailable",
                "required": redis_required,
            },
            "artifact_vault": {
                "backend": cfg.VERISHADE_VAULT_BACKEND,
                "status": "available" if vault_ok else "unavailable",
                "retain_originals": cfg.VERISHADE_RETAIN_ORIGINALS,
                "required": True,
            },
        },
        "async_jobs": async_jobs_status,
        "security_posture": {
            "log_format": cfg.VERISHADE_LOG_FORMAT,
            "log_level": cfg.VERISHADE_LOG_LEVEL,
            "trusted_proxies_enabled": bool(cfg.VERISHADE_TRUSTED_PROXIES),
            "trusted_proxy_cidrs_count": len(cfg.VERISHADE_TRUSTED_PROXIES),
            "csp_enabled": bool(cfg.VERISHADE_CSP_POLICY.strip()),
            "hsts_enabled_in_production": cfg.VERISHADE_HSTS_MAX_AGE_SECONDS > 0,
            "cookie_secure_effective": cfg.cookie_secure_effective,
            "web_discovery_enabled": cfg.VERISHADE_WEB_DISCOVERY_ENABLED,
            "password_recovery_enabled": cfg.password_recovery_enabled,
        },
        "metrics": operational_metrics.snapshot(),
    }


@admin_router.get("/quarantine")
async def admin_list_quarantined_legacy_records(
    request: Request,
    response: Response,
    limit: int = 100,
    cursor: str | None = None,
    admin: UserPublic = Depends(require_admin),
):
    if not admin.elevated_evidence_access:
        raise HTTPException(
            status_code=403,
            detail="Explicit elevated_evidence_access permission is required to inspect quarantined legacy records.",
        )
    db = await mongodb.require_db()
    limit = max(1, min(limit, 200))
    base_query: dict[str, object] = {"owner_id": None}
    sort_fields = [("upload_timestamp", -1), ("_id", -1)]
    sort_spec = format_sort_spec(sort_fields)
    flt = compute_filter_fingerprint({"quarantine": True})

    query: dict[str, object] = base_query
    if cursor is not None:
        decoded = decode_cursor(
            cursor,
            user_id=admin.id,
            endpoint="quarantine",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
            allow_legacy_id=True,
        )
        query = apply_keyset_filter(
            base_query,
            build_descending_keyset_clause("upload_timestamp", decoded),
        )

    try:
        db_cursor = (
            db.analyses.find(
                query,
                {
                    "_id": 1,
                    "filename": 1,
                    "file_type": 1,
                    "upload_timestamp": 1,
                    "verdict": 1,
                    "trust_score": 1,
                },
            )
            .sort(sort_fields)
            .limit(limit + 1)
        )
        docs = await db_cursor.to_list(length=limit + 1)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    has_more = len(docs) > limit
    items = docs[:limit]
    if has_more and items:
        last_doc = items[-1]
        next_cursor = encode_cursor(
            user_id=admin.id,
            endpoint="quarantine",
            filter_fingerprint=flt,
            sort_spec=sort_spec,
            timestamp=last_doc["upload_timestamp"],
            record_id=str(last_doc["_id"]),
            allow_legacy_id=True,
        )
        set_next_cursor_header(response, next_cursor)

    await record_audit_event(
        action="admin.quarantine_list",
        resource_type="quarantine",
        actor=admin,
        request=request,
        details={"returned_count": len(items)},
        require_acknowledged=True,
    )
    return {"count": len(items), "items": items}


@admin_router.post("/quarantine/{investigation_id}/assign")
async def admin_assign_quarantined_investigation(
    investigation_id: str,
    payload: QuarantineAssignRequest,
    request: Request,
    admin: UserPublic = Depends(require_admin),
):
    if not admin.elevated_evidence_access:
        raise HTTPException(
            status_code=403,
            detail="Explicit elevated_evidence_access permission is required to transfer quarantined records.",
        )
    db = await mongodb.require_db()
    try:
        doc = await db.analyses.find_one({"_id": investigation_id})
        target_user = await db.users.find_one({"_id": payload.target_user_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not doc:
        raise HTTPException(status_code=404, detail="Quarantined investigation not found.")
    if doc.get("owner_id") is not None:
        raise HTTPException(
            status_code=409,
            detail="This investigation already has an assigned owner and is not in legacy quarantine.",
        )
    if not target_user or not target_user.get("is_active", True):
        raise HTTPException(status_code=404, detail="Active target user account was not found.")

    await record_audit_event(
        action="admin.quarantine_assign_owner",
        resource_type="investigation",
        resource_id=investigation_id,
        actor=admin,
        target_user_id=payload.target_user_id,
        reason=payload.reason,
        request=request,
        details={"filename": doc.get("filename")},
        require_acknowledged=True,
    )
    try:
        res = await db.analyses.update_one(
            {"_id": investigation_id, "owner_id": None},
            {"$set": {"owner_id": payload.target_user_id}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not getattr(res, "modified_count", 0):
        raise HTTPException(status_code=409, detail="Quarantined investigation could not be assigned.")

    return {
        "id": investigation_id,
        "owner_id": payload.target_user_id,
        "state": "assigned",
    }


@admin_router.post("/investigations/{investigation_id}/migrate-artifacts")
async def admin_migrate_legacy_artifacts(
    investigation_id: str,
    payload: LegacyArtifactMigrationRequest,
    request: Request,
    admin: UserPublic = Depends(require_admin),
):
    """Audited, reversible migration of a single legacy inline-base64 investigation into the vault."""
    if not admin.elevated_evidence_access:
        raise HTTPException(
            status_code=403,
            detail="Explicit elevated_evidence_access permission is required to migrate legacy investigation artifacts.",
        )

    db = await mongodb.require_db()
    try:
        doc = await db.analyses.find_one({"_id": investigation_id})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not doc:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    migration_summary = await migrate_legacy_investigation_artifacts(
        db,
        doc,
        keep_legacy_inline=payload.keep_legacy_inline,
    )
    await record_audit_event(
        action="admin.legacy_artifacts_migrate",
        resource_type="investigation",
        resource_id=investigation_id,
        actor=admin,
        target_user_id=str(doc.get("owner_id") or "quarantined_legacy"),
        reason=payload.reason,
        request=request,
        details=migration_summary,
        require_acknowledged=True,
    )
    return migration_summary

