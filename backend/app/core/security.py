"""Cryptographic, session, CSRF, and origin-validation primitives for VeriShade Phase 5."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import logging
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import HTTPException, Request, Response

from app.core.config import ConfigurationError, get_settings
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable
from app.models.security import UserPublic

logger = logging.getLogger(__name__)

_EMAIL_RE = re.compile(r"^[^@\s\x00-\x1f\x7f]+@[^@\s\x00-\x1f\x7f]+\.[^@\s\x00-\x1f\x7f]{2,}$")
_DEV_EPHEMERAL_CSRF_SECRET = secrets.token_bytes(32)

_hasher_cache: dict[tuple[int, int, int], tuple[PasswordHasher, str]] = {}
_verify_semaphores: dict[tuple[int, int], asyncio.Semaphore] = {}


@dataclass(frozen=True)
class AuthenticatedContext:
    user: UserPublic
    session_id: str
    csrf_token: str
    csrf_token_hash: str
    session_expires_at: datetime


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def coerce_utc(value: datetime | str | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return None


def normalize_email(raw_email: str) -> str:
    cleaned = (raw_email or "").strip().lower()
    if len(cleaned) > 254 or not _EMAIL_RE.match(cleaned):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    return cleaned


def validate_password_strength(password: str) -> None:
    if not isinstance(password, str) or len(password) < 12 or len(password) > 128:
        raise HTTPException(
            status_code=422,
            detail="Passwords must be between 12 and 128 characters long.",
        )
    if not password.strip() or any(ord(ch) < 32 for ch in password):
        raise HTTPException(
            status_code=422,
            detail="Passwords cannot be blank or contain control characters.",
        )


def validate_full_name(full_name: str) -> str:
    cleaned = " ".join((full_name or "").strip().split())
    if len(cleaned) < 2 or len(cleaned) > 120 or any(ord(ch) < 32 for ch in cleaned):
        raise HTTPException(
            status_code=422,
            detail="Full name must be between 2 and 120 printable characters.",
        )
    return cleaned


def sha256_hex(raw_value: str) -> str:
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()


def generate_opaque_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def _csrf_hmac_key() -> bytes:
    cfg = get_settings()
    configured = cfg.VERISHADE_SECRET_KEY.get_secret_value().strip()
    if configured:
        return hashlib.sha256(f"verishade-csrf:{configured}".encode("utf-8")).digest()
    if cfg.is_production:
        raise RuntimeError("VERISHADE_SECRET_KEY is required in production.")
    return _DEV_EPHEMERAL_CSRF_SECRET


def derive_session_csrf_token(session_id: str, raw_session_token: str) -> str:
    """Deterministically derive the session's CSRF token from the HttpOnly cookie secret."""
    mac = hmac.new(
        _csrf_hmac_key(),
        f"{session_id}:{raw_session_token}".encode("utf-8"),
        hashlib.sha256,
    )
    return mac.hexdigest()


def verify_csrf_token(provided_token: str | None, stored_csrf_hash: str) -> bool:
    if not provided_token or not stored_csrf_hash or len(provided_token) > 256:
        return False
    candidate_hash = sha256_hex(provided_token.strip())
    return hmac.compare_digest(candidate_hash, stored_csrf_hash)


def _get_password_hasher() -> tuple[PasswordHasher, str]:
    cfg = get_settings()
    params = (
        cfg.VERISHADE_ARGON2_MEMORY_KIB,
        cfg.VERISHADE_ARGON2_TIME_COST,
        cfg.VERISHADE_ARGON2_PARALLELISM,
    )
    cached = _hasher_cache.get(params)
    if cached is None:
        hasher = PasswordHasher(
            time_cost=params[1],
            memory_cost=params[0],
            parallelism=params[2],
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )
        dummy_hash = hasher.hash("verishade-anti-enumeration-dummy-secret")
        cached = (hasher, dummy_hash)
        _hasher_cache[params] = cached
    return cached


def _get_verify_semaphore() -> asyncio.Semaphore:
    cfg = get_settings()
    loop_id = id(asyncio.get_running_loop())
    key = (loop_id, cfg.VERISHADE_PASSWORD_VERIFY_CONCURRENCY)
    sem = _verify_semaphores.get(key)
    if sem is None:
        sem = asyncio.Semaphore(cfg.VERISHADE_PASSWORD_VERIFY_CONCURRENCY)
        _verify_semaphores[key] = sem
    return sem


async def hash_password(password: str) -> str:
    validate_password_strength(password)
    hasher, _ = _get_password_hasher()
    sem = _get_verify_semaphore()
    try:
        await asyncio.wait_for(sem.acquire(), timeout=5.0)
    except asyncio.TimeoutError as exc:
        raise HTTPException(
            status_code=503,
            detail="Authentication service is temporarily busy. Please retry shortly.",
        ) from exc
    try:
        return await asyncio.to_thread(hasher.hash, password)
    finally:
        sem.release()


async def verify_password(password_hash: str, password: str) -> tuple[bool, bool]:
    """Verify Argon2id hash within bounded worker concurrency; returns (ok, needs_rehash)."""
    hasher, _ = _get_password_hasher()
    sem = _get_verify_semaphore()
    try:
        await asyncio.wait_for(sem.acquire(), timeout=5.0)
    except asyncio.TimeoutError as exc:
        raise HTTPException(
            status_code=503,
            detail="Authentication service is temporarily busy. Please retry shortly.",
        ) from exc
    try:
        def _check() -> tuple[bool, bool]:
            try:
                hasher.verify(password_hash, password)
                return True, bool(hasher.check_needs_rehash(password_hash))
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                return False, False

        return await asyncio.to_thread(_check)
    finally:
        sem.release()


async def verify_dummy_password(password: str) -> None:
    """Equalize Argon2id work when a login targets an unknown email address."""
    _, dummy_hash = _get_password_hasher()
    await verify_password(dummy_hash, password[:128] or "invalid")


def _normalize_origin(url_value: str) -> str | None:
    if not url_value or url_value.strip().lower() == "null":
        return None
    parsed = urlparse(url_value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def trusted_origins() -> set[str]:
    cfg = get_settings()
    allowed: set[str] = set()
    for item in cfg.CORS_ORIGINS:
        norm = _normalize_origin(item)
        if norm:
            allowed.add(norm)
    public_norm = _normalize_origin(cfg.VERISHADE_PUBLIC_BASE_URL)
    if public_norm:
        allowed.add(public_norm)
    return allowed


def validate_request_origin(request: Request) -> None:
    """Enforce Origin / Referer allowlist on state-changing requests (including login/register)."""
    if request.method.upper() in {"GET", "HEAD", "OPTIONS"}:
        return

    allowed = trusted_origins()
    origin_header = request.headers.get("origin")
    if origin_header is not None:
        normalized_origin = _normalize_origin(origin_header)
        if not normalized_origin or normalized_origin not in allowed:
            raise HTTPException(status_code=403, detail="Untrusted request origin.")
        return

    referer_header = request.headers.get("referer")
    if referer_header is not None:
        normalized_referer = _normalize_origin(referer_header)
        if not normalized_referer or normalized_referer not in allowed:
            raise HTTPException(status_code=403, detail="Untrusted request referer.")
        return

    # Neither Origin nor Referer was sent. Block cross-site HTML <form> submissions
    # (which cannot send application/json or custom headers without triggering CORS preflight).
    content_type = (request.headers.get("content-type") or "").lower()
    has_custom_proof = bool(
        request.headers.get("x-csrf-token")
        or request.headers.get("x-requested-with")
        or content_type.startswith("application/json")
    )
    if not has_custom_proof:
        raise HTTPException(
            status_code=403,
            detail="Missing browser origin or CSRF verification header.",
        )


def _parse_ip_candidate(
    raw_value: str | None,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not raw_value:
        return None
    candidate = raw_value.strip()
    if not candidate or len(candidate) > 64:
        return None
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def _ip_in_trusted_networks(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
    for net in networks:
        if ip_obj.version == net.version and ip_obj in net:
            return True
    return False


def is_trusted_proxy_peer(request: Request) -> bool:
    """Return True only when the immediate TCP peer belongs to VERISHADE_TRUSTED_PROXIES."""
    if not request.client or not request.client.host:
        return False
    direct_ip = _parse_ip_candidate(str(request.client.host))
    if direct_ip is None:
        return False
    cfg = get_settings()
    try:
        networks = cfg.trusted_proxy_networks()
    except ConfigurationError:
        return False
    return bool(networks and _ip_in_trusted_networks(direct_ip, networks))


def request_is_https(request: Request) -> bool:
    """Determine HTTPS transport securely (trusting X-Forwarded-Proto only from trusted proxies)."""
    if request.url.scheme.lower() == "https":
        return True
    if is_trusted_proxy_peer(request):
        forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",", 1)[0].strip().lower()
        return forwarded_proto == "https"
    return False


def client_ip(request: Request) -> str:
    """Resolve client IP, trusting forwarded headers strictly from configured proxy CIDRs."""
    if not request.client or not request.client.host:
        return "unknown"

    direct_raw = str(request.client.host).strip()[:64]
    direct_ip = _parse_ip_candidate(direct_raw)
    if direct_ip is None:
        return direct_raw or "unknown"

    cfg = get_settings()
    try:
        trusted_networks = cfg.trusted_proxy_networks()
    except ConfigurationError:
        logger.warning("Ignoring VERISHADE_TRUSTED_PROXIES due to invalid CIDR configuration")
        return str(direct_ip)

    if not trusted_networks or not _ip_in_trusted_networks(direct_ip, trusted_networks):
        return str(direct_ip)

    # Combine all X-Forwarded-For header instances in wire order so duplicate early headers
    # injected by an untrusted client remain on the left of proxy-appended addresses.
    xff_values = request.headers.getlist("x-forwarded-for")
    if xff_values:
        hops = [part.strip() for raw in xff_values for part in raw.split(",") if part.strip()]
        if hops:
            parsed_right_to_left: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
            malformed = False
            for hop in reversed(hops):
                hop_ip = _parse_ip_candidate(hop)
                if hop_ip is None:
                    malformed = True
                    break
                parsed_right_to_left.append(hop_ip)
                if not _ip_in_trusted_networks(hop_ip, trusted_networks):
                    return str(hop_ip)
            if not malformed and parsed_right_to_left:
                # Every hop in the chain belonged to a trusted internal network; return leftmost hop.
                return str(parsed_right_to_left[-1])

    real_ip = _parse_ip_candidate(request.headers.get("x-real-ip"))
    if real_ip is not None:
        return str(real_ip)

    return str(direct_ip)


def client_user_agent(request: Request) -> str | None:
    ua = request.headers.get("user-agent")
    return ua[:256] if ua else None


def user_doc_to_public(doc: dict[str, Any]) -> UserPublic:
    now = utc_now()
    return UserPublic(
        id=str(doc["_id"]),
        email=str(doc["email"]),
        full_name=str(doc.get("full_name") or "Investigator"),
        role=doc.get("role", "user"),
        is_active=bool(doc.get("is_active", True)),
        email_verified=bool(doc.get("email_verified", False)),
        discovery_approved=bool(doc.get("discovery_approved", False)),
        elevated_evidence_access=bool(doc.get("elevated_evidence_access", False)),
        created_at=coerce_utc(doc.get("created_at")) or now,
        updated_at=coerce_utc(doc.get("updated_at")) or now,
    )


def set_session_cookie(response: Response, raw_session_token: str) -> None:
    cfg = get_settings()
    max_age = cfg.VERISHADE_SESSION_TTL_MINUTES * 60
    response.set_cookie(
        key=cfg.VERISHADE_SESSION_COOKIE_NAME,
        value=raw_session_token,
        max_age=max_age,
        httponly=True,
        secure=cfg.cookie_secure_effective,
        samesite=cfg.VERISHADE_COOKIE_SAMESITE,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    cfg = get_settings()
    response.delete_cookie(
        key=cfg.VERISHADE_SESSION_COOKIE_NAME,
        httponly=True,
        secure=cfg.cookie_secure_effective,
        samesite=cfg.VERISHADE_COOKIE_SAMESITE,
        path="/",
    )


async def create_rotated_session(
    *,
    user_id: str,
    request: Request,
    response: Response,
) -> tuple[str, str, datetime]:
    """Rotate any prior session cookie and persist a new hashed server-side session."""
    cfg = get_settings()
    db = await mongodb.require_db()

    # Revoke any pre-existing session token sent on the request so identifiers always rotate.
    prior_cookie = request.cookies.get(cfg.VERISHADE_SESSION_COOKIE_NAME)
    if prior_cookie:
        await revoke_session_by_raw_token(prior_cookie, reason="session_rotated_on_auth")

    now = utc_now()
    expires_at = now + timedelta(minutes=cfg.VERISHADE_SESSION_TTL_MINUTES)
    session_id = str(uuid.uuid4())
    raw_token = generate_opaque_token(32)
    token_hash = sha256_hex(raw_token)
    csrf_token = derive_session_csrf_token(session_id, raw_token)
    csrf_hash = sha256_hex(csrf_token)

    session_doc = {
        "_id": session_id,
        "user_id": user_id,
        "token_hash": token_hash,
        "csrf_token_hash": csrf_hash,
        "created_at": now,
        "last_seen_at": now,
        "expires_at": expires_at,
        "revoked_at": None,
        "revoke_reason": None,
        "ip_address": client_ip(request),
        "user_agent": client_user_agent(request),
    }
    try:
        insert_res = await db.sessions.insert_one(session_doc)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if insert_res is not None and getattr(insert_res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Session could not be durably persisted.")

    set_session_cookie(response, raw_token)
    return session_id, csrf_token, expires_at


async def revoke_session_by_raw_token(raw_token: str, *, reason: str = "logout") -> bool:
    if not raw_token or len(raw_token) > 256:
        return False
    db = await mongodb.require_db()
    token_hash = sha256_hex(raw_token)
    now = utc_now()
    try:
        res = await db.sessions.update_one(
            {"token_hash": token_hash, "revoked_at": None},
            {"$set": {"revoked_at": now, "revoke_reason": reason}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if res is not None and getattr(res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Session revocation was not acknowledged by the database.")
    return bool(getattr(res, "modified_count", 0))


async def revoke_all_user_sessions(
    user_id: str,
    *,
    reason: str,
    exclude_session_id: str | None = None,
) -> int:
    db = await mongodb.require_db()
    query: dict[str, Any] = {"user_id": user_id, "revoked_at": None}
    if exclude_session_id:
        query["_id"] = {"$ne": exclude_session_id}
    now = utc_now()
    try:
        res = await db.sessions.update_many(
            query,
            {"$set": {"revoked_at": now, "revoke_reason": reason}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if res is not None and getattr(res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Session revocation was not acknowledged by the database.")
    return int(getattr(res, "modified_count", 0))


async def authenticate_session_request(
    request: Request,
    *,
    enforce_csrf_for_unsafe_methods: bool = True,
) -> AuthenticatedContext:
    """Validate HttpOnly session cookie, absolute + idle timeouts, CSRF, and authoritative user state."""
    cfg = get_settings()
    raw_token = request.cookies.get(cfg.VERISHADE_SESSION_COOKIE_NAME)
    if not raw_token or len(raw_token) > 256:
        raise HTTPException(status_code=401, detail="Authentication required.")

    db = await mongodb.require_db()
    token_hash = sha256_hex(raw_token)
    try:
        session = await db.sessions.find_one({"token_hash": token_hash})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not session or session.get("revoked_at") is not None:
        raise HTTPException(status_code=401, detail="Session is invalid or has been revoked.")

    now = utc_now()
    expires_at = coerce_utc(session.get("expires_at"))
    last_seen_at = coerce_utc(session.get("last_seen_at")) or coerce_utc(session.get("created_at"))
    idle_limit = timedelta(minutes=cfg.VERISHADE_SESSION_IDLE_TTL_MINUTES)

    if expires_at is None or expires_at <= now:
        try:
            await db.sessions.update_one(
                {"_id": session["_id"], "revoked_at": None},
                {"$set": {"revoked_at": now, "revoke_reason": "absolute_timeout"}},
            )
        except DB_EXCEPTIONS:
            pass
        raise HTTPException(status_code=401, detail="Session has expired. Please sign in again.")

    if last_seen_at is None or (last_seen_at + idle_limit) <= now:
        try:
            await db.sessions.update_one(
                {"_id": session["_id"], "revoked_at": None},
                {"$set": {"revoked_at": now, "revoke_reason": "idle_timeout"}},
            )
        except DB_EXCEPTIONS:
            pass
        raise HTTPException(status_code=401, detail="Session timed out due to inactivity. Please sign in again.")

    # Load authoritative user record (never authorize from cached session fields).
    try:
        user_doc = await db.users.find_one({"_id": session["user_id"]})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not user_doc or not user_doc.get("is_active", True):
        try:
            await db.sessions.update_one(
                {"_id": session["_id"], "revoked_at": None},
                {"$set": {"revoked_at": now, "revoke_reason": "account_inactive"}},
            )
        except DB_EXCEPTIONS:
            pass
        raise HTTPException(status_code=401, detail="Account is inactive or unavailable.")

    session_id = str(session["_id"])
    stored_csrf_hash = str(session.get("csrf_token_hash") or "")
    derived_csrf = derive_session_csrf_token(session_id, raw_token)
    if not verify_csrf_token(derived_csrf, stored_csrf_hash):
        raise HTTPException(status_code=401, detail="Session integrity check failed. Please sign in again.")

    is_unsafe_method = request.method.upper() not in {"GET", "HEAD", "OPTIONS"}
    if enforce_csrf_for_unsafe_methods and is_unsafe_method:
        validate_request_origin(request)
        provided_csrf = request.headers.get("x-csrf-token")
        if not verify_csrf_token(provided_csrf, stored_csrf_hash):
            raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")

    # Refresh idle activity timestamp (only when last_seen_at is at least 1s old or on unsafe requests).
    if is_unsafe_method or (now - last_seen_at).total_seconds() >= 1.0:
        try:
            await db.sessions.update_one(
                {"_id": session_id, "revoked_at": None},
                {"$set": {"last_seen_at": now}},
            )
        except DB_EXCEPTIONS as exc:
            raise_db_unavailable(exc)

    return AuthenticatedContext(
        user=user_doc_to_public(user_doc),
        session_id=session_id,
        csrf_token=derived_csrf,
        csrf_token_hash=stored_csrf_hash,
        session_expires_at=expires_at,
    )
