"""Secure, single-use, hashed password-recovery service (disabled unless SMTP is configured)."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from email.message import EmailMessage
import logging
import smtplib
from typing import Callable
import uuid

from fastapi import HTTPException

from app.core.config import get_settings
from app.core.security import (
    coerce_utc,
    generate_opaque_token,
    hash_password,
    normalize_email,
    revoke_all_user_sessions,
    sha256_hex,
    utc_now,
)
from app.db.mongodb import DB_EXCEPTIONS, mongodb, raise_db_unavailable

logger = logging.getLogger(__name__)

GENERIC_RECOVERY_RESPONSE = (
    "If an active account matches that email address, password reset instructions have been sent."
)


def _send_smtp_reset_email(*, recipient: str, reset_url: str, ttl_minutes: int) -> None:
    cfg = get_settings()
    msg = EmailMessage()
    msg["Subject"] = "VeriShade AI — Password Reset Request"
    msg["From"] = cfg.VERISHADE_SMTP_FROM_EMAIL.strip()
    msg["To"] = recipient
    msg.set_content(
        "A password reset was requested for your VeriShade AI account.\n\n"
        f"Use this single-use link within {ttl_minutes} minutes:\n{reset_url}\n\n"
        "If you did not request this reset, you can safely ignore this message."
    )

    with smtplib.SMTP(cfg.VERISHADE_SMTP_HOST.strip(), cfg.VERISHADE_SMTP_PORT, timeout=10) as smtp:
        if cfg.VERISHADE_SMTP_USE_TLS:
            smtp.starttls()
        username = cfg.VERISHADE_SMTP_USERNAME.strip()
        password = cfg.VERISHADE_SMTP_PASSWORD.get_secret_value()
        if username:
            smtp.login(username, password)
        smtp.send_message(msg)


async def initiate_password_recovery(
    raw_email: str,
    *,
    mail_sender: Callable[..., None] | None = None,
) -> dict[str, str]:
    """Create a hashed single-use reset token and deliver via SMTP; never leaks registration status."""
    cfg = get_settings()
    if not cfg.password_recovery_enabled:
        raise HTTPException(
            status_code=503,
            detail="Password recovery is unavailable because trusted email delivery is not configured.",
        )

    email_norm = normalize_email(raw_email)
    db = await mongodb.require_db()
    try:
        user_doc = await db.users.find_one({"email_normalized": email_norm})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    if not user_doc or not user_doc.get("is_active", True):
        # Uniform response prevents email enumeration; never generate or log a token.
        return {"message": GENERIC_RECOVERY_RESPONSE}

    raw_token = generate_opaque_token(32)
    token_hash = sha256_hex(raw_token)
    now = utc_now()
    ttl_minutes = cfg.VERISHADE_PASSWORD_RESET_TTL_MINUTES
    expires_at = now + timedelta(minutes=ttl_minutes)

    token_doc = {
        "_id": str(uuid.uuid4()),
        "user_id": str(user_doc["_id"]),
        "token_hash": token_hash,
        "created_at": now,
        "expires_at": expires_at,
        "used_at": None,
    }
    try:
        res = await db.password_reset_tokens.insert_one(token_doc)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if res is not None and getattr(res, "acknowledged", True) is False:
        raise HTTPException(status_code=503, detail="Password recovery token could not be stored.")

    base_url = cfg.VERISHADE_PUBLIC_BASE_URL.rstrip("/")
    reset_url = f"{base_url}/?reset_token={raw_token}"
    sender = mail_sender or _send_smtp_reset_email
    try:
        await asyncio.to_thread(
            sender,
            recipient=str(user_doc["email"]),
            reset_url=reset_url,
            ttl_minutes=ttl_minutes,
        )
    except Exception as exc:
        # Invalidate token if delivery failed; never log raw_token or reset_url.
        logger.error("Password reset email delivery failed (%s)", type(exc).__name__)
        try:
            await db.password_reset_tokens.update_one(
                {"_id": token_doc["_id"]},
                {"$set": {"used_at": utc_now()}},
            )
        except DB_EXCEPTIONS:
            pass
        raise HTTPException(
            status_code=503,
            detail="Password reset email could not be delivered. Please try again later.",
        ) from exc

    return {"message": GENERIC_RECOVERY_RESPONSE}


async def complete_password_reset(*, raw_token: str, new_password: str) -> str:
    """Atomically consume a single-use reset token, update Argon2id hash, and revoke all sessions."""
    cfg = get_settings()
    if not cfg.password_recovery_enabled:
        raise HTTPException(
            status_code=503,
            detail="Password recovery is unavailable because trusted email delivery is not configured.",
        )
    if not raw_token or len(raw_token) > 256:
        raise HTTPException(status_code=400, detail="Invalid or expired password reset token.")

    new_hash = await hash_password(new_password)
    token_hash = sha256_hex(raw_token.strip())
    db = await mongodb.require_db()
    now = utc_now()

    try:
        token_doc = await db.password_reset_tokens.find_one({"token_hash": token_hash})
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    expires_at = coerce_utc(token_doc.get("expires_at")) if token_doc else None
    if (
        not token_doc
        or token_doc.get("used_at") is not None
        or expires_at is None
        or expires_at <= now
    ):
        raise HTTPException(status_code=400, detail="Invalid or expired password reset token.")

    # Compare-and-set prevents concurrent single-use token replay.
    try:
        consume_res = await db.password_reset_tokens.update_one(
            {"_id": token_doc["_id"], "used_at": None},
            {"$set": {"used_at": now}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not getattr(consume_res, "modified_count", 0):
        raise HTTPException(status_code=400, detail="Invalid or expired password reset token.")

    user_id = str(token_doc["user_id"])
    try:
        user_update = await db.users.update_one(
            {"_id": user_id, "is_active": True},
            {"$set": {"password_hash": new_hash, "updated_at": now}},
        )
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)
    if not getattr(user_update, "matched_count", 0):
        raise HTTPException(status_code=400, detail="Invalid or expired password reset token.")

    await revoke_all_user_sessions(user_id, reason="password_reset")
    return user_id
