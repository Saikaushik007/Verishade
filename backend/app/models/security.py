"""Pydantic models for Phase 5 authentication, RBAC, sessions, and audit logging."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

UserRole = Literal["user", "analyst", "admin"]


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., min_length=12, max_length=128)
    full_name: str = Field(..., min_length=2, max_length=120)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=256)


class ProfileUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(..., min_length=2, max_length=120)


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(..., min_length=1, max_length=256)
    new_password: str = Field(..., min_length=12, max_length=128)


class ForgotPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=254)


class ResetPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(..., min_length=20, max_length=256)
    new_password: str = Field(..., min_length=12, max_length=128)


class AdminRoleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: UserRole
    reason: str = Field(..., min_length=12, max_length=500)


class AdminPrivilegeUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_active: bool | None = None
    email_verified: bool | None = None
    discovery_approved: bool | None = None
    elevated_evidence_access: bool | None = None
    reason: str = Field(..., min_length=12, max_length=500)


class UserPublic(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    email: str
    full_name: str
    role: UserRole = "user"
    is_active: bool = True
    email_verified: bool = False
    discovery_approved: bool = False
    elevated_evidence_access: bool = False
    created_at: datetime
    updated_at: datetime


class AuthSessionResponse(BaseModel):
    user: UserPublic
    csrf_token: str
    session_expires_at: datetime
    idle_timeout_minutes: int


class AuditLogEntry(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str = Field(..., alias="_id")
    timestamp: datetime
    request_id: str | None = None
    actor_id: str | None = None
    actor_email: str | None = None
    actor_role: str | None = None
    action: str
    resource_type: str
    resource_id: str | None = None
    target_user_id: str | None = None
    outcome: Literal["success", "denied", "failure"] = "success"
    reason: str | None = None
    ip_address: str | None = None
    user_agent: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
