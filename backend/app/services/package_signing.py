"""Opt-in Level 2 Ed25519 detached signing for Portable Forensic Evidence Packages (Stage 9.6).

Security invariants:
  - Disabled by default (returns None -> standard Level 1 unsigned export).
  - Configured private key material (via SecretStr env or PEM file) is never logged,
    serialized into archives, or included in API error messages or headers.
  - Malformed or conflicting configured keys always fail closed (`PackageSigningConfigError`);
    export never silently downgrades from Level 2 to Level 1 when signing is configured.
  - Default `key_id` is deterministically derived from the SHA-256 fingerprint of the raw
    32-byte Ed25519 public key (`ed25519-<first-16-hex>`).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
)

from app.core.config import get_settings

PACKAGE_SIGNING_ALGORITHM = "Ed25519"
SIGNATURE_FILENAME = "manifest.sig"
_MAX_KEY_FILE_BYTES = 64 * 1024  # 64 KiB generous bound for a single Ed25519 PEM file
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,64}$")
_PRIVATE_PEM_RE = re.compile(
    r"-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+?\r?\n-----END PRIVATE KEY-----"
)


class PackageSigningConfigError(RuntimeError):
    """Raised when Level 2 signing configuration is malformed, conflicting, or unreadable."""


@dataclass(frozen=True)
class PackageSigningContext:
    """Validated in-memory Ed25519 signing context (never serialized directly)."""

    private_key: Ed25519PrivateKey
    public_key_raw: bytes
    public_key_sha256: str
    key_id: str

    def __repr__(self) -> str:
        # Ensure accidental repr() never leaks private key object details or key bytes
        return (
            f"PackageSigningContext(key_id={self.key_id!r}, "
            f"public_key_sha256={self.public_key_sha256!r})"
        )


def _normalize_pem_text(raw_pem: str) -> bytes:
    """Convert literal escaped newlines (common in single-line env vars) and encode UTF-8."""
    cleaned = raw_pem.strip()
    if "\\n" in cleaned and "\n" not in cleaned:
        cleaned = cleaned.replace("\\n", "\n")
    return cleaned.encode("utf-8")


def load_configured_signing_context() -> PackageSigningContext | None:
    """Load and validate configured Ed25519 signing context, or None if Level 1 default."""
    cfg = get_settings()
    pem_inline = cfg.VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM.get_secret_value().strip()
    pem_file = cfg.VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE.strip()
    custom_key_id = cfg.VERISHADE_PACKAGE_SIGNING_KEY_ID.strip()

    if not pem_inline and not pem_file:
        if custom_key_id:
            raise PackageSigningConfigError(
                "VERISHADE_PACKAGE_SIGNING_KEY_ID is configured without a signing private key."
            )
        return None

    if pem_inline and pem_file:
        raise PackageSigningConfigError(
            "Conflicting Level 2 package signing key configuration."
        )

    pem_bytes: bytes
    if pem_inline:
        if len(pem_inline) > _MAX_KEY_FILE_BYTES:
            raise PackageSigningConfigError(
                "Configured package signing key exceeds maximum allowed size."
            )
        pem_bytes = _normalize_pem_text(pem_inline)
    else:
        key_path = Path(pem_file)
        try:
            if not key_path.is_file():
                raise PackageSigningConfigError(
                    "Configured package signing key file is missing or unreadable."
                )
            stat_res = key_path.stat()
            if stat_res.st_size == 0 or stat_res.st_size > _MAX_KEY_FILE_BYTES:
                raise PackageSigningConfigError(
                    "Configured package signing key file size is invalid."
                )
            pem_bytes = key_path.read_bytes()
        except PackageSigningConfigError:
            raise
        except OSError as exc:
            raise PackageSigningConfigError(
                "Configured package signing key file could not be read."
            ) from exc

    try:
        pem_text = pem_bytes.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise PackageSigningConfigError(
            "Configured package signing key is not valid UTF-8 PEM."
        ) from exc

    if not _PRIVATE_PEM_RE.fullmatch(pem_text):
        raise PackageSigningConfigError(
            "Configured package signing key must be a single unencrypted PKCS#8 PEM block."
        )

    try:
        loaded_key = load_pem_private_key(pem_bytes, password=None)
    except (ValueError, TypeError, Exception) as exc:
        raise PackageSigningConfigError(
            "Configured package signing key is invalid, encrypted, or malformed."
        ) from exc

    if not isinstance(loaded_key, Ed25519PrivateKey):
        raise PackageSigningConfigError(
            "Configured package signing key must be an Ed25519 private key."
        )

    pub_raw = loaded_key.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    if len(pub_raw) != 32:
        raise PackageSigningConfigError("Derived Ed25519 public key length is invalid.")

    pub_sha256 = hashlib.sha256(pub_raw).hexdigest()
    if custom_key_id:
        if not _KEY_ID_RE.fullmatch(custom_key_id):
            raise PackageSigningConfigError(
                "Configured VERISHADE_PACKAGE_SIGNING_KEY_ID is invalid."
            )
        key_id = custom_key_id
    else:
        key_id = f"ed25519-{pub_sha256[:16]}"

    return PackageSigningContext(
        private_key=loaded_key,
        public_key_raw=pub_raw,
        public_key_sha256=pub_sha256,
        key_id=key_id,
    )


def sign_manifest_bytes(ctx: PackageSigningContext, manifest_bytes: bytes) -> bytes:
    """Create canonical detached signature envelope (`manifest.sig`) over exact `manifest.json` bytes."""
    if not isinstance(manifest_bytes, (bytes, bytearray)) or not manifest_bytes:
        raise ValueError("manifest_bytes must be non-empty bytes.")
    raw_bytes = bytes(manifest_bytes)
    sig_raw = ctx.private_key.sign(raw_bytes)
    if len(sig_raw) != 64:
        raise RuntimeError("Ed25519 signature output must be 64 bytes.")

    envelope: dict[str, Any] = {
        "algorithm": PACKAGE_SIGNING_ALGORITHM,
        "key_id": ctx.key_id,
        "manifest_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "public_key_sha256": ctx.public_key_sha256,
        "signature_b64": base64.b64encode(sig_raw).decode("ascii"),
        "signed_file": "manifest.json",
    }
    return (json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


_LEVEL1_STATUS_LIMITATIONS: list[str] = [
    "Level 1 verification checks internal SHA-256 consistency between packaged files and manifest.json only.",
    "Opt-in Level 2 Ed25519 detached signing is currently disabled on this server.",
    "Package consistency confirms files have not changed since export; it does NOT establish authorship, original media authenticity, or legal chain of custody.",
]

_LEVEL2_STATUS_LIMITATIONS: list[str] = [
    "Level 2 verification checks both SHA-256 file consistency and the detached Ed25519 signature over manifest.json.",
    "Verify the downloaded public key's provenance and SHA-256 fingerprint out of band before relying on it.",
    "An Ed25519 signature attests only to manifest integrity since export; it does NOT prove original media authenticity, authorship, key rotation history, or legal chain of custody.",
]

_MISCONFIGURED_STATUS_LIMITATIONS: list[str] = [
    "Server Level 2 Ed25519 signing configuration is invalid or unreadable; package exports will fail closed until corrected.",
    "Private key details and filesystem paths are withheld for security.",
]

_SAFE_FILENAME_CHAR_RE = re.compile(r"[^A-Za-z0-9._-]+")


class PackageSigningStatusResponse(BaseModel):
    """Read-only status summary of portable evidence package signing configuration."""

    status: Literal["disabled", "enabled", "misconfigured"]
    enabled: bool
    integrity_level: Literal["level_1_sha256", "level_2_ed25519", "unavailable"]
    algorithm: Literal["Ed25519"] | None = None
    key_id: str | None = None
    public_key_sha256: str | None = None
    public_key_pem_available: bool
    diagnostic: str | None = None
    limitations: list[str] = Field(default_factory=list)


def sanitize_key_id_for_filename(key_id: str) -> str:
    """Sanitize a signing key identifier independently for safe HTTP attachment filenames."""
    raw = str(key_id or "")
    cleaned = _SAFE_FILENAME_CHAR_RE.sub("-", raw)
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    cleaned = cleaned.strip(".-")[:48].rstrip(".-")
    return cleaned or "key"


def sanitize_header_value(value: str) -> str:
    """Validate an ASCII single-line HTTP header value to block CR/LF or control-char injection."""
    text = str(value or "").strip()
    if not text or any(ord(ch) < 32 or ord(ch) >= 127 for ch in text):
        raise PackageSigningConfigError("Signing key identifier contains unsafe HTTP header characters.")
    return text


def export_public_key_spki_pem(ctx: PackageSigningContext) -> bytes:
    """Derive RFC 8410 Ed25519 SubjectPublicKeyInfo PEM bytes from a validated signing context."""
    return ctx.private_key.public_key().public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )


def get_package_signing_status() -> PackageSigningStatusResponse:
    """Return consistent status metadata derived from a single signing-configuration snapshot."""
    try:
        ctx = load_configured_signing_context()
    except PackageSigningConfigError:
        return PackageSigningStatusResponse(
            status="misconfigured",
            enabled=False,
            integrity_level="unavailable",
            algorithm=None,
            key_id=None,
            public_key_sha256=None,
            public_key_pem_available=False,
            diagnostic="Evidence package signing key configuration is invalid or unreadable; exports will fail closed.",
            limitations=list(_MISCONFIGURED_STATUS_LIMITATIONS),
        )

    if ctx is None:
        return PackageSigningStatusResponse(
            status="disabled",
            enabled=False,
            integrity_level="level_1_sha256",
            algorithm=None,
            key_id=None,
            public_key_sha256=None,
            public_key_pem_available=False,
            diagnostic=None,
            limitations=list(_LEVEL1_STATUS_LIMITATIONS),
        )

    return PackageSigningStatusResponse(
        status="enabled",
        enabled=True,
        integrity_level="level_2_ed25519",
        algorithm=PACKAGE_SIGNING_ALGORITHM,
        key_id=ctx.key_id,
        public_key_sha256=ctx.public_key_sha256,
        public_key_pem_available=True,
        diagnostic=None,
        limitations=list(_LEVEL2_STATUS_LIMITATIONS),
    )


def get_active_public_key_download() -> tuple[bytes, str, str, str] | None:
    """Return `(pem_bytes, safe_filename, safe_key_id, public_key_sha256)` from one snapshot, or None if disabled."""
    ctx = load_configured_signing_context()
    if ctx is None:
        return None
    pem_bytes = export_public_key_spki_pem(ctx)
    safe_key_id = sanitize_header_value(ctx.key_id)
    safe_filename = f"verishade-signing-pubkey-{sanitize_key_id_for_filename(ctx.key_id)}.pem"
    return pem_bytes, safe_filename, safe_key_id, ctx.public_key_sha256
