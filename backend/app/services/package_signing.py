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
from typing import Any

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
