"""Normalize provider-supplied source metadata without visiting result URLs."""

from datetime import datetime, timezone
import ipaddress
from urllib.parse import urlparse


def safe_source_url(value: str | None) -> str | None:
    if not isinstance(value, str) or len(value) > 4096:
        return None
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        return None
    host = parsed.hostname.lower().rstrip(".")
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".localhost", ".local", ".internal")):
        return None
    try:
        address = ipaddress.ip_address(host)
        if not address.is_global:
            return None
    except ValueError:
        pass
    return value


def source_domain(url: str | None) -> str | None:
    if not url:
        return None
    try:
        return urlparse(url).hostname.lower().rstrip(".") or None
    except (ValueError, AttributeError):
        return None


def normalize_source(*, url: str | None, title: str | None, match_types: list[str],
                     matching_image_urls: list[str], provider: str, retrieved_at: str | None = None,
                     description: str | None = None, published_at: str | None = None,
                     modified_at: str | None = None, provider_data: dict | None = None) -> dict:
    safe_url = safe_source_url(url)
    retrieved_at = retrieved_at or datetime.now(timezone.utc).isoformat()
    return {
        "page_url": safe_url,
        "title": str(title)[:500] if title else None,
        "domain": source_domain(safe_url),
        "match_types": list(dict.fromkeys(match_types)),
        "matching_image_urls": [safe for item in matching_image_urls if (safe := safe_source_url(item))][:20],
        "description": str(description)[:2000] if description else None,
        "published_at": published_at,
        "modified_at": modified_at,
        "retrieved_at": retrieved_at,
        "provider": provider,
        "provider_data": provider_data or {},
    }
