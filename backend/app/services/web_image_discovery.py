"""Opt-in public-web image discovery through documented provider APIs."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app.core.config import get_settings
from app.services.source_context_analyzer import analyze_source_context
from app.services.source_metadata_extractor import normalize_source, safe_source_url
from app.services.temporal_context_analyzer import analyze_temporal_context

PROVIDER_ID = "google_vision"
PROVIDER_LABEL = "Google Cloud Vision Web Detection"
PROVIDER_TIMEOUT_SECONDS = 20
MAX_SOURCES = 100
MAX_MATCHES_PER_TYPE = 100
_DISCOVERY_SLOTS = asyncio.Semaphore(2)


class ProviderUnavailable(Exception):
    pass


class ProviderFailure(Exception):
    def __init__(self, code: str):
        self.code = code


def _effective_timeout() -> float:
    if PROVIDER_TIMEOUT_SECONDS != 20:
        return float(PROVIDER_TIMEOUT_SECONDS)
    return get_settings().VERISHADE_WEB_DISCOVERY_TIMEOUT_SECONDS


def discovery_enabled() -> bool:
    return get_settings().VERISHADE_WEB_DISCOVERY_ENABLED


def discovery_configuration() -> dict[str, Any]:
    cfg = get_settings()
    enabled = cfg.VERISHADE_WEB_DISCOVERY_ENABLED
    provider = cfg.VERISHADE_WEB_DISCOVERY_PROVIDER.strip().lower() or PROVIDER_ID
    return {"enabled": enabled, "provider": provider,
            "provider_name": PROVIDER_LABEL if provider == PROVIDER_ID else provider,
            "state": "enabled" if enabled else "disabled",
            "transmits_image_externally": provider == PROVIDER_ID,
            "requires_explicit_consent": True,
            "consent_policy_version": cfg.VERISHADE_CONSENT_POLICY_VERSION,
            "may_incur_charges": provider == PROVIDER_ID,
            "privacy_notice": "When you explicitly run discovery, the saved 1200-pixel investigation preview is sent to the configured provider." if enabled else "External image discovery is disabled. Local investigations continue to work.",
            "message": "Ready after Google Cloud Vision credentials and API access are configured." if enabled and provider == PROVIDER_ID else "External discovery is disabled by configuration." if not enabled else "The configured discovery provider is not available."}


def _get(value: Any, key: str, default=None):
    if isinstance(value, dict):
        return value.get(key, default)
    return getattr(value, key, default)


def _get_variant(value: Any, snake_key: str, camel_key: str, default=None):
    return _get(value, snake_key, _get(value, camel_key, default))


def _safe_provider_image(url: Any) -> str | None:
    return safe_source_url(url) if isinstance(url, str) else None


def normalize_google_response(response: Any, retrieved_at: str | None = None) -> dict[str, Any]:
    """Convert the official WebDetection shape (proto or documented JSON fixture)."""
    retrieved_at = retrieved_at or datetime.now(timezone.utc).isoformat()
    web = _get_variant(response, "web_detection", "webDetection", {}) or {}
    matches = {"full": [], "partial": [], "visually_similar": []}
    for key, bucket in (("full_matching_images", "full"), ("partial_matching_images", "partial"), ("visually_similar_images", "visually_similar")):
        camel_key = key.split("_")[0] + "".join(part.title() for part in key.split("_")[1:])
        values = _get_variant(web, key, camel_key, []) or []
        for item in list(values)[:MAX_MATCHES_PER_TYPE]:
            url = _safe_provider_image(_get(item, "url"))
            if url:
                matches[bucket].append({"image_url": url, "match_type": bucket,
                                        "provider_match_type": key,
                                        "score": _get(item, "score")})

    source_index: dict[str, dict] = {}
    for page in list(_get_variant(web, "pages_with_matching_images", "pagesWithMatchingImages", []) or [])[:MAX_SOURCES]:
        page_url = safe_source_url(_get(page, "url"))
        if not page_url:
            continue
        parsed = urlsplit(page_url)
        key = urlunsplit((parsed.scheme, parsed.netloc.lower(), parsed.path.rstrip("/"), parsed.query, ""))
        current = source_index.get(key)
        if current is None:
            current = normalize_source(url=page_url, title=_get(page, "page_title"), match_types=[],
                                       matching_image_urls=[], provider=PROVIDER_ID,
                                       retrieved_at=retrieved_at)
            source_index[key] = current
        for kind, provider_key, camel_key in (("full", "full_matching_images", "fullMatchingImages"), ("partial", "partial_matching_images", "partialMatchingImages")):
            page_images = _get_variant(page, provider_key, camel_key, []) or []
            if page_images:
                if kind not in current["match_types"]:
                    current["match_types"].append(kind)
                current["matching_image_urls"].extend(
                    safe for image in page_images[:20] if (safe := _safe_provider_image(_get(image, "url")))
                )
        current["matching_image_urls"] = list(dict.fromkeys(current["matching_image_urls"]))[:20]
        if not current["match_types"]:
            current["match_types"] = ["page_match"]

    entities = []
    for entity in list(_get_variant(web, "web_entities", "webEntities", []) or [])[:100]:
        description = _get(entity, "description")
        if description:
            entities.append({"description": str(description)[:300], "score": _get(entity, "score")})
    labels = []
    for item in list(_get_variant(web, "best_guess_labels", "bestGuessLabels", []) or [])[:30]:
        label = _get(item, "label")
        if label:
            labels.append(str(label)[:300])

    return {"matches": matches, "sources": list(source_index.values()),
            "web_entities": entities, "best_guess_labels": labels}


class ExternalDiscoveryProvider:
    provider_id = "abstract"
    provider_name = "External image provider"

    def search(self, image_bytes: bytes) -> dict:
        raise NotImplementedError


class GoogleVisionWebDetectionProvider(ExternalDiscoveryProvider):
    provider_id = PROVIDER_ID
    provider_name = PROVIDER_LABEL

    def __init__(self, client_factory=None, image_factory=None):
        self.client_factory = client_factory
        self.image_factory = image_factory

    def search(self, image_bytes: bytes) -> dict:
        try:
            if self.client_factory is None or self.image_factory is None:
                from google.cloud import vision
                client_factory = self.client_factory or vision.ImageAnnotatorClient
                image_factory = self.image_factory or vision.Image
            else:
                client_factory, image_factory = self.client_factory, self.image_factory
            client = client_factory()
        except ImportError as exc:
            raise ProviderUnavailable("google_cloud_vision_sdk_missing") from exc
        except Exception as exc:
            name = type(exc).__name__.lower()
            code = "provider_credentials_unavailable" if "credential" in name or "credential" in str(exc).lower() else "provider_unavailable"
            raise ProviderUnavailable(code) from exc

        try:
            image = image_factory(content=image_bytes)
            response = client.web_detection(image=image, timeout=_effective_timeout())
            error = _get(response, "error")
            if error and _get(error, "message"):
                raise ProviderFailure("provider_invalid_response")
            return normalize_google_response(response)
        except ProviderFailure:
            raise
        except Exception as exc:
            name = type(exc).__name__.lower()
            code = "provider_rate_limited" if "resourceexhausted" in name or "429" in str(_get(exc, "code", "")) else "provider_timeout" if "deadlineexceeded" in name or "timeout" in name else "provider_request_failed"
            raise ProviderFailure(code) from exc
        finally:
            close = getattr(locals().get("client"), "close", None)
            if close:
                close()


def _provider_for(provider_name: str) -> ExternalDiscoveryProvider:
    if provider_name == PROVIDER_ID:
        return GoogleVisionWebDetectionProvider()
    raise ProviderUnavailable("provider_not_supported")


async def run_external_discovery(image_bytes: bytes, investigator_claim: str | None = None) -> dict:
    config = discovery_configuration()
    provider_name = config["provider"]
    timestamp = datetime.now(timezone.utc).isoformat()
    if not config["enabled"]:
        return {**config, "executed_at": None, "sources": [],
                "matches": {"full": [], "partial": [], "visually_similar": []}}
    try:
        provider = _provider_for(provider_name)
    except ProviderUnavailable as exc:
        return {**config, "state": "unavailable", "error_code": str(exc), "executed_at": timestamp,
                "sources": [], "matches": {"full": [], "partial": [], "visually_similar": []}}

    await _DISCOVERY_SLOTS.acquire()
    work = asyncio.create_task(asyncio.to_thread(provider.search, image_bytes))
    try:
        provider_result = await asyncio.wait_for(asyncio.shield(work), timeout=_effective_timeout())
    except asyncio.TimeoutError:
        work.add_done_callback(lambda _task: _DISCOVERY_SLOTS.release())
        return {**config, "state": "failed", "error_code": "provider_timeout", "executed_at": timestamp,
                "sources": [], "matches": {"full": [], "partial": [], "visually_similar": []}}
    except ProviderUnavailable as exc:
        _DISCOVERY_SLOTS.release()
        return {**config, "state": "unavailable", "error_code": str(exc), "executed_at": timestamp,
                "sources": [], "matches": {"full": [], "partial": [], "visually_similar": []}}
    except ProviderFailure as exc:
        _DISCOVERY_SLOTS.release()
        return {**config, "state": "failed", "error_code": exc.code, "executed_at": timestamp,
                "sources": [], "matches": {"full": [], "partial": [], "visually_similar": []}}
    except Exception:
        _DISCOVERY_SLOTS.release()
        return {**config, "state": "failed", "error_code": "provider_invalid_response", "executed_at": timestamp,
                "sources": [], "matches": {"full": [], "partial": [], "visually_similar": []}}
    else:
        _DISCOVERY_SLOTS.release()

    sources = provider_result.get("sources", [])[:MAX_SOURCES]
    result = {**config, "state": "completed", "executed_at": timestamp,
              "matches": provider_result.get("matches", {"full": [], "partial": [], "visually_similar": []}),
              "sources": sources,
              "source_count": len(sources), "web_entities": provider_result.get("web_entities", [])[:100],
              "best_guess_labels": provider_result.get("best_guess_labels", [])[:30],
              "investigator_claim": (investigator_claim or "").strip()[:1000] or None}
    result["context_analysis"] = analyze_source_context(result["investigator_claim"], sources)
    result["timeline"] = analyze_temporal_context(sources, timestamp)
    result["limitations"] = ["The provider searches its own changing web index, not the entire public web.",
                             "Matching page titles are provider metadata. VeriShade does not fetch page bodies, descriptions, or images.",
                             "This API does not provide a reliable source publication date for each page; unavailable dates remain unknown.",
                             "The provider may return resized, partial, or merely visually similar images; categories are preserved separately.",
                             "Google Cloud Vision Web Detection sends the investigation preview to Google and may incur charges."]
    return result
