"""Offline C2PA Content Credentials inspection using the official SDK."""

from __future__ import annotations

import asyncio
import json
from io import BytesIO
from typing import Any

from app.core.config import get_settings

MAX_VALIDATION_SECONDS = 12
MAX_REPORT_CHARS = 240_000
SUPPORTED_MIME_TYPES = {
    "image/jpeg", "image/png", "image/webp", "image/gif",
    "video/mp4", "video/quicktime", "video/webm",
    "audio/mp4", "audio/mpeg", "audio/wav", "audio/x-wav",
    "application/pdf",
}
_SLOTS = asyncio.Semaphore(2)


def _validation_entries(report: dict[str, Any]) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    results = report.get("validation_results") or {}
    for scope, groups in results.items():
        if not isinstance(groups, dict):
            continue
        for level in ("failure", "informational", "success"):
            for item in groups.get(level, []) if isinstance(groups.get(level), list) else []:
                if isinstance(item, dict):
                    entries.append({
                        "scope": str(scope)[:100],
                        "level": level,
                        "code": str(item.get("code", "unknown"))[:160],
                        "explanation": str(item.get("explanation", ""))[:500],
                    })
    for item in report.get("validation_status", []) if isinstance(report.get("validation_status"), list) else []:
        if isinstance(item, dict):
            code = str(item.get("code", "unknown"))[:160]
            if not any(entry["code"] == code for entry in entries):
                entries.append({"scope": "activeManifest", "level": "failure", "code": code,
                                "explanation": str(item.get("explanation", ""))[:500]})
    return entries[:300]


def _assertions(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    def clean(value: Any, depth: int = 0) -> Any:
        if depth > 8:
            return "[nested data omitted]"
        if isinstance(value, dict):
            return {str(key)[:160]: clean(child, depth + 1) for key, child in list(value.items())[:200]
                    if not any(part in str(key).lower() for part in ("path", "url", "uri", "certificate", "private_key"))}
        if isinstance(value, list):
            return [clean(child, depth + 1) for child in value[:200]]
        if isinstance(value, str):
            return value[:2000]
        if value is None or isinstance(value, (int, float, bool)):
            return value
        return str(value)[:200]

    output = []
    for item in manifest.get("assertions", []) if isinstance(manifest.get("assertions"), list) else []:
        if not isinstance(item, dict):
            continue
        data = item.get("data")
        output.append({
            "label": str(item.get("label", "unknown"))[:200],
            "kind": str(item.get("kind", ""))[:40] or None,
            "data": clean(data) if isinstance(data, (dict, list, str, int, float, bool)) else None,
        })
        if len(output) >= 100:
            break
    return output


def _summarize_report(report: dict[str, Any]) -> dict[str, Any]:
    active_label = report.get("active_manifest")
    manifests = report.get("manifests") if isinstance(report.get("manifests"), dict) else {}
    manifest = manifests.get(active_label) if active_label else None
    if not isinstance(manifest, dict):
        manifest = {}
    entries = _validation_entries(report)
    codes = {entry["code"] for entry in entries}
    state = str(report.get("validation_state", "")).lower()
    binding_codes = {code for code in codes if code.startswith(("assertion.dataHash.mismatch", "assertion.multiAssetHash.mismatch", "assertion.bmffHash.mismatch"))}
    certificate_expired = any(code.endswith(".expired") and ("signingCredential" in code or "credential" in code.lower()) for code in codes)
    certificate_revoked = any(code.endswith(".revoked") and ("signingCredential" in code or "credential" in code.lower()) for code in codes)
    failures = [entry for entry in entries if entry["level"] == "failure"]
    trust_failure = any(code.endswith(".untrusted") or code.endswith(".notTrusted") for code in codes)
    if binding_codes:
        status = "asset_binding_failure"
    elif certificate_revoked:
        status = "certificate_revoked"
    elif certificate_expired:
        status = "certificate_expired"
    elif state == "invalid":
        status = "manifest_validation_failed"
    elif state == "trusted":
        status = "trusted_signer"
    elif state == "valid":
        if trust_failure:
            status = "valid_signer_untrusted"
        elif failures:
            status = "manifest_validation_failed"
        else:
            status = "valid_trust_unestablished"
    else:
        status = "manifest_validation_failed" if failures else "manifest_detected"

    assertions = _assertions(manifest)
    actions: list[dict[str, Any]] = []
    ai_declarations: list[dict[str, Any]] = []
    creators: list[str] = []
    for assertion in assertions:
        label = (assertion.get("label") or "").lower()
        data = assertion.get("data")
        if "actions" in label and isinstance(data, dict):
            for action in data.get("actions", []) if isinstance(data.get("actions"), list) else []:
                if isinstance(action, dict):
                    declaration = {k: action[k] for k in ("action", "when", "softwareAgent", "digitalSourceType", "parameters") if k in action}
                    actions.append(declaration)
                    source_type = str(action.get("digitalSourceType", "")).lower()
                    if "algorithmicmedia" in source_type or "trainedalgorithmicmedia" in source_type:
                        ai_declarations.append({"source": "declared action", **declaration})
        if any(marker in label for marker in ("ai_inference", "ai_generative", "trainedalgorithmic", "training-mining")):
            ai_declarations.append({"source": "declared assertion", "label": assertion["label"], "data": data})
        if "schema-org.creativework" in label and isinstance(data, dict):
            authors = data.get("author", [])
            authors = authors if isinstance(authors, list) else [authors]
            for author in authors:
                if isinstance(author, dict) and author.get("name"):
                    creators.append(str(author["name"])[:200])
                elif isinstance(author, str):
                    creators.append(author[:200])

    ingredients = manifest.get("ingredients", [])
    if not isinstance(ingredients, list):
        ingredients = []
    ingredients = [{key: ingredient[key] for key in ("title", "format", "relationship", "instance_id", "active_manifest") if key in ingredient}
                   for ingredient in ingredients[:100] if isinstance(ingredient, dict)]
    signature = manifest.get("signature_info") if isinstance(manifest.get("signature_info"), dict) else {}
    signature_status = "validated" if "claimSignature.validated" in codes else "failed" if any(code.startswith("claimSignature.mismatch") for code in codes) else "not_reported"
    timeline = []
    for action in actions:
        timeline.append({"when": action.get("when"), "event": action.get("action", "Declared action"),
                         "software": action.get("softwareAgent"), "certainty": "declared",
                         "cryptographically_validated": signature_status == "validated"})
    signature_time = signature.get("time")
    if signature_time:
        timeline.append({"when": signature_time, "event": "Manifest signing time", "software": None,
                         "certainty": "signature_record", "cryptographically_validated": "timeStamp.validated" in codes})
    timeline.sort(key=lambda item: (item.get("when") or "9999", item["certainty"]))
    return {
        "state": status,
        "manifest_found": True,
        "active_manifest": str(active_label)[:240] if active_label else None,
        "manifest_count": len(manifests),
        "spec_version": (report.get("validation_results") or {}).get("specVersion"),
        "validation_state": report.get("validation_state"),
        "signature_status": signature_status,
        "validation_entries": entries,
        "binding_status": "failed" if binding_codes else "passed" if "assertion.dataHash.match" in codes else "not_reported",
        "signature": {key: signature[key] for key in ("alg", "common_name", "issuer", "time") if key in signature},
        "signer_trust": "trusted" if status == "trusted_signer" else "untrusted" if status == "valid_signer_untrusted" else "unestablished",
        "certificate_status": "revoked" if certificate_revoked else "expired" if certificate_expired else "not_reported",
        "timestamp_status": "validated" if "timeStamp.validated" in codes else "untrusted" if "timeStamp.untrusted" in codes else "not_reported",
        "creators": sorted(set(creators)),
        "creation_actions": actions,
        "ai_declarations": ai_declarations,
        "ingredients": ingredients,
        "assertions": assertions,
        "timeline": timeline,
        "limitations": ["Content Credentials are signed provenance claims; they do not establish that depicted events are factually true.",
                        "Declared actions do not prove that all editing steps were disclosed.",
                        "External manifests, OCSP and timestamp network checks are disabled for privacy and SSRF protection.",
                        "Trust means trusted only under the SDK's configured trust policy; no VeriShade custom trust anchors are configured by default."],
    }


def _verify_sync(content: bytes, mime_type: str) -> dict[str, Any]:
    try:
        from c2pa import Context, Reader
    except ImportError:
        return {"state": "verification_unavailable", "manifest_found": None,
                "message": "The official c2pa-python SDK is not installed."}

    try:
        verify_cfg: dict[str, Any] = {"verify": {"remote_manifest_fetch": False, "ocsp_fetch": False}}
        anchors_file = get_settings().VERISHADE_C2PA_TRUST_ANCHORS_FILE.strip()
        if anchors_file:
            with open(anchors_file, "r", encoding="utf-8") as trust_file:
                verify_cfg["trust"] = {"trust_anchors": trust_file.read()}
        context = Context.from_dict(verify_cfg)
    except Exception as exc:
        return {"state": "verification_unavailable", "manifest_found": None,
                "message": "The C2PA verifier could not initialize with the configured trust policy.",
                "validator_error": type(exc).__name__}

    try:
        with context:
            with Reader(mime_type, BytesIO(content), context=context) as reader:
                raw = reader.json()
        if len(raw) > MAX_REPORT_CHARS:
            return {"state": "verification_unavailable", "manifest_found": True,
                    "message": "The validator report exceeded the configured size limit."}
        return _summarize_report(json.loads(raw))
    except Exception as exc:
        message = str(exc).lower()
        if "manifestnotfound" in message or "no jumbf data found" in message:
            return {"state": "no_manifest", "manifest_found": False,
                    "message": "No embedded C2PA Content Credentials were found."}
        if "remote" in message and "manifest" in message:
            return {"state": "remote_manifest_unavailable", "manifest_found": None,
                    "message": "The asset references a remote manifest. Network fetching is disabled, so it was not verified."}
        return {"state": "manifest_validation_failed", "manifest_found": None,
                "message": "The C2PA validator could not parse or validate this manifest.",
                "validator_error": type(exc).__name__}


async def verify_provenance(content: bytes, mime_type: str) -> dict[str, Any]:
    """Validate supported media locally with a bounded response wait."""
    if mime_type not in SUPPORTED_MIME_TYPES:
        return {"state": "unsupported_format", "manifest_found": None,
                "message": f"C2PA verification is not enabled for {mime_type or 'this format'}."}
    timeout_seconds = (
        MAX_VALIDATION_SECONDS
        if MAX_VALIDATION_SECONDS != 12
        else get_settings().VERISHADE_C2PA_TIMEOUT_SECONDS
    )
    try:
        await _SLOTS.acquire()
        work = asyncio.create_task(asyncio.to_thread(_verify_sync, content, mime_type))
        try:
            result = await asyncio.wait_for(asyncio.shield(work), timeout=timeout_seconds)
        except asyncio.TimeoutError:
            # Python cannot stop a native call already running in a worker thread.
            # Keep its concurrency slot reserved until that call really finishes.
            work.add_done_callback(lambda _task: _SLOTS.release())
            raise
        else:
            _SLOTS.release()
            return result
    except asyncio.TimeoutError:
        return {"state": "verification_timeout", "manifest_found": None,
                "message": f"C2PA verification exceeded {timeout_seconds} seconds."}

