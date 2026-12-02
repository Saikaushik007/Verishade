"""Orchestrates real, bounded image checks and their evidence outputs."""

import base64
import hashlib
from io import BytesIO

from PIL import Image, ImageOps

from app.core.config import get_settings
from app.services.ai_image_detector import detect_ai_image
from app.services.ela_analyzer import analyze_ela
from app.services.image_similarity import compare_with_records, perceptual_hash
from app.services.metadata_analyzer import inspect_image_metadata

MAX_IMAGE_PIXELS = 20_000_000
PREVIEW_SIZE = (1200, 1200)


def analyze_image(content: bytes, sha256: str, prior_records: list[dict]) -> dict:
    max_pixels = MAX_IMAGE_PIXELS if MAX_IMAGE_PIXELS != 20_000_000 else get_settings().VERISHADE_MAX_IMAGE_PIXELS
    try:
        with Image.open(BytesIO(content)) as probe:
            image_format = probe.format
            width, height = probe.size
            if not image_format or image_format.upper() not in {"JPEG", "PNG", "WEBP", "GIF"}:
                raise ValueError("Unsupported or unrecognized image signature")
            if width < 1 or height < 1 or width * height > max_pixels:
                raise ValueError("Image dimensions exceed the 20 megapixel analysis limit")
            probe.verify()
    except (Image.DecompressionBombError, OSError, SyntaxError) as exc:
        raise ValueError("The uploaded image is corrupted or cannot be decoded") from exc

    with Image.open(BytesIO(content)) as image:
        image.load()
        preview = ImageOps.exif_transpose(image).convert("RGB")
        preview.thumbnail(PREVIEW_SIZE, Image.Resampling.LANCZOS)
        preview_buffer = BytesIO()
        preview.save(preview_buffer, format="JPEG", quality=84, optimize=True)

    metadata = inspect_image_metadata(content)
    p_hash = perceptual_hash(content)
    matches = compare_with_records(p_hash, sha256, prior_records)
    ela = analyze_ela(content)
    ai_result = detect_ai_image(content)

    findings = list(metadata["observations"])
    findings.append({
        "category": "Image structure",
        "status": "verified",
        "evidence_type": "verified_fact",
        "description": f"The submitted bytes decode as a {image_format} image measuring {width} × {height} pixels.",
        "method": "Pillow format signature and decoder validation",
        "limitations": "Valid structure does not establish authorship, editing history, or whether the depicted scene is truthful.",
        "score_impact": 0.0,
    })
    findings.extend(ela["observations"])

    if matches:
        for match in matches:
            exact = match["match_type"] == "exact"
            findings.append({
                "category": "Image similarity",
                "status": "verified" if exact else "inconclusive",
                "evidence_type": "verified_fact" if exact else "unknown",
                "description": (
                    f"Exact byte duplicate of {match['filename']} (investigation {match['investigation_id']})."
                    if exact else
                    f"Perceptual hash is within {match['hamming_distance']} bits of {match['filename']} (investigation {match['investigation_id']}); this indicates visual similarity, not shared origin or context."
                ),
                "method": "SHA-256 exact comparison" if exact else "64-bit perceptual hash Hamming distance",
                "limitations": "Comparisons cover only the most recent 300 stored image investigations and are not an internet-wide reverse image search.",
                "score_impact": 0.0,
            })
    else:
        findings.append({
            "category": "Image similarity",
            "status": "inconclusive",
            "evidence_type": "unknown",
            "description": "No exact or visually similar image was found in the recent stored investigation sample.",
            "method": "SHA-256 and perceptual hash comparison",
            "limitations": "Only up to 300 stored image investigations are searched. No public web or external image index is queried.",
            "score_impact": 0.0,
        })

    ai_description = ai_result["reason"]
    if ai_result.get("available"):
        ai_description += f" Top label: {ai_result['label']} ({ai_result['detector_score']}, uncalibrated detector score)."
    findings.append({
        "category": "AI image detection",
        "status": "inconclusive" if ai_result.get("available") else "unavailable",
        "evidence_type": "unavailable",
        "description": ai_description,
        "method": f"Optional local model: {ai_result.get('model') or 'not configured'}",
        "limitations": "The model output is not calibrated for this deployment and is excluded from the evidence-weighted score. Detector errors and unseen generators can produce false results.",
        "score_impact": 0.0,
    })

    preview_bytes = preview_buffer.getvalue()
    heatmap = ela.get("heatmap")
    visualizations = {
        "image_preview": "data:image/jpeg;base64," + base64.b64encode(preview_bytes).decode("ascii"),
        "ela_heatmap": "data:image/png;base64," + base64.b64encode(heatmap).decode("ascii") if heatmap else None,
    }
    artifact_hashes = {
        "preview_sha256": hashlib.sha256(preview_bytes).hexdigest(),
        "ela_sha256": hashlib.sha256(heatmap).hexdigest() if heatmap else None,
    }
    return {
        "format": image_format,
        "width": width,
        "height": height,
        "exif": metadata["exif"],
        "perceptual_hash": p_hash,
        "similarity_matches": matches,
        "ela": {key: value for key, value in ela.items() if key not in {"heatmap", "observations"}},
        "ai_detection": ai_result,
        "artifact_hashes": artifact_hashes,
        "visualizations": visualizations,
        "findings": findings,
    }
