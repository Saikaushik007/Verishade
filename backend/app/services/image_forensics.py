"""Orchestrates real, bounded image checks and their evidence outputs."""

import base64
import hashlib
from io import BytesIO

from PIL import Image, ImageOps

from app.core.config import get_settings
from app.services.ai_image_detector import detect_ai_image_from_image
from app.services.ela_analyzer import analyze_ela_from_image
from app.services.forensics import ImageAnalysisContext, build_default_experimental_registry
from app.services.image_similarity import compare_with_records, perceptual_hash_from_image
from app.services.metadata_analyzer import inspect_image_metadata_from_image

MAX_IMAGE_PIXELS = 20_000_000
PREVIEW_SIZE = (1200, 1200)
SUPPORTED_IMAGE_FORMATS = frozenset({"JPEG", "PNG", "WEBP", "GIF"})


def analyze_image(
    content: bytes,
    sha256: str,
    prior_records: list[dict],
    *,
    include_data_uris: bool = True,
) -> dict:
    """Single-pass validated image forensic analysis reusing one decoded Pillow image.

    Preserves untransposed RGB pixels for JPEG ELA 8x8 block alignment while applying
    EXIF orientation transposition only to the derived 1200px visual preview.
    """
    max_pixels = (
        MAX_IMAGE_PIXELS
        if MAX_IMAGE_PIXELS != 20_000_000
        else get_settings().VERISHADE_MAX_IMAGE_PIXELS
    )

    rgb_image: Image.Image | None = None
    owns_rgb = False
    try:
        with Image.open(BytesIO(content)) as image:
            image_format = image.format
            width, height = image.size
            if not image_format or image_format.upper() not in SUPPORTED_IMAGE_FORMATS:
                raise ValueError("Unsupported or unrecognized image signature")
            if width < 1 or height < 1 or width * height > max_pixels:
                raise ValueError("Image dimensions exceed the 20 megapixel analysis limit")

            # Extract Pillow EXIF metadata on the open handle before full pixel decode.
            metadata = inspect_image_metadata_from_image(image)

            # Single full pixel decode of the original image stream (validates compressed stream).
            image.load()

            # Compute DCT perceptual hash directly on the decoded image.
            p_hash = perceptual_hash_from_image(image)

            # Build derived 1200px visual preview (EXIF-transposed for display only).
            transposed = ImageOps.exif_transpose(image)
            preview_img = transposed.convert("RGB")
            try:
                preview_img.thumbnail(PREVIEW_SIZE, Image.Resampling.LANCZOS)
                preview_buffer = BytesIO()
                preview_img.save(preview_buffer, format="JPEG", quality=84, optimize=True)
                preview_bytes = preview_buffer.getvalue()
            finally:
                preview_img.close()
                if transposed is not image:
                    transposed.close()

            # Keep untransposed canonical RGB image for ELA (preserves 8x8 JPEG block alignment)
            # and optional local AI model inference.
            if image.mode == "RGB":
                rgb_image = image
                owns_rgb = False
            else:
                rgb_image = image.convert("RGB")
                owns_rgb = True

            ela = analyze_ela_from_image(rgb_image, image_format)
            ai_result = detect_ai_image_from_image(rgb_image)
            analysis_ctx = ImageAnalysisContext(
                raw_bytes=content,
                sha256=sha256,
                image_format=image_format.upper(),
                width=width,
                height=height,
                rgb_image=rgb_image,
                exif_dict=metadata.get("exif") or {},
                quantization_tables=getattr(image, "quantization", None),
            )
            experimental_results = build_default_experimental_registry().run_all(analysis_ctx)
    except ValueError:
        raise
    except (Image.DecompressionBombError, OSError, SyntaxError) as exc:
        raise ValueError("The uploaded image is corrupted or cannot be decoded") from exc
    finally:
        if owns_rgb and rgb_image is not None:
            rgb_image.close()

    matches = compare_with_records(p_hash, sha256, prior_records)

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

    heatmap = ela.get("heatmap")
    artifact_bytes: dict[str, bytes | None] = {
        "preview": preview_bytes,
        "ela": heatmap,
    }
    artifact_hashes: dict[str, str | None] = {
        "preview_sha256": hashlib.sha256(preview_bytes).hexdigest(),
        "ela_sha256": hashlib.sha256(heatmap).hexdigest() if heatmap else None,
    }
    analyzers_public: dict[str, dict] = {}
    for exp_res in experimental_results:
        analyzers_public[exp_res.analyzer_name] = exp_res.to_public_dict()
        findings.extend(exp_res.observations)
        for art_kind, (art_bytes, _art_mime) in exp_res.artifacts.items():
            if art_bytes:
                artifact_bytes[art_kind] = art_bytes
                artifact_hashes[f"{art_kind}_sha256"] = hashlib.sha256(art_bytes).hexdigest()

    output = {
        "format": image_format,
        "width": width,
        "height": height,
        "exif": metadata["exif"],
        "perceptual_hash": p_hash,
        "similarity_matches": matches,
        "ela": {key: value for key, value in ela.items() if key not in {"heatmap", "observations"}},
        "ai_detection": ai_result,
        "analyzers": analyzers_public,
        "artifact_hashes": artifact_hashes,
        "artifact_bytes": artifact_bytes,
        "findings": findings,
    }
    if include_data_uris:
        viz_map: dict[str, str | None] = {
            "image_preview": "data:image/jpeg;base64," + base64.b64encode(preview_bytes).decode("ascii"),
            "ela_heatmap": "data:image/png;base64," + base64.b64encode(heatmap).decode("ascii") if heatmap else None,
        }
        if artifact_bytes.get("noise_residual"):
            viz_map["noise_residual_heatmap"] = (
                "data:image/png;base64," + base64.b64encode(artifact_bytes["noise_residual"]).decode("ascii")
            )
        if artifact_bytes.get("copy_move_overlay"):
            viz_map["copy_move_overlay"] = (
                "data:image/png;base64," + base64.b64encode(artifact_bytes["copy_move_overlay"]).decode("ascii")
            )
        output["visualizations"] = viz_map
    return output
