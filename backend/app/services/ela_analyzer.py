"""Error Level Analysis visualization for JPEG files; an indicator, not a detector."""

from io import BytesIO

import numpy as np
from PIL import Image, ImageChops, ImageEnhance


def analyze_ela_from_image(rgb_image: Image.Image, image_format: str | None) -> dict:
    """Run JPEG Error Level Analysis on an already-decoded untransposed RGB Pillow image."""
    if image_format != "JPEG":
        return {
            "available": False,
            "reason": "ELA comparison is only enabled for JPEG inputs in this build.",
            "observations": [{
                "category": "Compression analysis",
                "status": "unavailable",
                "evidence_type": "unknown",
                "description": "ELA was not run because the submitted image is not JPEG.",
                "method": "JPEG recompression difference",
                "limitations": "PNG, WebP, and other formats need different analysis methods.",
                "score_impact": 0.0,
            }],
            "heatmap": None,
        }

    rgb = rgb_image if rgb_image.mode == "RGB" else rgb_image.convert("RGB")
    owns_rgb = rgb is not rgb_image
    difference = None
    heatmap = None
    gray_img = None
    try:
        recompressed_buffer = BytesIO()
        rgb.save(recompressed_buffer, format="JPEG", quality=90, subsampling=0)
        recompressed_buffer.seek(0)
        with Image.open(recompressed_buffer) as recompressed:
            recomp_rgb = recompressed.convert("RGB")
            try:
                difference = ImageChops.difference(rgb, recomp_rgb)
            finally:
                recomp_rgb.close()

        extrema = difference.getextrema()
        peak = max(channel[1] for channel in extrema)
        scale = min(20.0, 255.0 / max(1, peak))
        heatmap = ImageEnhance.Brightness(difference).enhance(scale)
        heatmap.thumbnail((900, 900), Image.Resampling.LANCZOS)

        # Keep grayscale difference as uint8 (1 byte/pixel instead of 4-byte float32) to cut
        # peak memory 4x on high-megapixel JPEGs while preserving exact tile mean arithmetic.
        gray_img = difference.convert("L")
        gray = np.asarray(gray_img, dtype=np.uint8)
        tile_means = []
        tile_size = max(16, min(64, min(gray.shape) // 8))
        for top in range(0, gray.shape[0] - tile_size + 1, tile_size):
            for left in range(0, gray.shape[1] - tile_size + 1, tile_size):
                tile_means.append(
                    float(gray[top:top + tile_size, left:left + tile_size].mean(dtype=np.float32))
                )

        median = float(np.median(tile_means)) if tile_means else 0.0
        mad = float(np.median(np.abs(np.asarray(tile_means) - median))) if tile_means else 0.0
        outliers = sum(value > median + max(3 * mad, 2.0) for value in tile_means)
        ratio = outliers / max(1, len(tile_means))

        heatmap_buffer = BytesIO()
        heatmap.save(heatmap_buffer, format="PNG", optimize=True)
        heatmap_bytes = heatmap_buffer.getvalue()
    finally:
        if gray_img is not None:
            gray_img.close()
        if heatmap is not None:
            heatmap.close()
        if difference is not None:
            difference.close()
        if owns_rgb:
            rgb.close()

    observations = [{
        "category": "Compression analysis",
        "status": "suspicious" if outliers >= 2 and ratio >= 0.08 else "inconclusive",
        "evidence_type": "algorithmic_indicator" if outliers >= 2 and ratio >= 0.08 else "unknown",
        "description": (
            f"ELA showed {outliers} locally elevated tiles out of {len(tile_means)} examined. "
            "This relative compression variation merits review but does not establish splicing or editing."
            if outliers >= 2 and ratio >= 0.08 else
            "No strong local ELA outlier pattern was identified by this simple tile comparison. This does not establish that the image is unedited."
        ),
        "method": "JPEG recompression at quality 90, absolute pixel difference, and relative tile-outlier comparison",
        "limitations": "ELA is sensitive to texture, edges, resaves, and export settings. A single recompression comparison cannot reliably identify manipulation or editing history.",
        "score_impact": -0.08 if outliers >= 2 and ratio >= 0.08 else 0.0,
    }]
    return {
        "available": True,
        "quality": 90,
        "tile_count": len(tile_means),
        "outlier_tiles": outliers,
        "outlier_ratio": round(ratio, 4),
        "scale_factor": round(scale, 2),
        "observations": observations,
        "heatmap": heatmap_bytes,
    }


def analyze_ela(content: bytes) -> dict:
    """Backward-compatible byte-based JPEG Error Level Analysis entrypoint."""
    with Image.open(BytesIO(content)) as original:
        return analyze_ela_from_image(original, original.format)
