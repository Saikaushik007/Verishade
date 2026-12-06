"""Image metadata observations. Metadata values are not independently trusted."""

from io import BytesIO
from datetime import datetime

from PIL import ExifTags, Image


def inspect_image_metadata_from_image(image: Image.Image) -> dict:
    """Extract EXIF metadata observations from an already-open Pillow image (single-pass)."""
    raw = image.getexif()
    tags = {ExifTags.TAGS.get(key, str(key)): str(value)[:500] for key, value in raw.items()}

    observations = []
    software = tags.get("Software")
    if software:
        observations.append({
            "category": "Metadata",
            "status": "observed",
            "evidence_type": "verified_fact",
            "description": f"The EXIF Software field contains: {software}. A software tag alone does not establish that image content was altered.",
            "method": "Pillow EXIF tag extraction",
            "limitations": "EXIF fields can be edited or removed and are not cryptographically authenticated.",
            "score_impact": 0.0,
        })

    date_value = tags.get("DateTimeOriginal") or tags.get("DateTime")
    if date_value:
        observations.append({
            "category": "Metadata",
            "status": "observed",
            "evidence_type": "verified_fact",
            "description": f"An EXIF timestamp is present: {date_value}.",
            "method": "Pillow EXIF tag extraction",
            "limitations": "The timestamp was not independently authenticated and may not represent capture time.",
            "score_impact": 0.0,
        })
    elif not tags:
        observations.append({
            "category": "Metadata",
            "status": "inconclusive",
            "evidence_type": "unknown",
            "description": "No EXIF fields were available. Missing metadata alone is not evidence of manipulation.",
            "method": "Pillow EXIF tag extraction",
            "limitations": "Metadata may be absent in original camera files or removed by ordinary sharing and export workflows.",
            "score_impact": 0.0,
        })

    camera_time = tags.get("DateTimeOriginal")
    file_time = tags.get("DateTime")
    if camera_time and file_time:
        try:
            original_dt = datetime.strptime(camera_time, "%Y:%m:%d %H:%M:%S")
            file_dt = datetime.strptime(file_time, "%Y:%m:%d %H:%M:%S")
            difference_seconds = abs((original_dt - file_dt).total_seconds())
            if difference_seconds > 24 * 60 * 60:
                observations.append({
                    "category": "Metadata consistency",
                    "status": "suspicious",
                    "evidence_type": "algorithmic_indicator",
                    "description": f"The EXIF DateTime and DateTimeOriginal fields differ by more than 24 hours ({int(difference_seconds // 3600)} hours).",
                    "method": "Comparison of two unauthenticated EXIF timestamps",
                    "limitations": "Camera clocks, timezone handling, metadata editing, or export software can cause timestamp differences; this is not proof of image manipulation.",
                    "score_impact": -0.04,
                })
        except ValueError:
            observations.append({
                "category": "Metadata consistency",
                "status": "inconclusive",
                "evidence_type": "unknown",
                "description": "An EXIF timestamp was present but did not match the standard timestamp format used by this check.",
                "method": "EXIF timestamp format check",
                "limitations": "Nonstandard or vendor-specific timestamp formats may be valid.",
                "score_impact": 0.0,
            })

    return {"exif": tags, "observations": observations}


def inspect_image_metadata(content: bytes) -> dict:
    """Backward-compatible byte-based EXIF metadata inspector."""
    with Image.open(BytesIO(content)) as image:
        return inspect_image_metadata_from_image(image)
