"""Stage 9.2 — Deterministic, Parameterized Image Robustness Transformation Engine.

Provides safe, offline, reproducible image transformations for forensic robustness
evaluation without ever mutating or overwriting source evidence bytes.

Supported deterministic operations:
  - jpeg_recompress: Single-pass JPEG recompression at controlled quality/subsampling.
  - repeated_jpeg: Multi-pass JPEG recompression chain (e.g., Q85 -> Q70).
  - resize: Deterministic scale or explicit-dimension resampling (LANCZOS/BILINEAR/BICUBIC).
  - crop: Controlled proportional edge cropping (explicitly marked geometric_content_altering).
  - screenshot_like: Synthetic screenshot-like rescale + PNG/WebP re-encoding + metadata strip
                     (explicitly NOT equivalent to a genuine OS/browser screenshot).
  - color_adjust: Deterministic brightness, contrast, and color saturation shifts.
  - metadata_strip: Re-encode stripping EXIF/ICC/text metadata chunks.
  - metadata_preserve: Re-encode as JPEG preserving existing JPEG EXIF bytes (or deterministic
                       synthetic EXIF when requested). Scoped to JPEG EXIF only; does NOT claim
                       universal metadata preservation across PNG/WebP XMP/tEXt/iTXt chunks.

All operations enforce input byte limits, decompression-bomb pixel limits, dimension bounds,
and strict parameter validation.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from io import BytesIO
import json
from typing import Any

from PIL import Image, ImageEnhance, ImageOps, UnidentifiedImageError

MAX_INPUT_BYTES = 20 * 1024 * 1024  # 20 MiB
MAX_IMAGE_PIXELS = 25_000_000  # 25 MP safety ceiling
MIN_OUTPUT_DIM = 32
MAX_OUTPUT_DIM = 4096

SUPPORTED_INPUT_FORMATS: frozenset[str] = frozenset({"JPEG", "PNG", "WEBP"})
SUPPORTED_OUTPUT_FORMATS: frozenset[str] = frozenset({"JPEG", "PNG", "WEBP"})

CONTENT_PRESERVING = "content_preserving"
PERCEPTUAL_LOSSY = "perceptual_lossy"
GEOMETRIC_CONTENT_ALTERING = "geometric_content_altering"

_ALTERATION_RANK: dict[str, int] = {
    CONTENT_PRESERVING: 0,
    PERCEPTUAL_LOSSY: 1,
    GEOMETRIC_CONTENT_ALTERING: 2,
}

_RESAMPLING_MAP: dict[str, Image.Resampling] = {
    "LANCZOS": Image.Resampling.LANCZOS,
    "BILINEAR": Image.Resampling.BILINEAR,
    "BICUBIC": Image.Resampling.BICUBIC,
}


@dataclass(frozen=True)
class TransformStep:
    """Single deterministic, parameterized transformation step."""

    op: str
    params: dict[str, Any]


@dataclass(frozen=True)
class TransformedSample:
    """Immutable result of applying a deterministic transform chain to source bytes."""

    source_id: str
    source_sha256: str
    output_sha256: str
    output_bytes: bytes
    source_format: str
    source_width: int
    source_height: int
    output_format: str
    width: int
    height: int
    size_bytes: int
    metadata_preserved: bool
    content_alteration_class: str
    transform_chain: list[dict[str, Any]]
    chain_signature: str


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_chain_signature(source_sha256: str, chain: list[dict[str, Any]]) -> str:
    payload = {"source_sha256": source_sha256, "transform_chain": chain}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _escalate_alteration(current: str, candidate: str) -> str:
    return candidate if _ALTERATION_RANK[candidate] > _ALTERATION_RANK[current] else current


def _validate_and_open_source(source_bytes: bytes) -> tuple[Image.Image, str, bytes | None]:
    if not isinstance(source_bytes, (bytes, bytearray)) or len(source_bytes) == 0:
        raise ValueError("source_bytes must be non-empty bytes.")
    if len(source_bytes) > MAX_INPUT_BYTES:
        raise ValueError(
            f"Input image exceeds MAX_INPUT_BYTES ({len(source_bytes)} > {MAX_INPUT_BYTES})."
        )

    prev_limit = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        img = Image.open(BytesIO(bytes(source_bytes)))
        fmt = (img.format or "").upper()
        if fmt not in SUPPORTED_INPUT_FORMATS:
            img.close()
            raise ValueError(f"Unsupported input image format: {fmt!r}")
        if img.width * img.height > MAX_IMAGE_PIXELS:
            w, h = img.width, img.height
            img.close()
            raise ValueError(
                f"Input image dimensions ({w}x{h}) exceed MAX_IMAGE_PIXELS ({MAX_IMAGE_PIXELS})."
            )
        if img.width < MIN_OUTPUT_DIM or img.height < MIN_OUTPUT_DIM:
            w, h = img.width, img.height
            img.close()
            raise ValueError(
                f"Input image dimensions ({w}x{h}) below MIN_OUTPUT_DIM ({MIN_OUTPUT_DIM})."
            )
        img.load()
        exif_bytes = img.info.get("exif")
        rgb = img.convert("RGB")
        img.close()
        return rgb, fmt, exif_bytes if isinstance(exif_bytes, bytes) and exif_bytes else None
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ValueError(f"Malformed or unsafe image input: {exc}") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = prev_limit


def _encode_image(
    img: Image.Image,
    fmt: str,
    *,
    quality: int = 92,
    subsampling: int = 0,
    exif_bytes: bytes | None = None,
) -> bytes:
    fmt_u = fmt.upper()
    if fmt_u not in SUPPORTED_OUTPUT_FORMATS:
        raise ValueError(f"Unsupported output format: {fmt!r}")
    buf = BytesIO()
    if fmt_u == "JPEG":
        save_kwargs: dict[str, Any] = {
            "format": "JPEG",
            "quality": int(quality),
            "subsampling": int(subsampling),
            "optimize": False,
        }
        if exif_bytes:
            save_kwargs["exif"] = exif_bytes
        img.save(buf, **save_kwargs)
    elif fmt_u == "PNG":
        img.save(buf, format="PNG", compress_level=6)
    elif fmt_u == "WEBP":
        img.save(buf, format="WEBP", quality=int(quality), method=4)
    return buf.getvalue()


def _synthetic_exif_bytes() -> bytes:
    """Build deterministic minimal EXIF bytes for metadata-preserving verification."""
    exif = Image.Exif()
    exif[0x010F] = "VeriShadeSynthetic"  # Make
    exif[0x0110] = "BenchmarkCamera-9.2"  # Model
    exif[0x0131] = "VeriShade-Transform-9.2"  # Software
    return exif.tobytes()


def validate_transform_step(step: TransformStep) -> dict[str, Any]:
    """Validate and normalize a single TransformStep; raises ValueError on invalid params."""
    if not isinstance(step, TransformStep):
        raise ValueError("Each transform step must be a TransformStep instance.")
    op = step.op
    p = dict(step.params or {})

    if op == "jpeg_recompress":
        quality = p.get("quality", 80)
        subsampling = p.get("subsampling", 0)
        if not isinstance(quality, int) or isinstance(quality, bool) or not (1 <= quality <= 100):
            raise ValueError(f"jpeg_recompress quality must be int in [1, 100], got {quality!r}")
        if not isinstance(subsampling, int) or isinstance(subsampling, bool) or subsampling not in (0, 1, 2):
            raise ValueError(f"jpeg_recompress subsampling must be 0, 1, or 2, got {subsampling!r}")
        return {"op": op, "params": {"quality": quality, "subsampling": subsampling}}

    if op == "repeated_jpeg":
        qualities = p.get("qualities")
        if not isinstance(qualities, (list, tuple)) or not (2 <= len(qualities) <= 5):
            raise ValueError("repeated_jpeg requires 'qualities' list of 2..5 ints.")
        norm_q: list[int] = []
        for q in qualities:
            if not isinstance(q, int) or isinstance(q, bool) or not (1 <= q <= 100):
                raise ValueError(f"repeated_jpeg quality must be int in [1, 100], got {q!r}")
            norm_q.append(q)
        subsampling = p.get("subsampling", 0)
        if not isinstance(subsampling, int) or isinstance(subsampling, bool) or subsampling not in (0, 1, 2):
            raise ValueError(f"repeated_jpeg subsampling must be 0, 1, or 2, got {subsampling!r}")
        return {"op": op, "params": {"qualities": norm_q, "subsampling": subsampling}}

    if op == "resize":
        resampling = str(p.get("resampling", "LANCZOS")).upper()
        if resampling not in _RESAMPLING_MAP:
            raise ValueError(f"resize resampling must be one of {sorted(_RESAMPLING_MAP)}, got {resampling!r}")
        if "scale" in p:
            scale = p["scale"]
            if not isinstance(scale, (int, float)) or isinstance(scale, bool) or not (0.1 <= float(scale) <= 2.0):
                raise ValueError(f"resize scale must be float in [0.1, 2.0], got {scale!r}")
            return {"op": op, "params": {"scale": round(float(scale), 4), "resampling": resampling}}
        if "width" in p and "height" in p:
            w, h = p["width"], p["height"]
            if (
                not isinstance(w, int)
                or isinstance(w, bool)
                or not isinstance(h, int)
                or isinstance(h, bool)
                or not (MIN_OUTPUT_DIM <= w <= MAX_OUTPUT_DIM)
                or not (MIN_OUTPUT_DIM <= h <= MAX_OUTPUT_DIM)
            ):
                raise ValueError(
                    f"resize width/height must be ints in [{MIN_OUTPUT_DIM}, {MAX_OUTPUT_DIM}], got {w!r}x{h!r}"
                )
            return {"op": op, "params": {"width": w, "height": h, "resampling": resampling}}
        raise ValueError("resize requires either 'scale' or both 'width' and 'height'.")

    if op == "crop":
        fraction = p.get("fraction", 0.05)
        if not isinstance(fraction, (int, float)) or isinstance(fraction, bool) or not (0.01 <= float(fraction) <= 0.45):
            raise ValueError(f"crop fraction must be float in [0.01, 0.45], got {fraction!r}")
        return {"op": op, "params": {"fraction": round(float(fraction), 4)}}

    if op == "screenshot_like":
        target_format = str(p.get("target_format", "PNG")).upper()
        if target_format not in ("PNG", "WEBP"):
            raise ValueError(f"screenshot_like target_format must be 'PNG' or 'WEBP', got {target_format!r}")
        scale = p.get("scale", 0.85)
        if not isinstance(scale, (int, float)) or isinstance(scale, bool) or not (0.25 <= float(scale) <= 1.0):
            raise ValueError(f"screenshot_like scale must be float in [0.25, 1.0], got {scale!r}")
        strip_metadata = bool(p.get("strip_metadata", True))
        add_border = bool(p.get("add_viewport_border", False))
        return {
            "op": op,
            "params": {
                "target_format": target_format,
                "scale": round(float(scale), 4),
                "strip_metadata": strip_metadata,
                "add_viewport_border": add_border,
            },
        }

    if op == "color_adjust":
        brightness = p.get("brightness", 1.0)
        contrast = p.get("contrast", 1.0)
        color = p.get("color", 1.0)
        for label, val in (("brightness", brightness), ("contrast", contrast), ("color", color)):
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not (0.2 <= float(val) <= 2.0):
                raise ValueError(f"color_adjust {label} must be float in [0.2, 2.0], got {val!r}")
        return {
            "op": op,
            "params": {
                "brightness": round(float(brightness), 4),
                "contrast": round(float(contrast), 4),
                "color": round(float(color), 4),
            },
        }

    if op == "metadata_strip":
        target_format = str(p.get("target_format", "JPEG")).upper()
        if target_format not in SUPPORTED_OUTPUT_FORMATS:
            raise ValueError(f"metadata_strip target_format must be in {sorted(SUPPORTED_OUTPUT_FORMATS)}")
        quality = p.get("quality", 92)
        if not isinstance(quality, int) or isinstance(quality, bool) or not (1 <= quality <= 100):
            raise ValueError(f"metadata_strip quality must be int in [1, 100], got {quality!r}")
        return {"op": op, "params": {"target_format": target_format, "quality": quality}}

    if op == "metadata_preserve":
        quality = p.get("quality", 92)
        if not isinstance(quality, int) or isinstance(quality, bool) or not (1 <= quality <= 100):
            raise ValueError(f"metadata_preserve quality must be int in [1, 100], got {quality!r}")
        inject_if_missing = bool(p.get("inject_synthetic_exif_if_missing", True))
        return {
            "op": op,
            "params": {
                "quality": quality,
                "inject_synthetic_exif_if_missing": inject_if_missing,
            },
        }

    raise ValueError(f"Unsupported transform operation: {op!r}")


def apply_transform_chain(
    source_bytes: bytes,
    steps: list[TransformStep],
    *,
    source_id: str,
) -> TransformedSample:
    """Apply an ordered chain of deterministic transforms without mutating source_bytes."""
    if not isinstance(source_id, str) or not source_id.strip():
        raise ValueError("source_id must be a non-empty string.")
    if not isinstance(steps, list):
        raise ValueError("steps must be a list of TransformStep instances.")

    normalized_chain = [validate_transform_step(s) for s in steps]
    src_raw = bytes(source_bytes)
    source_sha256 = _sha256_hex(src_raw)
    img, source_fmt, exif_bytes = _validate_and_open_source(src_raw)
    source_w, source_h = img.width, img.height

    # Identity passthrough (empty chain) preserves exact original bytes
    if not normalized_chain:
        img.close()
        return TransformedSample(
            source_id=source_id,
            source_sha256=source_sha256,
            output_sha256=source_sha256,
            output_bytes=src_raw,
            source_format=source_fmt,
            source_width=source_w,
            source_height=source_h,
            output_format=source_fmt,
            width=source_w,
            height=source_h,
            size_bytes=len(src_raw),
            metadata_preserved=exif_bytes is not None,
            content_alteration_class=CONTENT_PRESERVING,
            transform_chain=[],
            chain_signature=_canonical_chain_signature(source_sha256, []),
        )

    current_img = img
    output_fmt = source_fmt
    final_quality = 92
    final_subsampling = 0
    keep_exif: bytes | None = exif_bytes
    metadata_preserved = exif_bytes is not None
    alteration = CONTENT_PRESERVING
    encoded_bytes: bytes | None = None

    try:
        for item in normalized_chain:
            op = item["op"]
            p = item["params"]
            encoded_bytes = None  # invalidated by subsequent pixel/encode step

            if op == "jpeg_recompress":
                q = p["quality"]
                sub = p["subsampling"]
                raw_pass = _encode_image(current_img, "JPEG", quality=q, subsampling=sub, exif_bytes=keep_exif)
                with Image.open(BytesIO(raw_pass)) as reloaded:
                    reloaded.load()
                    next_img = reloaded.convert("RGB")
                current_img.close()
                current_img = next_img
                output_fmt = "JPEG"
                final_quality = q
                final_subsampling = sub
                encoded_bytes = raw_pass
                alteration = _escalate_alteration(
                    alteration, CONTENT_PRESERVING if q >= 85 else PERCEPTUAL_LOSSY
                )

            elif op == "repeated_jpeg":
                sub = p["subsampling"]
                raw_pass = b""
                for q in p["qualities"]:
                    raw_pass = _encode_image(current_img, "JPEG", quality=q, subsampling=sub, exif_bytes=keep_exif)
                    with Image.open(BytesIO(raw_pass)) as reloaded:
                        reloaded.load()
                        next_img = reloaded.convert("RGB")
                    current_img.close()
                    current_img = next_img
                    final_quality = q
                output_fmt = "JPEG"
                final_subsampling = sub
                encoded_bytes = raw_pass
                alteration = _escalate_alteration(alteration, PERCEPTUAL_LOSSY)

            elif op == "resize":
                resample = _RESAMPLING_MAP[p["resampling"]]
                if "scale" in p:
                    new_w = max(MIN_OUTPUT_DIM, min(MAX_OUTPUT_DIM, int(round(current_img.width * p["scale"]))))
                    new_h = max(MIN_OUTPUT_DIM, min(MAX_OUTPUT_DIM, int(round(current_img.height * p["scale"]))))
                else:
                    new_w, new_h = p["width"], p["height"]
                next_img = current_img.resize((new_w, new_h), resample)
                current_img.close()
                current_img = next_img
                alteration = _escalate_alteration(alteration, PERCEPTUAL_LOSSY)

            elif op == "crop":
                frac = p["fraction"]
                dx = int(round(current_img.width * frac))
                dy = int(round(current_img.height * frac))
                left, top = dx, dy
                right, bottom = current_img.width - dx, current_img.height - dy
                if (right - left) < MIN_OUTPUT_DIM or (bottom - top) < MIN_OUTPUT_DIM:
                    raise ValueError(
                        f"Crop fraction {frac} produces dimensions below MIN_OUTPUT_DIM ({MIN_OUTPUT_DIM})."
                    )
                next_img = current_img.crop((left, top, right, bottom))
                current_img.close()
                current_img = next_img
                alteration = _escalate_alteration(alteration, GEOMETRIC_CONTENT_ALTERING)

            elif op == "screenshot_like":
                scale = p["scale"]
                if scale < 1.0:
                    new_w = max(MIN_OUTPUT_DIM, int(round(current_img.width * scale)))
                    new_h = max(MIN_OUTPUT_DIM, int(round(current_img.height * scale)))
                    next_img = current_img.resize((new_w, new_h), Image.Resampling.BILINEAR)
                    current_img.close()
                    current_img = next_img
                if p["add_viewport_border"]:
                    bordered = ImageOps.expand(current_img, border=4, fill=(24, 24, 28))
                    current_img.close()
                    current_img = bordered
                if p["strip_metadata"]:
                    keep_exif = None
                    metadata_preserved = False
                output_fmt = p["target_format"]
                encoded_bytes = _encode_image(current_img, output_fmt, quality=90, exif_bytes=None)
                alteration = _escalate_alteration(alteration, PERCEPTUAL_LOSSY)

            elif op == "color_adjust":
                tmp = ImageEnhance.Brightness(current_img).enhance(p["brightness"])
                current_img.close()
                tmp2 = ImageEnhance.Contrast(tmp).enhance(p["contrast"])
                tmp.close()
                tmp3 = ImageEnhance.Color(tmp2).enhance(p["color"])
                tmp2.close()
                current_img = tmp3
                alteration = _escalate_alteration(alteration, PERCEPTUAL_LOSSY)

            elif op == "metadata_strip":
                keep_exif = None
                metadata_preserved = False
                output_fmt = p["target_format"]
                final_quality = p["quality"]
                encoded_bytes = _encode_image(current_img, output_fmt, quality=final_quality, exif_bytes=None)
                alteration = _escalate_alteration(
                    alteration, CONTENT_PRESERVING if final_quality >= 85 else PERCEPTUAL_LOSSY
                )

            elif op == "metadata_preserve":
                if keep_exif is None and p["inject_synthetic_exif_if_missing"]:
                    keep_exif = _synthetic_exif_bytes()
                metadata_preserved = keep_exif is not None
                output_fmt = "JPEG"
                final_quality = p["quality"]
                encoded_bytes = _encode_image(
                    current_img, "JPEG", quality=final_quality, subsampling=final_subsampling, exif_bytes=keep_exif
                )
                alteration = _escalate_alteration(
                    alteration, CONTENT_PRESERVING if final_quality >= 85 else PERCEPTUAL_LOSSY
                )

        if encoded_bytes is None:
            encoded_bytes = _encode_image(
                current_img,
                output_fmt,
                quality=final_quality,
                subsampling=final_subsampling,
                exif_bytes=keep_exif if output_fmt == "JPEG" else None,
            )

        out_w, out_h = current_img.width, current_img.height
    finally:
        current_img.close()

    return TransformedSample(
        source_id=source_id,
        source_sha256=source_sha256,
        output_sha256=_sha256_hex(encoded_bytes),
        output_bytes=encoded_bytes,
        source_format=source_fmt,
        source_width=source_w,
        source_height=source_h,
        output_format=output_fmt,
        width=out_w,
        height=out_h,
        size_bytes=len(encoded_bytes),
        metadata_preserved=metadata_preserved,
        content_alteration_class=alteration,
        transform_chain=normalized_chain,
        chain_signature=_canonical_chain_signature(source_sha256, normalized_chain),
    )
