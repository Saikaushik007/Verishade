"""Deterministic synthetic ground-truth corpus generator for forensic analyzer benchmarking.

Generates MIT-clean, reproducible authentic control images and controlled manipulations
(noise-floor splice, JPEG double-compression insert, copy-move clone, plus recompression
and resize robustness transforms) using a fixed random seed.

NOTE: Synthetic benchmark performance measures controlled signal sensitivity and does NOT
guarantee equivalent precision/recall on arbitrary real-world photographs.
"""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO

import numpy as np
from PIL import Image


@dataclass(frozen=True)
class BenchmarkSample:
    sample_id: str
    category: str  # authentic | noise_splice | jpeg_double_compress | copy_move
    image_format: str  # JPEG | PNG | WEBP
    resolution_tier: str  # standard_512x384 | hd_1600x1200 | highres_4000x3000
    transform: str  # none | jpeg_q80 | resize_50pct
    is_manipulated: bool
    target_analyzer: str  # noise_residual | jpeg_dqt_ghost | copy_move | all
    image_bytes: bytes


def _encode(img: Image.Image, fmt: str, quality: int = 92) -> bytes:
    buf = BytesIO()
    if fmt == "JPEG":
        img.save(buf, format="JPEG", quality=quality, subsampling=0)
    elif fmt == "WEBP":
        img.save(buf, format="WEBP", quality=quality)
    else:
        img.save(buf, format="PNG")
    return buf.getvalue()


def _base_textured_scene(rng: np.random.Generator, width: int, height: int, noise_sigma: float = 4.5) -> np.ndarray:
    """Create a realistic-ish multi-frequency smooth+textured RGB scene with uniform camera-like noise."""
    y, x = np.mgrid[0:height, 0:width].astype(np.float32)
    r = 115 + 45 * np.sin(x / 37.0) + 25 * np.cos(y / 29.0) + 12 * np.sin((x + y) / 11.0)
    g = 125 + 35 * np.cos(x / 43.0) + 30 * np.sin(y / 31.0) + 10 * np.cos((x - y) / 13.0)
    b = 135 + 40 * np.sin(x / 51.0 + 1.2) + 20 * np.cos(y / 37.0)
    base = np.stack([r, g, b], axis=-1)
    noise = rng.normal(0.0, noise_sigma, size=base.shape).astype(np.float32)
    return np.clip(base + noise, 0, 255).astype(np.uint8)


def _apply_transform(raw_bytes: bytes, transform: str, fmt: str) -> bytes:
    if transform == "none":
        return raw_bytes
    with Image.open(BytesIO(raw_bytes)) as img:
        rgb = img.convert("RGB")
        try:
            if transform == "jpeg_q80":
                return _encode(rgb, "JPEG", quality=80)
            if transform == "resize_50pct":
                resized = rgb.resize((max(64, rgb.width // 2), max(64, rgb.height // 2)), Image.Resampling.BICUBIC)
                try:
                    return _encode(resized, fmt, quality=90)
                finally:
                    resized.close()
        finally:
            rgb.close()
    return raw_bytes


def generate_benchmark_corpus(seed: int = 202607) -> list[BenchmarkSample]:
    """Generate a deterministic corpus of authentic controls and controlled manipulations."""
    rng = np.random.default_rng(seed)
    samples: list[BenchmarkSample] = []
    width, height = 512, 384

    # 1. Authentic control images across JPEG, PNG, WEBP + robustness transforms
    for idx in range(4):
        arr = _base_textured_scene(rng, width, height, noise_sigma=4.0 + idx * 0.5)
        img = Image.fromarray(arr, mode="RGB")
        for fmt in ("JPEG", "PNG", "WEBP"):
            raw = _encode(img, fmt, quality=92)
            samples.append(
                BenchmarkSample(
                    sample_id=f"auth_{idx}_{fmt.lower()}",
                    category="authentic",
                    image_format=fmt,
                    resolution_tier="standard_512x384",
                    transform="none",
                    is_manipulated=False,
                    target_analyzer="all",
                    image_bytes=raw,
                )
            )
            if idx == 0 and fmt == "JPEG":
                samples.append(
                    BenchmarkSample(
                        sample_id=f"auth_{idx}_jpeg_q80",
                        category="authentic",
                        image_format="JPEG",
                        resolution_tier="standard_512x384",
                        transform="jpeg_q80",
                        is_manipulated=False,
                        target_analyzer="all",
                        image_bytes=_apply_transform(raw, "jpeg_q80", "JPEG"),
                    )
                )
                samples.append(
                    BenchmarkSample(
                        sample_id=f"auth_{idx}_resize50",
                        category="authentic",
                        image_format="JPEG",
                        resolution_tier="standard_512x384",
                        transform="resize_50pct",
                        is_manipulated=False,
                        target_analyzer="all",
                        image_bytes=_apply_transform(raw, "resize_50pct", "JPEG"),
                    )
                )

    # 1b. Higher-resolution authentic controls (HD 1600x1200 & High-Res 4000x3000 / 12 MP)
    for tier, rw, rh in (("hd_1600x1200", 1600, 1200), ("highres_4000x3000", 4000, 3000)):
        hr_arr = _base_textured_scene(rng, rw, rh, noise_sigma=4.5)
        hr_img = Image.fromarray(hr_arr, mode="RGB")
        samples.append(
            BenchmarkSample(
                sample_id=f"auth_{tier}_jpeg",
                category="authentic",
                image_format="JPEG",
                resolution_tier=tier,
                transform="none",
                is_manipulated=False,
                target_analyzer="all",
                image_bytes=_encode(hr_img, "JPEG", quality=92),
            )
        )

    # 2. Noise-residual spliced patches (distinct high-noise patch inserted + robustness transforms)
    for idx in range(4):
        arr = _base_textured_scene(rng, width, height, noise_sigma=3.0)
        patch = arr[100:240, 140:300].astype(np.float32)
        patch_noise = rng.normal(0.0, 22.0, size=patch.shape).astype(np.float32)
        arr[100:240, 140:300] = np.clip(patch + patch_noise, 0, 255).astype(np.uint8)
        img = Image.fromarray(arr, mode="RGB")
        for fmt in ("PNG", "JPEG", "WEBP"):
            raw = _encode(img, fmt, quality=94)
            samples.append(
                BenchmarkSample(
                    sample_id=f"noise_splice_{idx}_{fmt.lower()}",
                    category="noise_splice",
                    image_format=fmt,
                    resolution_tier="standard_512x384",
                    transform="none",
                    is_manipulated=True,
                    target_analyzer="noise_residual",
                    image_bytes=raw,
                )
            )
            if idx == 0 and fmt == "JPEG":
                samples.append(
                    BenchmarkSample(
                        sample_id=f"noise_splice_{idx}_jpeg_q80",
                        category="noise_splice",
                        image_format="JPEG",
                        resolution_tier="standard_512x384",
                        transform="jpeg_q80",
                        is_manipulated=True,
                        target_analyzer="noise_residual",
                        image_bytes=_apply_transform(raw, "jpeg_q80", "JPEG"),
                    )
                )
                samples.append(
                    BenchmarkSample(
                        sample_id=f"noise_splice_{idx}_resize50",
                        category="noise_splice",
                        image_format="JPEG",
                        resolution_tier="standard_512x384",
                        transform="resize_50pct",
                        is_manipulated=True,
                        target_analyzer="noise_residual",
                        image_bytes=_apply_transform(raw, "resize_50pct", "JPEG"),
                    )
                )

    # 3. JPEG double-compression inserts (Q60 patch spliced into Q95 host, saved at Q95)
    for idx in range(4):
        host_arr = _base_textured_scene(rng, width, height, noise_sigma=5.0)
        host_img = Image.fromarray(host_arr, mode="RGB")
        low_q_bytes = _encode(host_img, "JPEG", quality=60)
        with Image.open(BytesIO(low_q_bytes)) as low_q_img:
            low_arr = np.asarray(low_q_img.convert("RGB"), dtype=np.uint8)
        merged = host_arr.copy()
        merged[80:260, 120:320] = low_arr[80:260, 120:320]
        raw = _encode(Image.fromarray(merged, mode="RGB"), "JPEG", quality=95)
        samples.append(
            BenchmarkSample(
                sample_id=f"jpeg_ghost_{idx}",
                category="jpeg_double_compress",
                image_format="JPEG",
                resolution_tier="standard_512x384",
                transform="none",
                is_manipulated=True,
                target_analyzer="jpeg_dqt_ghost",
                image_bytes=raw,
            )
        )
        if idx == 0:
            samples.append(
                BenchmarkSample(
                    sample_id=f"jpeg_ghost_{idx}_q80",
                    category="jpeg_double_compress",
                    image_format="JPEG",
                    resolution_tier="standard_512x384",
                    transform="jpeg_q80",
                    is_manipulated=True,
                    target_analyzer="jpeg_dqt_ghost",
                    image_bytes=_apply_transform(raw, "jpeg_q80", "JPEG"),
                )
            )

    # 4. Copy-move cloned textured regions (64x64 translated patch)
    for idx in range(4):
        arr = _base_textured_scene(rng, width, height, noise_sigma=6.0)
        py, px = np.mgrid[0:64, 0:64].astype(np.float32)
        detail = (35.0 * np.sin(px / 3.5) * np.cos(py / 4.0))[:, :, None]
        src_patch = np.clip(arr[60:124, 60:124].astype(np.float32) + detail, 0, 255).astype(np.uint8)
        arr[60:124, 60:124] = src_patch
        arr[190:254, 240:304] = src_patch
        img = Image.fromarray(arr, mode="RGB")
        for fmt in ("PNG", "JPEG"):
            raw = _encode(img, fmt, quality=92)
            samples.append(
                BenchmarkSample(
                    sample_id=f"copy_move_{idx}_{fmt.lower()}",
                    category="copy_move",
                    image_format=fmt,
                    resolution_tier="standard_512x384",
                    transform="none",
                    is_manipulated=True,
                    target_analyzer="copy_move",
                    image_bytes=raw,
                )
            )
            if idx == 0 and fmt == "JPEG":
                samples.append(
                    BenchmarkSample(
                        sample_id=f"copy_move_{idx}_jpeg_q80",
                        category="copy_move",
                        image_format="JPEG",
                        resolution_tier="standard_512x384",
                        transform="jpeg_q80",
                        is_manipulated=True,
                        target_analyzer="copy_move",
                        image_bytes=_apply_transform(raw, "jpeg_q80", "JPEG"),
                    )
                )

    return samples
