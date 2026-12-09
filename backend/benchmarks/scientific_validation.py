#!/usr/bin/env python3
"""Scientific Validation, Hard-Negative Calibration & pHash Threshold Evaluation Suite (Stage 9.0).

Evaluates both core score-bearing indicators (JPEG ELA, 64-bit pHash + 4x16-bit band recall)
and experimental analyzers (noise_residual, jpeg_dqt_ghost, copy_move) against standard
authentic controls, adversarial hard-negative authentic controls (mixed texture, periodic
patterns, high-contrast edges, social-media resaves, high-ISO sensor noise), and controlled
manipulations.

All results are strictly measured on deterministic synthetic controls and controlled
manipulations. Synthetic validation measures controlled signal behavior and failure modes;
it does NOT guarantee equivalent accuracy on arbitrary real-world photographs.

Run:
    PYTHONPATH=backend python backend/benchmarks/scientific_validation.py
    PYTHONPATH=backend python backend/benchmarks/scientific_validation.py --markdown
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from io import BytesIO
import json
import os
from pathlib import Path
import sys
import time
from typing import Any
from unittest.mock import patch

import numpy as np
from PIL import Image, ImageEnhance

_BACKEND_DIR = str(Path(__file__).resolve().parents[1])
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from app.services.ela_analyzer import analyze_ela_from_image
from app.services.forensics import ImageAnalysisContext, build_default_experimental_registry
from app.services.image_similarity import (
    SIMILARITY_HAMMING_THRESHOLD,
    compute_phash_bands,
    hamming_distance,
    perceptual_hash_from_image,
)
from app.services.storage import compute_sha256_hex

VALIDATION_SCHEMA_VERSION = "9.0.0"
DEFAULT_SEED = 202609
PHASH_SWEEP_THRESHOLDS: tuple[int, ...] = (0, 3, 5, 8, 10, 12, 16)

SCIENTIFIC_LIMITATIONS: list[str] = [
    "All measurements are computed on deterministic synthetic scenes and controlled manipulations, not wild real-world camera photographs.",
    "High performance on controlled synthetic manipulations does NOT authorize promoting experimental indicators (noise_residual, jpeg_dqt_ghost, copy_move) to score-bearing trust signals.",
    "Hard-negative authentic controls intentionally expose real-world failure modes (periodic textures, sharp edges, mixed smooth/textured scenes, social-media recompression).",
    "4x16-bit pHash band indexing guarantees 100% recall strictly for pairs whose actual Hamming distance satisfies d <= 3; recall for d = 4..8 is empirical and transformation-dependent.",
]


@dataclass(frozen=True)
class HardNegativeSample:
    sample_id: str
    control_type: str  # mixed_texture | periodic_grid | high_contrast_edges | social_resave | high_iso_noise
    image_format: str
    image_bytes: bytes


def _encode_jpeg(img: Image.Image, quality: int = 92) -> bytes:
    buf = BytesIO()
    img.save(buf, format="JPEG", quality=quality, subsampling=0)
    return buf.getvalue()


def _base_scene(rng: np.random.Generator, width: int = 512, height: int = 384, noise_sigma: float = 4.5) -> np.ndarray:
    y, x = np.mgrid[0:height, 0:width].astype(np.float32)
    phase_x = float(rng.uniform(0.0, 6.28))
    phase_y = float(rng.uniform(0.0, 6.28))
    freq_x = float(rng.uniform(28.0, 55.0))
    freq_y = float(rng.uniform(24.0, 48.0))
    r = 120 + 45 * np.sin(x / freq_x + phase_x) + 25 * np.cos(y / freq_y + phase_y)
    g = 125 + 35 * np.cos(x / (freq_x * 1.1) + phase_y) + 30 * np.sin(y / (freq_y * 0.9) + phase_x)
    b = 130 + 40 * np.sin((x + y) / (freq_x * 1.2) + phase_x)
    base = np.stack([r, g, b], axis=-1)
    noise = rng.normal(0.0, noise_sigma, size=base.shape).astype(np.float32)
    return np.clip(base + noise, 0, 255).astype(np.uint8)


def generate_hard_negative_controls(seed: int = DEFAULT_SEED) -> list[HardNegativeSample]:
    """Generate authentic, unmanipulated stress-test images known to challenge forensic heuristics."""
    rng = np.random.default_rng(seed)
    width, height = 512, 384
    controls: list[HardNegativeSample] = []

    # 1. Mixed texture: smooth sky gradient top half + high-frequency foliage bottom half
    y, x = np.mgrid[0:height, 0:width].astype(np.float32)
    mixed = np.zeros((height, width, 3), dtype=np.float32)
    mixed[: height // 2, :, 0] = 150 + 25 * (y[: height // 2] / (height / 2))
    mixed[: height // 2, :, 1] = 185 + 20 * (y[: height // 2] / (height / 2))
    mixed[: height // 2, :, 2] = 230
    foliage = 85 + 55 * np.sin(x[height // 2 :] * 0.85) * np.cos(y[height // 2 :] * 0.75)
    mixed[height // 2 :, :, 0] = foliage * 0.6
    mixed[height // 2 :, :, 1] = foliage * 1.15
    mixed[height // 2 :, :, 2] = foliage * 0.45
    mixed += rng.normal(0.0, 3.0, size=mixed.shape)
    controls.append(
        HardNegativeSample(
            sample_id="hardneg_mixed_texture_jpeg",
            control_type="mixed_texture",
            image_format="JPEG",
            image_bytes=_encode_jpeg(Image.fromarray(np.clip(mixed, 0, 255).astype(np.uint8)), quality=92),
        )
    )

    # 2. Periodic architectural grid (known copy-move false-positive stress case)
    grid = np.full((height, width, 3), 170.0, dtype=np.float32)
    tile_h, tile_w = 32, 32
    for row in range(0, height, tile_h):
        for col in range(0, width, tile_w):
            if ((row // tile_h) + (col // tile_w)) % 2 == 0:
                grid[row + 4 : row + tile_h - 4, col + 4 : col + tile_w - 4] = [75.0, 95.0, 130.0]
    grid += rng.normal(0.0, 2.0, size=grid.shape)
    controls.append(
        HardNegativeSample(
            sample_id="hardneg_periodic_grid_jpeg",
            control_type="periodic_grid",
            image_format="JPEG",
            image_bytes=_encode_jpeg(Image.fromarray(np.clip(grid, 0, 255).astype(np.uint8)), quality=92),
        )
    )

    # 3. High-contrast sharp geometric edges (known ELA edge-ringing stress case)
    edges = np.full((height, width, 3), 235.0, dtype=np.float32)
    for idx in range(6):
        x0 = 30 + idx * 75
        edges[40:340, x0 : x0 + 28] = [20.0, 20.0, 25.0]
    edges += rng.normal(0.0, 1.5, size=edges.shape)
    controls.append(
        HardNegativeSample(
            sample_id="hardneg_high_contrast_edges_jpeg",
            control_type="high_contrast_edges",
            image_format="JPEG",
            image_bytes=_encode_jpeg(Image.fromarray(np.clip(edges, 0, 255).astype(np.uint8)), quality=90),
        )
    )

    # 4. Authentic social-media re-encode (Q92 -> 75% resize -> Q75 authentic resave)
    orig_arr = _base_scene(rng, width, height, noise_sigma=4.0)
    q92 = _encode_jpeg(Image.fromarray(orig_arr), quality=92)
    with Image.open(BytesIO(q92)) as im1:
        resized = im1.convert("RGB").resize((384, 288), Image.Resampling.LANCZOS)
        try:
            resaved = _encode_jpeg(resized, quality=75)
        finally:
            resized.close()
    controls.append(
        HardNegativeSample(
            sample_id="hardneg_social_resave_jpeg",
            control_type="social_resave",
            image_format="JPEG",
            image_bytes=resaved,
        )
    )

    # 5. Authentic high-ISO low-light uniform sensor noise
    lowlight = _base_scene(rng, width, height, noise_sigma=14.0)
    controls.append(
        HardNegativeSample(
            sample_id="hardneg_high_iso_noise_jpeg",
            control_type="high_iso_noise",
            image_format="JPEG",
            image_bytes=_encode_jpeg(Image.fromarray(lowlight), quality=92),
        )
    )

    return controls


def evaluate_ela_calibration(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Quantitatively measure core score-bearing JPEG ELA on authentic, hard-negative, and spliced JPEGs."""
    rng = np.random.default_rng(seed + 101)
    width, height = 512, 384

    def _ela_flagged(raw: bytes) -> tuple[bool, float, float]:
        t0 = time.perf_counter()
        with Image.open(BytesIO(raw)) as img:
            rgb = img.convert("RGB")
            try:
                res = analyze_ela_from_image(rgb, "JPEG")
            finally:
                rgb.close()
        dt_ms = (time.perf_counter() - t0) * 1000.0
        obs = (res.get("observations") or [{}])[0]
        return obs.get("status") == "suspicious", float(res.get("outlier_ratio", 0.0)), dt_ms

    # Standard authentic JPEGs (6)
    std_fp = 0
    std_total = 6
    latencies: list[float] = []
    for _ in range(std_total):
        raw = _encode_jpeg(Image.fromarray(_base_scene(rng, width, height, noise_sigma=4.5)), quality=92)
        flagged, _ratio, ms = _ela_flagged(raw)
        latencies.append(ms)
        if flagged:
            std_fp += 1

    # Hard-negative authentic JPEGs (5)
    hard_controls = generate_hard_negative_controls(seed=seed)
    hard_fp = 0
    hard_breakdown: dict[str, dict[str, Any]] = {}
    for ctrl in hard_controls:
        flagged, ratio, ms = _ela_flagged(ctrl.image_bytes)
        latencies.append(ms)
        if flagged:
            hard_fp += 1
        hard_breakdown[ctrl.control_type] = {"flagged": flagged, "outlier_ratio": round(ratio, 4)}

    # Controlled spliced JPEGs (Q60 patch spliced into Q95 host, saved at Q95)
    tp = 0
    pos_total = 6
    for _ in range(pos_total):
        host = _base_scene(rng, width, height, noise_sigma=4.5)
        low_q = _encode_jpeg(Image.fromarray(host), quality=60)
        with Image.open(BytesIO(low_q)) as low_im:
            low_arr = np.asarray(low_im.convert("RGB"), dtype=np.uint8)
        merged = host.copy()
        merged[80:260, 120:320] = low_arr[80:260, 120:320]
        raw = _encode_jpeg(Image.fromarray(merged), quality=95)
        flagged, _ratio, ms = _ela_flagged(raw)
        latencies.append(ms)
        if flagged:
            tp += 1

    return {
        "analyzer": "ela_core_jpeg",
        "score_bearing": True,
        "standard_authentic_fpr": round(std_fp / std_total, 4),
        "standard_authentic_fp": std_fp,
        "standard_authentic_total": std_total,
        "hard_negative_fpr": round(hard_fp / len(hard_controls), 4),
        "hard_negative_fp": hard_fp,
        "hard_negative_total": len(hard_controls),
        "hard_negative_breakdown": hard_breakdown,
        "controlled_splice_tpr": round(tp / pos_total, 4),
        "controlled_splice_tp": tp,
        "controlled_splice_total": pos_total,
        "median_latency_ms": round(float(np.median(latencies)), 2) if latencies else 0.0,
    }


def evaluate_phash_calibration(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Evaluate 64-bit pHash discrimination and 4x16-bit band recall across thresholds d = 0..16."""
    rng = np.random.default_rng(seed + 202)
    width, height = 512, 384

    base_images: list[Image.Image] = []
    base_hashes: list[str] = []
    for _ in range(8):
        img = Image.fromarray(_base_scene(rng, width, height, noise_sigma=4.5), mode="RGB")
        base_images.append(img)
        base_hashes.append(perceptual_hash_from_image(img))

    # Positive pairs: benign transforms of the same scene
    transform_distances: dict[str, list[int]] = {
        "jpeg_q85": [],
        "jpeg_q60": [],
        "resize_50pct": [],
        "brightness_plus15": [],
        "crop_10pct": [],
    }
    positive_pairs: list[tuple[str, str, int]] = []

    for img, h_orig in zip(base_images, base_hashes):
        # jpeg_q85
        with Image.open(BytesIO(_encode_jpeg(img, quality=85))) as t_im:
            h_t = perceptual_hash_from_image(t_im)
            d = hamming_distance(h_orig, h_t)
            transform_distances["jpeg_q85"].append(d)
            positive_pairs.append((h_orig, h_t, d))
        # jpeg_q60
        with Image.open(BytesIO(_encode_jpeg(img, quality=60))) as t_im:
            h_t = perceptual_hash_from_image(t_im)
            d = hamming_distance(h_orig, h_t)
            transform_distances["jpeg_q60"].append(d)
            positive_pairs.append((h_orig, h_t, d))
        # resize_50pct
        res = img.resize((width // 2, height // 2), Image.Resampling.LANCZOS)
        try:
            h_t = perceptual_hash_from_image(res)
            d = hamming_distance(h_orig, h_t)
            transform_distances["resize_50pct"].append(d)
            positive_pairs.append((h_orig, h_t, d))
        finally:
            res.close()
        # brightness_plus15
        br = ImageEnhance.Brightness(img).enhance(1.15)
        try:
            h_t = perceptual_hash_from_image(br)
            d = hamming_distance(h_orig, h_t)
            transform_distances["brightness_plus15"].append(d)
            positive_pairs.append((h_orig, h_t, d))
        finally:
            br.close()
        # crop_10pct
        crop = img.crop((int(width * 0.05), int(height * 0.05), int(width * 0.95), int(height * 0.95)))
        try:
            h_t = perceptual_hash_from_image(crop)
            d = hamming_distance(h_orig, h_t)
            transform_distances["crop_10pct"].append(d)
            positive_pairs.append((h_orig, h_t, d))
        finally:
            crop.close()

    # Negative pairs: distinct unrelated scenes
    negative_pairs: list[tuple[str, str, int]] = []
    for i in range(len(base_hashes)):
        for j in range(i + 1, len(base_hashes)):
            d = hamming_distance(base_hashes[i], base_hashes[j])
            negative_pairs.append((base_hashes[i], base_hashes[j], d))

    # Threshold sweep
    sweep: list[dict[str, Any]] = []
    for thresh in PHASH_SWEEP_THRESHOLDS:
        tp = sum(1 for _, _, d in positive_pairs if d <= thresh)
        fn = len(positive_pairs) - tp
        fp = sum(1 for _, _, d in negative_pairs if d <= thresh)
        tn = len(negative_pairs) - fp
        precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
        recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
        fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else None
        f1 = (
            round(2 * precision * recall / (precision + recall), 4)
            if precision is not None and recall is not None and (precision + recall) > 0
            else 0.0
        )
        sweep.append({
            "threshold_d": thresh,
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": precision,
            "recall_tpr": recall,
            "fpr": fpr,
            "f1": f1,
        })

    # Verify 4x16-bit band recall for d <= 3 (guaranteed 100%) and 4 <= d <= 8 (empirical)
    d_le_3 = [(a, b) for a, b, d in positive_pairs if d <= 3]
    d_4_to_8 = [(a, b) for a, b, d in positive_pairs if 4 <= d <= 8]

    def _band_hit(left_h: str, right_h: str) -> bool:
        return bool(set(compute_phash_bands(left_h)) & set(compute_phash_bands(right_h)))

    le3_hits = sum(1 for a, b in d_le_3 if _band_hit(a, b))
    d48_hits = sum(1 for a, b in d_4_to_8 if _band_hit(a, b))

    for img in base_images:
        img.close()

    return {
        "active_production_threshold": SIMILARITY_HAMMING_THRESHOLD,
        "positive_pair_count": len(positive_pairs),
        "negative_pair_count": len(negative_pairs),
        "transform_distance_summary": {
            tx: {
                "count": len(vals),
                "min_d": min(vals),
                "median_d": round(float(np.median(vals)), 2),
                "max_d": max(vals),
            }
            for tx, vals in transform_distances.items()
        },
        "band_recall": {
            "d_le_3_pairs": len(d_le_3),
            "d_le_3_band_recall": round(le3_hits / len(d_le_3), 4) if d_le_3 else None,
            "d_4_to_8_pairs": len(d_4_to_8),
            "d_4_to_8_band_recall": round(d48_hits / len(d_4_to_8), 4) if d_4_to_8 else None,
        },
        "threshold_sweep": sweep,
    }


def evaluate_experimental_hard_negatives(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Stress-test all 3 experimental analyzers on hard-negative authentic controls."""
    controls = generate_hard_negative_controls(seed=seed)
    registry = build_default_experimental_registry()
    per_analyzer: dict[str, dict[str, Any]] = {
        a.name: {"fp": 0, "tn": 0, "by_control": {}} for a in registry.analyzers
    }

    with patch.dict(
        os.environ,
        {
            "VERISHADE_ANALYZER_NOISE_RESIDUAL_ENABLED": "true",
            "VERISHADE_ANALYZER_JPEG_GHOST_ENABLED": "true",
            "VERISHADE_ANALYZER_COPY_MOVE_ENABLED": "true",
        },
        clear=False,
    ):
        for ctrl in controls:
            with Image.open(BytesIO(ctrl.image_bytes)) as img:
                img.load()
                rgb = img.convert("RGB")
                try:
                    ctx = ImageAnalysisContext(
                        raw_bytes=ctrl.image_bytes,
                        sha256=compute_sha256_hex(ctrl.image_bytes),
                        image_format="JPEG",
                        width=rgb.width,
                        height=rgb.height,
                        rgb_image=rgb,
                        quantization_tables=getattr(img, "quantization", None),
                    )
                    results = registry.run_all(ctx)
                finally:
                    rgb.close()
            for res in results:
                if res.status != "ok":
                    continue
                flagged = bool(res.metrics.get("flagged", False))
                bucket = per_analyzer[res.analyzer_name]
                if flagged:
                    bucket["fp"] += 1
                else:
                    bucket["tn"] += 1
                bucket["by_control"][ctrl.control_type] = {
                    "flagged": flagged,
                    "score_impact": 0.0,
                }

    for name, bucket in per_analyzer.items():
        total = bucket["fp"] + bucket["tn"]
        bucket["total_controls"] = total
        bucket["hard_negative_fpr"] = round(bucket["fp"] / total, 4) if total > 0 else None
        bucket["trust_score_impact"] = 0.0
    return per_analyzer


def run_scientific_validation(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Execute the complete Stage 9.0 Scientific Validation & Calibration Suite."""
    return {
        "schema_version": VALIDATION_SCHEMA_VERSION,
        "seed": seed,
        "ela_calibration": evaluate_ela_calibration(seed=seed),
        "phash_calibration": evaluate_phash_calibration(seed=seed),
        "experimental_hard_negatives": evaluate_experimental_hard_negatives(seed=seed),
        "limitations": list(SCIENTIFIC_LIMITATIONS),
    }


def format_markdown_report(report: dict[str, Any]) -> str:
    ela = report["ela_calibration"]
    phash = report["phash_calibration"]
    exp = report["experimental_hard_negatives"]
    lines = [
        "# VeriShade AI — Scientific Validation & Calibration Report",
        "",
        f"- **Schema Version:** `{report['schema_version']}`",
        f"- **Deterministic Seed:** `{report['seed']}`",
        "",
        "## 1. Core JPEG ELA Calibration (`ela_analyzer.py`)",
        f"- Standard authentic FPR: `{ela['standard_authentic_fpr']}` ({ela['standard_authentic_fp']}/{ela['standard_authentic_total']})",
        f"- Hard-negative authentic FPR: `{ela['hard_negative_fpr']}` ({ela['hard_negative_fp']}/{ela['hard_negative_total']})",
        f"- Controlled Q60-in-Q95 splice TPR: `{ela['controlled_splice_tpr']}` ({ela['controlled_splice_tp']}/{ela['controlled_splice_total']})",
        f"- Median latency: `{ela['median_latency_ms']} ms`",
        "",
        "## 2. 64-bit pHash & 4x16-bit Band Recall Sweep",
        f"- Active threshold: `d <= {phash['active_production_threshold']}`",
        f"- 4x16-bit band recall (`d <= 3` guaranteed): `{phash['band_recall']['d_le_3_band_recall']}` ({phash['band_recall']['d_le_3_pairs']} pairs)",
        f"- 4x16-bit band recall (`d = 4..8` empirical): `{phash['band_recall']['d_4_to_8_band_recall']}` ({phash['band_recall']['d_4_to_8_pairs']} pairs)",
        "",
        "| Threshold `d` | TP | FP | TN | FN | Precision | Recall (TPR) | FPR | F1 |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in phash["threshold_sweep"]:
        lines.append(
            f"| <= {row['threshold_d']} | {row['tp']} | {row['fp']} | {row['tn']} | {row['fn']} | "
            f"{row['precision']} | {row['recall_tpr']} | {row['fpr']} | {row['f1']} |"
        )
    lines.extend([
        "",
        "## 3. Experimental Analyzers — Hard-Negative Authentic Controls (`score_impact = 0.0`)",
        "| Analyzer | Hard-Negative FP | Total Controls | Hard-Negative FPR | Score Impact |",
        "|---|---:|---:|---:|---:|",
    ])
    for name, data in exp.items():
        lines.append(
            f"| `{name}` | {data['fp']} | {data['total_controls']} | {data['hard_negative_fpr']} | 0.0 |"
        )
    lines.extend(["", "## 4. Scientific Limitations"])
    for lim in report["limitations"]:
        lines.append(f"- {lim}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="VeriShade AI Stage 9.0 Scientific Validation Suite")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--markdown", action="store_true", help="Print Markdown summary instead of JSON.")
    args = parser.parse_args(argv)
    report = run_scientific_validation(seed=args.seed)
    if args.markdown:
        print(format_markdown_report(report))
    else:
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
