#!/usr/bin/env python3
"""Stage 9.1 — Reproducible Forensic Benchmarking, Dataset Governance & Statistical Reliability.

Provides:
  1. Exact confusion-matrix evaluation with precision, recall (TPR), specificity (TNR),
     FPR, FNR, F1, balanced accuracy, and Wilson score 95% confidence intervals.
  2. Dataset governance manifests with SHA-256 hashes, provenance/license metadata,
     and automated duplicate & cross-split leakage detection.
  3. Disjoint calibration vs evaluation synthetic splits (zero seed/sample overlap),
     plus optional external manifest hook without bundling copyrighted datasets.
  4. pHash evaluation explicitly separating 4x16-bit band candidate-generation recall
     from final exact-Hamming similarity classification against an exhaustive reference.
  5. Deterministic version-to-version benchmark diffing (`compare_benchmark_runs`).

All synthetic measurements are explicitly tagged `evaluation_status = "exploratory_synthetic"`
and never presented as real-world generalization.

Run:
    PYTHONPATH=backend python backend/benchmarks/statistical_benchmark.py
    PYTHONPATH=backend python backend/benchmarks/statistical_benchmark.py --markdown
    PYTHONPATH=backend python backend/benchmarks/statistical_benchmark.py --compare old.json new.json
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
import hashlib
from io import BytesIO
import json
import math
import os
from pathlib import Path
import platform
import sys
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
from benchmarks.scientific_validation import (
    _base_scene,
    _encode_jpeg,
    generate_hard_negative_controls,
)

BENCHMARK_SCHEMA_VERSION = "9.1.0"
DEFAULT_SEED = 2026091
WILSON_Z_95 = 1.959963984540054
MIN_SAMPLES_FOR_RELIABLE_CI = 10

STAGE91_LIMITATIONS: list[str] = [
    "Default runs evaluate deterministic synthetic datasets (`evaluation_status = exploratory_synthetic`); synthetic metrics do NOT establish wild real-world camera accuracy.",
    "Small sample sizes produce wide Wilson 95% confidence intervals; narrow synthetic intervals reflect controlled-scene consistency, not real-world population variance.",
    "No independently sourced external real-world forensic corpus is bundled due to copyright and licensing governance; supply an audited external manifest when available.",
    "Benchmark execution is strictly isolated from production request paths and does not modify production trust scores or thresholds.",
]


@dataclass(frozen=True)
class DatasetEntry:
    sample_id: str
    sha256: str
    split: str  # calibration | evaluation
    provenance: str  # synthetic | curated | independent_external
    label_source: str
    license: str
    category: str
    is_manipulated: bool
    is_hard_negative: bool
    transform: str
    image_format: str
    size_bytes: int


def wilson_ci(successes: int, total: int, z: float = WILSON_Z_95) -> dict[str, Any] | None:
    """Compute exact Wilson score confidence interval for a binomial proportion."""
    if total <= 0:
        return None
    if successes < 0 or successes > total:
        raise ValueError(f"Invalid binomial counts: successes={successes}, total={total}")
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half_width = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    low = max(0.0, center - half_width)
    high = min(1.0, center + half_width)
    return {
        "point_estimate": round(p, 4),
        "ci95_low": round(low, 4),
        "ci95_high": round(high, 4),
        "n": total,
        "low_sample_warning": total < MIN_SAMPLES_FOR_RELIABLE_CI,
    }


def compute_binary_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, Any]:
    """Compute exact confusion-matrix metrics and Wilson 95% CIs with safe zero-denominator handling."""
    positives = tp + fn
    negatives = fp + tn
    predicted_pos = tp + fp

    precision = round(tp / predicted_pos, 4) if predicted_pos > 0 else None
    recall_tpr = round(tp / positives, 4) if positives > 0 else None
    specificity_tnr = round(tn / negatives, 4) if negatives > 0 else None
    fpr = round(fp / negatives, 4) if negatives > 0 else None
    fnr = round(fn / positives, 4) if positives > 0 else None
    f1 = (
        round(2.0 * precision * recall_tpr / (precision + recall_tpr), 4)
        if precision is not None and recall_tpr is not None and (precision + recall_tpr) > 0
        else (0.0 if positives > 0 else None)
    )
    balanced_accuracy = (
        round(0.5 * (recall_tpr + specificity_tnr), 4)
        if recall_tpr is not None and specificity_tnr is not None
        else None
    )

    warnings: list[str] = []
    if positives == 0:
        warnings.append("No positive samples; recall_tpr, fnr, and f1 are undefined.")
    elif positives < MIN_SAMPLES_FOR_RELIABLE_CI:
        warnings.append(f"Low positive sample count (n={positives} < {MIN_SAMPLES_FOR_RELIABLE_CI}); wide CI.")
    if negatives == 0:
        warnings.append("No negative samples; fpr and specificity_tnr are undefined.")
    elif negatives < MIN_SAMPLES_FOR_RELIABLE_CI:
        warnings.append(f"Low negative sample count (n={negatives} < {MIN_SAMPLES_FOR_RELIABLE_CI}); wide CI.")

    return {
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "positives": positives,
        "negatives": negatives,
        "precision": precision,
        "recall_tpr": recall_tpr,
        "specificity_tnr": specificity_tnr,
        "fpr": fpr,
        "fnr": fnr,
        "f1": f1,
        "balanced_accuracy": balanced_accuracy,
        "confidence_intervals_95": {
            "recall_tpr": wilson_ci(tp, positives),
            "fpr": wilson_ci(fp, negatives),
            "specificity_tnr": wilson_ci(tn, negatives),
            "precision": wilson_ci(tp, predicted_pos),
        },
        "sample_warnings": warnings,
    }


def detect_dataset_leakage(entries: list[DatasetEntry]) -> dict[str, Any]:
    """Detect duplicate sample IDs, within-split byte duplicates, and cross-split SHA-256 leakage."""
    id_counts = Counter(e.sample_id for e in entries)
    duplicate_ids = sorted(sid for sid, cnt in id_counts.items() if cnt > 1)

    sha_to_splits: dict[str, set[str]] = defaultdict(set)
    split_sha_counts: dict[str, Counter[str]] = defaultdict(Counter)
    for e in entries:
        sha_to_splits[e.sha256].add(e.split)
        split_sha_counts[e.split][e.sha256] += 1

    cross_split_hashes = sorted(sha for sha, splits in sha_to_splits.items() if len(splits) > 1)
    within_split_dups = {
        split: sorted(sha for sha, cnt in counts.items() if cnt > 1)
        for split, counts in sorted(split_sha_counts.items())
        if any(cnt > 1 for cnt in counts.values())
    }

    leakage_free = not (duplicate_ids or cross_split_hashes or within_split_dups)
    return {
        "leakage_free": leakage_free,
        "duplicate_sample_ids": duplicate_ids,
        "cross_split_sha256_leakage": cross_split_hashes,
        "within_split_sha256_duplicates": within_split_dups,
    }


def build_dataset_manifest(entries: list[DatasetEntry], *, dataset_id: str) -> dict[str, Any]:
    """Build a deterministic SHA-256-hashed dataset governance manifest."""
    sorted_entries = sorted(entries, key=lambda e: (e.split, e.sample_id))
    entry_dicts = [asdict(e) for e in sorted_entries]
    canonical = json.dumps(entry_dicts, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest_sha256 = hashlib.sha256(canonical).hexdigest()

    by_provenance = Counter(e.provenance for e in sorted_entries)
    by_split = Counter(e.split for e in sorted_entries)
    by_category = Counter(e.category for e in sorted_entries)
    licenses = sorted({e.license for e in sorted_entries})

    return {
        "dataset_id": dataset_id,
        "manifest_sha256": manifest_sha256,
        "total_samples": len(sorted_entries),
        "by_provenance": dict(sorted(by_provenance.items())),
        "by_split": dict(sorted(by_split.items())),
        "by_category": dict(sorted(by_category.items())),
        "licenses": licenses,
        "independent_external_samples": by_provenance.get("independent_external", 0),
        "leakage_check": detect_dataset_leakage(sorted_entries),
        "entries": entry_dicts,
    }


def _generate_split_samples(
    *,
    split: str,
    seed: int,
    n_standard_auth: int = 8,
    n_noise_splice: int = 8,
) -> list[tuple[DatasetEntry, bytes]]:
    """Generate a disjoint synthetic split (standard authentic, hard-negative authentic, noise splice)."""
    rng = np.random.default_rng(seed)
    width, height = 512, 384
    items: list[tuple[DatasetEntry, bytes]] = []

    def _pack(
        sample_id: str,
        raw: bytes,
        *,
        category: str,
        is_manipulated: bool,
        is_hard_negative: bool,
        transform: str = "none",
    ) -> None:
        entry = DatasetEntry(
            sample_id=sample_id,
            sha256=compute_sha256_hex(raw),
            split=split,
            provenance="synthetic",
            label_source="deterministic_generator_ground_truth",
            license="MIT-synthetic-generated",
            category=category,
            is_manipulated=is_manipulated,
            is_hard_negative=is_hard_negative,
            transform=transform,
            image_format="JPEG",
            size_bytes=len(raw),
        )
        items.append((entry, raw))

    # 1. Standard authentic controls
    for idx in range(n_standard_auth):
        arr = _base_scene(rng, width, height, noise_sigma=4.0 + (idx % 4) * 0.6)
        raw = _encode_jpeg(Image.fromarray(arr, mode="RGB"), quality=92)
        _pack(f"{split}_auth_{idx:02d}", raw, category="authentic_standard", is_manipulated=False, is_hard_negative=False)

    # 2. Hard-negative authentic controls (5 distinct adversarial classes)
    for ctrl in generate_hard_negative_controls(seed=seed + 500):
        _pack(
            f"{split}_{ctrl.sample_id}",
            ctrl.image_bytes,
            category=f"hard_negative_{ctrl.control_type}",
            is_manipulated=False,
            is_hard_negative=True,
            transform=ctrl.control_type,
        )

    # 3. Controlled noise-floor splice positives
    for idx in range(n_noise_splice):
        arr = _base_scene(rng, width, height, noise_sigma=3.0)
        patch = arr[96:248, 128:320].astype(np.float32)
        patch_noise = rng.normal(0.0, 22.0, size=patch.shape).astype(np.float32)
        arr[96:248, 128:320] = np.clip(patch + patch_noise, 0, 255).astype(np.uint8)
        raw = _encode_jpeg(Image.fromarray(arr, mode="RGB"), quality=94)
        _pack(f"{split}_noise_splice_{idx:02d}", raw, category="noise_splice", is_manipulated=True, is_hard_negative=False)

    return items


def evaluate_phash_candidate_vs_classification(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Explicitly separate 4x16-bit band candidate-generation recall from final similarity classification."""
    rng = np.random.default_rng(seed + 777)
    width, height = 512, 384

    # Build a 24-image indexed gallery
    gallery_ids: list[str] = []
    gallery_hashes: list[str] = []
    band_index: dict[str, set[int]] = defaultdict(set)
    gallery_imgs: list[Image.Image] = []

    for idx in range(24):
        im = Image.fromarray(_base_scene(rng, width, height, noise_sigma=4.5), mode="RGB")
        h = perceptual_hash_from_image(im)
        gallery_ids.append(f"gal-{idx:02d}")
        gallery_hashes.append(h)
        gallery_imgs.append(im)
        for band in compute_phash_bands(h):
            band_index[band].add(idx)

    # Queries: benign transforms of first 12 gallery images (positive) + 12 unrelated images (negative)
    candidate_counts: list[int] = []
    exact_d_le3_total = 0
    exact_d_le3_band_found = 0
    exact_d_4_8_total = 0
    exact_d_4_8_band_found = 0

    cls_tp = cls_fp = cls_tn = cls_fn = 0
    ref_tp = ref_fp = ref_tn = ref_fn = 0

    for idx in range(12):
        orig = gallery_imgs[idx]
        # Alternate benign transforms: jpeg_q80, resize_50pct, brightness_plus15
        if idx % 3 == 0:
            with Image.open(BytesIO(_encode_jpeg(orig, quality=80))) as q_im:
                qh = perceptual_hash_from_image(q_im)
        elif idx % 3 == 1:
            res = orig.resize((width // 2, height // 2), Image.Resampling.LANCZOS)
            try:
                qh = perceptual_hash_from_image(res)
            finally:
                res.close()
        else:
            br = ImageEnhance.Brightness(orig).enhance(1.15)
            try:
                qh = perceptual_hash_from_image(br)
            finally:
                br.close()

        # Exhaustive reference vs indexed candidate retrieval
        cands: set[int] = set()
        for b in compute_phash_bands(qh):
            cands.update(band_index.get(b, set()))
        candidate_counts.append(len(cands))

        true_d = hamming_distance(qh, gallery_hashes[idx])
        if true_d <= 3:
            exact_d_le3_total += 1
            if idx in cands:
                exact_d_le3_band_found += 1
        elif 4 <= true_d <= SIMILARITY_HAMMING_THRESHOLD:
            exact_d_4_8_total += 1
            if idx in cands:
                exact_d_4_8_band_found += 1

        # Exhaustive reference decision at d <= 8
        ref_matched = any(hamming_distance(qh, gh) <= SIMILARITY_HAMMING_THRESHOLD for gh in gallery_hashes)
        idx_matched = any(hamming_distance(qh, gallery_hashes[c]) <= SIMILARITY_HAMMING_THRESHOLD for c in cands)
        if ref_matched:
            ref_tp += 1
        else:
            ref_fn += 1
        if idx_matched:
            cls_tp += 1
        else:
            cls_fn += 1

    # 12 unrelated negative queries
    for _ in range(12):
        neg_im = Image.fromarray(_base_scene(rng, width, height, noise_sigma=4.5), mode="RGB")
        try:
            qh = perceptual_hash_from_image(neg_im)
        finally:
            neg_im.close()
        cands = set()
        for b in compute_phash_bands(qh):
            cands.update(band_index.get(b, set()))
        candidate_counts.append(len(cands))

        ref_matched = any(hamming_distance(qh, gh) <= SIMILARITY_HAMMING_THRESHOLD for gh in gallery_hashes)
        idx_matched = any(hamming_distance(qh, gallery_hashes[c]) <= SIMILARITY_HAMMING_THRESHOLD for c in cands)
        if ref_matched:
            ref_fp += 1
        else:
            ref_tn += 1
        if idx_matched:
            cls_fp += 1
        else:
            cls_tn += 1

    for im in gallery_imgs:
        im.close()

    mean_cands = round(float(np.mean(candidate_counts)), 2) if candidate_counts else 0.0
    return {
        "gallery_size": len(gallery_ids),
        "threshold_d": SIMILARITY_HAMMING_THRESHOLD,
        "candidate_generation": {
            "mean_candidates_retrieved": mean_cands,
            "max_candidates_retrieved": max(candidate_counts) if candidate_counts else 0,
            "candidate_reduction_ratio": round(1.0 - (mean_cands / max(1, len(gallery_ids))), 4),
            "d_le_3_total": exact_d_le3_total,
            "d_le_3_candidate_recall": round(exact_d_le3_band_found / exact_d_le3_total, 4) if exact_d_le3_total else None,
            "d_4_to_8_total": exact_d_4_8_total,
            "d_4_to_8_candidate_recall": round(exact_d_4_8_band_found / exact_d_4_8_total, 4) if exact_d_4_8_total else None,
        },
        "indexed_classification_metrics": compute_binary_metrics(cls_tp, cls_fp, cls_tn, cls_fn),
        "exhaustive_reference_metrics": compute_binary_metrics(ref_tp, ref_fp, ref_tn, ref_fn),
    }


def _evaluate_split_analyzers(items: list[tuple[DatasetEntry, bytes]]) -> dict[str, Any]:
    """Evaluate core ELA + experimental analyzers on a split, separating standard vs hard-negative FPR."""
    registry = build_default_experimental_registry()
    counts: dict[str, dict[str, int]] = {
        "ela_core_jpeg": {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "hn_fp": 0, "hn_tn": 0},
        **{a.name: {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "hn_fp": 0, "hn_tn": 0} for a in registry.analyzers},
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
        for entry, raw in items:
            with Image.open(BytesIO(raw)) as img:
                img.load()
                rgb = img.convert("RGB")
                try:
                    ela_res = analyze_ela_from_image(rgb, "JPEG")
                    ela_obs = (ela_res.get("observations") or [{}])[0]
                    ela_flag = ela_obs.get("status") == "suspicious"
                    _record_outcome(counts["ela_core_jpeg"], entry, ela_flag)

                    ctx = ImageAnalysisContext(
                        raw_bytes=raw,
                        sha256=entry.sha256,
                        image_format="JPEG",
                        width=rgb.width,
                        height=rgb.height,
                        rgb_image=rgb,
                        quantization_tables=getattr(img, "quantization", None),
                    )
                    for res in registry.run_all(ctx):
                        if res.status != "ok":
                            continue
                        _record_outcome(counts[res.analyzer_name], entry, bool(res.metrics.get("flagged", False)))
                finally:
                    rgb.close()

    output: dict[str, Any] = {}
    for name, c in counts.items():
        output[name] = {
            "overall": compute_binary_metrics(c["tp"], c["fp"], c["tn"], c["fn"]),
            "hard_negative_only": compute_binary_metrics(0, c["hn_fp"], c["hn_tn"], 0),
            "trust_score_impact": -0.08 if name == "ela_core_jpeg" else 0.0,
        }
    return output


def _record_outcome(bucket: dict[str, int], entry: DatasetEntry, flagged: bool) -> None:
    if entry.is_manipulated:
        bucket["tp" if flagged else "fn"] += 1
    else:
        bucket["fp" if flagged else "tn"] += 1
        if entry.is_hard_negative:
            bucket["hn_fp" if flagged else "hn_tn"] += 1


COMPARISON_COMPATIBILITY_FIELDS: tuple[str, ...] = (
    "schema_version",
    "manifest_sha256",
    "dataset_id",
    "evaluation_status",
)


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _validate_comparison_compatibility(baseline: Any, candidate: Any) -> None:
    """Fail closed if two benchmark reports are missing or disagree on compatibility metadata."""
    structural_issues: list[str] = []
    if not isinstance(baseline, dict):
        structural_issues.append("baseline report must be a JSON object")
    if not isinstance(candidate, dict):
        structural_issues.append("candidate report must be a JSON object")
    if structural_issues:
        raise ValueError("Incompatible benchmark reports: " + "; ".join(structural_issues))

    base_meta = baseline.get("experiment_metadata")
    cand_meta = candidate.get("experiment_metadata")
    meta_issues: list[str] = []
    if not isinstance(base_meta, dict):
        meta_issues.append("baseline experiment_metadata is missing or malformed")
    if not isinstance(cand_meta, dict):
        meta_issues.append("candidate experiment_metadata is missing or malformed")
    if meta_issues:
        raise ValueError("Incompatible benchmark reports: " + "; ".join(meta_issues))

    issues: list[str] = []
    for field in COMPARISON_COMPATIBILITY_FIELDS:
        base_val = base_meta.get(field)
        cand_val = cand_meta.get(field)
        base_ok = _is_non_empty_str(base_val)
        cand_ok = _is_non_empty_str(cand_val)
        if not base_ok and not cand_ok:
            issues.append(
                f"experiment_metadata.{field} is missing or invalid in both baseline ({base_val!r}) and candidate ({cand_val!r})"
            )
        elif not base_ok:
            issues.append(f"experiment_metadata.{field} is missing or invalid in baseline ({base_val!r})")
        elif not cand_ok:
            issues.append(f"experiment_metadata.{field} is missing or invalid in candidate ({cand_val!r})")
        elif base_val != cand_val:
            issues.append(
                f"experiment_metadata.{field} mismatch (baseline={base_val!r}, candidate={cand_val!r})"
            )

    if issues:
        raise ValueError("Incompatible benchmark reports: " + "; ".join(issues))


def compare_benchmark_runs(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    """Deterministically compare two Stage 9.1 benchmark reports and flag any FPR regression."""
    _validate_comparison_compatibility(baseline, candidate)

    base_eval = (baseline.get("splits") or {}).get("evaluation") or {}
    cand_eval = (candidate.get("splits") or {}).get("evaluation") or {}
    analyzers = sorted(set(base_eval.keys()) | set(cand_eval.keys()))

    diffs: dict[str, Any] = {}
    fpr_regression = False

    def _delta(a: float | None, b: float | None) -> float | None:
        if a is None or b is None:
            return None
        return round(b - a, 4)

    for name in analyzers:
        b_m = (base_eval.get(name) or {}).get("overall") or {}
        c_m = (cand_eval.get(name) or {}).get("overall") or {}
        d_fpr = _delta(b_m.get("fpr"), c_m.get("fpr"))
        if d_fpr is not None and d_fpr > 0.0:
            fpr_regression = True
        diffs[name] = {
            "delta_recall_tpr": _delta(b_m.get("recall_tpr"), c_m.get("recall_tpr")),
            "delta_fpr": d_fpr,
            "delta_specificity_tnr": _delta(b_m.get("specificity_tnr"), c_m.get("specificity_tnr")),
            "delta_precision": _delta(b_m.get("precision"), c_m.get("precision")),
            "delta_f1": _delta(b_m.get("f1"), c_m.get("f1")),
        }

    return {
        "baseline_experiment_id": (baseline.get("experiment_metadata") or {}).get("experiment_id"),
        "candidate_experiment_id": (candidate.get("experiment_metadata") or {}).get("experiment_id"),
        "fpr_regression_detected": fpr_regression,
        "analyzer_deltas": diffs,
    }


def run_statistical_benchmark(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Execute the complete Stage 9.1 Reproducible Statistical Benchmark."""
    cal_seed = seed
    eval_seed = seed + 10_000

    cal_items = _generate_split_samples(split="calibration", seed=cal_seed)
    eval_items = _generate_split_samples(split="evaluation", seed=eval_seed)
    all_entries = [e for e, _ in cal_items] + [e for e, _ in eval_items]

    dataset_id = f"verishade-synthetic-v9.1-seed-{seed}"
    manifest = build_dataset_manifest(all_entries, dataset_id=dataset_id)
    exp_id = "exp_" + hashlib.sha256(f"{BENCHMARK_SCHEMA_VERSION}|{dataset_id}|{manifest['manifest_sha256']}".encode("utf-8")).hexdigest()[:16]

    return {
        "experiment_metadata": {
            "experiment_id": exp_id,
            "schema_version": BENCHMARK_SCHEMA_VERSION,
            "evaluation_status": "exploratory_synthetic",
            "dataset_id": dataset_id,
            "manifest_sha256": manifest["manifest_sha256"],
            "seed": seed,
            "calibration_seed": cal_seed,
            "evaluation_seed": eval_seed,
            "python_version": platform.python_version(),
        },
        "dataset_governance": {
            k: v for k, v in manifest.items() if k != "entries"
        },
        "splits": {
            "calibration": _evaluate_split_analyzers(cal_items),
            "evaluation": _evaluate_split_analyzers(eval_items),
        },
        "phash_retrieval_vs_classification": evaluate_phash_candidate_vs_classification(seed=seed),
        "limitations": list(STAGE91_LIMITATIONS),
    }


def format_markdown(report: dict[str, Any]) -> str:
    meta = report["experiment_metadata"]
    gov = report["dataset_governance"]
    ev = report["splits"]["evaluation"]
    ph = report["phash_retrieval_vs_classification"]
    lines = [
        "# VeriShade AI — Stage 9.1 Reproducible Statistical Benchmark Report",
        "",
        f"- **Experiment ID:** `{meta['experiment_id']}`",
        f"- **Status:** `{meta['evaluation_status']}`",
        f"- **Dataset Manifest SHA-256:** `{meta['manifest_sha256']}`",
        f"- **Leakage Free:** `{gov['leakage_check']['leakage_free']}` (calibration={gov['by_split'].get('calibration', 0)}, evaluation={gov['by_split'].get('evaluation', 0)}, independent_external={gov['independent_external_samples']})",
        "",
        "## Evaluation Split Metrics (with 95% Wilson CIs)",
        "| Analyzer | TPR (95% CI) | FPR (95% CI) | Hard-Neg FPR | Specificity | F1 | Score Impact |",
        "|---|---|---|---|---|---:|---:|",
    ]
    for name, data in ev.items():
        ov = data["overall"]
        hn = data["hard_negative_only"]
        tpr_ci = ov["confidence_intervals_95"]["recall_tpr"]
        fpr_ci = ov["confidence_intervals_95"]["fpr"]
        tpr_str = f"{ov['recall_tpr']} [{tpr_ci['ci95_low']}, {tpr_ci['ci95_high']}]" if tpr_ci else "N/A"
        fpr_str = f"{ov['fpr']} [{fpr_ci['ci95_low']}, {fpr_ci['ci95_high']}]" if fpr_ci else "N/A"
        lines.append(
            f"| `{name}` | {tpr_str} | {fpr_str} | {hn['fpr']} | {ov['specificity_tnr']} | {ov['f1']} | {data['trust_score_impact']} |"
        )
    cg = ph["candidate_generation"]
    ic = ph["indexed_classification_metrics"]
    lines.extend([
        "",
        "## pHash Candidate Generation vs Final Classification (`d <= 8`)",
        f"- Mean candidates retrieved: `{cg['mean_candidates_retrieved']}/{ph['gallery_size']}` (reduction `{cg['candidate_reduction_ratio']}`)",
        f"- Candidate recall (`d <= 3` guaranteed): `{cg['d_le_3_candidate_recall']}` (`{cg['d_le_3_total']}` pairs)",
        f"- Final indexed classification: TPR=`{ic['recall_tpr']}`, FPR=`{ic['fpr']}`, Precision=`{ic['precision']}`, F1=`{ic['f1']}`",
        "",
        "## Limitations",
    ])
    lines.extend(f"- {lim}" for lim in report["limitations"])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="VeriShade Stage 9.1 Reproducible Statistical Benchmark")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--markdown", action="store_true")
    parser.add_argument("--output", type=str, default=None, help="Write JSON report to path.")
    parser.add_argument("--compare", nargs=2, metavar=("BASELINE_JSON", "CANDIDATE_JSON"))
    args = parser.parse_args(argv)

    if args.compare:
        try:
            with open(args.compare[0], "r", encoding="utf-8") as f1, open(args.compare[1], "r", encoding="utf-8") as f2:
                baseline_report = json.load(f1)
                candidate_report = json.load(f2)
            diff = compare_benchmark_runs(baseline_report, candidate_report)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"Error comparing benchmark reports: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(diff, indent=2))
        return 0

    report = run_statistical_benchmark(seed=args.seed)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
    if args.markdown:
        print(format_markdown(report))
    else:
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
