#!/usr/bin/env python3
"""Stage 9.2 — Forensic Robustness & Real-World Generalization Evaluation Framework.

Evaluates VeriShade's forensic analyzers (core JPEG ELA + experimental noise_residual,
jpeg_dqt_ghost, copy_move) and 64-bit DCT pHash (4x16-bit band candidate retrieval vs
final d <= 8 classification) across realistic, deterministic image transformations.

Key guarantees:
  - Preserves source evidence bytes immutably; records full transformation lineage,
    parent-child relationships, parameters, output hashes, dimensions, and formats.
  - Prevents cross-split lineage leakage (a transformed derivative of a calibration
    original cannot appear in evaluation, and derivatives are never counted as
    independent originals).
  - Enforces strict evaluation-status taxonomy:
      * `exploratory_synthetic`
      * `curated_evaluation`
      * `independent_external_evaluation`
  - Reuses Stage 9.1 Wilson 95% CIs, confusion-matrix metrics, and fail-closed
    benchmark comparison compatibility checks.
  - Zero impact on production trust scores or analyzer feature defaults.

Run:
    PYTHONPATH=backend python backend/benchmarks/robustness_benchmark.py
    PYTHONPATH=backend python backend/benchmarks/robustness_benchmark.py --markdown
    PYTHONPATH=backend python backend/benchmarks/robustness_benchmark.py --compare old.json new.json
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import platform
import sys
from typing import Any
from unittest.mock import patch

import numpy as np
from PIL import Image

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
from benchmarks.image_transforms import (
    CONTENT_PRESERVING,
    TransformStep,
    apply_transform_chain,
)
from benchmarks.scientific_validation import (
    _base_scene,
    _encode_jpeg,
    generate_hard_negative_controls,
)
from benchmarks.statistical_benchmark import (
    _validate_comparison_compatibility,
    compute_binary_metrics,
    wilson_ci,
)

ROBUSTNESS_SCHEMA_VERSION = "9.2.0"
DEFAULT_SEED = 2026092

EVALUATION_STATUS_SYNTHETIC = "exploratory_synthetic"
EVALUATION_STATUS_CURATED = "curated_evaluation"
EVALUATION_STATUS_EXTERNAL = "independent_external_evaluation"

VALID_PROVENANCES: frozenset[str] = frozenset({"synthetic", "curated", "independent_external"})
VALID_SPLITS: frozenset[str] = frozenset({"calibration", "evaluation"})

STAGE92_LIMITATIONS: list[str] = [
    "Default Stage 9.2 runs evaluate deterministic synthetic originals and parameterized transforms (`evaluation_status = exploratory_synthetic`); synthetic robustness does NOT establish real-world wild camera generalization.",
    "The `screenshot_like_png` transform is a controlled synthetic approximation (rescale + PNG re-encode + metadata strip); it is NOT equivalent to genuine OS/browser screenshots or real social-media platform pipelines.",
    "Transformed derivatives of an original image are NOT independent samples; independent generalization is bounded by the count of distinct root originals.",
    "JPEG-only analyzers (`ela_core_jpeg`, `jpeg_dqt_ghost`) are marked not-applicable on non-JPEG conditions (e.g., `screenshot_like_png`) rather than silently counted as true negatives.",
    "No copyrighted external dataset is bundled; `independent_external_evaluation` requires an audited external manifest with verified licensing and provenance.",
    "All experimental analyzers remain isolated at `score_impact = 0.0`, and `VERISHADE_ANALYZER_COPY_MOVE_ENABLED` remains `false` in production defaults.",
]


def default_robustness_conditions() -> dict[str, list[TransformStep]]:
    """Standard deterministic robustness transformation suite."""
    return {
        "original": [],
        "jpeg_q85": [TransformStep("jpeg_recompress", {"quality": 85, "subsampling": 0})],
        "jpeg_q60": [TransformStep("jpeg_recompress", {"quality": 60, "subsampling": 2})],
        "resize_75pct": [TransformStep("resize", {"scale": 0.75, "resampling": "LANCZOS"})],
        "crop_10pct": [TransformStep("crop", {"fraction": 0.05})],
        "screenshot_like_png": [
            TransformStep(
                "screenshot_like",
                {"target_format": "PNG", "scale": 0.85, "strip_metadata": True, "add_viewport_border": False},
            )
        ],
        "color_shift": [
            TransformStep("color_adjust", {"brightness": 1.12, "contrast": 1.08, "color": 1.05})
        ],
        "metadata_strip": [TransformStep("metadata_strip", {"target_format": "JPEG", "quality": 92})],
        "metadata_preserve": [
            TransformStep("metadata_preserve", {"quality": 92, "inject_synthetic_exif_if_missing": True})
        ],
        "repeated_jpeg_85_70": [TransformStep("repeated_jpeg", {"qualities": [85, 70], "subsampling": 0})],
        "chain_resize_recompress_strip": [
            TransformStep("resize", {"scale": 0.80, "resampling": "LANCZOS"}),
            TransformStep("jpeg_recompress", {"quality": 75, "subsampling": 2}),
            TransformStep("metadata_strip", {"target_format": "JPEG", "quality": 75}),
        ],
    }


@dataclass(frozen=True)
class LineageDatasetEntry:
    """Dataset entry with full provenance, licensing, and parent-child transformation lineage."""

    sample_id: str
    sha256: str
    split: str  # calibration | evaluation
    provenance: str  # synthetic | curated | independent_external
    source_origin: str
    acquisition_method: str
    label_source: str
    license: str
    permitted_use: str
    category: str
    is_manipulated: bool
    is_hard_negative: bool
    parent_sample_id: str | None
    root_original_id: str
    transform_condition: str
    transform_chain: list[dict[str, Any]]
    content_alteration_class: str
    image_format: str
    width: int
    height: int
    size_bytes: int


def validate_lineage_entry(entry: LineageDatasetEntry) -> None:
    """Validate provenance, licensing, and lineage invariants on a single dataset entry."""
    if not entry.sample_id or not entry.sample_id.strip():
        raise ValueError("sample_id must be non-empty.")
    if not entry.sha256 or len(entry.sha256) != 64:
        raise ValueError(f"Invalid sha256 for sample {entry.sample_id!r}.")
    if entry.split not in VALID_SPLITS:
        raise ValueError(f"Invalid split {entry.split!r} for sample {entry.sample_id!r}.")
    if entry.provenance not in VALID_PROVENANCES:
        raise ValueError(f"Invalid provenance {entry.provenance!r} for sample {entry.sample_id!r}.")
    for field_name in ("source_origin", "acquisition_method", "label_source", "license", "permitted_use"):
        val = getattr(entry, field_name)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Missing required provenance field {field_name!r} on sample {entry.sample_id!r}.")
    if not entry.root_original_id or not entry.root_original_id.strip():
        raise ValueError(f"Missing root_original_id on sample {entry.sample_id!r}.")
    if entry.parent_sample_id is None and entry.root_original_id != entry.sample_id:
        raise ValueError(
            f"Original sample {entry.sample_id!r} must have root_original_id == sample_id."
        )
    if entry.parent_sample_id is not None and entry.parent_sample_id == entry.sample_id:
        raise ValueError(f"Sample {entry.sample_id!r} cannot be its own parent.")


def detect_lineage_leakage(entries: list[LineageDatasetEntry]) -> dict[str, Any]:
    """Detect duplicate IDs, byte duplicates, cross-split SHA-256/lineage leakage, orphans, and cycles."""
    id_counts = Counter(e.sample_id for e in entries)
    duplicate_ids = sorted(sid for sid, cnt in id_counts.items() if cnt > 1)
    by_id: dict[str, LineageDatasetEntry] = {}
    for e in entries:
        by_id.setdefault(e.sample_id, e)
    known_ids = set(id_counts.keys())

    sha_to_splits: dict[str, set[str]] = defaultdict(set)
    root_to_splits: dict[str, set[str]] = defaultdict(set)
    split_sha_counts: dict[str, Counter[str]] = defaultdict(Counter)
    orphaned_parents: list[str] = []
    self_referential_parents: list[str] = []
    root_mismatches: list[str] = []
    cyclic_samples: set[str] = set()

    for e in entries:
        sha_to_splits[e.sha256].add(e.split)
        root_to_splits[e.root_original_id].add(e.split)
        split_sha_counts[e.split][e.sha256] += 1
        if e.parent_sample_id is not None:
            if e.parent_sample_id == e.sample_id:
                self_referential_parents.append(e.sample_id)
            elif e.parent_sample_id not in known_ids:
                orphaned_parents.append(e.sample_id)
            else:
                parent_entry = by_id[e.parent_sample_id]
                if e.root_original_id != parent_entry.root_original_id:
                    root_mismatches.append(e.sample_id)
        elif e.root_original_id != e.sample_id:
            root_mismatches.append(e.sample_id)

    # Cycle detection across parent_sample_id pointers
    for e in entries:
        seen: set[str] = set()
        curr: LineageDatasetEntry | None = e
        while curr is not None and curr.parent_sample_id is not None:
            if curr.sample_id in seen:
                cyclic_samples.update(seen)
                break
            seen.add(curr.sample_id)
            curr = by_id.get(curr.parent_sample_id)

    cross_split_hashes = sorted(sha for sha, splits in sha_to_splits.items() if len(splits) > 1)
    cross_split_lineages = sorted(root for root, splits in root_to_splits.items() if len(splits) > 1)
    within_split_dups = {
        split: sorted(sha for sha, cnt in counts.items() if cnt > 1)
        for split, counts in sorted(split_sha_counts.items())
        if any(cnt > 1 for cnt in counts.values())
    }
    orphaned_parents.sort()
    self_referential_parents.sort()
    root_mismatches.sort()
    cyclic_list = sorted(cyclic_samples)

    leakage_free = not (
        duplicate_ids
        or cross_split_hashes
        or cross_split_lineages
        or within_split_dups
        or orphaned_parents
        or self_referential_parents
        or root_mismatches
        or cyclic_list
    )
    return {
        "leakage_free": leakage_free,
        "duplicate_sample_ids": duplicate_ids,
        "cross_split_sha256_leakage": cross_split_hashes,
        "cross_split_lineage_leakage": cross_split_lineages,
        "within_split_sha256_duplicates": within_split_dups,
        "orphaned_parent_references": orphaned_parents,
        "self_referential_parents": self_referential_parents,
        "root_original_mismatches": root_mismatches,
        "cyclic_lineage_samples": cyclic_list,
    }


def classify_evaluation_status(entries: list[LineageDatasetEntry], *, leakage_free: bool) -> str:
    """Assign an honest evaluation status strictly supported by dataset provenance."""
    if not entries or not leakage_free:
        return EVALUATION_STATUS_SYNTHETIC
    provenances = {e.provenance for e in entries}
    if provenances == {"independent_external"}:
        return EVALUATION_STATUS_EXTERNAL
    if provenances <= {"curated", "independent_external"} and "curated" in provenances:
        return EVALUATION_STATUS_CURATED
    return EVALUATION_STATUS_SYNTHETIC


def build_lineage_manifest(
    entries: list[LineageDatasetEntry],
    *,
    dataset_id: str,
    dataset_version: str = ROBUSTNESS_SCHEMA_VERSION,
) -> dict[str, Any]:
    """Build a deterministic, lineage-aware, SHA-256-hashed dataset manifest."""
    for e in entries:
        validate_lineage_entry(e)

    sorted_entries = sorted(entries, key=lambda e: (e.split, e.root_original_id, e.transform_condition, e.sample_id))
    entry_dicts = [asdict(e) for e in sorted_entries]
    canonical = json.dumps(
        {"dataset_id": dataset_id, "dataset_version": dataset_version, "entries": entry_dicts},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    manifest_sha256 = hashlib.sha256(canonical).hexdigest()

    leakage = detect_lineage_leakage(sorted_entries)
    eval_status = classify_evaluation_status(sorted_entries, leakage_free=leakage["leakage_free"])

    originals = [e for e in sorted_entries if e.parent_sample_id is None]
    derivatives = [e for e in sorted_entries if e.parent_sample_id is not None]
    by_provenance = Counter(e.provenance for e in sorted_entries)
    by_split = Counter(e.split for e in sorted_entries)
    by_condition = Counter(e.transform_condition for e in sorted_entries)
    by_alteration = Counter(e.content_alteration_class for e in sorted_entries)

    return {
        "dataset_id": dataset_id,
        "dataset_version": dataset_version,
        "manifest_sha256": manifest_sha256,
        "evaluation_status": eval_status,
        "total_samples": len(sorted_entries),
        "independent_original_count": len({e.root_original_id for e in sorted_entries}),
        "original_sample_count": len(originals),
        "transformed_derivative_count": len(derivatives),
        "independent_external_samples": by_provenance.get("independent_external", 0),
        "curated_samples": by_provenance.get("curated", 0),
        "synthetic_samples": by_provenance.get("synthetic", 0),
        "by_provenance": dict(sorted(by_provenance.items())),
        "by_split": dict(sorted(by_split.items())),
        "by_condition": dict(sorted(by_condition.items())),
        "by_alteration_class": dict(sorted(by_alteration.items())),
        "licenses": sorted({e.license for e in sorted_entries}),
        "permitted_uses": sorted({e.permitted_use for e in sorted_entries}),
        "leakage_check": leakage,
        "entries": entry_dicts,
    }


def _generate_original_split(
    *,
    split: str,
    seed: int,
    n_standard_auth: int = 5,
    n_noise_splice: int = 5,
) -> list[tuple[LineageDatasetEntry, bytes]]:
    """Generate disjoint synthetic original images for calibration or evaluation."""
    rng = np.random.default_rng(seed)
    width, height = 512, 384
    items: list[tuple[LineageDatasetEntry, bytes]] = []

    def _pack_orig(
        sample_id: str,
        raw: bytes,
        *,
        category: str,
        is_manipulated: bool,
        is_hard_negative: bool,
    ) -> None:
        with Image.open(BytesIO(raw)) as im:
            w, h = im.width, im.height
            fmt = (im.format or "JPEG").upper()
        entry = LineageDatasetEntry(
            sample_id=sample_id,
            sha256=compute_sha256_hex(raw),
            split=split,
            provenance="synthetic",
            source_origin=f"verishade_synthetic_generator_seed_{seed}",
            acquisition_method="deterministic_numpy_pillow_synthesis",
            label_source="deterministic_generator_ground_truth",
            license="MIT-synthetic-generated",
            permitted_use="internal_benchmark_and_evaluation",
            category=category,
            is_manipulated=is_manipulated,
            is_hard_negative=is_hard_negative,
            parent_sample_id=None,
            root_original_id=sample_id,
            transform_condition="original",
            transform_chain=[],
            content_alteration_class=CONTENT_PRESERVING,
            image_format=fmt,
            width=w,
            height=h,
            size_bytes=len(raw),
        )
        items.append((entry, raw))

    for idx in range(n_standard_auth):
        arr = _base_scene(rng, width, height, noise_sigma=4.0 + (idx % 4) * 0.6)
        raw = _encode_jpeg(Image.fromarray(arr, mode="RGB"), quality=92)
        _pack_orig(f"{split}_auth_{idx:02d}", raw, category="authentic_standard", is_manipulated=False, is_hard_negative=False)

    for ctrl in generate_hard_negative_controls(seed=seed + 500):
        _pack_orig(
            f"{split}_{ctrl.sample_id}",
            ctrl.image_bytes,
            category=f"hard_negative_{ctrl.control_type}",
            is_manipulated=False,
            is_hard_negative=True,
        )

    for idx in range(n_noise_splice):
        arr = _base_scene(rng, width, height, noise_sigma=3.0)
        patch = arr[96:248, 128:320].astype(np.float32)
        patch_noise = rng.normal(0.0, 22.0, size=patch.shape).astype(np.float32)
        arr[96:248, 128:320] = np.clip(patch + patch_noise, 0, 255).astype(np.uint8)
        raw = _encode_jpeg(Image.fromarray(arr, mode="RGB"), quality=94)
        _pack_orig(f"{split}_noise_splice_{idx:02d}", raw, category="noise_splice", is_manipulated=True, is_hard_negative=False)

    return items


def _materialize_condition_samples(
    originals: list[tuple[LineageDatasetEntry, bytes]],
    condition_name: str,
    steps: list[TransformStep],
) -> list[tuple[LineageDatasetEntry, bytes]]:
    """Apply a named deterministic transform condition to original samples without mutating sources."""
    if condition_name == "original" and not steps:
        return list(originals)

    derived: list[tuple[LineageDatasetEntry, bytes]] = []
    for orig_entry, orig_bytes in originals:
        res = apply_transform_chain(orig_bytes, steps, source_id=orig_entry.sample_id)
        child_id = f"{orig_entry.sample_id}__{condition_name}"
        child_entry = LineageDatasetEntry(
            sample_id=child_id,
            sha256=res.output_sha256,
            split=orig_entry.split,
            provenance=orig_entry.provenance,
            source_origin=orig_entry.source_origin,
            acquisition_method=f"{orig_entry.acquisition_method}+transform:{condition_name}",
            label_source=orig_entry.label_source,
            license=orig_entry.license,
            permitted_use=orig_entry.permitted_use,
            category=orig_entry.category,
            is_manipulated=orig_entry.is_manipulated,
            is_hard_negative=orig_entry.is_hard_negative,
            parent_sample_id=orig_entry.sample_id,
            root_original_id=orig_entry.root_original_id,
            transform_condition=condition_name,
            transform_chain=res.transform_chain,
            content_alteration_class=res.content_alteration_class,
            image_format=res.output_format,
            width=res.width,
            height=res.height,
            size_bytes=res.size_bytes,
        )
        derived.append((child_entry, res.output_bytes))
    return derived


def _record_outcome(bucket: dict[str, int], entry: LineageDatasetEntry, flagged: bool) -> None:
    if entry.is_manipulated:
        bucket["tp" if flagged else "fn"] += 1
    else:
        bucket["fp" if flagged else "tn"] += 1
        if entry.is_hard_negative:
            bucket["hn_fp" if flagged else "hn_tn"] += 1


def _evaluate_condition_analyzers(items: list[tuple[LineageDatasetEntry, bytes]]) -> dict[str, Any]:
    """Run core ELA and experimental analyzers on a single condition's samples."""
    registry = build_default_experimental_registry()
    counts: dict[str, dict[str, int]] = {
        "ela_core_jpeg": {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "hn_fp": 0, "hn_tn": 0, "na": 0},
        **{
            a.name: {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "hn_fp": 0, "hn_tn": 0, "na": 0}
            for a in registry.analyzers
        },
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
                fmt = (img.format or entry.image_format or "JPEG").upper()
                qtables = getattr(img, "quantization", None)
                rgb = img.convert("RGB")
                try:
                    if fmt == "JPEG":
                        ela_res = analyze_ela_from_image(rgb, fmt)
                        ela_obs = (ela_res.get("observations") or [{}])[0]
                        ela_flag = ela_obs.get("status") == "suspicious"
                        _record_outcome(counts["ela_core_jpeg"], entry, ela_flag)
                    else:
                        counts["ela_core_jpeg"]["na"] += 1

                    ctx = ImageAnalysisContext(
                        raw_bytes=raw,
                        sha256=entry.sha256,
                        image_format=fmt,
                        width=rgb.width,
                        height=rgb.height,
                        rgb_image=rgb,
                        quantization_tables=qtables,
                    )
                    for res in registry.run_all(ctx):
                        if res.status != "ok":
                            counts[res.analyzer_name]["na"] += 1
                            continue
                        _record_outcome(counts[res.analyzer_name], entry, bool(res.metrics.get("flagged", False)))
                finally:
                    rgb.close()

    output: dict[str, Any] = {}
    for name, c in counts.items():
        output[name] = {
            "overall": compute_binary_metrics(c["tp"], c["fp"], c["tn"], c["fn"]),
            "hard_negative_only": compute_binary_metrics(0, c["hn_fp"], c["hn_tn"], 0),
            "not_applicable_count": c["na"],
            "trust_score_impact": -0.08 if name == "ela_core_jpeg" else 0.0,
        }
    return output


def _delta_opt(base_val: float | None, cond_val: float | None) -> float | None:
    if base_val is None or cond_val is None:
        return None
    return round(cond_val - base_val, 4)


def compute_phash_retrieval_metrics(
    positive_records: list[dict[str, Any]],
    *,
    gallery_size: int,
    all_candidate_counts: list[int] | None = None,
    excluded_queries: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Compute strict and conditional pHash band-retrieval metrics with explicit denominators and Wilson 95% CIs.

    Each item in `positive_records` represents one eligible positive query:
      {"true_distance": int, "target_in_candidates": bool, "candidate_count": int}
    Queries with empty candidate sets (`candidate_count == 0`, `target_in_candidates == False`)
    are strictly counted as misses in `strict_candidate_recall`.
    """
    excluded = list(excluded_queries or [])
    eligible_total = len(positive_records)
    strict_found = sum(1 for r in positive_records if bool(r["target_in_candidates"]))

    d_le3_records = [r for r in positive_records if int(r["true_distance"]) <= 3]
    d_le3_total = len(d_le3_records)
    d_le3_found = sum(1 for r in d_le3_records if bool(r["target_in_candidates"]))

    d_4_8_records = [r for r in positive_records if 4 <= int(r["true_distance"]) <= SIMILARITY_HAMMING_THRESHOLD]
    d_4_8_total = len(d_4_8_records)
    d_4_8_found = sum(1 for r in d_4_8_records if bool(r["target_in_candidates"]))

    cand_counts = (
        list(all_candidate_counts)
        if all_candidate_counts is not None
        else [int(r["candidate_count"]) for r in positive_records]
    )
    mean_cands = round(float(np.mean(cand_counts)), 2) if cand_counts else 0.0

    strict_recall = round(strict_found / eligible_total, 4) if eligible_total > 0 else None
    cond_d_le3_recall = round(d_le3_found / d_le3_total, 4) if d_le3_total > 0 else None
    cond_d_4_8_recall = round(d_4_8_found / d_4_8_total, 4) if d_4_8_total > 0 else None

    return {
        "eligible_positive_queries": eligible_total,
        "excluded_query_count": len(excluded),
        "excluded_queries": excluded,
        "strict_target_hits": strict_found,
        "strict_candidate_recall": strict_recall,
        "strict_candidate_recall_ci95": wilson_ci(strict_found, eligible_total),
        "conditional_d_le_3_hits": d_le3_found,
        "conditional_d_le_3_eligible": d_le3_total,
        "conditional_d_le_3_band_recall": cond_d_le3_recall,
        "conditional_d_le_3_band_recall_ci95": wilson_ci(d_le3_found, d_le3_total),
        "conditional_d_4_to_8_hits": d_4_8_found,
        "conditional_d_4_to_8_eligible": d_4_8_total,
        "conditional_d_4_to_8_band_recall": cond_d_4_8_recall,
        "conditional_d_4_to_8_band_recall_ci95": wilson_ci(d_4_8_found, d_4_8_total),
        "mean_candidates_retrieved": mean_cands,
        "max_candidates_retrieved": max(cand_counts) if cand_counts else 0,
        "candidate_reduction_ratio": round(1.0 - (mean_cands / max(1, gallery_size)), 4),
    }


def evaluate_phash_robustness_by_condition(
    *,
    seed: int = DEFAULT_SEED,
    conditions: dict[str, list[TransformStep]],
    gallery_size: int = 20,
    n_positive_queries: int = 10,
    n_negative_queries: int = 10,
) -> dict[str, Any]:
    """Evaluate 4x16-bit band candidate retrieval separately from d <= 8 classification per condition."""
    rng = np.random.default_rng(seed + 888)
    width, height = 512, 384

    gallery_raws: list[bytes] = []
    gallery_hashes: list[str] = []
    band_index: dict[str, set[int]] = defaultdict(set)

    for idx in range(gallery_size):
        im = Image.fromarray(_base_scene(rng, width, height, noise_sigma=4.5), mode="RGB")
        raw = _encode_jpeg(im, quality=92)
        im.close()
        with Image.open(BytesIO(raw)) as persisted_im:
            h = perceptual_hash_from_image(persisted_im)
        gallery_raws.append(raw)
        gallery_hashes.append(h)
        for band in compute_phash_bands(h):
            band_index[band].add(idx)

    # Pre-generate unrelated negative query originals once so conditions are compared on identical negatives
    neg_raws: list[bytes] = []
    for _ in range(n_negative_queries):
        im = Image.fromarray(_base_scene(rng, width, height, noise_sigma=4.5), mode="RGB")
        neg_raws.append(_encode_jpeg(im, quality=92))
        im.close()

    per_condition: dict[str, Any] = {}
    for cond_name, steps in conditions.items():
        pos_distances: list[int] = []
        pos_records: list[dict[str, Any]] = []
        excluded_queries: list[dict[str, str]] = []
        cand_counts: list[int] = []
        cls_tp = cls_fp = cls_tn = cls_fn = 0
        ref_tp = ref_fp = ref_tn = ref_fn = 0

        for idx in range(min(n_positive_queries, gallery_size)):
            try:
                transformed = apply_transform_chain(gallery_raws[idx], steps, source_id=f"gal-{idx:02d}")
                with Image.open(BytesIO(transformed.output_bytes)) as qim:
                    qh = perceptual_hash_from_image(qim)
            except Exception as exc:  # pragma: no cover - defensive disclosure
                excluded_queries.append({"query_id": f"gal-{idx:02d}", "reason": str(exc)})
                continue

            cands: set[int] = set()
            for b in compute_phash_bands(qh):
                cands.update(band_index.get(b, set()))
            cand_counts.append(len(cands))

            true_d = hamming_distance(qh, gallery_hashes[idx])
            pos_distances.append(true_d)
            pos_records.append(
                {
                    "true_distance": true_d,
                    "target_in_candidates": idx in cands,
                    "candidate_count": len(cands),
                }
            )

            ref_hit = any(hamming_distance(qh, gh) <= SIMILARITY_HAMMING_THRESHOLD for gh in gallery_hashes)
            idx_hit = any(hamming_distance(qh, gallery_hashes[c]) <= SIMILARITY_HAMMING_THRESHOLD for c in cands)
            if ref_hit:
                ref_tp += 1
            else:
                ref_fn += 1
            if idx_hit:
                cls_tp += 1
            else:
                cls_fn += 1

        for n_idx, nraw in enumerate(neg_raws):
            try:
                transformed_neg = apply_transform_chain(nraw, steps, source_id=f"neg-{n_idx:02d}")
                with Image.open(BytesIO(transformed_neg.output_bytes)) as nim:
                    qh = perceptual_hash_from_image(nim)
            except Exception as exc:  # pragma: no cover - defensive disclosure
                excluded_queries.append({"query_id": f"neg-{n_idx:02d}", "reason": str(exc)})
                continue
            cands = set()
            for b in compute_phash_bands(qh):
                cands.update(band_index.get(b, set()))
            cand_counts.append(len(cands))

            ref_hit = any(hamming_distance(qh, gh) <= SIMILARITY_HAMMING_THRESHOLD for gh in gallery_hashes)
            idx_hit = any(hamming_distance(qh, gallery_hashes[c]) <= SIMILARITY_HAMMING_THRESHOLD for c in cands)
            if ref_hit:
                ref_fp += 1
            else:
                ref_tn += 1
            if idx_hit:
                cls_fp += 1
            else:
                cls_tn += 1

        per_condition[cond_name] = {
            "measurement_unit": "query_level",
            "positive_hamming_distance": {
                "n": len(pos_distances),
                "min": int(min(pos_distances)) if pos_distances else None,
                "median": round(float(np.median(pos_distances)), 2) if pos_distances else None,
                "mean": round(float(np.mean(pos_distances)), 2) if pos_distances else None,
                "max": int(max(pos_distances)) if pos_distances else None,
            },
            "candidate_generation": compute_phash_retrieval_metrics(
                pos_records,
                gallery_size=gallery_size,
                all_candidate_counts=cand_counts,
                excluded_queries=excluded_queries,
            ),
            "indexed_classification_metrics": compute_binary_metrics(cls_tp, cls_fp, cls_tn, cls_fn),
            "exhaustive_reference_metrics": compute_binary_metrics(ref_tp, ref_fp, ref_tn, ref_fn),
        }

    return {
        "gallery_size": gallery_size,
        "threshold_d": SIMILARITY_HAMMING_THRESHOLD,
        "by_condition": per_condition,
    }


def compare_robustness_runs(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    """Fail-closed comparison of two Stage 9.2 robustness reports across shared conditions."""
    _validate_comparison_compatibility(baseline, candidate)

    base_conds = baseline.get("robustness_by_condition") or {}
    cand_conds = candidate.get("robustness_by_condition") or {}
    if set(base_conds.keys()) != set(cand_conds.keys()):
        raise ValueError(
            "Incompatible benchmark reports: robustness_by_condition sets differ "
            f"(baseline={sorted(base_conds.keys())}, candidate={sorted(cand_conds.keys())})"
        )

    per_condition_deltas: dict[str, Any] = {}
    fpr_regression = False

    for cond_name in sorted(base_conds.keys()):
        b_analyzers = (base_conds[cond_name] or {}).get("analyzers") or {}
        c_analyzers = (cand_conds[cond_name] or {}).get("analyzers") or {}
        cond_diff: dict[str, Any] = {}
        for name in sorted(set(b_analyzers.keys()) | set(c_analyzers.keys())):
            b_m = (b_analyzers.get(name) or {}).get("overall") or {}
            c_m = (c_analyzers.get(name) or {}).get("overall") or {}
            d_fpr = _delta_opt(b_m.get("fpr"), c_m.get("fpr"))
            if d_fpr is not None and d_fpr > 0.0:
                fpr_regression = True
            cond_diff[name] = {
                "delta_recall_tpr": _delta_opt(b_m.get("recall_tpr"), c_m.get("recall_tpr")),
                "delta_fpr": d_fpr,
                "delta_specificity_tnr": _delta_opt(b_m.get("specificity_tnr"), c_m.get("specificity_tnr")),
                "delta_f1": _delta_opt(b_m.get("f1"), c_m.get("f1")),
            }
        per_condition_deltas[cond_name] = cond_diff

    return {
        "baseline_experiment_id": baseline["experiment_metadata"].get("experiment_id"),
        "candidate_experiment_id": candidate["experiment_metadata"].get("experiment_id"),
        "fpr_regression_detected": fpr_regression,
        "condition_deltas": per_condition_deltas,
    }


def run_robustness_benchmark(
    *,
    seed: int = DEFAULT_SEED,
    conditions: dict[str, list[TransformStep]] | None = None,
    n_standard_auth: int = 5,
    n_noise_splice: int = 5,
    gallery_size: int = 20,
    n_phash_queries: int = 10,
) -> dict[str, Any]:
    """Execute the complete Stage 9.2 Forensic Robustness & Generalization Benchmark."""
    active_conditions = dict(conditions) if conditions is not None else default_robustness_conditions()
    if "original" not in active_conditions:
        active_conditions = {"original": [], **active_conditions}

    cal_seed = seed
    eval_seed = seed + 20_000

    cal_originals = _generate_original_split(
        split="calibration", seed=cal_seed, n_standard_auth=n_standard_auth, n_noise_splice=n_noise_splice
    )
    eval_originals = _generate_original_split(
        split="evaluation", seed=eval_seed, n_standard_auth=n_standard_auth, n_noise_splice=n_noise_splice
    )

    all_manifest_entries: list[LineageDatasetEntry] = [e for e, _ in cal_originals]
    condition_samples: dict[str, list[tuple[LineageDatasetEntry, bytes]]] = {}

    for cond_name, steps in active_conditions.items():
        materialized = _materialize_condition_samples(eval_originals, cond_name, steps)
        condition_samples[cond_name] = materialized
        all_manifest_entries.extend(e for e, _ in materialized)

    dataset_id = f"verishade-robustness-v9.2-seed-{seed}"
    manifest = build_lineage_manifest(all_manifest_entries, dataset_id=dataset_id)
    exp_id = "exp92_" + hashlib.sha256(
        f"{ROBUSTNESS_SCHEMA_VERSION}|{dataset_id}|{manifest['manifest_sha256']}".encode("utf-8")
    ).hexdigest()[:16]

    # Evaluate original baseline first so degradation_vs_original is exact
    original_analyzers = _evaluate_condition_analyzers(condition_samples["original"])
    robustness_by_condition: dict[str, Any] = {}

    for cond_name, items in condition_samples.items():
        analyzers_res = original_analyzers if cond_name == "original" else _evaluate_condition_analyzers(items)
        degradation: dict[str, Any] = {}
        for name, a_data in analyzers_res.items():
            base_ov = original_analyzers[name]["overall"]
            cond_ov = a_data["overall"]
            degradation[name] = {
                "delta_recall_tpr": _delta_opt(base_ov["recall_tpr"], cond_ov["recall_tpr"]),
                "delta_fpr": _delta_opt(base_ov["fpr"], cond_ov["fpr"]),
                "delta_f1": _delta_opt(base_ov["f1"], cond_ov["f1"]),
            }

        sample_alteration_classes = sorted({e.content_alteration_class for e, _ in items})
        sample_formats = sorted({e.image_format for e, _ in items})
        robustness_by_condition[cond_name] = {
            "measurement_unit": "sample_level",
            "sample_count": len(items),
            "independent_originals": len({e.root_original_id for e, _ in items}),
            "content_alteration_classes": sample_alteration_classes,
            "output_formats": sample_formats,
            "analyzers": analyzers_res,
            "degradation_vs_original": degradation,
        }

    phash_robustness = evaluate_phash_robustness_by_condition(
        seed=seed,
        conditions=active_conditions,
        gallery_size=gallery_size,
        n_positive_queries=n_phash_queries,
        n_negative_queries=n_phash_queries,
    )

    return {
        "experiment_metadata": {
            "experiment_id": exp_id,
            "schema_version": ROBUSTNESS_SCHEMA_VERSION,
            "evaluation_status": manifest["evaluation_status"],
            "dataset_id": dataset_id,
            "manifest_sha256": manifest["manifest_sha256"],
            "seed": seed,
            "calibration_seed": cal_seed,
            "evaluation_seed": eval_seed,
            "python_version": platform.python_version(),
        },
        "dataset_governance": {k: v for k, v in manifest.items() if k != "entries"},
        "robustness_by_condition": robustness_by_condition,
        "phash_robustness_by_condition": phash_robustness,
        "limitations": list(STAGE92_LIMITATIONS),
    }


def _evaluate_corpus_phash_by_condition(
    eval_originals: list[tuple[LineageDatasetEntry, bytes]],
    *,
    conditions: dict[str, list[TransformStep]],
) -> dict[str, Any]:
    """Evaluate query-level pHash candidate retrieval vs classification on governed corpus originals."""
    gallery_size = len(eval_originals)
    gallery_hashes: list[str] = []
    band_index: dict[str, set[int]] = defaultdict(set)

    for idx, (_, raw) in enumerate(eval_originals):
        with Image.open(BytesIO(raw)) as im:
            h = perceptual_hash_from_image(im)
        gallery_hashes.append(h)
        for band in compute_phash_bands(h):
            band_index[band].add(idx)

    per_condition: dict[str, Any] = {}
    for cond_name, steps in conditions.items():
        pos_distances: list[int] = []
        pos_records: list[dict[str, Any]] = []
        excluded_queries: list[dict[str, str]] = []
        cand_counts: list[int] = []
        cls_tp = cls_fn = ref_tp = ref_fn = 0

        for idx, (entry, raw) in enumerate(eval_originals):
            try:
                transformed = apply_transform_chain(raw, steps, source_id=entry.sample_id)
                with Image.open(BytesIO(transformed.output_bytes)) as qim:
                    qh = perceptual_hash_from_image(qim)
            except Exception as exc:  # pragma: no cover - defensive disclosure
                excluded_queries.append({"query_id": entry.sample_id, "reason": str(exc)})
                continue

            cands: set[int] = set()
            for b in compute_phash_bands(qh):
                cands.update(band_index.get(b, set()))
            cand_counts.append(len(cands))

            true_d = hamming_distance(qh, gallery_hashes[idx])
            pos_distances.append(true_d)
            pos_records.append(
                {
                    "true_distance": true_d,
                    "target_in_candidates": idx in cands,
                    "candidate_count": len(cands),
                }
            )

            ref_hit = any(hamming_distance(qh, gh) <= SIMILARITY_HAMMING_THRESHOLD for gh in gallery_hashes)
            idx_hit = any(hamming_distance(qh, gallery_hashes[c]) <= SIMILARITY_HAMMING_THRESHOLD for c in cands)
            if ref_hit:
                ref_tp += 1
            else:
                ref_fn += 1
            if idx_hit:
                cls_tp += 1
            else:
                cls_fn += 1

        per_condition[cond_name] = {
            "measurement_unit": "query_level",
            "positive_hamming_distance": {
                "n": len(pos_distances),
                "min": int(min(pos_distances)) if pos_distances else None,
                "median": round(float(np.median(pos_distances)), 2) if pos_distances else None,
                "mean": round(float(np.mean(pos_distances)), 2) if pos_distances else None,
                "max": int(max(pos_distances)) if pos_distances else None,
            },
            "candidate_generation": compute_phash_retrieval_metrics(
                pos_records,
                gallery_size=gallery_size,
                all_candidate_counts=cand_counts,
                excluded_queries=excluded_queries,
            ),
            "indexed_classification_metrics": compute_binary_metrics(cls_tp, 0, 0, cls_fn),
            "exhaustive_reference_metrics": compute_binary_metrics(ref_tp, 0, 0, ref_fn),
        }

    return {
        "gallery_size": gallery_size,
        "threshold_d": SIMILARITY_HAMMING_THRESHOLD,
        "by_condition": per_condition,
    }


def run_governed_robustness_benchmark(
    registration: Any,
    records: list[Any],
    *,
    seed: int = DEFAULT_SEED,
    conditions: dict[str, list[TransformStep]] | None = None,
    as_of_date: Any = None,
) -> dict[str, Any]:
    """Execute Stage 9.2/9.3 robustness evaluation over an explicitly governed, caller-supplied corpus.

    Derives `evaluation_status` strictly from validated governance and manifest evidence:
      - `exploratory_synthetic`
      - `external_corpus_pending_validation`
      - `external_evaluation_eligible`
    Fails closed (does not compute misleading external metrics) when `external_corpus_pending_validation`.
    """
    from benchmarks.corpus_governance import (
        ELIGIBILITY_EXTERNAL_PENDING,
        ingest_governed_corpus,
    )

    active_conditions = dict(conditions) if conditions is not None else default_robustness_conditions()
    if "original" not in active_conditions:
        active_conditions = {"original": [], **active_conditions}

    ingestion = ingest_governed_corpus(registration, records, as_of_date=as_of_date)
    eval_status = ingestion["benchmark_eligibility_status"]
    manifest_sha = ingestion["manifest_sha256"] or hashlib.sha256(b"empty-ineligible-manifest").hexdigest()
    dataset_id = ingestion["dataset_id"] or "unregistered-corpus"
    dataset_version = ingestion["dataset_version"] or "0.0.0"

    exp_id = "exp93_" + hashlib.sha256(
        f"{ROBUSTNESS_SCHEMA_VERSION}|{dataset_id}|{dataset_version}|{manifest_sha}|{eval_status}".encode("utf-8")
    ).hexdigest()[:16]

    robustness_by_condition: dict[str, Any] = {}
    phash_robustness: dict[str, Any] = {"gallery_size": 0, "threshold_d": SIMILARITY_HAMMING_THRESHOLD, "by_condition": {}}

    eligible_eval_originals = [
        (entry, raw)
        for entry, raw in ingestion["eligible_items"]
        if entry.split == "evaluation" and entry.parent_sample_id is None
    ]

    if eval_status != ELIGIBILITY_EXTERNAL_PENDING and eligible_eval_originals:
        condition_samples: dict[str, list[tuple[LineageDatasetEntry, bytes]]] = {}
        for cond_name, steps in active_conditions.items():
            condition_samples[cond_name] = _materialize_condition_samples(eligible_eval_originals, cond_name, steps)

        original_analyzers = _evaluate_condition_analyzers(condition_samples["original"])
        for cond_name, items in condition_samples.items():
            analyzers_res = original_analyzers if cond_name == "original" else _evaluate_condition_analyzers(items)
            degradation: dict[str, Any] = {}
            for name, a_data in analyzers_res.items():
                base_ov = original_analyzers[name]["overall"]
                cond_ov = a_data["overall"]
                degradation[name] = {
                    "delta_recall_tpr": _delta_opt(base_ov["recall_tpr"], cond_ov["recall_tpr"]),
                    "delta_fpr": _delta_opt(base_ov["fpr"], cond_ov["fpr"]),
                    "delta_f1": _delta_opt(base_ov["f1"], cond_ov["f1"]),
                }
            robustness_by_condition[cond_name] = {
                "measurement_unit": "sample_level",
                "sample_count": len(items),
                "independent_originals": len({e.root_original_id for e, _ in items}),
                "content_alteration_classes": sorted({e.content_alteration_class for e, _ in items}),
                "output_formats": sorted({e.image_format for e, _ in items}),
                "analyzers": analyzers_res,
                "degradation_vs_original": degradation,
            }

        phash_robustness = _evaluate_corpus_phash_by_condition(
            eligible_eval_originals,
            conditions=active_conditions,
        )

    limitations = list(STAGE92_LIMITATIONS)
    if eval_status == ELIGIBILITY_EXTERNAL_PENDING:
        limitations.insert(
            0,
            "External corpus failed governance, license, or integrity validation (`external_corpus_pending_validation`); no external generalization metrics were computed.",
        )

    return {
        "experiment_metadata": {
            "experiment_id": exp_id,
            "schema_version": ROBUSTNESS_SCHEMA_VERSION,
            "evaluation_status": eval_status,
            "dataset_id": dataset_id,
            "dataset_version": dataset_version,
            "manifest_sha256": manifest_sha,
            "seed": seed,
            "python_version": platform.python_version(),
        },
        "corpus_governance": {
            "provenance_summary": ingestion["corpus_provenance_summary"],
            "governance_decision": ingestion["governance_decision"],
            "benchmark_eligibility_status": eval_status,
            "eligibility_reasons": ingestion["eligibility_reasons"],
            "counts": ingestion["counts"],
            "split_distribution": ingestion["split_distribution"],
            "rejected_samples": ingestion["rejected_samples"],
            "excluded_samples": ingestion["excluded_samples"],
            "leakage_check": ingestion["leakage_check"],
        },
        "dataset_governance": ingestion["manifest"],
        "robustness_by_condition": robustness_by_condition,
        "phash_robustness_by_condition": phash_robustness,
        "limitations": limitations,
    }


def format_markdown(report: dict[str, Any]) -> str:
    meta = report["experiment_metadata"]
    gov = report["dataset_governance"]
    conds = report["robustness_by_condition"]
    ph = report["phash_robustness_by_condition"]["by_condition"]

    lines = [
        "# VeriShade AI — Stage 9.2 Forensic Robustness & Generalization Report",
        "",
        f"- **Experiment ID:** `{meta['experiment_id']}`",
        f"- **Evaluation Status:** `{meta['evaluation_status']}`",
        f"- **Dataset Manifest SHA-256:** `{meta['manifest_sha256']}`",
        f"- **Leakage Free:** `{gov['leakage_check']['leakage_free']}` (independent originals=`{gov['independent_original_count']}`, total samples=`{gov['total_samples']}`, independent_external=`{gov['independent_external_samples']}`)",
        "",
        "## Analyzer Robustness by Transformation Condition (Evaluation Split)",
        "| Condition | Alteration Class | ELA TPR / FPR | Noise-Res TPR / FPR | JPEG Ghost TPR / FPR | Copy-Move TPR / FPR |",
        "|---|---|---|---|---|---|",
    ]
    for cond_name, cdata in conds.items():
        alt = ",".join(cdata["content_alteration_classes"])
        az = cdata["analyzers"]

        def _fmt(aname: str) -> str:
            ov = az[aname]["overall"]
            na = az[aname]["not_applicable_count"]
            if ov["positives"] == 0 and ov["negatives"] == 0 and na > 0:
                return f"N/A ({na})"
            return f"{ov['recall_tpr']} / {ov['fpr']}"

        lines.append(
            f"| `{cond_name}` | `{alt}` | {_fmt('ela_core_jpeg')} | {_fmt('noise_residual')} | {_fmt('jpeg_dqt_ghost')} | {_fmt('copy_move')} |"
        )

    lines.extend([
        "",
        "## pHash Candidate Retrieval vs Final Classification (`d <= 8`) by Condition (Query-Level)",
        "| Condition | Median d (Max d) | Strict Cand Recall (hits/elig, 95% CI) | Cond. d<=3 Recall (hits/d<=3) | Mean Cands | Indexed TPR | Indexed FPR | Indexed F1 |",
        "|---|---:|---|---|---:|---:|---:|---:|",
    ])
    for cond_name, pdata in ph.items():
        dist = pdata["positive_hamming_distance"]
        cg = pdata["candidate_generation"]
        ic = pdata["indexed_classification_metrics"]
        sr = cg["strict_candidate_recall"]
        sr_ci = cg["strict_candidate_recall_ci95"]
        sr_str = (
            f"{sr} ({cg['strict_target_hits']}/{cg['eligible_positive_queries']}, [{sr_ci['ci95_low']}, {sr_ci['ci95_high']}])"
            if sr is not None and sr_ci is not None
            else f"N/A (0/{cg['eligible_positive_queries']})"
        )
        d3 = cg["conditional_d_le_3_band_recall"]
        d3_str = (
            f"{d3} ({cg['conditional_d_le_3_hits']}/{cg['conditional_d_le_3_eligible']})"
            if d3 is not None
            else "N/A (0/0)"
        )
        lines.append(
            f"| `{cond_name}` | `{dist['median']}` (`{dist['max']}`) | `{sr_str}` | `{d3_str}` | `{cg['mean_candidates_retrieved']}` | `{ic['recall_tpr']}` | `{ic['fpr']}` | `{ic['f1']}` |"
        )

    lines.extend(["", "## Documented Scientific Limitations"])
    lines.extend(f"- {lim}" for lim in report["limitations"])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="VeriShade Stage 9.2 Forensic Robustness Benchmark")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--markdown", action="store_true")
    parser.add_argument("--output", type=str, default=None, help="Write JSON report to path.")
    parser.add_argument("--corpus-manifest", type=str, default=None, help="Path to offline governed corpus JSON manifest.")
    parser.add_argument("--compare", nargs=2, metavar=("BASELINE_JSON", "CANDIDATE_JSON"))
    args = parser.parse_args(argv)

    if args.compare:
        try:
            with open(args.compare[0], "r", encoding="utf-8") as f1, open(args.compare[1], "r", encoding="utf-8") as f2:
                baseline_report = json.load(f1)
                candidate_report = json.load(f2)
            diff = compare_robustness_runs(baseline_report, candidate_report)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"Error comparing robustness reports: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(diff, indent=2))
        return 0

    if args.corpus_manifest:
        from benchmarks.corpus_governance import load_corpus_from_manifest_file

        try:
            reg, recs = load_corpus_from_manifest_file(args.corpus_manifest)
            report = run_governed_robustness_benchmark(reg, recs, seed=args.seed)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"Error loading governed corpus manifest: {exc}", file=sys.stderr)
            return 1
    else:
        report = run_robustness_benchmark(seed=args.seed)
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
