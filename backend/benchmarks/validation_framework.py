"""Phase 11, Stage 11.0: Independent Forensic Validation Framework & Benchmark Corpus.

Provides:
- Workstream A: Machine-readable Dataset Registry & SHA-256 Manifest Governance
  (strictly separating `independent_external`, `user_supplied`, and `internal_synthetic`).
- Workstream B: Deterministic, group-aware, leakage-resistant evaluation splits with
  SHA-256 exact-duplicate and 64-bit pHash near-duplicate detection.
- Workstream C: Read-only Forensic Evaluation Harness integrating existing VeriShade
  analyzers without modifying production trust scores or verdicts.
- Workstream D: Scientific binary & stratified metrics (TP/FP/TN/FN, Precision, Recall,
  Specificity, F1, Balanced Accuracy, ROC-AUC, PR-AUC, Wilson 95% CIs) with honest
  `None` handling for undefined denominators.
- Workstream E: Deterministic, verifiable Experiment Manifests.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import asyncio
from datetime import datetime, timezone
import hashlib
import json
import math
import mimetypes
from pathlib import Path
import random
from typing import Any, Literal

from PIL import Image

from app.core.config import get_settings
from app.services.image_forensics import SUPPORTED_IMAGE_FORMATS, analyze_image
from app.services.image_similarity import (
    SIMILARITY_HAMMING_THRESHOLD,
    hamming_distance,
    perceptual_hash_from_image,
)
from app.services.metadata_analyzer import inspect_image_metadata
from app.services.provenance_verifier import verify_provenance

DatasetSourceKind = Literal["independent_external", "user_supplied", "internal_synthetic"]
GroundTruthLabel = Literal["authentic", "manipulated", "ai_generated", "recompressed", "ambiguous", "missing"]


def _canonical_json_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class DatasetRegistryEntry:
    dataset_id: str
    version: str
    source_kind: DatasetSourceKind
    source_url: str
    citation: str
    license_id: str
    usage_restrictions: str
    acquisition_date: str
    acquisition_method: str
    documentation_url: str
    inclusion_criteria: str
    exclusion_criteria: str
    known_limitations: list[str] = field(default_factory=list)
    annotation_availability: str = "image_level"


@dataclass
class DatasetItemRecord:
    item_id: str
    relative_path: str
    sha256: str
    size_bytes: int
    image_format: str
    width: int | None
    height: int | None
    phash: str | None
    label: GroundTruthLabel
    manipulation_category: str | None = None
    source_group_id: str | None = None


@dataclass
class DatasetManifest:
    registry: DatasetRegistryEntry
    items: list[DatasetItemRecord]
    file_count: int
    manifest_sha256: str
    generated_at: str


def generate_dataset_manifest(
    root_dir: Path,
    registry: DatasetRegistryEntry,
    labels_by_relpath: dict[str, dict[str, Any]] | None = None,
) -> DatasetManifest:
    """Scan `root_dir` read-only and build a deterministic SHA-256 dataset manifest."""
    labels_map = labels_by_relpath or {}
    items: list[DatasetItemRecord] = []
    for path in sorted(root_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root_dir).as_posix()
        raw = path.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        fmt = path.suffix.lstrip(".").lower() or "unknown"
        width: int | None = None
        height: int | None = None
        phash: str | None = None
        try:
            with Image.open(path) as img:
                width, height = img.size
                fmt = (img.format or fmt).lower()
                phash = perceptual_hash_from_image(img)
        except Exception:
            pass

        meta = labels_map.get(rel, {})
        raw_label = str(meta.get("label") or "missing").strip().lower()
        label: GroundTruthLabel = raw_label if raw_label in (
            "authentic", "manipulated", "ai_generated", "recompressed", "ambiguous", "missing"
        ) else "missing"  # type: ignore[assignment]
        items.append(
            DatasetItemRecord(
                item_id=hashlib.sha256(f"{registry.dataset_id}:{rel}".encode("utf-8")).hexdigest()[:16],
                relative_path=rel,
                sha256=sha,
                size_bytes=len(raw),
                image_format=fmt,
                width=width,
                height=height,
                phash=phash,
                label=label,
                manipulation_category=meta.get("manipulation_category"),
                source_group_id=meta.get("source_group_id"),
            )
        )

    manifest_hash = _canonical_json_sha256(
        {"registry": asdict(registry), "items": [asdict(i) for i in items]}
    )
    return DatasetManifest(
        registry=registry,
        items=items,
        file_count=len(items),
        manifest_sha256=manifest_hash,
        generated_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    )


def verify_dataset_manifest(root_dir: Path, manifest: DatasetManifest) -> dict[str, Any]:
    """Verify every file in `manifest` against disk SHA-256 without modifying files."""
    mismatches: list[str] = []
    missing_files: list[str] = []
    for item in manifest.items:
        target = root_dir / item.relative_path
        if not target.is_file():
            missing_files.append(item.relative_path)
            continue
        actual_sha = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual_sha != item.sha256:
            mismatches.append(item.relative_path)
    expected_hash = _canonical_json_sha256(
        {"registry": asdict(manifest.registry), "items": [asdict(i) for i in manifest.items]}
    )
    manifest_tampered = expected_hash != manifest.manifest_sha256
    return {
        "valid": not mismatches and not missing_files and not manifest_tampered,
        "mismatches": mismatches,
        "missing_files": missing_files,
        "manifest_tampered": manifest_tampered,
    }


@dataclass
class SplitResult:
    dataset_id: str
    dataset_manifest_sha256: str
    seed: int
    ratios: dict[str, float]
    train: list[DatasetItemRecord]
    validation: list[DatasetItemRecord]
    test: list[DatasetItemRecord]
    excluded: list[dict[str, str]]
    exact_duplicates: list[tuple[str, str]]
    near_duplicates: list[tuple[str, str, int]]
    leakage_disclosures: list[str]
    split_manifest_sha256: str


def generate_leakage_resistant_splits(
    manifest: DatasetManifest,
    *,
    seed: int = 42,
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
    test_ratio: float = 0.2,
) -> SplitResult:
    """Create deterministic, group-aware train/validation/test splits."""
    if abs((train_ratio + val_ratio + test_ratio) - 1.0) > 1e-6:
        raise ValueError("Split ratios must sum to 1.0.")

    excluded: list[dict[str, str]] = []
    eligible: list[DatasetItemRecord] = []
    seen_sha: dict[str, str] = {}
    exact_duplicates: list[tuple[str, str]] = []
    near_duplicates: list[tuple[str, str, int]] = []
    missing_group_count = 0

    for item in manifest.items:
        if item.label in ("ambiguous", "missing"):
            excluded.append({"relative_path": item.relative_path, "reason": f"label={item.label}"})
            continue
        if item.width is None or item.height is None:
            excluded.append({"relative_path": item.relative_path, "reason": "unsupported_or_unreadable_image"})
            continue
        if item.sha256 in seen_sha:
            exact_duplicates.append((seen_sha[item.sha256], item.relative_path))
        else:
            seen_sha[item.sha256] = item.relative_path
        if not item.source_group_id:
            missing_group_count += 1
        eligible.append(item)

    for i in range(len(eligible)):
        if not eligible[i].phash:
            continue
        for j in range(i + 1, len(eligible)):
            if not eligible[j].phash:
                continue
            d = hamming_distance(eligible[i].phash, eligible[j].phash)  # type: ignore[arg-type]
            if d <= SIMILARITY_HAMMING_THRESHOLD and eligible[i].sha256 != eligible[j].sha256:
                near_duplicates.append((eligible[i].relative_path, eligible[j].relative_path, d))

    # Group by source_group_id (or sha256 fallback) so variants never cross split boundaries
    groups: dict[str, list[DatasetItemRecord]] = {}
    for item in eligible:
        gkey = item.source_group_id or f"sha256:{item.sha256}"
        groups.setdefault(gkey, []).append(item)

    group_keys = sorted(groups.keys())
    rng = random.Random(seed)
    rng.shuffle(group_keys)

    n_groups = len(group_keys)
    n_train = int(round(n_groups * train_ratio))
    n_val = int(round(n_groups * val_ratio))
    train_keys = set(group_keys[:n_train])
    val_keys = set(group_keys[n_train : n_train + n_val])

    train, val, test = [], [], []
    for gk in sorted(groups.keys()):
        target = train if gk in train_keys else (val if gk in val_keys else test)
        target.extend(groups[gk])

    disclosures: list[str] = []
    if missing_group_count > 0:
        disclosures.append(
            f"{missing_group_count} item(s) lacked source_group_id; fell back to SHA-256 grouping (transformed variants may still share splits)."
        )
    if exact_duplicates:
        disclosures.append(f"Detected {len(exact_duplicates)} exact SHA-256 duplicate pair(s).")
    if near_duplicates:
        disclosures.append(f"Detected {len(near_duplicates)} pHash near-duplicate pair(s) (d <= {SIMILARITY_HAMMING_THRESHOLD}).")

    split_hash = _canonical_json_sha256(
        {
            "dataset_manifest_sha256": manifest.manifest_sha256,
            "seed": seed,
            "train": [i.item_id for i in train],
            "validation": [i.item_id for i in val],
            "test": [i.item_id for i in test],
        }
    )
    return SplitResult(
        dataset_id=manifest.registry.dataset_id,
        dataset_manifest_sha256=manifest.manifest_sha256,
        seed=seed,
        ratios={"train": train_ratio, "validation": val_ratio, "test": test_ratio},
        train=train,
        validation=val,
        test=test,
        excluded=excluded,
        exact_duplicates=exact_duplicates,
        near_duplicates=near_duplicates,
        leakage_disclosures=disclosures,
        split_manifest_sha256=split_hash,
    )


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float] | None:
    """95% Wilson score confidence interval; returns None when total == 0."""
    if total <= 0:
        return None
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def _compute_auc(scores: list[float], labels: list[int], *, pr: bool = False) -> float | None:
    if not scores or len(set(labels)) < 2:
        return None
    paired = sorted(zip(scores, labels), key=lambda x: x[0], reverse=True)
    total_pos = sum(labels)
    total_neg = len(labels) - total_pos
    if total_pos == 0 or total_neg == 0:
        return None

    tp = 0
    fp = 0
    prev_tpr = 0.0
    prev_fpr = 0.0
    prev_rec = 0.0
    prev_prec = 1.0
    auc = 0.0
    for _, y in paired:
        if y == 1:
            tp += 1
        else:
            fp += 1
        tpr = tp / total_pos
        fpr = fp / total_neg
        prec = tp / (tp + fp)
        if pr:
            auc += (tpr - prev_rec) * ((prec + prev_prec) / 2.0)
            prev_rec, prev_prec = tpr, prec
        else:
            auc += (fpr - prev_fpr) * ((tpr + prev_tpr) / 2.0)
            prev_tpr, prev_fpr = tpr, fpr
    return round(max(0.0, min(1.0, auc)), 4)


def compute_binary_metrics(y_true: list[int], y_pred: list[int], y_score: list[float] | None = None) -> dict[str, Any]:
    """Compute binary forensic metrics with honest None for undefined denominators."""
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    specificity = round(tn / (tn + fp), 4) if (tn + fp) > 0 else None
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    balanced_accuracy = (
        round((recall + specificity) / 2.0, 4)
        if recall is not None and specificity is not None
        else None
    )
    return {
        "sample_count": len(y_true),
        "positive_count": tp + fn,
        "negative_count": tn + fp,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "precision": precision,
        "precision_ci95": wilson_ci(tp, tp + fp),
        "recall": recall,
        "recall_ci95": wilson_ci(tp, tp + fn),
        "specificity": specificity,
        "specificity_ci95": wilson_ci(tn, tn + fp),
        "f1": f1,
        "balanced_accuracy": balanced_accuracy,
        "roc_auc": _compute_auc(y_score, y_true, pr=False) if y_score else None,
        "pr_auc": _compute_auc(y_score, y_true, pr=True) if y_score else None,
    }


def evaluate_dataset_split(
    root_dir: Path,
    manifest: DatasetManifest,
    split: SplitResult,
    *,
    partition: Literal["train", "validation", "test"] = "test",
    ela_threshold: float = 0.5,
) -> dict[str, Any]:
    """Run read-only forensic evaluation on `partition` and produce a verifiable Experiment Manifest."""
    items: list[DatasetItemRecord] = getattr(split, partition)
    y_true: list[int] = []
    y_pred: list[int] = []
    y_score: list[float] = []
    by_format: dict[str, tuple[list[int], list[int], list[float]]] = {}
    failures: list[dict[str, str]] = []

    for item in items:
        target = root_dir / item.relative_path
        try:
            content = target.read_bytes()
            forensics = analyze_image(content, item.sha256, [], include_data_uris=False)
            _ = inspect_image_metadata(content)
            ela_score = float((forensics.get("ela") or {}).get("score", 0.0)) if isinstance(forensics, dict) else 0.0
            truth = 0 if item.label == "authentic" else 1
            pred = 1 if ela_score >= ela_threshold else 0

            y_true.append(truth)
            y_pred.append(pred)
            y_score.append(ela_score)
            bucket = by_format.setdefault(item.image_format, ([], [], []))
            bucket[0].append(truth)
            bucket[1].append(pred)
            bucket[2].append(ela_score)
        except Exception as exc:
            failures.append({"relative_path": item.relative_path, "error_type": type(exc).__name__})

    cfg = get_settings()
    overall = compute_binary_metrics(y_true, y_pred, y_score)
    stratified_format = {
        fmt: compute_binary_metrics(yt, yp, ys)
        for fmt, (yt, yp, ys) in sorted(by_format.items())
    }
    experiment_payload = {
        "dataset_id": manifest.registry.dataset_id,
        "source_kind": manifest.registry.source_kind,
        "license_id": manifest.registry.license_id,
        "dataset_manifest_sha256": manifest.manifest_sha256,
        "split_manifest_sha256": split.split_manifest_sha256,
        "partition": partition,
        "seed": split.seed,
        "software_version": cfg.VERSION,
        "thresholds": {"ela_score": ela_threshold},
        "evaluated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "sample_counts": {"evaluated": len(y_true), "excluded": len(split.excluded), "failed": len(failures)},
        "metrics": overall,
        "stratified_by_format": stratified_format,
        "leakage_disclosures": split.leakage_disclosures,
        "known_limitations": list(manifest.registry.known_limitations)
        + [
            "ELA score is a recompression/artifact indicator only and does not prove manipulation or authenticity.",
            "External validation requires independently sourced, ground-truthed corpora; synthetic fixtures are non-authoritative.",
        ],
        "trust_score_impact": 0.0,
    }
    experiment_payload["experiment_sha256"] = _canonical_json_sha256(
        {k: v for k, v in experiment_payload.items() if k != "evaluated_at"}
    )
    return experiment_payload


SIGNAL_EVALUATION_CONTRACTS: dict[str, dict[str, Any]] = {
    "ela": {
        "signal_id": "ela",
        "output_type": "binary_score",
        "classification_metrics_valid": True,
        "valid_labels": ["authentic", "manipulated"],
        "measured": "JPEG Error Level Analysis (ELA) recompression residual score.",
        "limitations": "High ELA scores reflect recompression/quantization differences, not proof of tampering.",
    },
    "exif_metadata": {
        "signal_id": "exif_metadata",
        "output_type": "descriptive_only",
        "classification_metrics_valid": False,
        "valid_labels": ["authentic", "manipulated", "ai_generated", "recompressed"],
        "measured": "Observable EXIF presence, camera make/model, and software tags.",
        "limitations": "Absent, stripped, or modified metadata is NOT proof of manipulation; binary accuracy is undefined.",
    },
    "phash_similarity": {
        "signal_id": "phash_similarity",
        "output_type": "similarity_retrieval",
        "classification_metrics_valid": False,
        "valid_labels": ["authentic", "manipulated", "ai_generated", "recompressed"],
        "measured": f"64-bit DCT pHash pairwise Hamming distance (threshold <= {SIMILARITY_HAMMING_THRESHOLD}) within source_group_id.",
        "limitations": "Perceptual similarity retrieval does not prove common authorship or derivative alteration.",
    },
    "c2pa_provenance": {
        "signal_id": "c2pa_provenance",
        "output_type": "provenance_availability",
        "classification_metrics_valid": False,
        "valid_labels": ["authentic", "manipulated", "ai_generated", "recompressed"],
        "measured": "Offline C2PA manifest presence, cryptographic signature state, and declared assertions.",
        "limitations": "Valid provenance declarations do not establish the truth of assertions or prove media authenticity.",
    },
}


def _c2pa_category_observation(result: dict[str, Any]) -> dict[str, Any]:
    """Keep C2PA availability, validation, signature, trust, and declarations distinct."""
    assertions = result.get("assertions")
    assertion_labels: dict[str, int] = {}
    if isinstance(assertions, list):
        for assertion in assertions:
            if isinstance(assertion, dict):
                label = str(assertion.get("label") or "unlabeled")[:160]
                assertion_labels[label] = assertion_labels.get(label, 0) + 1
    return {
        "state": str(result.get("state", "unknown")),
        "manifest_found": result.get("manifest_found"),
        "signature_status": str(result.get("signature_status", "not_reported")),
        "signer_trust": str(result.get("signer_trust", "unestablished")),
        "assertion_labels": assertion_labels,
    }


def _cluster_bootstrap_mean_ci(values: list[float], *, seed: int, replicates: int = 2000) -> list[float] | None:
    """Percentile CI by resampling independent source groups, not dependent image pairs."""
    if len(values) < 2 or replicates < 100:
        return None
    rng = random.Random(seed)
    n = len(values)
    means = sorted(sum(values[rng.randrange(n)] for _ in range(n)) / n for _ in range(replicates))
    low = means[int(0.025 * (replicates - 1))]
    high = means[int(0.975 * (replicates - 1))]
    return [round(low, 4), round(high, 4)]


def evaluate_multi_signal_split(
    root_dir: Path,
    manifest: DatasetManifest,
    split: SplitResult,
    *,
    partition: Literal["train", "validation", "test"] = "test",
    ela_threshold: float = 0.5,
) -> dict[str, Any]:
    """Evaluate EXIF/metadata, JPEG ELA, pHash similarity, and C2PA provenance with signal-specific contracts."""
    items: list[DatasetItemRecord] = getattr(split, partition)
    ela_y_true: list[int] = []
    ela_y_pred: list[int] = []
    ela_y_score: list[float] = []
    ela_unsupported = 0
    ela_by_category: dict[str, list[float]] = {}

    exif_by_category: dict[str, dict[str, int]] = {}
    c2pa_by_category: dict[str, dict[str, Any]] = {}
    phash_records: list[tuple[str, str | None, str | None, str]] = []
    failures: list[dict[str, str]] = []
    file_read_failures = 0
    analyzer_unsupported_count = 0
    metadata_observations = 0
    metadata_failures = 0
    c2pa_observations = 0
    c2pa_failures = 0
    phash_missing_count = 0

    for item in items:
        cat = item.label
        exif_cat = exif_by_category.setdefault(cat, {"total": 0, "exif_present": 0, "software_tag": 0, "missing_observation": 0})
        c2pa_cat = c2pa_by_category.setdefault(cat, {"total": 0, "manifest_found": 0, "missing_observation": 0, "states": {}, "signature_statuses": {}, "signer_trust": {}, "assertion_labels": {}})
        exif_cat["total"] += 1
        c2pa_cat["total"] += 1

        target = root_dir / item.relative_path
        try:
            content = target.read_bytes()
        except OSError as exc:
            file_read_failures += 1
            failures.append({"relative_path": item.relative_path, "operation": "read", "error_type": type(exc).__name__})
            exif_cat["missing_observation"] += 1
            c2pa_cat["missing_observation"] += 1
            phash_missing_count += int(not item.phash)
            continue

        # 1. ELA is available only for JPEG in this build. Unsupported formats are
        # recorded explicitly and do not prevent independent descriptive signals.
        if item.image_format.upper() not in SUPPORTED_IMAGE_FORMATS:
            analyzer_unsupported_count += 1
            ela_unsupported += 1
        elif item.image_format.upper() != "JPEG":
            ela_unsupported += 1
        else:
            try:
                forensics = analyze_image(content, item.sha256, [], include_data_uris=False)
                ela_block = forensics.get("ela") if isinstance(forensics, dict) else None
                if isinstance(ela_block, dict) and isinstance(ela_block.get("score"), (int, float)):
                    ela_score = float(ela_block["score"])
                    ela_by_category.setdefault(cat, []).append(ela_score)
                    if cat in ("authentic", "manipulated"):
                        ela_y_true.append(0 if cat == "authentic" else 1)
                        ela_y_pred.append(1 if ela_score >= ela_threshold else 0)
                        ela_y_score.append(ela_score)
                    else:
                        ela_unsupported += 1  # score observed, but binary ground truth is ineligible
                else:
                    ela_unsupported += 1
            except Exception as exc:
                failures.append({"relative_path": item.relative_path, "operation": "ela_analysis", "error_type": type(exc).__name__})
                ela_unsupported += 1

        # 2. Metadata is descriptive only and is attempted independently.
        try:
            meta = inspect_image_metadata(content)
            metadata_observations += 1
            exif_dict = meta.get("exif") if isinstance(meta, dict) else None
            if isinstance(exif_dict, dict) and len(exif_dict) > 0:
                exif_cat["exif_present"] += 1
                if any(k.lower() == "software" for k in exif_dict.keys()):
                    exif_cat["software_tag"] += 1
            else:
                exif_cat["missing_observation"] += 1
        except Exception as exc:
            metadata_failures += 1
            exif_cat["missing_observation"] += 1
            failures.append({"relative_path": item.relative_path, "operation": "metadata", "error_type": type(exc).__name__})

        # 3. pHash was calculated during manifest creation. It is a retrieval
        # observation, never a manipulation classifier.
        phash_records.append((item.item_id, item.phash, item.source_group_id, item.sha256))
        phash_missing_count += int(not item.phash)

        # 4. Offline C2PA observations are separate from labels and ELA scores.
        try:
            mime_type = mimetypes.guess_type(item.relative_path)[0] or "application/octet-stream"
            c2pa = asyncio.run(verify_provenance(content, mime_type))
            observation = _c2pa_category_observation(c2pa)
            c2pa_observations += 1
            c2pa_state = observation["state"]
            c2pa_cat["states"][c2pa_state] = c2pa_cat["states"].get(c2pa_state, 0) + 1
            signature_status = observation["signature_status"]
            signer_trust = observation["signer_trust"]
            c2pa_cat["signature_statuses"][signature_status] = c2pa_cat["signature_statuses"].get(signature_status, 0) + 1
            c2pa_cat["signer_trust"][signer_trust] = c2pa_cat["signer_trust"].get(signer_trust, 0) + 1
            for label, count in observation["assertion_labels"].items():
                c2pa_cat["assertion_labels"][label] = c2pa_cat["assertion_labels"].get(label, 0) + count
            if observation["manifest_found"] is True:
                c2pa_cat["manifest_found"] += 1
            elif observation["manifest_found"] is None:
                c2pa_cat["missing_observation"] += 1
        except Exception as exc:
            c2pa_failures += 1
            c2pa_cat["missing_observation"] += 1
            failures.append({"relative_path": item.relative_path, "operation": "c2pa", "error_type": type(exc).__name__})

    ela_metrics = compute_binary_metrics(ela_y_true, ela_y_pred, ela_y_score)
    ela_metrics["accuracy"] = (
        round((ela_metrics["tp"] + ela_metrics["tn"]) / ela_metrics["sample_count"], 4)
        if ela_metrics["sample_count"] > 0
        else None
    )

    same_group_pairs = 0
    same_group_matched = 0
    cross_group_matched = 0
    exact_hash_pairs_excluded = 0
    phash_group_counts: dict[str, list[int]] = {}
    for i in range(len(phash_records)):
        _, p1, g1, sha1 = phash_records[i]
        if not p1:
            continue
        for j in range(i + 1, len(phash_records)):
            _, p2, g2, sha2 = phash_records[j]
            if not p2:
                continue
            if sha1 == sha2:
                exact_hash_pairs_excluded += 1
                continue
            d = hamming_distance(p1, p2)
            same_grp = bool(g1 and g2 and g1 == g2)
            if same_grp:
                same_group_pairs += 1
                group_counts = phash_group_counts.setdefault(str(g1), [0, 0])
                group_counts[0] += 1
                if d <= SIMILARITY_HAMMING_THRESHOLD:
                    same_group_matched += 1
                    group_counts[1] += 1
            elif d <= SIMILARITY_HAMMING_THRESHOLD:
                cross_group_matched += 1

    cfg = get_settings()
    payload: dict[str, Any] = {
        "schema_version": "stage11_2_multi_signal_v1",
        "dataset_id": manifest.registry.dataset_id,
        "source_kind": manifest.registry.source_kind,
        "license_id": manifest.registry.license_id,
        "dataset_manifest_sha256": manifest.manifest_sha256,
        "split_manifest_sha256": split.split_manifest_sha256,
        "partition": partition,
        "seed": split.seed,
        "software_version": cfg.VERSION,
        "evaluated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "sample_counts": {
            "manifest_items": manifest.file_count,
            "partition_samples": len(items),
            "evaluated": len(items) - file_read_failures,
            "excluded_before_split": len(split.excluded),
            "failed_file_reads": file_read_failures,
            "assigned_to_all_partitions": len(split.train) + len(split.validation) + len(split.test),
            "split_accounting_reconciles": manifest.file_count == len(split.train) + len(split.validation) + len(split.test) + len(split.excluded),
        },
        "signal_failures": failures,
        "observation_counts": {
            "partition_samples": len(items), "file_read_failures": file_read_failures,
            "analyzer_unsupported_samples": analyzer_unsupported_count,
            "ela_binary_observations": len(ela_y_true), "ela_unsupported_or_ineligible": ela_unsupported,
            "metadata_observations": metadata_observations, "metadata_failures": metadata_failures,
            "phash_observations": len(phash_records) - phash_missing_count, "phash_missing": phash_missing_count,
            "c2pa_observations": c2pa_observations, "c2pa_failures": c2pa_failures,
        },
        "signals": {
            "ela": {
                "contract": SIGNAL_EVALUATION_CONTRACTS["ela"],
                "status": "valid_binary" if ela_metrics["sample_count"] > 0 else "insufficient_ground_truth",
                "threshold": ela_threshold,
                "unsupported_count": ela_unsupported,
                "eligible_binary_observation_count": len(ela_y_true),
                "unsupported_or_ineligible_count": ela_unsupported,
                "binary_metrics": ela_metrics,
                "stratified_scores_by_category": {
                    k: {"count": len(v), "mean_score": round(sum(v) / len(v), 4) if v else None}
                    for k, v in sorted(ela_by_category.items())
                },
            },
            "exif_metadata": {
                "contract": SIGNAL_EVALUATION_CONTRACTS["exif_metadata"],
                "status": "evaluated_descriptive" if any(group["total"] for group in exif_by_category.values()) else "not_evaluated",
                "binary_metrics": None,
                "by_category": exif_by_category,
            },
            "phash_similarity": {
                "contract": SIGNAL_EVALUATION_CONTRACTS["phash_similarity"],
                "status": "valid_similarity_retrieval" if same_group_pairs > 0 else "insufficient_ground_truth",
                "binary_metrics": None,
                "same_group_pairs": same_group_pairs,
                "same_group_matched": same_group_matched,
                "same_group_recall": round(same_group_matched / same_group_pairs, 4) if same_group_pairs > 0 else None,
                "exact_sha256_pairs_excluded": exact_hash_pairs_excluded,
                "source_group_count": len(phash_group_counts),
                "source_group_recall": {
                    group: round(matched / total, 4)
                    for group, (total, matched) in sorted(phash_group_counts.items())
                },
                "group_macro_recall": round(sum(matched / total for total, matched in phash_group_counts.values()) / len(phash_group_counts), 4) if phash_group_counts else None,
                "group_cluster_bootstrap_ci95": _cluster_bootstrap_mean_ci(
                    [matched / total for total, matched in phash_group_counts.values()], seed=split.seed
                ),
                "group_cluster_bootstrap_method": "percentile bootstrap resampling source groups (2000 replicates); pair observations stay clustered within source group; interval unavailable with fewer than two groups",
                "cross_group_false_matches": cross_group_matched,
            },
            "c2pa_provenance": {
                "contract": SIGNAL_EVALUATION_CONTRACTS["c2pa_provenance"],
                "status": "evaluated_descriptive" if any(group["states"] for group in c2pa_by_category.values()) else "not_evaluated",
                "binary_metrics": None,
                "by_category": c2pa_by_category,
                "interpretation": "Reports manifest availability, validator state, signature status, signer trust, and declarations separately; none establish assertion truth or media authenticity.",
            },
        },
        "leakage_disclosures": split.leakage_disclosures,
        "trust_score_impact": 0.0,
    }
    payload["experiment_sha256"] = _canonical_json_sha256(
        {k: v for k, v in payload.items() if k != "evaluated_at"}
    )
    return payload
