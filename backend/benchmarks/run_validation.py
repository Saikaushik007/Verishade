"""Stage 11.1 read-only validation CLI. No production configuration is changed."""
from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from collections import defaultdict
from typing import Any

BACKEND = str(Path(__file__).resolve().parents[1])
if BACKEND not in sys.path:
    sys.path.insert(0, BACKEND)

from benchmarks.validation_framework import (
    SUPPORTED_IMAGE_FORMATS, DatasetItemRecord, DatasetManifest, DatasetRegistryEntry,
    evaluate_dataset_split, evaluate_multi_signal_split, generate_dataset_manifest,
    generate_leakage_resistant_splits, verify_dataset_manifest,
)
from benchmarks.validation_registry import VALIDATION_REGISTRY_SCHEMA_VERSION
from benchmarks.validation_registry import build_validation_cards

SCHEMA = "11.1.0"
ANALYZERS = ("ela", "metadata", "stage11")
EXIT_OK = 0
EXIT_INVALID = 2  # argparse also uses 2 for syntax/choice errors
EXIT_MISSING = 3
EXIT_INTEGRITY = 4
EXIT_UNSUPPORTED = 5
EXIT_RUNTIME = 6


def _config_sha256(configuration: dict[str, Any]) -> str:
    encoded = json.dumps(configuration, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class CliFailure(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def _manifest_json(manifest: DatasetManifest) -> dict[str, Any]:
    return {"schema_version": "11.0.0", "manifest": {
        "registry": asdict(manifest.registry), "items": [asdict(item) for item in manifest.items],
        "file_count": manifest.file_count, "manifest_sha256": manifest.manifest_sha256,
        "generated_at": manifest.generated_at,
    }}


def _load_manifest(path: Path) -> DatasetManifest:
    try:
        raw = _read_json(path)
    except FileNotFoundError as exc:
        raise CliFailure(EXIT_MISSING, f"manifest file not found: {path}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise CliFailure(EXIT_INVALID, f"cannot read manifest JSON: {path}") from exc
    payload = raw.get("manifest", raw)
    try:
        return DatasetManifest(
            registry=DatasetRegistryEntry(**payload["registry"]),
            items=[DatasetItemRecord(**item) for item in payload["items"]],
            file_count=payload["file_count"], manifest_sha256=payload["manifest_sha256"],
            generated_at=payload["generated_at"],
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise CliFailure(EXIT_INVALID, "manifest does not match the Stage 11.0 schema") from exc


def _link_exact_duplicate_groups(manifest: DatasetManifest) -> None:
    """Unify source groups connected by identical SHA-256 bytes for CLI splitting."""
    parent: dict[str, str] = {}

    def find(key: str) -> str:
        parent.setdefault(key, key)
        if parent[key] != key:
            parent[key] = find(parent[key])
        return parent[key]

    def union(left: str, right: str) -> None:
        a, b = find(left), find(right)
        if a != b:
            parent[max(a, b)] = min(a, b)

    by_hash: dict[str, list[Any]] = defaultdict(list)
    for item in manifest.items:
        by_hash[item.sha256].append(item)
        union(f"sha256:{item.sha256}", f"source:{item.source_group_id or item.sha256}")
    for items in by_hash.values():
        for item in items:
            component = find(f"sha256:{item.sha256}")
            item.source_group_id = f"stage11_exact_group:{component}"


def _normalize_labels(
    labels: dict[str, dict[str, Any]] | None, *, preserve_multiclass: bool = False
) -> dict[str, dict[str, Any]] | None:
    if labels is None:
        return None
    aliases = {
        "authentic": "authentic", "real": "authentic", "unaltered": "authentic",
        "manipulated": "manipulated", "tampered": "manipulated", "forged": "manipulated", "spliced": "manipulated",
        # Columbia's official block-directory prefixes encode Au (authentic) and Sp (spliced).
        "au": "authentic", "sp": "manipulated",
    }
    normalized: dict[str, dict[str, Any]] = {}
    for path, meta in labels.items():
        entry = dict(meta)
        raw = str(meta.get("label", "")).strip().lower()
        multiclass = raw if preserve_multiclass and raw in {"ai_generated", "recompressed", "ambiguous", "missing"} else None
        entry["label"] = aliases.get(raw, multiclass or "ambiguous")
        normalized[path] = entry
    return normalized


def _label_input_audit(labels: dict[str, dict[str, Any]] | None, manifest: DatasetManifest) -> dict[str, Any]:
    """Summarize mapped, missing, ambiguous, and unmatched label inputs without guessing."""
    counts: dict[str, int] = {}
    if labels is not None:
        for metadata in labels.values():
            raw = str(metadata.get("label") or "missing").strip().lower()
            label = {
                "real": "authentic", "unaltered": "authentic", "au": "authentic",
                "tampered": "manipulated", "forged": "manipulated", "spliced": "manipulated", "sp": "manipulated",
            }.get(raw, raw)
            if label not in {"authentic", "manipulated", "ai_generated", "recompressed", "ambiguous", "missing"}:
                label = "invalid"
            counts[label] = counts.get(label, 0) + 1
    present_paths = {item.relative_path for item in manifest.items}
    unmatched = sorted(set(labels or {}) - present_paths)
    item_counts: dict[str, int] = {}
    for item in manifest.items:
        item_counts[item.label] = item_counts.get(item.label, 0) + 1
    supported = SUPPORTED_IMAGE_FORMATS
    missing_groups = sum(1 for item in manifest.items if item.label not in ("missing", "ambiguous") and not item.source_group_id)
    return {
        "input_label_counts": counts,
        "manifest_label_counts": item_counts,
        "unmatched_label_paths": unmatched,
        "invalid_label_input_count": counts.get("invalid", 0),
        "unsupported_or_unreadable_image_count": sum(1 for item in manifest.items if item.width is None or item.height is None),
        "unsupported_by_image_analyzer_count": sum(1 for item in manifest.items if item.image_format.upper() not in supported),
        "ela_jpeg_candidate_count": sum(1 for item in manifest.items if item.image_format.upper() == "JPEG"),
        "missing_source_group_count": missing_groups,
        "exact_hash_grouping_applied": True,
        "split_leakage_guarantee": (
            "declared_source_groups_plus_exact_sha256_connected_components"
            if missing_groups == 0 else "exact_sha256_components_only; source lineage is incomplete"
        ),
    }


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _markdown(report: dict[str, Any]) -> str:
    ds = report["dataset"]
    lines = ["# VeriShade validation experiment", "", f"- Dataset: `{ds['dataset_id']}` ({ds['source_kind']})", f"- Manifest SHA-256: `{ds['manifest_sha256']}`", f"- Seed: `{report['seed']}`", f"- Partition: `{report['partition']}`", f"- Trust score impact: `{report['trust_score_impact']}`", "", "## Analyzer results", "", "| Analyzer | N | Positives | Negatives | Accuracy | ROC-AUC | PR-AUC |", "|---|---:|---:|---:|---:|---:|---:|"]
    for name, result in report["analyzers"].items():
        metrics = result.get("metrics") or {}
        lines.append(f"| {name} | {metrics.get('sample_count', 0)} | {metrics.get('positive_count', '—')} | {metrics.get('negative_count', '—')} | {metrics.get('accuracy', '—')} | {metrics.get('roc_auc', '—')} | {metrics.get('pr_auc', '—')} |")
    lines += ["", "## Exclusions and warnings", ""]
    for x in report["excluded"]:
        lines.append(f"- `{x['relative_path']}`: {x['reason']}")
    for x in report["warnings"]:
        lines.append(f"- {x}")
    lines += ["", "## Limitations", ""] + [f"- {x}" for x in report["limitations"]]
    return "\n".join(lines) + "\n"


def run(args: argparse.Namespace) -> dict[str, Any]:
    root = args.dataset_root.resolve()
    if not root.is_dir():
        raise CliFailure(EXIT_MISSING, f"dataset root is missing or not a directory: {root}")
    raw_labels = None
    if args.manifest:
        manifest = _load_manifest(args.manifest)
        if manifest.registry.source_kind not in {"independent_external", "user_supplied", "internal_synthetic"}:
            raise CliFailure(EXIT_INVALID, "manifest source_kind is not supported")
        if not verify_dataset_manifest(root, manifest)["valid"]:
            raise CliFailure(EXIT_INTEGRITY, "manifest integrity verification failed")
    else:
        if not args.registry:
            raise CliFailure(EXIT_INVALID, "--registry is required when generating a manifest")
        try:
            registry_raw = _read_json(args.registry)
            registry = DatasetRegistryEntry(**registry_raw)
            raw_labels = _read_json(args.labels) if args.labels else None
            if raw_labels is not None and not isinstance(raw_labels, dict):
                raise TypeError("labels JSON must be an object keyed by dataset-relative path")
            if raw_labels is not None and any(not isinstance(value, dict) for value in raw_labels.values()):
                raise TypeError("each label entry must be an object")
            labels = _normalize_labels(raw_labels, preserve_multiclass=args.multi_signal)
            if registry.source_kind not in {"independent_external", "user_supplied", "internal_synthetic"}:
                raise ValueError("registry source_kind is not supported")
        except FileNotFoundError as exc:
            raise CliFailure(EXIT_MISSING, f"input file not found: {exc.filename}") from exc
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            raise CliFailure(EXIT_INVALID, "registry or labels input is invalid") from exc
        manifest = generate_dataset_manifest(root, registry, labels)
    if manifest.registry.source_kind == "internal_synthetic" and not args.allow_synthetic:
        raise CliFailure(EXIT_INVALID, "synthetic datasets require --allow-synthetic")
    verification = verify_dataset_manifest(root, manifest)
    if not verification["valid"]:
        raise CliFailure(EXIT_INTEGRITY, "manifest integrity verification failed")
    manifest_artifact = _manifest_json(manifest)
    inventory = _label_input_audit(raw_labels, manifest)
    # This binary path is limited to explicitly supported authentic/manipulated labels.
    if not args.multi_signal:
        for item in manifest.items:
            if item.label not in ("authentic", "manipulated"):
                item.label = "ambiguous"
    _link_exact_duplicate_groups(manifest)
    splits = generate_leakage_resistant_splits(manifest, seed=args.seed)
    partitions = {"train": splits.train, "validation": splits.validation, "test": splits.test}
    selected = [args.partition] if args.partition != "all" else list(partitions)
    analyses: dict[str, Any] = {}
    for partition in selected:
        items = partitions[partition]
        if args.multi_signal:
            multi = evaluate_multi_signal_split(root, manifest, splits, partition=partition, ela_threshold=args.ela_threshold)
            analyses[f"multi_signal:{partition}"] = multi
            continue
        if "stage11" in args.analyzers or "ela" in args.analyzers:
            # Stage 11.0 currently exposes ELA as its only score-to-binary mapping.
            result = evaluate_dataset_split(root, manifest, splits, partition=partition, ela_threshold=args.ela_threshold)
            metrics = result["metrics"]
            metrics["accuracy"] = round((metrics["tp"] + metrics["tn"]) / metrics["sample_count"], 4) if metrics["sample_count"] else None
            analyses[f"ela:{partition}"] = {"metrics": metrics, "stratified_by_format": result["stratified_by_format"], "failures": result["sample_counts"]["failed"], "experiment_sha256": result["experiment_sha256"], "threshold": args.ela_threshold}
        if "metadata" in args.analyzers:
            analyses[f"metadata:{partition}"] = {"mode": "descriptive_only", "sample_count": sum(1 for x in items if x.label not in ("ambiguous", "missing")), "binary_metrics": None, "reason": "Metadata inspection provides observations and no validated binary prediction/score interface."}
    payload = {
        "schema_version": SCHEMA, "validation_registry_schema_version": VALIDATION_REGISTRY_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(), "seed": args.seed, "partition": args.partition,
        "dataset": {"dataset_id": manifest.registry.dataset_id, "version": manifest.registry.version, "source_kind": manifest.registry.source_kind, "license_id": manifest.registry.license_id, "manifest_sha256": manifest.manifest_sha256, "verification_status": "sha256_verified", "acquisition_state": "verified_local_manifest", "inventory": inventory, "registry": asdict(manifest.registry)},
        "analyzers": analyses, "excluded": splits.excluded, "exact_duplicates": splits.exact_duplicates,
        "near_duplicates": splits.near_duplicates, "warnings": splits.leakage_disclosures,
        "limitations": list(manifest.registry.known_limitations) + ["ELA is a recompression/artifact indicator, not proof of manipulation or authenticity.", "Metadata outputs are descriptive and are not converted to binary predictions.", "Results depend on supplied labels and dataset provenance; CLI execution alone is not external validation."],
        "threshold_provenance": {"ela_score": args.ela_threshold, "source": "explicit CLI argument" if args.ela_threshold != 0.5 else "CLI default 0.5; research-only; no production configuration modified"},
        "experiment_config_sha256": _config_sha256({"dataset_manifest_sha256": manifest.manifest_sha256, "split_manifest_sha256": splits.split_manifest_sha256, "seed": args.seed, "partition": args.partition, "analyzers": sorted(args.analyzers), "ela_threshold": args.ela_threshold, "multi_signal": args.multi_signal}),
        "trust_score_impact": 0.0,
    }
    experiment_manifests = []
    for result_key, experiment in analyses.items():
        experiment_manifests.append({
            "source_kind": manifest.registry.source_kind,
            "dataset_id": manifest.registry.dataset_id,
            "dataset_manifest_sha256": manifest.manifest_sha256,
            "experiment_sha256": experiment.get("experiment_sha256"),
            "partition": result_key.rsplit(":", 1)[-1],
            "experiment_config_sha256": _config_sha256({"dataset_manifest_sha256": manifest.manifest_sha256, "split_manifest_sha256": splits.split_manifest_sha256, "seed": args.seed, "partition": result_key.rsplit(":", 1)[-1], "analyzers": sorted(args.analyzers), "ela_threshold": args.ela_threshold, "multi_signal": args.multi_signal}),
            "reproducibility": {"seed": args.seed, "split_manifest_sha256": splits.split_manifest_sha256, "software_version": experiment.get("software_version")},
            "signals": experiment.get("signals", {"ela": experiment.get("metrics")}),
            "trust_score_impact": 0.0,
        })
    if experiment_manifests:
        payload["experiment_manifests"] = experiment_manifests
        payload["validation_cards"] = build_validation_cards(experiment_manifests=experiment_manifests)
    payload["_manifest_artifact"] = manifest_artifact
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run read-only VeriShade forensic validation")
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, help="Existing Stage 11.0 manifest JSON")
    parser.add_argument("--registry", type=Path, help="DatasetRegistryEntry JSON, required to generate a manifest")
    parser.add_argument("--labels", type=Path, help="JSON map relative path -> label/category/source_group_id")
    parser.add_argument("--analyzers", nargs="+", default=["ela", "metadata"], metavar="ANALYZER")
    parser.add_argument("--partition", choices=("train", "validation", "test", "all"), default="test")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--ela-threshold", type=float, default=0.5)
    parser.add_argument("--allow-synthetic", action="store_true")
    parser.add_argument("--multi-signal", action="store_true", help="Evaluate signals independently with descriptive outputs where classification is unsupported")
    parser.add_argument("--manifest-output", type=Path, help="Persist newly generated manifest JSON; never overwrites")
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-markdown", type=Path, required=True)
    args = parser.parse_args(argv)
    if not 0 <= args.ela_threshold <= 1:
        parser.error("--ela-threshold must be between 0 and 1")
    unsupported = sorted(set(args.analyzers) - set(ANALYZERS))
    if unsupported:
        print(f"unsupported analyzer(s): {', '.join(unsupported)}; supported: {', '.join(ANALYZERS)}", file=sys.stderr)
        return EXIT_UNSUPPORTED
    for output_path in (args.output_json, args.output_markdown, args.manifest_output):
        if output_path is not None and output_path.exists():
            print(f"output already exists (refusing overwrite): {output_path}", file=sys.stderr)
            return EXIT_INVALID
    try:
        report = run(args)
        manifest_artifact = report.pop("_manifest_artifact")
        if args.manifest_output:
            if args.manifest:
                raise CliFailure(EXIT_INVALID, "--manifest-output is only valid when generating a manifest")
            args.manifest_output.parent.mkdir(parents=True, exist_ok=True)
            with args.manifest_output.open("x", encoding="utf-8") as stream:
                stream.write(json.dumps(manifest_artifact, indent=2, sort_keys=True) + "\n")
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_markdown.parent.mkdir(parents=True, exist_ok=True)
        with args.output_json.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
        with args.output_markdown.open("x", encoding="utf-8") as stream:
            stream.write(_markdown(report))
        print(json.dumps({"experiment_config_sha256": report["experiment_config_sha256"], "json": str(args.output_json), "markdown": str(args.output_markdown)}))
        return EXIT_OK
    except CliFailure as exc:
        print(f"validation failed: {exc}", file=sys.stderr)
        return exc.code
    except FileNotFoundError as exc:
        print(f"validation input missing: {exc.filename}", file=sys.stderr)
        return EXIT_MISSING
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        print(f"validation operation failed ({type(exc).__name__}): {exc}", file=sys.stderr)
        return EXIT_RUNTIME


if __name__ == "__main__":
    raise SystemExit(main())
