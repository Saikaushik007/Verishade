#!/usr/bin/env python3
"""Stage 9.4 — Forensic Validation Cards & Fail-Closed Calibration Drift Gate.

Provides:
  1. `build_validation_cards(...)`: Structured per-analyzer validation cards separating
     runtime configuration, experimentally measured results, documented limitations,
     external evaluation eligibility, and explicit unavailable/missing evidence states.
  2. `evaluate_calibration_drift(...)`: Fail-closed regression gate reusing Stage 9.1/9.2
     compatibility checks, refusing to treat missing metrics as zero, and reporting
     baseline/candidate values, deltas, tolerances, sample counts, and Wilson 95% CIs.
  3. Deterministic machine-readable CLI:
       - Exit 0: Drift gate passed
       - Exit 1: Incompatible, malformed, or unreadable inputs (empty stdout, error on stderr)
       - Exit 2: Calibration regression or unavailable required metric detected (JSON on stdout)

Run:
    PYTHONPATH=backend python backend/benchmarks/validation_registry.py --cards
    PYTHONPATH=backend python backend/benchmarks/validation_registry.py --check-drift base.json cand.json
"""

from __future__ import annotations

import argparse
import json
import re
import math
from pathlib import Path
import sys
from typing import Any

_BACKEND_DIR = str(Path(__file__).resolve().parents[1])
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from app.core.config import get_settings
from benchmarks.statistical_benchmark import (
    MIN_SAMPLES_FOR_RELIABLE_CI,
    _validate_comparison_compatibility,
)

VALIDATION_REGISTRY_SCHEMA_VERSION = "9.4.0"

ANALYZER_SPECS: tuple[dict[str, Any], ...] = (
    {
        "analyzer_id": "ela_core_jpeg",
        "display_name": "JPEG Error Level Analysis (ELA)",
        "tier": "core",
        "trust_score_impact": -0.08,
        "flag_attr": None,  # Always active for JPEG images
        "supported_formats": ["JPEG"],
        "documented_limitations": [
            "Applies to JPEG images only; marked not applicable on PNG and WebP inputs.",
            "TPR collapses under uniform low-quality JPEG recompression (Q60) or repeated recompression (Q85->Q70).",
            "Does not reliably detect a lower-quality (Q60) patch pasted into a higher-quality (Q95) host.",
            "Low-weight indicator only; never standalone proof of manipulation.",
        ],
    },
    {
        "analyzer_id": "noise_residual",
        "display_name": "Noise-Residual Inconsistency Analyzer",
        "tier": "experimental",
        "trust_score_impact": 0.0,
        "flag_attr": "VERISHADE_ANALYZER_NOISE_RESIDUAL_ENABLED",
        "supported_formats": ["JPEG", "PNG", "WEBP"],
        "documented_limitations": [
            "Experimental indicator strictly isolated at trust_score_impact = 0.0.",
            "Measured on exploratory synthetic controls only; wild real-world camera generalization is not yet established.",
            "Repeated JPEG recompression (Q85->Q70) increased synthetic FPR from 0.0 to 0.10.",
        ],
    },
    {
        "analyzer_id": "jpeg_dqt_ghost",
        "display_name": "JPEG DQT & Multi-Quality Ghost Analyzer",
        "tier": "experimental",
        "trust_score_impact": 0.0,
        "flag_attr": "VERISHADE_ANALYZER_JPEG_GHOST_ENABLED",
        "supported_formats": ["JPEG"],
        "documented_limitations": [
            "Experimental indicator strictly isolated at trust_score_impact = 0.0.",
            "Applies to JPEG images only; marked not applicable on PNG and WebP inputs.",
            "0.0 TPR on noise-floor splices without compression-quality mismatch.",
        ],
    },
    {
        "analyzer_id": "copy_move",
        "display_name": "Copy-Move Region Similarity Analyzer",
        "tier": "experimental",
        "trust_score_impact": 0.0,
        "flag_attr": "VERISHADE_ANALYZER_COPY_MOVE_ENABLED",
        "supported_formats": ["JPEG", "PNG", "WEBP"],
        "documented_limitations": [
            "Disabled by default in production (VERISHADE_ANALYZER_COPY_MOVE_ENABLED=false) and isolated at score_impact = 0.0.",
            "High false-positive rate on authentic periodic textures, grids, and sharp edges (0.60 hard-negative FPR).",
            "FPR escalated to 0.80 under repeated JPEG recompression (Q85->Q70).",
        ],
    },
)


def _derive_external_eligibility(evaluation_status: str | None) -> str:
    if evaluation_status == "external_evaluation_eligible":
        return "eligible"
    if evaluation_status == "external_corpus_pending_validation":
        return "pending_validation"
    if evaluation_status in ("exploratory_synthetic", "curated_evaluation", "independent_external_evaluation"):
        return "not_evaluated_externally" if evaluation_status != "independent_external_evaluation" else "eligible"
    return "unavailable"


def build_validation_cards(
    *,
    statistical_report: dict[str, Any] | None = None,
    robustness_report: dict[str, Any] | None = None,
    governed_report: dict[str, Any] | None = None,
    experiment_manifests: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build auditable Forensic Signal Validation Cards from available reports and live runtime config.

    Missing benchmark reports produce an explicit `evidence_state = "unavailable"` state
    rather than fabricated metrics or implied success.
    """
    cfg = get_settings()

    primary_report = governed_report or robustness_report or statistical_report
    primary_meta = (primary_report.get("experiment_metadata") or {}) if isinstance(primary_report, dict) else {}
    primary_eval_status = primary_meta.get("evaluation_status")

    stat_eval = (
        ((statistical_report.get("splits") or {}).get("evaluation") or {})
        if isinstance(statistical_report, dict)
        else {}
    )
    stat_meta = (statistical_report.get("experiment_metadata") or {}) if isinstance(statistical_report, dict) else {}

    rob_source = governed_report or robustness_report
    rob_conds = (rob_source.get("robustness_by_condition") or {}) if isinstance(rob_source, dict) else {}
    rob_meta = (rob_source.get("experiment_metadata") or {}) if isinstance(rob_source, dict) else {}

    cards: list[dict[str, Any]] = []
    for spec in ANALYZER_SPECS:
        aid = spec["analyzer_id"]
        flag_attr = spec["flag_attr"]
        enabled = True if flag_attr is None else bool(getattr(cfg, flag_attr, False))

        stat_entry = stat_eval.get(aid) if isinstance(stat_eval, dict) else None
        rob_original = (
            ((rob_conds.get("original") or {}).get("analyzers") or {}).get(aid)
            if isinstance(rob_conds, dict)
            else None
        )

        measured_sources: list[dict[str, Any]] = []
        if isinstance(stat_entry, dict) and isinstance(stat_entry.get("overall"), dict):
            ov = stat_entry["overall"]
            measured_sources.append(
                {
                    "source": "stage_9_1_statistical_benchmark",
                    "experiment_id": stat_meta.get("experiment_id"),
                    "dataset_id": stat_meta.get("dataset_id"),
                    "manifest_sha256": stat_meta.get("manifest_sha256"),
                    "evaluation_status": stat_meta.get("evaluation_status"),
                    "positives": ov.get("positives"),
                    "negatives": ov.get("negatives"),
                    "recall_tpr": ov.get("recall_tpr"),
                    "fpr": ov.get("fpr"),
                    "specificity_tnr": ov.get("specificity_tnr"),
                    "precision": ov.get("precision"),
                    "f1": ov.get("f1"),
                    "confidence_intervals_95": ov.get("confidence_intervals_95"),
                    "sample_warnings": ov.get("sample_warnings", []),
                }
            )

        if isinstance(rob_original, dict) and isinstance(rob_original.get("overall"), dict):
            ov = rob_original["overall"]
            measured_sources.append(
                {
                    "source": "stage_9_2_robustness_benchmark",
                    "experiment_id": rob_meta.get("experiment_id"),
                    "dataset_id": rob_meta.get("dataset_id"),
                    "manifest_sha256": rob_meta.get("manifest_sha256"),
                    "evaluation_status": rob_meta.get("evaluation_status"),
                    "condition_count": len(rob_conds),
                    "original_condition_metrics": {
                        "positives": ov.get("positives"),
                        "negatives": ov.get("negatives"),
                        "recall_tpr": ov.get("recall_tpr"),
                        "fpr": ov.get("fpr"),
                        "confidence_intervals_95": ov.get("confidence_intervals_95"),
                        "sample_warnings": ov.get("sample_warnings", []),
                    },
                }
            )

        has_measured = len(measured_sources) > 0
        card_eval_status = (
            measured_sources[-1].get("evaluation_status") if has_measured else primary_eval_status
        )
        cards.append(
            {
                "analyzer_id": aid,
                "display_name": spec["display_name"],
                "runtime_configuration": {
                    "tier": spec["tier"],
                    "enabled": enabled,
                    "feature_flag": flag_attr,
                    "trust_score_impact": spec["trust_score_impact"],
                    "supported_formats": list(spec["supported_formats"]),
                    "enabled_implies_validated": False,
                },
                "evidence_state": "measured" if has_measured else "unavailable",
                "evaluation_status": card_eval_status or "unavailable",
                "external_evaluation_eligibility": _derive_external_eligibility(card_eval_status),
                "measured_results": measured_sources,
                "documented_limitations": list(spec["documented_limitations"]),
            }
        )

    return {
        "schema_version": VALIDATION_REGISTRY_SCHEMA_VERSION,
        "overall_evaluation_status": primary_eval_status or "unavailable",
        "external_evaluation_eligibility": _derive_external_eligibility(primary_eval_status),
        "analyzers": cards,
        "experiment_evidence": adapt_experiment_manifests(experiment_manifests or []),
    }


def adapt_experiment_manifests(manifests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Read-only, source-separated adapter for Stage 11.x experiment manifests."""
    output: list[dict[str, Any]] = []
    allowed_sources = {"independent_external", "internal_synthetic", "user_supplied"}
    for manifest in manifests:
        if not isinstance(manifest, dict):
            continue
        source = manifest.get("source_kind")
        dataset_hash = manifest.get("dataset_manifest_sha256")
        experiment_hash = manifest.get("experiment_sha256")
        if source not in allowed_sources or not isinstance(dataset_hash, str) or not isinstance(experiment_hash, str):
            continue
        if not re.fullmatch(r"[0-9a-fA-F]{64}", dataset_hash) or not re.fullmatch(r"[0-9a-fA-F]{64}", experiment_hash):
            continue
        reproducibility = manifest.get("reproducibility", {})
        signals = manifest.get("signals", {})
        if not isinstance(reproducibility, dict) or not isinstance(signals, dict):
            continue
        output.append({
            "source_kind": source,
            "evidence_class": {
                "independent_external": "external_experiment",
                "internal_synthetic": "synthetic_baseline",
                "user_supplied": "user_supplied_experiment",
            }[source],
            "dataset_id": str(manifest.get("dataset_id", "unknown"))[:160],
            "dataset_manifest_sha256": dataset_hash,
            "experiment_sha256": experiment_hash,
            "experiment_config_sha256": manifest.get("experiment_config_sha256"),
            "reproducibility": reproducibility,
            "signals": signals,
            "trust_score_impact": 0.0,
        })
    return output


def _extract_condition_analyzer_map(report: dict[str, Any]) -> tuple[str, dict[str, dict[str, Any]]]:
    """Normalize Stage 9.1 (`splits.evaluation`) or Stage 9.2/9.3 (`robustness_by_condition`) into condition -> analyzers."""
    if isinstance(report.get("robustness_by_condition"), dict):
        conds = report["robustness_by_condition"]
        if not conds:
            raise ValueError("Incompatible benchmark report: robustness_by_condition is empty.")
        normalized: dict[str, dict[str, Any]] = {}
        for cond_name, cond_data in conds.items():
            if not isinstance(cond_data, dict) or not isinstance(cond_data.get("analyzers"), dict):
                raise ValueError(f"Malformed robustness_by_condition entry for condition {cond_name!r}.")
            normalized[cond_name] = cond_data["analyzers"]
        return "robustness", normalized

    splits = report.get("splits")
    if isinstance(splits, dict) and isinstance(splits.get("evaluation"), dict):
        ev = splits["evaluation"]
        if not ev:
            raise ValueError("Incompatible benchmark report: splits.evaluation is empty.")
        return "statistical", {"evaluation": ev}

    raise ValueError(
        "Malformed benchmark report: missing both 'robustness_by_condition' and 'splits.evaluation'."
    )


def evaluate_calibration_drift(
    baseline_report: dict[str, Any],
    candidate_report: dict[str, Any],
    *,
    max_fpr_increase: float = 0.0,
    max_tpr_drop: float = 0.05,
) -> dict[str, Any]:
    """Fail-closed calibration drift gate comparing compatible Stage 9.1/9.2/9.3 benchmark reports.

    Raises ValueError on incompatible metadata, mismatched report kinds, mismatched
    conditions/analyzers, or invalid tolerances. Missing FPR/TPR values on applicable
    conditions NEVER silently pass or convert to 0.0.
    """
    for label, tol in (("max_fpr_increase", max_fpr_increase), ("max_tpr_drop", max_tpr_drop)):
        if (
            not isinstance(tol, (int, float))
            or isinstance(tol, bool)
            or not math.isfinite(float(tol))
            or float(tol) < 0.0
        ):
            raise ValueError(f"{label} must be a non-negative finite number, got {tol!r}.")

    _validate_comparison_compatibility(baseline_report, candidate_report)

    base_kind, base_map = _extract_condition_analyzer_map(baseline_report)
    cand_kind, cand_map = _extract_condition_analyzer_map(candidate_report)
    if base_kind != cand_kind:
        raise ValueError(
            f"Incompatible benchmark reports: report structures differ (baseline={base_kind!r}, candidate={cand_kind!r})."
        )
    if set(base_map.keys()) != set(cand_map.keys()):
        raise ValueError(
            "Incompatible benchmark reports: condition sets differ "
            f"(baseline={sorted(base_map.keys())}, candidate={sorted(cand_map.keys())})."
        )

    diagnostics: list[dict[str, Any]] = []
    regressions: list[dict[str, Any]] = []
    unavailable_metrics: list[dict[str, Any]] = []
    insufficient_sample_warnings: list[dict[str, Any]] = []

    for cond_name in sorted(base_map.keys()):
        b_analyzers = base_map[cond_name]
        c_analyzers = cand_map[cond_name]
        if set(b_analyzers.keys()) != set(c_analyzers.keys()):
            raise ValueError(
                f"Incompatible benchmark reports: analyzer sets differ for condition {cond_name!r} "
                f"(baseline={sorted(b_analyzers.keys())}, candidate={sorted(c_analyzers.keys())})."
            )

        for analyzer_name in sorted(b_analyzers.keys()):
            b_entry = b_analyzers[analyzer_name] or {}
            c_entry = c_analyzers[analyzer_name] or {}
            b_ov = b_entry.get("overall") if isinstance(b_entry, dict) else None
            c_ov = c_entry.get("overall") if isinstance(c_entry, dict) else None
            if not isinstance(b_ov, dict) or not isinstance(c_ov, dict):
                raise ValueError(
                    f"Malformed analyzer metrics for condition={cond_name!r}, analyzer={analyzer_name!r}."
                )

            b_pos = int(b_ov.get("positives", 0) or 0)
            b_neg = int(b_ov.get("negatives", 0) or 0)
            c_pos = int(c_ov.get("positives", 0) or 0)
            c_neg = int(c_ov.get("negatives", 0) or 0)
            b_na = int(b_entry.get("not_applicable_count", 0) or 0)
            c_na = int(c_entry.get("not_applicable_count", 0) or 0)

            # Legitimately not applicable on non-JPEG conditions (both baseline and candidate)
            if b_pos == 0 and b_neg == 0 and c_pos == 0 and c_neg == 0 and b_na > 0 and c_na > 0:
                diagnostics.append(
                    {
                        "condition": cond_name,
                        "analyzer": analyzer_name,
                        "status": "not_applicable",
                        "not_applicable_count": {"baseline": b_na, "candidate": c_na},
                    }
                )
                continue

            b_ci = b_ov.get("confidence_intervals_95") or {}
            c_ci = c_ov.get("confidence_intervals_95") or {}

            if b_pos < MIN_SAMPLES_FOR_RELIABLE_CI or c_pos < MIN_SAMPLES_FOR_RELIABLE_CI or b_neg < MIN_SAMPLES_FOR_RELIABLE_CI or c_neg < MIN_SAMPLES_FOR_RELIABLE_CI:
                insufficient_sample_warnings.append(
                    {
                        "condition": cond_name,
                        "analyzer": analyzer_name,
                        "positives": {"baseline": b_pos, "candidate": c_pos},
                        "negatives": {"baseline": b_neg, "candidate": c_neg},
                        "min_recommended": MIN_SAMPLES_FOR_RELIABLE_CI,
                    }
                )

            for metric_key, direction, tolerance in (
                ("fpr", "max_increase", float(max_fpr_increase)),
                ("recall_tpr", "max_drop", float(max_tpr_drop)),
            ):
                b_val = b_ov.get(metric_key)
                c_val = c_ov.get(metric_key)
                sample_count = (
                    {"baseline": b_neg, "candidate": c_neg}
                    if metric_key == "fpr"
                    else {"baseline": b_pos, "candidate": c_pos}
                )
                entry_diag: dict[str, Any] = {
                    "condition": cond_name,
                    "analyzer": analyzer_name,
                    "metric": metric_key,
                    "baseline_value": b_val,
                    "candidate_value": c_val,
                    "delta": None,
                    "tolerance": tolerance,
                    "tolerance_rule": direction,
                    "sample_count": sample_count,
                    "baseline_ci95": b_ci.get(metric_key),
                    "candidate_ci95": c_ci.get(metric_key),
                }

                if (
                    not isinstance(b_val, (int, float))
                    or isinstance(b_val, bool)
                    or not math.isfinite(float(b_val))
                    or not isinstance(c_val, (int, float))
                    or isinstance(c_val, bool)
                    or not math.isfinite(float(c_val))
                ):
                    entry_diag["status"] = "metric_unavailable"
                    entry_diag["reason"] = (
                        f"Required metric {metric_key!r} is missing or undefined (zero denominator) in baseline or candidate."
                    )
                    unavailable_metrics.append(entry_diag)
                    diagnostics.append(entry_diag)
                    continue

                delta = round(float(c_val) - float(b_val), 4)
                entry_diag["delta"] = delta

                if direction == "max_increase" and delta > tolerance:
                    entry_diag["status"] = "fpr_regression"
                    entry_diag["reason"] = f"FPR increased by {delta:+.4f}, exceeding tolerance +{tolerance:.4f}."
                    regressions.append(entry_diag)
                elif direction == "max_drop" and delta < -tolerance:
                    entry_diag["status"] = "tpr_degradation"
                    entry_diag["reason"] = f"TPR dropped by {delta:+.4f}, exceeding tolerance -{tolerance:.4f}."
                    regressions.append(entry_diag)
                else:
                    entry_diag["status"] = "ok"
                diagnostics.append(entry_diag)

    passed = (len(regressions) == 0) and (len(unavailable_metrics) == 0)
    if regressions:
        status = "regression_detected"
    elif unavailable_metrics:
        status = "incomplete_metrics"
    else:
        status = "passed"

    base_meta = baseline_report["experiment_metadata"]
    cand_meta = candidate_report["experiment_metadata"]
    return {
        "schema_version": VALIDATION_REGISTRY_SCHEMA_VERSION,
        "report_kind": base_kind,
        "status": status,
        "passed": passed,
        "baseline_experiment_id": base_meta.get("experiment_id"),
        "candidate_experiment_id": cand_meta.get("experiment_id"),
        "dataset_id": base_meta.get("dataset_id"),
        "manifest_sha256": base_meta.get("manifest_sha256"),
        "evaluation_status": base_meta.get("evaluation_status"),
        "tolerances": {
            "max_fpr_increase": float(max_fpr_increase),
            "max_tpr_drop": float(max_tpr_drop),
        },
        "regression_count": len(regressions),
        "unavailable_metric_count": len(unavailable_metrics),
        "regressions": regressions,
        "unavailable_metrics": unavailable_metrics,
        "insufficient_sample_warnings": insufficient_sample_warnings,
        "diagnostics": diagnostics,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="VeriShade Stage 9.4 Validation Cards & Calibration Drift Gate")
    parser.add_argument("--cards", action="store_true", help="Emit validation cards JSON from runtime config and optional reports.")
    parser.add_argument("--statistical-report", type=str, default=None)
    parser.add_argument("--robustness-report", type=str, default=None)
    parser.add_argument("--governed-report", type=str, default=None)
    parser.add_argument("--check-drift", nargs=2, metavar=("BASELINE_JSON", "CANDIDATE_JSON"))
    parser.add_argument("--max-fpr-increase", type=float, default=0.0)
    parser.add_argument("--max-tpr-drop", type=float, default=0.05)
    args = parser.parse_args(argv)

    if args.check_drift:
        try:
            with open(args.check_drift[0], "r", encoding="utf-8") as f1, open(args.check_drift[1], "r", encoding="utf-8") as f2:
                base_doc = json.load(f1)
                cand_doc = json.load(f2)
            result = evaluate_calibration_drift(
                base_doc,
                cand_doc,
                max_fpr_increase=args.max_fpr_increase,
                max_tpr_drop=args.max_tpr_drop,
            )
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"Calibration drift check error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["passed"] else 2

    if args.cards:
        try:
            stat_doc = json.loads(Path(args.statistical_report).read_text(encoding="utf-8")) if args.statistical_report else None
            rob_doc = json.loads(Path(args.robustness_report).read_text(encoding="utf-8")) if args.robustness_report else None
            gov_doc = json.loads(Path(args.governed_report).read_text(encoding="utf-8")) if args.governed_report else None
            cards = build_validation_cards(
                statistical_report=stat_doc,
                robustness_report=rob_doc,
                governed_report=gov_doc,
            )
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"Validation cards error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(cards, indent=2, sort_keys=True))
        return 0

    parser.print_help(sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
