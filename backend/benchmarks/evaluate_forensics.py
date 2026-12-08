#!/usr/bin/env python3
"""Reproducible quantitative evaluation harness for Phase 7 forensic analyzers.

Run:
    PYTHONPATH=backend python backend/benchmarks/evaluate_forensics.py
"""

from __future__ import annotations

import ctypes
import gc
from io import BytesIO
import json
import os
import sys
import tracemalloc
from pathlib import Path
from typing import Any
from unittest.mock import patch

import numpy as np
from PIL import Image

# Allow running directly as a script
_BACKEND_DIR = str(Path(__file__).resolve().parents[1])
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from app.services.forensics import ImageAnalysisContext, build_default_experimental_registry
from app.services.storage import compute_sha256_hex
from benchmarks.corpus_generator import BenchmarkSample, generate_benchmark_corpus


def _get_process_peak_rss_mb() -> tuple[float | None, str]:
    """Return OS-reported process peak RSS/working-set in MiB without third-party dependencies."""
    if sys.platform == "win32":
        try:
            class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
            kernel32 = ctypes.windll.kernel32
            psapi = ctypes.windll.psapi
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
            psapi.GetProcessMemoryInfo.restype = ctypes.c_int
            handle = kernel32.GetCurrentProcess()
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return round(counters.PeakWorkingSetSize / (1024 * 1024), 2), "win32_GetProcessMemoryInfo_PeakWorkingSetSize"
        except Exception:
            return None, "unavailable"
        return None, "unavailable"

    try:
        import resource

        raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # Linux reports KiB; macOS reports bytes
        divisor = (1024 * 1024) if sys.platform == "darwin" else 1024
        return round(raw / divisor, 2), f"posix_rusage_ru_maxrss_{sys.platform}"
    except Exception:
        return None, "unavailable"


def _compute_classification_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, Any]:
    positives = tp + fn
    negatives = fp + tn
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / positives, 4) if positives > 0 else None
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision is not None and recall is not None and (precision + recall) > 0
        else (0.0 if positives > 0 else None)
    )
    fpr = round(fp / negatives, 4) if negatives > 0 else None
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "applicable_positives": positives,
        "applicable_negatives": negatives,
        "precision": precision,
        "recall_tpr": recall,
        "f1": f1,
        "fpr": fpr,
    }


def _evaluate_sample(registry, sample: BenchmarkSample) -> dict[str, dict[str, Any]]:
    with Image.open(BytesIO(sample.image_bytes)) as img:
        img.load()
        rgb = img.convert("RGB")
        try:
            ctx = ImageAnalysisContext(
                raw_bytes=sample.image_bytes,
                sha256=compute_sha256_hex(sample.image_bytes),
                image_format=(img.format or sample.image_format).upper(),
                width=rgb.width,
                height=rgb.height,
                rgb_image=rgb,
                quantization_tables=getattr(img, "quantization", None),
            )
            results = registry.run_all(ctx)
        finally:
            rgb.close()
    return {
        res.analyzer_name: {
            "status": res.status,
            "flagged": bool(res.metrics.get("flagged", False)),
            "runtime_ms": res.runtime_ms,
        }
        for res in results
    }


def run_benchmark(seed: int = 202607) -> dict[str, Any]:
    """Execute the synthetic benchmark corpus across all 3 experimental analyzers.

    Temporarily enables all 3 experimental flags inside the benchmark process only,
    without modifying production runtime defaults (`VERISHADE_ANALYZER_COPY_MOVE_ENABLED=false`).
    """
    corpus = generate_benchmark_corpus(seed=seed)
    registry = build_default_experimental_registry()

    stats: dict[str, dict[str, Any]] = {
        a.name: {
            "overall": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
            "baseline": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
            "robustness": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
            "latencies_ms": [],
            "by_resolution_ms": {},
            "by_transform": {},
            "by_format": {},
        }
        for a in registry.analyzers
    }

    gc.collect()
    rss_before_mb, rss_method = _get_process_peak_rss_mb()
    tracemalloc.start()
    try:
        # Benchmark evaluates all three analyzers explicitly regardless of production opt-in defaults
        with patch.dict(
            os.environ,
            {
                "VERISHADE_ANALYZER_NOISE_RESIDUAL_ENABLED": "true",
                "VERISHADE_ANALYZER_JPEG_GHOST_ENABLED": "true",
                "VERISHADE_ANALYZER_COPY_MOVE_ENABLED": "true",
            },
            clear=False,
        ):
            for sample in corpus:
                outcomes = _evaluate_sample(registry, sample)
                for name, out in outcomes.items():
                    # Unavailable / skipped / errored analyzers are never counted as detections
                    if out["status"] != "ok":
                        continue
                    st = stats[name]
                    st["latencies_ms"].append(out["runtime_ms"])
                    st["by_resolution_ms"].setdefault(sample.resolution_tier, []).append(out["runtime_ms"])
                    fmt_bucket = st["by_format"].setdefault(sample.image_format, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
                    tx_bucket = st["by_transform"].setdefault(sample.transform, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
                    split_key = "baseline" if sample.transform == "none" else "robustness"

                    if not sample.is_manipulated:
                        outcome_key = "fp" if out["flagged"] else "tn"
                        st["overall"][outcome_key] += 1
                        st[split_key][outcome_key] += 1
                        fmt_bucket[outcome_key] += 1
                        tx_bucket[outcome_key] += 1
                    elif sample.target_analyzer == name:
                        outcome_key = "tp" if out["flagged"] else "fn"
                        st["overall"][outcome_key] += 1
                        st[split_key][outcome_key] += 1
                        fmt_bucket[outcome_key] += 1
                        tx_bucket[outcome_key] += 1
        _current_bytes, peak_traced_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    rss_after_mb, _ = _get_process_peak_rss_mb()

    report_analyzers: dict[str, Any] = {}
    for name, s in stats.items():
        lats = s["latencies_ms"]
        res_breakdown = {
            tier: {
                "count": len(vals),
                "median_ms": round(float(np.median(vals)), 2),
                "max_ms": round(float(np.max(vals)), 2),
            }
            for tier, vals in s["by_resolution_ms"].items()
        }
        overall_m = _compute_classification_metrics(**s["overall"])
        report_analyzers[name] = {
            **overall_m,
            "baseline_metrics": _compute_classification_metrics(**s["baseline"]),
            "robustness_metrics": _compute_classification_metrics(**s["robustness"]),
            "median_latency_ms": round(float(np.median(lats)), 2) if lats else 0.0,
            "p95_latency_ms": round(float(np.percentile(lats, 95)), 2) if lats else 0.0,
            "resolution_latency": res_breakdown,
            "by_format": s["by_format"],
            "by_transform": s["by_transform"],
        }

    return {
        "benchmark_version": "7.1.1",
        "seed": seed,
        "sample_count": len(corpus),
        "memory_measurement": {
            "peak_traced_python_memory_mb": round(peak_traced_bytes / (1024 * 1024), 2),
            "process_peak_rss_before_mb": rss_before_mb,
            "process_peak_rss_after_mb": rss_after_mb,
            "process_peak_rss_method": rss_method,
            "limitation_note": (
                "tracemalloc captures Python heap allocations only and excludes native C allocations "
                "(Pillow, libjpeg, NumPy C buffers). process_peak_rss_after_mb reflects OS-reported "
                "peak process working set / RSS across the entire Python interpreter + native libraries."
            ),
        },
        "scope_disclosure": (
            "Measured on deterministic synthetic ground-truth controls and controlled manipulations "
            "(512x384, 1600x1200, and 4000x3000/12MP). Synthetic benchmark metrics do not guarantee "
            "equivalent precision/recall on arbitrary real-world photographs."
        ),
        "analyzers": report_analyzers,
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
