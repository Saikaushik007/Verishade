"""Bounded, zero-PII operational request, latency, and error telemetry collector (Stage 6.1)."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import math
from threading import Lock
import time
from typing import Any

ROUTE_GROUPS = (
    "auth",
    "admin",
    "cases",
    "scan",
    "jobs",
    "provenance",
    "discovery",
    "health",
    "other",
)


def classify_route_group(path: str) -> str:
    """Map an HTTP path to a fixed, bounded cardinality group (never storing raw IDs)."""
    normalized = (path or "/").strip().lower()
    if normalized in {"/health", "/health/live", "/health/ready"} or normalized.startswith(
        "/api/v1/health"
    ):
        return "health"
    if normalized.startswith("/api/v1/auth"):
        return "auth"
    if normalized.startswith("/api/v1/admin"):
        return "admin"
    if normalized.startswith("/api/v1/cases"):
        return "cases"
    if normalized.startswith("/api/v1/discovery"):
        return "discovery"
    if "/provenance" in normalized and normalized.startswith("/api/v1/"):
        return "provenance"
    if normalized.startswith("/api/v1/jobs"):
        return "jobs"
    if normalized.startswith(("/api/v1/scan", "/api/v1/scans", "/api/v1/analyses", "/api/v1/investigations")):
        return "scan"
    return "other"


def _compute_latency_summary(samples: list[float]) -> dict[str, float | int]:
    if not samples:
        return {
            "sample_count": 0,
            "mean_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
        }
    ordered = sorted(samples)
    count = len(ordered)

    def _percentile(pct: float) -> float:
        idx = max(0, min(count - 1, math.ceil((pct / 100.0) * count) - 1))
        return round(ordered[idx], 3)

    return {
        "sample_count": count,
        "mean_ms": round(sum(ordered) / count, 3),
        "p50_ms": _percentile(50.0),
        "p95_ms": _percentile(95.0),
        "p99_ms": _percentile(99.0),
        "max_ms": round(ordered[-1], 3),
    }


class OperationalMetrics:
    """Thread-safe, fixed-memory operational metrics store with zero personal data."""

    def __init__(self, *, overall_window: int = 2000, group_window: int = 500) -> None:
        self._overall_window = overall_window
        self._group_window = group_window
        self._lock = Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._started_at_utc = datetime.now(timezone.utc)
            self._started_monotonic = time.monotonic()
            self._total_requests = 0
            self._in_flight_requests = 0
            self._status_classes: dict[str, int] = {
                "2xx": 0,
                "3xx": 0,
                "4xx": 0,
                "5xx": 0,
            }
            self._error_counts: dict[str, int] = {
                "unauthorized_401": 0,
                "forbidden_403": 0,
                "not_found_404": 0,
                "rate_limited_429": 0,
                "server_error_500": 0,
                "service_unavailable_503": 0,
                "unhandled_exceptions": 0,
            }
            self._overall_latencies: deque[float] = deque(maxlen=self._overall_window)
            self._route_stats: dict[str, dict[str, Any]] = {
                group: {
                    "requests": 0,
                    "errors_4xx": 0,
                    "errors_5xx": 0,
                    "latencies": deque(maxlen=self._group_window),
                }
                for group in ROUTE_GROUPS
            }

    def inc_in_flight(self) -> None:
        with self._lock:
            self._in_flight_requests += 1

    def dec_in_flight(self) -> None:
        with self._lock:
            self._in_flight_requests = max(0, self._in_flight_requests - 1)

    def record_request(
        self,
        *,
        method: str,
        path: str,
        status_code: int,
        duration_ms: float,
        unhandled_exception: bool = False,
    ) -> str:
        _ = method
        group = classify_route_group(path)
        clean_ms = max(0.0, float(duration_ms))

        with self._lock:
            self._total_requests += 1
            self._overall_latencies.append(clean_ms)

            if 200 <= status_code < 300:
                self._status_classes["2xx"] += 1
            elif 300 <= status_code < 400:
                self._status_classes["3xx"] += 1
            elif 400 <= status_code < 500:
                self._status_classes["4xx"] += 1
            elif status_code >= 500:
                self._status_classes["5xx"] += 1

            if status_code == 401:
                self._error_counts["unauthorized_401"] += 1
            elif status_code == 403:
                self._error_counts["forbidden_403"] += 1
            elif status_code == 404:
                self._error_counts["not_found_404"] += 1
            elif status_code == 429:
                self._error_counts["rate_limited_429"] += 1
            elif status_code == 500:
                self._error_counts["server_error_500"] += 1
            elif status_code == 503:
                self._error_counts["service_unavailable_503"] += 1

            if unhandled_exception:
                self._error_counts["unhandled_exceptions"] += 1

            bucket = self._route_stats[group]
            bucket["requests"] += 1
            if 400 <= status_code < 500:
                bucket["errors_4xx"] += 1
            elif status_code >= 500:
                bucket["errors_5xx"] += 1
            bucket["latencies"].append(clean_ms)

        return group

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            uptime_seconds = round(max(0.0, time.monotonic() - self._started_monotonic), 3)
            started_iso = self._started_at_utc.isoformat().replace("+00:00", "Z")
            total = self._total_requests
            in_flight = self._in_flight_requests
            status_copy = dict(self._status_classes)
            errors_copy = dict(self._error_counts)
            overall_samples = list(self._overall_latencies)
            groups_snapshot: dict[str, Any] = {}
            for group, bucket in self._route_stats.items():
                groups_snapshot[group] = {
                    "requests": bucket["requests"],
                    "errors_4xx": bucket["errors_4xx"],
                    "errors_5xx": bucket["errors_5xx"],
                    "latency_ms": _compute_latency_summary(list(bucket["latencies"])),
                }

        return {
            "started_at": started_iso,
            "uptime_seconds": uptime_seconds,
            "total_requests": total,
            "in_flight_requests": in_flight,
            "status_classes": status_copy,
            "error_counts": errors_copy,
            "latency_ms": _compute_latency_summary(overall_samples),
            "route_groups": groups_snapshot,
        }


class IntelligenceOperationalMetrics:
    """Bounded, zero-PII operational metrics for Stage 10.9 relationship intelligence jobs."""

    def __init__(self, *, window: int = 500) -> None:
        self._window = window
        self._lock = Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._jobs_completed = 0
            self._jobs_partial = 0
            self._jobs_failed = 0
            self._retries_scheduled = 0
            self._retries_exhausted = 0
            self._reclaimed_leases = 0
            self._duplicate_suppressed = 0
            self._queue_wait_ms: deque[float] = deque(maxlen=self._window)
            self._processing_ms: deque[float] = deque(maxlen=self._window)

    def record_completion(
        self,
        *,
        outcome: str,
        queue_wait_ms: float | None = None,
        processing_ms: float | None = None,
    ) -> None:
        with self._lock:
            if outcome == "complete":
                self._jobs_completed += 1
            elif outcome == "partial":
                self._jobs_partial += 1
            elif outcome == "retry_wait":
                self._retries_scheduled += 1
            elif outcome == "failed":
                self._jobs_failed += 1
                self._retries_exhausted += 1
            if queue_wait_ms is not None:
                self._queue_wait_ms.append(max(0.0, float(queue_wait_ms)))
            if processing_ms is not None:
                self._processing_ms.append(max(0.0, float(processing_ms)))

    def record_lease_reclaim(self, *, reclaimed: int = 0, failed_exhausted: int = 0) -> None:
        with self._lock:
            self._reclaimed_leases += max(0, int(reclaimed))
            if failed_exhausted > 0:
                self._jobs_failed += int(failed_exhausted)
                self._retries_exhausted += int(failed_exhausted)

    def record_duplicate_suppressed(self) -> None:
        with self._lock:
            self._duplicate_suppressed += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "jobs_completed": self._jobs_completed,
                "jobs_partial": self._jobs_partial,
                "jobs_failed": self._jobs_failed,
                "retries_scheduled": self._retries_scheduled,
                "retries_exhausted": self._retries_exhausted,
                "reclaimed_leases": self._reclaimed_leases,
                "duplicate_suppressed": self._duplicate_suppressed,
                "queue_wait_ms": _compute_latency_summary(list(self._queue_wait_ms)),
                "processing_duration_ms": _compute_latency_summary(list(self._processing_ms)),
            }


operational_metrics = OperationalMetrics()
intelligence_metrics = IntelligenceOperationalMetrics()
