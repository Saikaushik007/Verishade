"""Deterministic, error-isolated registry for pluggable image forensic analyzers (Phase 7.0)."""

from __future__ import annotations

import logging
import time

from app.services.forensics.contracts import AnalyzerResult, ForensicAnalyzer, ImageAnalysisContext

logger = logging.getLogger(__name__)


class ForensicAnalyzerRegistry:
    """Executes registered ForensicAnalyzers deterministically with error isolation and timing."""

    def __init__(self, analyzers: list[ForensicAnalyzer] | None = None) -> None:
        self._analyzers: list[ForensicAnalyzer] = list(analyzers or [])

    def register(self, analyzer: ForensicAnalyzer) -> None:
        if any(existing.name == analyzer.name for existing in self._analyzers):
            raise ValueError(f"Duplicate forensic analyzer name: {analyzer.name}")
        self._analyzers.append(analyzer)

    @property
    def analyzers(self) -> tuple[ForensicAnalyzer, ...]:
        return tuple(self._analyzers)

    def run_all(self, ctx: ImageAnalysisContext) -> list[AnalyzerResult]:
        """Run every registered analyzer against `ctx`, isolating any single-analyzer failure."""
        results: list[AnalyzerResult] = []
        fmt = (ctx.image_format or "").upper()

        for analyzer in self._analyzers:
            if not analyzer.is_enabled():
                results.append(
                    AnalyzerResult(
                        analyzer_name=analyzer.name,
                        version=analyzer.version,
                        status="skipped",
                        experimental=analyzer.is_experimental,
                        runtime_ms=0.0,
                        summary=f"{analyzer.name} is disabled by runtime configuration.",
                    )
                )
                continue

            if analyzer.supported_formats and fmt not in analyzer.supported_formats:
                results.append(
                    AnalyzerResult(
                        analyzer_name=analyzer.name,
                        version=analyzer.version,
                        status="unavailable",
                        experimental=analyzer.is_experimental,
                        runtime_ms=0.0,
                        summary=f"{analyzer.name} does not support {fmt or 'unknown'} inputs.",
                    )
                )
                continue

            t0 = time.perf_counter()
            try:
                res = analyzer.analyze(ctx)
                res.runtime_ms = (time.perf_counter() - t0) * 1000.0
                # Epistemic safety guard: experimental analyzers must NEVER carry non-zero score impact.
                if analyzer.is_experimental or res.experimental:
                    res.experimental = True
                    for obs in res.observations:
                        obs["score_impact"] = 0.0
                        if obs.get("evidence_type") not in {"unknown", "unavailable", "verified_fact"}:
                            obs["evidence_type"] = "experimental_indicator"
                results.append(res)
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                logger.warning(
                    "Forensic analyzer '%s' failed (%s); isolated from pipeline",
                    analyzer.name,
                    type(exc).__name__,
                    extra={
                        "event": "forensics.analyzer_error",
                        "action": analyzer.name,
                        "error_type": type(exc).__name__,
                    },
                )
                results.append(
                    AnalyzerResult(
                        analyzer_name=analyzer.name,
                        version=analyzer.version,
                        status="error",
                        experimental=analyzer.is_experimental,
                        runtime_ms=elapsed_ms,
                        summary=f"Analyzer encountered an unexpected error ({type(exc).__name__}).",
                        observations=[
                            {
                                "category": f"Forensic analyzer ({analyzer.name})",
                                "status": "unavailable",
                                "evidence_type": "unknown",
                                "description": f"The {analyzer.name} analyzer could not complete on this image.",
                                "method": analyzer.name,
                                "limitations": "Analyzer failure is treated as unknown, not as evidence of manipulation.",
                                "score_impact": 0.0,
                            }
                        ],
                    )
                )

        return results
