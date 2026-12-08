"""Pluggable multi-signal image forensics registry and analyzers (Phase 7)."""

from __future__ import annotations

from app.services.forensics.contracts import AnalyzerResult, ForensicAnalyzer, ImageAnalysisContext
from app.services.forensics.copy_move_analyzer import CopyMoveAnalyzer
from app.services.forensics.jpeg_dqt_ghost_analyzer import JpegDqtGhostAnalyzer
from app.services.forensics.noise_residual_analyzer import NoiseResidualAnalyzer
from app.services.forensics.registry import ForensicAnalyzerRegistry


def build_default_experimental_registry() -> ForensicAnalyzerRegistry:
    """Return the default Phase 7 experimental multi-signal forensic analyzer registry."""
    return ForensicAnalyzerRegistry(
        [
            NoiseResidualAnalyzer(),
            JpegDqtGhostAnalyzer(),
            CopyMoveAnalyzer(),
        ]
    )


__all__ = [
    "AnalyzerResult",
    "CopyMoveAnalyzer",
    "ForensicAnalyzer",
    "ForensicAnalyzerRegistry",
    "ImageAnalysisContext",
    "JpegDqtGhostAnalyzer",
    "NoiseResidualAnalyzer",
    "build_default_experimental_registry",
]
