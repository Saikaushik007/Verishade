"""Typed contracts for pluggable forensic image analyzers (Phase 7.0)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

import numpy as np
from PIL import Image

AnalyzerStatus = Literal["ok", "unavailable", "error", "skipped"]


@dataclass
class ImageAnalysisContext:
    """Shared single-pass decoded image context passed to all registered forensic analyzers.

    All pixel data uses the untransposed canonical orientation to preserve 8x8 JPEG
    block alignment. Analyzers must treat shared images/arrays as read-only.
    """

    raw_bytes: bytes
    sha256: str
    image_format: str
    width: int
    height: int
    rgb_image: Image.Image
    exif_dict: dict[str, Any] = field(default_factory=dict)
    quantization_tables: dict[int, list[int]] | None = None
    _gray_uint8: np.ndarray | None = field(default=None, repr=False)

    def gray_uint8(self) -> np.ndarray:
        """Return lazily cached uint8 luminance array (H, W) to avoid redundant conversions."""
        if self._gray_uint8 is None:
            gray_img = self.rgb_image.convert("L")
            try:
                self._gray_uint8 = np.asarray(gray_img, dtype=np.uint8)
            finally:
                gray_img.close()
        return self._gray_uint8


@dataclass
class AnalyzerResult:
    """Standardized output produced by a ForensicAnalyzer."""

    analyzer_name: str
    version: str
    status: AnalyzerStatus
    experimental: bool
    runtime_ms: float = 0.0
    summary: str = ""
    method: str = ""
    limitations: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)
    observations: list[dict[str, Any]] = field(default_factory=list)
    # Mapping of artifact_kind -> (raw_bytes, content_type)
    artifacts: dict[str, tuple[bytes, str]] = field(default_factory=dict)

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize analyzer execution metadata & metrics (never raw binary blobs)."""
        return {
            "analyzer": self.analyzer_name,
            "version": self.version,
            "status": self.status,
            "experimental": self.experimental,
            "runtime_ms": round(float(self.runtime_ms), 2),
            "summary": self.summary,
            "method": self.method,
            "limitations": self.limitations,
            "metrics": self.metrics,
            "artifact_kinds": sorted(self.artifacts.keys()),
        }


@runtime_checkable
class ForensicAnalyzer(Protocol):
    """Protocol implemented by all pluggable image forensic analyzers."""

    name: str
    version: str
    supported_formats: frozenset[str]
    is_experimental: bool

    def is_enabled(self) -> bool:
        """Return True if this analyzer is enabled by current runtime configuration."""
        ...

    def analyze(self, ctx: ImageAnalysisContext) -> AnalyzerResult:
        """Execute bounded, read-only forensic analysis against `ctx`."""
        ...
