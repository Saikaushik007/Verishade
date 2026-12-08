"""Universal high-pass noise-residual inconsistency analyzer (Phase 7.2A, experimental)."""

from __future__ import annotations

from io import BytesIO

import numpy as np
from PIL import Image

from app.core.config import get_settings
from app.services.forensics.contracts import AnalyzerResult, ImageAnalysisContext

_MAX_WORKING_DIM = 1600
_MIN_DIM = 64


class NoiseResidualAnalyzer:
    """Estimates local noise-floor variance via a 3x3 high-pass residual across JPEG/PNG/WebP.

    Experimental indicator only (`score_impact = 0.0`). Sensitive to texture, flat skies,
    bokeh, and aggressive denoising.
    """

    name = "noise_residual"
    version = "1.0.0"
    supported_formats = frozenset({"JPEG", "PNG", "WEBP"})
    is_experimental = True

    def is_enabled(self) -> bool:
        return bool(get_settings().VERISHADE_ANALYZER_NOISE_RESIDUAL_ENABLED)

    def analyze(self, ctx: ImageAnalysisContext) -> AnalyzerResult:
        gray = ctx.gray_uint8()
        h, w = gray.shape
        if min(h, w) < _MIN_DIM:
            return AnalyzerResult(
                analyzer_name=self.name,
                version=self.version,
                status="unavailable",
                experimental=True,
                summary=f"Image dimensions ({w}x{h}) are too small for tile-based noise-residual analysis.",
                method="3x3 high-pass residual with tile-level MAD noise-floor estimation",
                limitations="Requires images at least 64x64 pixels.",
            )

        # Bound working array size for deterministic memory & latency within worker limits.
        if max(h, w) > _MAX_WORKING_DIM:
            step = max(2, int(np.ceil(max(h, w) / _MAX_WORKING_DIM)))
            work = gray[::step, ::step].astype(np.float32)
        else:
            work = gray.astype(np.float32)

        # 3x3 high-pass Laplacian-style residual: R = |4*center - (top + bottom + left + right)| / 4
        residual = np.abs(
            4.0 * work[1:-1, 1:-1]
            - work[:-2, 1:-1]
            - work[2:, 1:-1]
            - work[1:-1, :-2]
            - work[1:-1, 2:]
        ) * 0.25

        rh, rw = residual.shape
        tile_size = max(16, min(48, min(rh, rw) // 8))
        rows = rh // tile_size
        cols = rw // tile_size
        if rows < 2 or cols < 2:
            return AnalyzerResult(
                analyzer_name=self.name,
                version=self.version,
                status="unavailable",
                experimental=True,
                summary="Insufficient spatial tile grid for noise-residual comparison.",
                method="3x3 high-pass residual with tile-level MAD noise-floor estimation",
                limitations="Small images do not yield enough tiles for robust MAD comparison.",
            )

        cropped = residual[: rows * tile_size, : cols * tile_size]
        tiles = cropped.reshape(rows, tile_size, cols, tile_size).transpose(0, 2, 1, 3)
        # Robust per-tile noise sigma via MAD (resilient to edges inside a tile)
        tile_meds = np.median(tiles, axis=(2, 3), keepdims=True)
        tile_sigmas = 1.4826 * np.median(np.abs(tiles - tile_meds), axis=(2, 3))

        flat_sigmas = tile_sigmas.ravel()
        global_med = float(np.median(flat_sigmas))
        global_mad = float(np.median(np.abs(flat_sigmas - global_med)))
        threshold = max(3.5 * global_mad, 1.25)
        deviations = np.abs(tile_sigmas - global_med)
        outlier_mask = deviations > threshold
        outliers = int(np.sum(outlier_mask))
        tile_count = int(flat_sigmas.size)
        outlier_ratio = outliers / max(1, tile_count)
        max_z = float(np.max(deviations) / max(global_mad, 0.25))

        # Build normalized false-color heatmap PNG (<= 900px)
        norm = np.clip(residual / max(float(np.percentile(residual, 98)), 1.0), 0.0, 1.0)
        # Emerald-to-amber-to-red forensic colormap in uint8 RGB
        r_ch = np.clip(norm * 2.0, 0.0, 1.0) * 255.0
        g_ch = np.clip(1.4 - np.abs(norm - 0.55) * 2.2, 0.0, 1.0) * 210.0
        b_ch = np.clip((1.0 - norm) * 1.1, 0.0, 1.0) * 140.0
        rgb_map = np.stack([r_ch, g_ch, b_ch], axis=-1).astype(np.uint8)
        hm_img = Image.fromarray(rgb_map, mode="RGB")
        try:
            hm_img.thumbnail((900, 900), Image.Resampling.LANCZOS)
            buf = BytesIO()
            hm_img.save(buf, format="PNG", optimize=True)
            heatmap_bytes = buf.getvalue()
        finally:
            hm_img.close()

        flagged = outliers >= 2 and outlier_ratio >= 0.06
        method = "3x3 high-pass luminance residual with per-tile MAD noise-floor comparison"
        limitations = (
            "Experimental indicator (0.0 score impact). Local noise floors vary naturally across "
            "out-of-focus backgrounds, flat surfaces, textures, camera denoising, and social-media recompression."
        )
        description = (
            f"Experimental noise-residual analysis identified {outliers} locally inconsistent tiles "
            f"out of {tile_count} ({outlier_ratio:.1%}, max deviation {max_z:.1f}x MAD). "
            "Review the noise-residual heatmap alongside texture and focus boundaries."
            if flagged
            else (
                f"Experimental noise-residual analysis found {outliers} outlier tiles out of {tile_count} "
                f"(median noise floor {global_med:.2f}). No strong local noise-floor anomaly was observed; "
                "this does not confirm authenticity."
            )
        )

        return AnalyzerResult(
            analyzer_name=self.name,
            version=self.version,
            status="ok",
            experimental=True,
            summary=description,
            method=method,
            limitations=limitations,
            metrics={
                "format": ctx.image_format,
                "tile_count": tile_count,
                "outlier_tiles": outliers,
                "outlier_ratio": round(outlier_ratio, 4),
                "noise_floor_median": round(global_med, 3),
                "noise_floor_mad": round(global_mad, 3),
                "max_deviation_z": round(max_z, 2),
                "flagged": flagged,
            },
            observations=[
                {
                    "category": "Noise-residual analysis (experimental)",
                    "status": "suspicious" if flagged else "inconclusive",
                    "evidence_type": "experimental_indicator" if flagged else "unknown",
                    "description": description,
                    "method": method,
                    "limitations": limitations,
                    "score_impact": 0.0,
                }
            ],
            artifacts={"noise_residual": (heatmap_bytes, "image/png")},
        )
