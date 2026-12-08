"""JPEG quantization-table (DQT) and multi-quality ghost analyzer (Phase 7.2B, experimental)."""

from __future__ import annotations

from io import BytesIO

import numpy as np
from PIL import Image

from app.core.config import get_settings
from app.services.forensics.contracts import AnalyzerResult, ImageAnalysisContext

_GHOST_QUALITIES = (60, 70, 80, 85, 90, 95)
_MAX_GHOST_DIM = 896


class JpegDqtGhostAnalyzer:
    """Inspects JPEG quantization tables and performs a bounded multi-quality ghost sweep.

    Experimental indicator only (`score_impact = 0.0`).
    """

    name = "jpeg_dqt_ghost"
    version = "1.0.0"
    supported_formats = frozenset({"JPEG"})
    is_experimental = True

    def is_enabled(self) -> bool:
        return bool(get_settings().VERISHADE_ANALYZER_JPEG_GHOST_ENABLED)

    def analyze(self, ctx: ImageAnalysisContext) -> AnalyzerResult:
        # 1. Extract JPEG DQT (Define Quantization Table) metadata from single-pass header context
        dqt_tables: dict[str, dict[str, float]] = {}
        luma_mean_q = 0.0
        raw_qtables = ctx.quantization_tables
        if raw_qtables is None:
            with Image.open(BytesIO(ctx.raw_bytes)) as jpeg_hdr:
                raw_qtables = getattr(jpeg_hdr, "quantization", None) or {}
        for tid, table in (raw_qtables or {}).items():
            vals = [int(v) for v in table]
            if not vals:
                continue
            dqt_tables[str(tid)] = {
                "min": float(min(vals)),
                "max": float(max(vals)),
                "mean": round(float(np.mean(vals)), 2),
            }
        if "0" in dqt_tables:
            luma_mean_q = dqt_tables["0"]["mean"]

        if luma_mean_q <= 0:
            q_profile = "unknown"
        elif luma_mean_q <= 12.0:
            q_profile = "high_quality"
        elif luma_mean_q <= 32.0:
            q_profile = "medium_quality"
        else:
            q_profile = "heavy_compression"

        # 2. Bounded multi-quality ghost sweep (aligned to 8x8 blocks when resized)
        work_img = ctx.rgb_image
        owns_work = False
        if max(work_img.size) > _MAX_GHOST_DIM:
            scale = _MAX_GHOST_DIM / max(work_img.size)
            nw = max(64, (int(work_img.width * scale) // 8) * 8)
            nh = max(64, (int(work_img.height * scale) // 8) * 8)
            work_img = work_img.resize((nw, nh), Image.Resampling.BILINEAR)
            owns_work = True

        try:
            orig_arr = np.asarray(work_img, dtype=np.int16)
            h, w, _ = orig_arr.shape
            tile_size = max(16, min(48, min(h, w) // 8))
            rows = h // tile_size
            cols = w // tile_size

            ghost_curve: list[dict[str, float | int]] = []
            tile_errors_per_q: list[np.ndarray] = []

            for q in _GHOST_QUALITIES:
                buf = BytesIO()
                work_img.save(buf, format="JPEG", quality=q, subsampling=0)
                buf.seek(0)
                with Image.open(buf) as recomp:
                    recomp_arr = np.asarray(recomp.convert("RGB"), dtype=np.int16)
                diff = np.abs(orig_arr - recomp_arr).mean(axis=2, dtype=np.float32)
                ghost_curve.append({"quality": q, "mean_error": round(float(diff.mean()), 3)})

                if rows >= 2 and cols >= 2:
                    cropped = diff[: rows * tile_size, : cols * tile_size]
                    tile_means = cropped.reshape(rows, tile_size, cols, tile_size).mean(axis=(1, 3))
                    tile_errors_per_q.append(tile_means)
        finally:
            if owns_work:
                work_img.close()

        best_global_q = min(ghost_curve, key=lambda item: item["mean_error"])["quality"] if ghost_curve else 90
        max_ghost_dip_z = 0.0
        ghost_dip_quality = int(best_global_q)
        outlier_q_tiles = 0
        tile_count = rows * cols if rows >= 2 and cols >= 2 else 0

        if tile_errors_per_q:
            # Farid (2009) JPEG Ghost: for each test quality q, look for local tiles whose
            # recompression error is anomalously LOWER than the image's median error at q
            # (indicating a region previously compressed near quality q).
            for q_val, tile_err in zip(_GHOST_QUALITIES, tile_errors_per_q):
                med = float(np.median(tile_err))
                mad = float(np.median(np.abs(tile_err - med)))
                # Require meaningful baseline error so near-zero Q95 slices don't amplify noise
                if med < 0.8:
                    continue
                dip_z = (med - tile_err) / max(1.4826 * mad, 0.35)
                local_dips = int(np.sum(dip_z >= 3.5))
                peak_dip = float(np.max(dip_z))
                if local_dips > outlier_q_tiles or (local_dips == outlier_q_tiles and peak_dip > max_ghost_dip_z):
                    outlier_q_tiles = local_dips
                    max_ghost_dip_z = peak_dip
                    ghost_dip_quality = int(q_val)

        outlier_ratio = outlier_q_tiles / max(1, tile_count)
        flagged = outlier_q_tiles >= 3 and outlier_ratio >= 0.06 and max_ghost_dip_z >= 4.0

        method = "JPEG DQT header inspection and bounded multi-quality (Q60-Q95) local ghost-dip analysis"
        limitations = (
            "Experimental indicator (0.0 score impact). Single-pass social-media re-encoding, "
            "progressive JPEGs, smooth backgrounds, and high-frequency textures can shift local ghost minima."
        )
        description = (
            f"JPEG structural analysis extracted {len(dqt_tables)} quantization table(s) "
            f"(luma mean step {luma_mean_q:.1f}, profile '{q_profile}') and observed "
            f"{outlier_q_tiles}/{tile_count} locally lower-error ghost tiles at Q{ghost_dip_quality} "
            f"(peak dip {max_ghost_dip_z:.1f}x MAD)."
            if flagged
            else (
                f"JPEG structural analysis extracted {len(dqt_tables)} quantization table(s) "
                f"(luma mean step {luma_mean_q:.1f}, profile '{q_profile}'). Multi-quality ghost sweep "
                f"found lowest mean residual near Q{best_global_q} with no strong localized ghost dip "
                f"(peak dip {max_ghost_dip_z:.1f}x MAD)."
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
                "dqt_table_count": len(dqt_tables),
                "dqt_tables": dqt_tables,
                "luma_mean_q_step": round(luma_mean_q, 2),
                "estimated_quality_profile": q_profile,
                "best_global_ghost_quality": int(best_global_q),
                "ghost_dip_quality": int(ghost_dip_quality),
                "max_ghost_dip_z": round(max_ghost_dip_z, 2),
                "outlier_quality_tiles": outlier_q_tiles,
                "tile_count": tile_count,
                "ghost_curve": ghost_curve,
                "flagged": flagged,
            },
            observations=[
                {
                    "category": "JPEG structural & ghost analysis (experimental)",
                    "status": "suspicious" if flagged else "inconclusive",
                    "evidence_type": "experimental_indicator" if flagged else "unknown",
                    "description": description,
                    "method": method,
                    "limitations": limitations,
                    "score_impact": 0.0,
                }
            ],
            artifacts={},
        )
