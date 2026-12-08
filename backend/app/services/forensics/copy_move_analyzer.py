"""Bounded-resolution block-DCT copy-move (clone) detector (Phase 7.2C, experimental)."""

from __future__ import annotations

from collections import defaultdict
from io import BytesIO

import numpy as np
from PIL import Image, ImageDraw

from app.core.config import get_settings
from app.services.forensics.contracts import AnalyzerResult, ImageAnalysisContext

_MAX_DIM = 512
_BLOCK_SIZE = 16
_STRIDE = 4
_MIN_BLOCK_STD = 8.0
_MIN_SPATIAL_DIST = 24.0
_QUANT_STEP = 12.0
_MAX_DESC_L2 = 2.0
_MAX_BLOCK_MAE = 10.0
_NEIGHBOR_WINDOW = 12
_MIN_CLUSTER_PAIRS = 10


def _dct_basis_16() -> np.ndarray:
    n = _BLOCK_SIZE
    axis = np.arange(n, dtype=np.float32)
    basis = np.cos((2 * axis[:, None] + 1) * axis[None, :] * np.pi / (2 * n))
    basis[:, 0] *= 1.0 / np.sqrt(2.0)
    basis *= np.sqrt(2.0 / n)
    return basis[:, :4].astype(np.float32)  # Keep low-frequency 4x4 subspace


_DCT_4 = _dct_basis_16()
# Zig-zag indices of 8 low-frequency coefficients inside 4x4 (excluding DC [0,0])
_FEATURE_IDX = (1, 4, 8, 5, 2, 3, 6, 9)


class CopyMoveAnalyzer:
    """Detects candidate cloned regions via quantized 2D-DCT block descriptors and shift clustering.

    Experimental indicator only (`score_impact = 0.0`). Operates on a bounded <=512px
    luminance working copy so memory and runtime remain predictable inside worker caps.
    """

    name = "copy_move"
    version = "1.0.0"
    supported_formats = frozenset({"JPEG", "PNG", "WEBP"})
    is_experimental = True

    def is_enabled(self) -> bool:
        return bool(get_settings().VERISHADE_ANALYZER_COPY_MOVE_ENABLED)

    def analyze(self, ctx: ImageAnalysisContext) -> AnalyzerResult:
        gray = ctx.gray_uint8()
        orig_h, orig_w = gray.shape
        if min(orig_h, orig_w) < 64:
            return AnalyzerResult(
                analyzer_name=self.name,
                version=self.version,
                status="unavailable",
                experimental=True,
                summary=f"Image dimensions ({orig_w}x{orig_h}) are too small for copy-move block matching.",
                method="Quantized 16x16 2D-DCT block descriptors with shift-vector clustering",
                limitations="Requires images at least 64x64 pixels.",
            )

        scale = 1.0
        if max(orig_h, orig_w) > _MAX_DIM:
            scale = _MAX_DIM / float(max(orig_h, orig_w))
            nw = max(64, int(round(orig_w * scale)))
            nh = max(64, int(round(orig_h * scale)))
            work_img = Image.fromarray(gray, mode="L").resize((nw, nh), Image.Resampling.BILINEAR)
            try:
                work = np.asarray(work_img, dtype=np.float32)
            finally:
                work_img.close()
        else:
            work = gray.astype(np.float32)

        wh, ww = work.shape
        windows = np.lib.stride_tricks.sliding_window_view(work, (_BLOCK_SIZE, _BLOCK_SIZE))[
            ::_STRIDE, ::_STRIDE
        ]
        ny, nx = windows.shape[:2]
        blocks = windows.reshape(-1, _BLOCK_SIZE, _BLOCK_SIZE)

        ys = np.repeat(np.arange(ny, dtype=np.int32) * _STRIDE, nx)
        xs = np.tile(np.arange(nx, dtype=np.int32) * _STRIDE, ny)

        # Filter flat/low-variance blocks to prevent false positives on blank walls or skies
        stds = blocks.std(axis=(1, 2))
        keep = stds >= _MIN_BLOCK_STD
        blocks = blocks[keep]
        xs = xs[keep]
        ys = ys[keep]

        if blocks.shape[0] < _MIN_CLUSTER_PAIRS * 2:
            return AnalyzerResult(
                analyzer_name=self.name,
                version=self.version,
                status="ok",
                experimental=True,
                summary="Insufficient textured blocks for copy-move self-similarity matching.",
                method="Quantized 16x16 2D-DCT block descriptors with shift-vector clustering",
                limitations="Experimental indicator (0.0 score impact). Flat or low-texture images cannot be reliably tested for cloning.",
                metrics={
                    "working_width": ww,
                    "working_height": wh,
                    "candidate_blocks": int(blocks.shape[0]),
                    "matched_clusters": 0,
                    "matched_pairs": 0,
                    "regions": [],
                    "flagged": False,
                },
                observations=[
                    {
                        "category": "Copy-move detection (experimental)",
                        "status": "inconclusive",
                        "evidence_type": "unknown",
                        "description": "Not enough textured blocks were available for copy-move block matching.",
                        "method": "Quantized 16x16 2D-DCT block descriptors with shift-vector clustering",
                        "limitations": "Experimental indicator (0.0 score impact).",
                        "score_impact": 0.0,
                    }
                ],
                artifacts={},
            )

        # Vectorized 2D-DCT low-frequency 4x4 projection: (N, 4, 4)
        # blocks: (N, 16, 16), _DCT_4: (16, 4)
        coeff = np.einsum("ai,nij,jb->nab", _DCT_4.T, blocks, _DCT_4, optimize=True)
        flat_coeff = coeff.reshape(-1, 16)
        # Quantize AC descriptors using JPEG-scale step for robustness against mild recompression
        features = flat_coeff[:, _FEATURE_IDX] / _QUANT_STEP
        quantized = np.round(features).astype(np.int16)

        # Lexicographic sort of quantized descriptors
        order = np.lexsort(quantized.T[::-1])
        q_sorted = quantized[order]
        f_sorted = features[order]
        b_sorted = blocks[order]
        x_sorted = xs[order]
        y_sorted = ys[order]

        # Compare each sorted block with up to _NEIGHBOR_WINDOW following neighbors
        shift_buckets: dict[tuple[int, int], list[tuple[int, int, int, int]]] = defaultdict(list)
        n_blocks = q_sorted.shape[0]
        for offset in range(1, _NEIGHBOR_WINDOW + 1):
            if offset >= n_blocks:
                break
            diff = f_sorted[:-offset] - f_sorted[offset:]
            l2 = np.sqrt(np.sum(diff * diff, axis=1))
            dx = x_sorted[offset:] - x_sorted[:-offset]
            dy = y_sorted[offset:] - y_sorted[:-offset]
            spatial_dist = np.hypot(dx, dy)

            valid = np.nonzero((l2 <= _MAX_DESC_L2) & (spatial_dist >= _MIN_SPATIAL_DIST))[0]
            if valid.size == 0:
                continue
            # Pixel-domain MAE verification eliminates coincidental low-frequency DCT collisions
            mae = np.mean(np.abs(b_sorted[valid] - b_sorted[valid + offset]), axis=(1, 2))
            valid = valid[mae <= _MAX_BLOCK_MAE]
            for idx in valid:
                x1, y1 = int(x_sorted[idx]), int(y_sorted[idx])
                x2, y2 = int(x_sorted[idx + offset]), int(y_sorted[idx + offset])
                # Canonicalize shift direction so (dx, dy) and (-dx, -dy) merge cleanly
                sdx, sdy = x2 - x1, y2 - y1
                if sdx < 0 or (sdx == 0 and sdy < 0):
                    x1, y1, x2, y2 = x2, y2, x1, y1
                    sdx, sdy = -sdx, -sdy
                bucket_key = (int(round(sdx / 2.0)) * 2, int(round(sdy / 2.0)) * 2)
                shift_buckets[bucket_key].append((x1, y1, x2, y2))

        clusters = [
            (shift, pairs)
            for shift, pairs in shift_buckets.items()
            if len(pairs) >= _MIN_CLUSTER_PAIRS
        ]
        clusters.sort(key=lambda item: len(item[1]), reverse=True)
        clusters = clusters[:5]

        total_pairs = sum(len(pairs) for _, pairs in clusters)
        regions: list[dict[str, float | int]] = []
        artifacts: dict[str, tuple[bytes, str]] = {}

        if clusters:
            inv_scale = 1.0 / scale
            overlay = ctx.rgb_image.copy()
            try:
                overlay.thumbnail((900, 900), Image.Resampling.LANCZOS)
                ov_w, ov_h = overlay.size
                sx = ov_w / float(ww)
                sy = ov_h / float(wh)
                # Darken base image slightly so highlighted clone regions stand out cleanly
                base_arr = (np.asarray(overlay, dtype=np.float32) * 0.45).astype(np.uint8)
                overlay_dark = Image.fromarray(base_arr, mode="RGB")
                draw = ImageDraw.Draw(overlay_dark, "RGBA")

                for idx, (shift, pairs) in enumerate(clusters):
                    xs1 = [p[0] for p in pairs]
                    ys1 = [p[1] for p in pairs]
                    xs2 = [p[2] for p in pairs]
                    ys2 = [p[3] for p in pairs]
                    box1 = (min(xs1), min(ys1), max(xs1) + _BLOCK_SIZE, max(ys1) + _BLOCK_SIZE)
                    box2 = (min(xs2), min(ys2), max(xs2) + _BLOCK_SIZE, max(ys2) + _BLOCK_SIZE)
                    regions.append(
                        {
                            "cluster_index": idx,
                            "matched_pairs": len(pairs),
                            "shift_dx": int(round(shift[0] * inv_scale)),
                            "shift_dy": int(round(shift[1] * inv_scale)),
                            "source_box": [int(round(v * inv_scale)) for v in box1],
                            "target_box": [int(round(v * inv_scale)) for v in box2],
                        }
                    )
                    b1_ov = [int(box1[0] * sx), int(box1[1] * sy), int(box1[2] * sx), int(box1[3] * sy)]
                    b2_ov = [int(box2[0] * sx), int(box2[1] * sy), int(box2[2] * sx), int(box2[3] * sy)]
                    draw.rectangle(b1_ov, fill=(245, 158, 11, 75), outline=(245, 158, 11, 235), width=2)
                    draw.rectangle(b2_ov, fill=(248, 113, 113, 75), outline=(248, 113, 113, 235), width=2)

                buf = BytesIO()
                overlay_dark.save(buf, format="PNG", optimize=True)
                overlay_dark.close()
                artifacts["copy_move_overlay"] = (buf.getvalue(), "image/png")
            finally:
                overlay.close()

        flagged = len(clusters) > 0
        method = "Bounded-resolution (<=512px) 16x16 2D-DCT block matching with shift-vector clustering"
        limitations = (
            "Experimental indicator (0.0 score impact). Repetitive architectural patterns, tiles, "
            "foliage, or watermarks can trigger similar shift clusters; rotated or scaled clones may be missed."
        )
        description = (
            f"Experimental copy-move analysis detected {len(clusters)} shift-vector cluster(s) "
            f"({total_pairs} matched block pairs). Inspect the copy-move overlay to distinguish "
            "potential region cloning from natural repetitive textures."
            if flagged
            else (
                f"Experimental copy-move analysis examined {blocks.shape[0]} textured blocks and found "
                "no coherent translated duplicate clusters. This does not rule out rotated, scaled, or AI-inpainted edits."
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
                "working_width": ww,
                "working_height": wh,
                "candidate_blocks": int(blocks.shape[0]),
                "matched_clusters": len(clusters),
                "matched_pairs": total_pairs,
                "regions": regions,
                "flagged": flagged,
            },
            observations=[
                {
                    "category": "Copy-move detection (experimental)",
                    "status": "suspicious" if flagged else "inconclusive",
                    "evidence_type": "experimental_indicator" if flagged else "unknown",
                    "description": description,
                    "method": method,
                    "limitations": limitations,
                    "score_impact": 0.0,
                }
            ],
            artifacts=artifacts,
        )
