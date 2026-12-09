# VeriShade AI — Scientific Validation & Calibration Methodology (Stage 9.0)

## Purpose

VeriShade AI separates **observed facts**, **algorithmic indicators**, **declared provenance**, and **experimental indicators**. This document records reproducible, quantitative measurements of VeriShade's core and experimental image forensic indicators using deterministic synthetic controls and adversarial hard-negative authentic controls.

> **Important Scope Disclosure:** All numbers below were measured on deterministic synthetic scenes (`seed = 202609`) and controlled manipulations. Synthetic validation measures controlled signal behavior and exposes known failure modes; it does **not** establish equivalent precision or recall on arbitrary wild photographs.

## How to Reproduce

```bash
PYTHONPATH=backend python backend/benchmarks/scientific_validation.py
PYTHONPATH=backend python backend/benchmarks/scientific_validation.py --markdown
```

---

## 1. 64-Bit DCT pHash & 4×16-Bit Band Recall Calibration (`image_similarity.py`)

Evaluated across `40` benign-transform positive pairs (`jpeg_q85`, `jpeg_q60`, `resize_50pct`, `brightness_plus15`, `crop_10pct`) and `28` unrelated negative pairs (`seed = 202609`):

| Threshold `d` | TP | FP | TN | FN | Precision | Recall (TPR) | FPR | F1 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `<= 0` | 5 | 0 | 28 | 35 | 1.0000 | 0.1250 | 0.0000 | 0.2222 |
| `<= 3` | 16 | 0 | 28 | 24 | 1.0000 | 0.4000 | 0.0000 | 0.5714 |
| `<= 5` | 24 | 0 | 28 | 16 | 1.0000 | 0.6000 | 0.0000 | 0.7500 |
| **`<= 8` (active)** | **33** | **0** | **28** | **7** | **1.0000** | **0.8250** | **0.0000** | **0.9041** |
| `<= 10` | 34 | 0 | 28 | 6 | 1.0000 | 0.8500 | 0.0000 | 0.9189 |
| `<= 12` | 35 | 3 | 25 | 5 | 0.9211 | 0.8750 | 0.1071 | 0.8975 |
| `<= 16` | 36 | 3 | 25 | 4 | 0.9231 | 0.9000 | 0.1071 | 0.9114 |

### Per-Transform Sensitivity
- `resize_50pct`: `min_d = 0`, `median_d = 3.0`, `max_d = 6`
- `jpeg_q85`: `min_d = 0`, `median_d = 3.0`, `max_d = 8`
- `brightness_plus15`: `min_d = 0`, `median_d = 4.0`, `max_d = 10`
- `jpeg_q60`: `min_d = 2`, `median_d = 4.0`, `max_d = 12`
- `crop_10pct`: `min_d = 0`, `median_d = 16.0`, `max_d = 26` — **known limitation:** global DCT pHash degrades sharply under geometric cropping.

### 4×16-Bit Band Indexing Recall
- **`d <= 3` (pigeonhole guaranteed):** `1.0000` (`16/16` pairs)
- **`d = 4..8` (empirical, not guaranteed):** `1.0000` (`17/17` pairs on this corpus)

**Calibration Conclusion:** The active threshold `d <= 8` sits below the onset of unrelated-pair false positives (`d >= 12` on this corpus) while preserving strong recall for resizing, recompression, and brightness shifts. Cropping and rotation remain explicit documented limitations.

---

## 2. Core Score-Bearing JPEG ELA (`ela_analyzer.py`)

Measured on `6` standard authentic JPEGs, `5` hard-negative authentic controls, and `6` controlled Q60-in-Q95 spliced JPEGs (`seed = 202609`):

- **Standard authentic FPR:** `0.0000` (`0/6`)
- **Hard-negative authentic FPR:** `0.0000` (`0/5` across `mixed_texture`, `periodic_grid`, `high_contrast_edges`, `social_resave`, `high_iso_noise`)
- **Controlled Q60-in-Q95 splice TPR:** `0.0000` (`0/6`)
- **Median latency:** `210.81 ms`

**Scientific Finding:** Single-quality Q90 ELA detects locally *elevated* recompression error (e.g., an uncompressed or newly rendered patch pasted into a lower-quality JPEG), and does **not** reliably detect a *lower-quality* (Q60) patch pasted into a higher-quality (Q95) host. This confirms why VeriShade treats ELA strictly as a low-weight indicator with explicit limitations rather than a manipulation detector.

---

## 3. Experimental Analyzers — Hard-Negative Authentic Stress Test (`score_impact = 0.0`)

Measured across the `5` adversarial authentic controls (`mixed_texture`, `periodic_grid`, `high_contrast_edges`, `social_resave`, `high_iso_noise`):

| Analyzer | Hard-Negative FP | Total Controls | Hard-Negative FPR | Production Default | Trust-Score Impact |
|---|---:|---:|---:|---|---:|
| `noise_residual` | 0 | 5 | `0.0000` | Enabled (`experimental`) | `0.0` |
| `jpeg_dqt_ghost` | 0 | 5 | `0.0000` | Enabled (`experimental`) | `0.0` |
| `copy_move` | 3 | 5 | `0.6000` | **Disabled (`false`)** | `0.0` |

**Scientific Finding:** `copy_move` triggered false positives on `3/5` authentic hard negatives (`mixed_texture`, `periodic_grid`, `high_contrast_edges`), quantitatively confirming why `VERISHADE_ANALYZER_COPY_MOVE_ENABLED` must remain `false` by default and why all three experimental analyzers must remain strictly isolated at `score_impact = 0.0`.


---

## 4. Stage 9.1 — Reproducible Statistical Benchmarking & Dataset Governance

Reproduce:

```bash
PYTHONPATH=backend python backend/benchmarks/statistical_benchmark.py --markdown
PYTHONPATH=backend python backend/benchmarks/statistical_benchmark.py --compare baseline.json candidate.json
```

### Measured Evaluation Split (`exp_d02af7a67fd02b59`, `seed = 2026091`, `evaluation_status = exploratory_synthetic`)
- **Dataset Manifest SHA-256:** `6c2335673b8f950f0c7747c28455662de822b3c16906ef7b571b4ea37e640793`
- **Splits:** Disjoint `calibration` (`n = 21`) and `evaluation` (`n = 21`), `leakage_free = True`, `independent_external_samples = 0` (no copyrighted external corpus bundled).

| Analyzer | TPR (95% Wilson CI) | FPR (95% Wilson CI) | Hard-Neg FPR | Specificity | F1 | Score Impact |
|---|---|---|---|---|---:|---:|
| `ela_core_jpeg` | `1.0 [0.6756, 1.0]` | `0.0 [0.0, 0.2281]` | `0.0000` | `1.0000` | `1.0000` | `-0.08` |
| `noise_residual` | `1.0 [0.6756, 1.0]` | `0.0 [0.0, 0.2281]` | `0.0000` | `1.0000` | `1.0000` | `0.0` |
| `jpeg_dqt_ghost` | `0.0 [0.0, 0.3244]` | `0.0 [0.0, 0.2281]` | `0.0000` | `1.0000` | `0.0000` | `0.0` |
| `copy_move` | `0.0 [0.0, 0.3244]` | `0.2308 [0.0818, 0.5026]` | `0.6000` | `0.7692` | `0.0000` | `0.0` |

### pHash Candidate Generation vs Final Classification (`d <= 8`, 24-image synthetic gallery)
- **Candidate generation:** `1.04 / 24` mean candidates (`95.67%` reduction); `d <= 3` band recall `1.0000` (`5/5`).
- **Final indexed classification:** `TPR = 0.8333`, `FPR = 0.3333`, `Precision = 0.7143`, `F1 = 0.7692` — demonstrating that structurally similar synthetic scenes can collide in 64-bit DCT pHash even at `d <= 8`, reinforcing that perceptual similarity is never proof of common origin.
