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

---

## 5. Stage 9.2 — Forensic Robustness & Real-World Generalization

Reproduce:

```bash
PYTHONPATH=backend python backend/benchmarks/robustness_benchmark.py --markdown
PYTHONPATH=backend python backend/benchmarks/robustness_benchmark.py --compare baseline.json candidate.json
```

### Transformation Methodology & Provenance Governance
- **Engine:** `backend/benchmarks/image_transforms.py` applies deterministic, parameterized transformations (`jpeg_recompress`, `repeated_jpeg`, `resize`, `crop`, `screenshot_like`, `color_adjust`, `metadata_strip`, `metadata_preserve`, and multi-step chains) while keeping source bytes immutable and recording `source_sha256`, `output_sha256`, dimensions, format, `content_alteration_class` (`content_preserving`, `perceptual_lossy`, `geometric_content_altering`), and `chain_signature`.
- **Lineage & Leakage Integrity:** `backend/benchmarks/robustness_benchmark.py` tracks `parent_sample_id` and `root_original_id` on every sample and rejects cross-split lineage leakage (a transformed derivative of a calibration original cannot enter evaluation). Transformed derivatives are never counted as independent originals.
- **Explicit Evaluation Status Taxonomy:**
  - `exploratory_synthetic` — assigned whenever any synthetic sample is present (active for default runs; `independent_external_samples = 0`).
  - `curated_evaluation` — requires zero synthetic samples and curated/audited provenance.
  - `independent_external_evaluation` — requires 100% independently sourced, licensed external samples with leakage-free splits.

### Measured Evaluation Split (`exp92_0539ba7653e9b4d1`, `seed = 2026092`, `evaluation_status = exploratory_synthetic`)
- **Dataset Manifest SHA-256:** `7c699eecc9f8aa6604f53ad48e80eba0f39305b529a2e9551e2fd91dba5acfa6`
- **Sample Composition:** `30` disjoint synthetic originals (`15` calibration, `15` evaluation: `5` standard authentic + `5` hard-negative authentic + `5` noise-splice positives), `180` total manifest entries across `11` conditions, `leakage_free = True`, `independent_external_samples = 0`.

#### Analyzer Robustness by Transformation Condition (Sample-Level: `n = 5` positives, `n = 10` negatives per condition)
> **Low-Sample CI Note:** With `n = 5` positives per condition, a `1.0` (`5/5`) TPR carries a wide 95% Wilson CI of `[0.5655, 1.0]`, and a `0.0` (`0/5`) TPR carries `[0.0, 0.4345]`. With `n = 10` negatives, `0.0` (`0/10`) FPR carries `[0.0, 0.2775]`, and `0.8` (`8/10`) FPR carries `[0.4902, 0.9433]`. These exploratory synthetic counts do **not** imply real-world generalization.

| Condition | Alteration Class | ELA TPR / FPR | Noise-Res TPR / FPR | JPEG Ghost TPR / FPR | Copy-Move TPR / FPR |
|---|---|---|---|---|---|
| `original` | `content_preserving` | `1.0 / 0.0` | `1.0 / 0.0` | `0.0 / 0.0` | `0.0 / 0.3` |
| `jpeg_q85` | `content_preserving` | `1.0 / 0.0` | `1.0 / 0.0` | `0.0 / 0.0` | `0.0 / 0.4` |
| `jpeg_q60` | `perceptual_lossy` | `0.0 / 0.0` | `1.0 / 0.0` | `0.0 / 0.0` | `0.0 / 0.3` |
| `resize_75pct` | `perceptual_lossy` | `1.0 / 0.0` | `1.0 / 0.0` | `0.0 / 0.0` | `0.0 / 0.4` |
| `crop_10pct` | `geometric_content_altering` | `1.0 / 0.0` | `1.0 / 0.0` | `0.0 / 0.0` | `0.0 / 0.3` |
| `screenshot_like_png` | `perceptual_lossy` | `N/A (15)` | `1.0 / 0.0` | `N/A (15)` | `0.0 / 0.3` |
| `color_shift` | `perceptual_lossy` | `1.0 / 0.0` | `1.0 / 0.0` | `0.0 / 0.0` | `0.0 / 0.4` |
| `metadata_strip` | `content_preserving` | `1.0 / 0.0` | `1.0 / 0.0` | `0.0 / 0.0` | `0.0 / 0.3` |
| `metadata_preserve` | `content_preserving` | `1.0 / 0.0` | `1.0 / 0.0` | `0.0 / 0.0` | `0.0 / 0.3` |
| `repeated_jpeg_85_70` | `perceptual_lossy` | `0.0 / 0.0` | `1.0 / 0.1` | `0.0 / 0.0` | `0.0 / 0.8` |
| `chain_resize_recompress_strip` | `perceptual_lossy` | `0.0 / 0.0` | `1.0 / 0.0` | `0.0 / 0.0` | `0.0 / 0.3` |

#### pHash Candidate Retrieval vs Final Classification (Query-Level: `d <= 8`, 20-image gallery, 10 eligible pos / 10 neg queries, 0 excluded)
- **Strict Candidate Recall:** `target_in_candidates / eligible_positive_queries` (all 10 eligible positive queries in denominator; empty candidate sets count as misses; reported with 95% Wilson CI).
- **Conditional `d <= 3` Band Recall:** `d_le_3_hits / d_le_3_eligible` (strictly conditional on the subset of positive queries whose transformed Hamming distance satisfies `d <= 3`, verifying the 4×16-bit pigeonhole invariant only on that subset).

| Condition | Median `d` (Max `d`) | Strict Cand Recall (`hits/elig`, 95% CI) | Cond. `d <= 3` Recall (`hits/d<=3`) | Mean Cands | Indexed TPR | Indexed FPR | Indexed F1 |
|---|---:|---|---|---:|---:|---:|---:|
| `original` | `0.0` (`0`) | `1.0 (10/10, [0.7225, 1.0])` | `1.0 (10/10)` | `0.85` | `1.0` | `0.3` | `0.8695` |
| `jpeg_q85` | `5.0` (`8`) | `0.8 (8/10, [0.4902, 0.9433])` | `1.0 (2/2)` | `0.70` | `0.8` | `0.3` | `0.7619` |
| `jpeg_q60` | `5.0` (`14`) | `0.9 (9/10, [0.5958, 0.9821])` | `1.0 (2/2)` | `0.75` | `0.7` | `0.1` | `0.7778` |
| `resize_75pct` | `5.0` (`10`) | `0.8 (8/10, [0.4902, 0.9433])` | `1.0 (3/3)` | `0.75` | `0.8` | `0.3` | `0.7619` |
| `crop_10pct` | `13.0` (`20`) | `0.6 (6/10, [0.3127, 0.8318])` | `N/A (0/0)` | `0.80` | `0.3` | `0.2` | `0.4000` |
| `screenshot_like_png` | `4.0` (`8`) | `0.9 (9/10, [0.5958, 0.9821])` | `1.0 (4/4)` | `0.80` | `0.9` | `0.3` | `0.8182` |
| `color_shift` | `7.0` (`10`) | `0.8 (8/10, [0.4902, 0.9433])` | `1.0 (4/4)` | `0.75` | `0.7` | `0.3` | `0.7000` |
| `metadata_strip` | `0.0` (`2`) | `1.0 (10/10, [0.7225, 1.0])` | `1.0 (10/10)` | `0.85` | `1.0` | `0.3` | `0.8695` |
| `metadata_preserve` | `0.0` (`2`) | `1.0 (10/10, [0.7225, 1.0])` | `1.0 (10/10)` | `0.85` | `1.0` | `0.3` | `0.8695` |
| `repeated_jpeg_85_70` | `8.0` (`12`) | `0.8 (8/10, [0.4902, 0.9433])` | `1.0 (2/2)` | `0.70` | `0.7` | `0.2` | `0.7369` |
| `chain_resize_recompress_strip` | `4.0` (`10`) | `0.9 (9/10, [0.5958, 0.9821])` | `1.0 (2/2)` | `0.70` | `0.8` | `0.3` | `0.7619` |

### Key Failure Modes & Generalization Disclosures
- **ELA recompression collapse:** `ela_core_jpeg` TPR drops from `1.0` to `0.0` under `jpeg_q60`, `repeated_jpeg_85_70`, and `chain_resize_recompress_strip` because uniform low-quality re-encoding erases local Q90 error-level contrast.
- **Copy-move recompression instability:** `copy_move` FPR escalates from `0.30` on originals to `0.80` (`8/10`) under `repeated_jpeg_85_70`, further confirming that `VERISHADE_ANALYZER_COPY_MOVE_ENABLED` must remain `false` by default and all experimental analyzers must remain at `score_impact = 0.0`.
- **pHash geometric sensitivity:** `crop_10pct` shifts median Hamming distance from `0.0` to `13.0` and drops indexed TPR from `1.0` to `0.3`.
- **Synthetic vs real-world boundary:** `screenshot_like_png` is a synthetic rescale/PNG/metadata-strip approximation and does **not** represent genuine OS/browser screenshots or real social-media transcoding pipelines. Real-world generalization requires an independently sourced, properly licensed external evaluation corpus.

---

## 6. Stage 9.3 — Independent Evaluation Corpus Governance & Controlled Ingestion

> **Status Disclosure:** Stage 9.3 implements the governance schema, offline ingestion validator, and fail-closed benchmark eligibility pathway. **No actual external real-world corpus has been acquired or bundled.** All production benchmark numbers in this document remain `exploratory_synthetic` (`independent_external_samples = 0`). Automated metadata checks are a **technical fail-closed gate, not legal verification** — human legal and compliance review is still required before relying on any external license or authorization reference.

### Corpus Registration & Licensing Rules (`backend/benchmarks/corpus_governance.py`)
Every external corpus submitted for evaluation must supply an auditable `CorpusRegistration` record including:
- Stable `dataset_id`, `dataset_version`, `dataset_name`, `source_organization`, `source_reference`, `acquisition_date` (`YYYY-MM-DD`), `maintainer`, `description`, `intended_evaluation_scope`, and `registered_at`.
- Explicit `license_id` and `license_reference`. Missing, ambiguous, or disallowed values (`unknown`, `unlicensed`, `publicly-accessible`, `scraped`, `all-rights-reserved`, etc.) fail closed.
- Explicit `permitted_uses` (`research`, `evaluation`, `modification`, `redistribution`):
  - `evaluation` must be explicitly present; research availability alone does **not** authorize evaluation or redistribution.
  - `redistribution_allowed = true` requires `redistribution` in `permitted_uses`.
- Required `attribution_text` when `attribution_required = true`, and `consent_evidence_reference` when `consent_required = true`.
- Expiration enforcement (`access_expires_at`) and automated secret/credential pattern rejection.

### Controlled Offline Ingestion & Rejection Behavior
- Operates strictly offline on caller-supplied `CorpusSampleRecord` inputs or local JSON manifests (`load_corpus_from_manifest_file`); remote URLs and path traversal (`..`) are rejected.
- Reuses Stage 9.2 image safety validation (`MAX_INPUT_BYTES`, `MAX_IMAGE_PIXELS`, `SUPPORTED_INPUT_FORMATS`) and lineage/leakage guards (`detect_lineage_leakage`).
- Computes SHA-256 hashes (verifying optional `expected_sha256`), tracks `parent_sample_id` and `root_original_id`, and rejects cross-split derivative leakage, duplicate content across different IDs, cycles, orphans, and invalid splits.
- Explicitly accounts for **eligible**, **rejected** (with per-sample failure reasons), and **excluded** (with explicit upstream exclusion reason) samples; invalid records are never silently dropped.

### Benchmark Eligibility Derivation (Fail-Closed)
`run_governed_robustness_benchmark()` derives `evaluation_status` strictly from verified governance and manifest evidence:
- `exploratory_synthetic` — assigned to any synthetic corpus (even if all metadata fields are valid; synthetic datasets can never become externally validated).
- `external_corpus_pending_validation` — assigned when an external corpus fails governance/licensing, has unresolved rejected samples, fails lineage/leakage checks, or has zero eligible evaluation samples; **no external generalization metrics are computed**.
- `external_evaluation_eligible` — assigned only when governance passes, `leakage_free = True`, `rejected = 0`, and eligible `evaluation`-split samples exist.

### Reproducible Offline Usage (Test Fixtures Only)
```bash
PYTHONPATH=backend python -m pytest backend/tests/test_stage9_3_corpus_governance.py -v
PYTHONPATH=backend python backend/benchmarks/robustness_benchmark.py --corpus-manifest path/to/local_fixture_manifest.json
```

---

## 7. Stage 9.4 — Forensic Validation Cards, Calibration Drift Gate & Investigator Transparency

### Validation Cards & Calibration Drift Gate (`backend/benchmarks/validation_registry.py`)
- **`build_validation_cards()`** produces per-analyzer structured cards strictly separating runtime configuration (`tier`, `enabled`, `trust_score_impact`, `enabled_implies_validated = False`), experimentally measured results (preserving `experiment_id`, `dataset_id`, `manifest_sha256`, sample counts, and Wilson 95% CIs), external evaluation eligibility, and documented failure modes. Missing benchmark inputs yield an explicit `evidence_state = "unavailable"` state rather than fabricated metrics.
- **`evaluate_calibration_drift()`** enforces fail-closed regression gating across compatible Stage 9.1, 9.2, or 9.3 reports:
  - Reuses Stage 9.1 `_validate_comparison_compatibility()` (rejecting mismatched `schema_version`, `manifest_sha256`, `dataset_id`, or `evaluation_status`).
  - Never treats missing FPR/TPR metrics or zero denominators as `0.0` (fails closed with `status = "incomplete_metrics"`).
  - CLI exit codes: `0` (passed), `1` (incompatible/malformed input, empty `stdout`), `2` (FPR regression, TPR degradation, or missing required metric, JSON report on `stdout`).

```bash
PYTHONPATH=backend python backend/benchmarks/validation_registry.py --cards
PYTHONPATH=backend python backend/benchmarks/validation_registry.py --check-drift baseline.json candidate.json
```

### Read-Only Investigator Transparency (`GET /api/v1/forensics/validation-summary`)
- Authenticated via `get_current_user` (unauthenticated requests return `401`).
- Performs zero runtime benchmark execution, zero local filesystem reads, and zero trust-score modifications.
- Surfaced directly in the investigator workspace via the **Validation & limits** drawer (`frontend/src/components/ValidationSummaryDrawer.jsx`), distinguishing `Core` vs `Experimental`, `Enabled` vs `Disabled`, `Evaluated (measured_synthetic)` vs `Not evaluated / unavailable`, synthetic vs external evidence (`independent_external_samples = 0`), and documented failure modes.

---

## 8. Stage 9.5 — Offline Export Transparency & CI Calibration Drift Protection

### Offline Artifact Disclosures
- **PDF Forensic Reports (`backend/app/services/report.py`)**: Every exported PDF includes a **Scientific Validation & Signal Limitations** section sourced from `get_forensic_validation_summary()`, displaying `overall_evaluation_status`, `independent_external_samples`, per-analyzer tier/runtime/score-impact, and documented failure modes (with XML escaping and explicit unavailable fallback). Trust scores, verdicts, and evidence chains are unchanged.
- **Portable Evidence Packages (`backend/app/services/evidence_package.py`)**: Every exported ZIP includes `validation_disclosure.json` (`role = "validation_disclosure"`, `content_type = "application/json"`) registered in `manifest.json` with exact SHA-256 digest and byte size. Offline verification via `scripts/verify_evidence_package.py` remains standard-library-only and detects any tampering or deletion of `validation_disclosure.json`.

### Automated CI Calibration Drift Gate (`.github/workflows/ci.yml`)
- **Committed Baseline**: `backend/benchmarks/baselines/stage9_1_synthetic_baseline.json` stores the versioned Stage 9.1 `exploratory_synthetic` baseline (`seed = 2026091`, `independent_external_samples = 0`).
- **CI Execution**: On every push and PR, the Backend CI job generates a fresh Stage 9.1 candidate report, runs `validation_registry.py --check-drift` against the committed baseline (failing on incompatible metadata/manifests, missing/non-finite metrics, or FPR/TPR regressions), and verifies that a controlled simulated FPR regression exits with code `2`.
- **Scientific Limitation**: Passing the CI synthetic drift gate guards against code regressions on controlled synthetic controls; it does **not** establish real-world external generalization.

---

## 9. Stage 9.6 — Level 2 Ed25519 Portable Evidence Package Signing & Offline Verification

### Opt-In Signing & Key Hygiene (`backend/app/services/package_signing.py`)
- **Default Level 1 Preservation**: When neither `VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_PEM` (`SecretStr`) nor `VERISHADE_PACKAGE_SIGNING_PRIVATE_KEY_FILE` is set, exports preserve exact Level 1 behavior (`integrity_level = "level_1_sha256"`, `signature = None`).
- **Level 2 Mode (`integrity_level = "level_2_ed25519"`)**: When a PKCS#8 Ed25519 private key is configured, export signs the exact canonical UTF-8 bytes of `manifest.json` using RFC 8032 Ed25519 and writes a detached `manifest.sig` envelope alongside `manifest.json` (plus `X-VeriShade-Integrity-Level` and `X-VeriShade-Signing-Key-SHA256` response headers).
- **Fail-Closed Key Handling**: Malformed, encrypted, conflicting, or non-Ed25519 configured keys abort export with HTTP `500` without leaking key bytes/paths and never silently downgrade to unsigned Level 1.

### Standard-Library-Only Offline Verification (`scripts/verify_evidence_package.py`)
- Implements canonical pure-Python RFC 8032 Section 5.1 / Section 5.1.3–5.1.7 Ed25519 signature verification and RFC 8410 Ed25519 SPKI PEM parsing using **only the Python standard library** (`hashlib.sha512`, modular integer arithmetic, zero third-party or network dependencies), verified against official RFC 8032 Section 7.1 test vectors and cross-checked against PyCA `cryptography`.
- **Exact Ed25519 Acceptance Policy**: Enforces the non-cofactored RFC 8032 Section 5.1.7 verification equation (`[S]B == R + [h]A`), canonical scalar `0 <= S < L`, canonical coordinates (`y < p`, `x = 0 && sign = 1` rejected, on-curve check), and strict small-order/identity rejection (`[8]P == O`) for **both** public key `A` and commitment `R` (hardened beyond minimal RFC 8032 to reject mixed-order `A` + small-order `R` torsion edge cases, aligned with `libsodium` / `ed25519-dalek::verify_strict`).
- **Strict Parsing & Downgrade Protection**: Enforces single-block canonical PEM parsing, duplicate/NaN-free JSON parsing with exact schema keys, canonical 64-byte signature base64 encoding, and fails closed whenever `--public-key` or `--require-signature` is supplied against an unsigned Level 1 package (`unsigned_package`), when `--public-key` is omitted on a Level 2 package (`unverified_no_public_key`), or when public keys mismatch (`public_key_mismatch`).

```bash
python scripts/verify_evidence_package.py package.zip --public-key exporter_public.pem --require-signature --json
```

### Non-Authenticity Disclosure
An Ed25519 package signature attests **solely** that `manifest.json` has not changed since signing by the holder of the corresponding private key; verify key ownership out of band. It does **not** prove original media authenticity, authorship, source identity, or legal chain-of-custody.

---

## 10. Stage 9.8 — Case-Level Forensic Dossier PDF (`backend/app/services/case_report.py`)

- **Authenticated Owner-Scoped Endpoint (`GET /api/v1/cases/{case_id}/report`)**: Generates a bounded ReportLab PDF dossier for active (`open`, `in_review`, `closed`) owned cases while returning `404` + `case.access_denied` audit logs for foreign-owner access and `400` for archived cases.
- **Bounded Reuse & Safe Rendering**: Consolidates case metadata, active retention-hold state, deterministically bounded evidence inventory (`MAX_DOSSIER_INVESTIGATIONS`), Stage 8.2 Evidence Graph summary, Stage 8.4 Forensic Timeline authority breakdown & chronology cues, Stage 9.4–9.5 scientific calibration disclosures, and public Stage 9.6–9.7 package-signing status (never accessing or embedding private keys). Strips ASCII control characters, escapes XML before `Paragraph(...)` rendering, discloses section truncation (`Showing top M of N`), returns `X-VeriShade-Report-SHA256`, and records a fail-closed `case.download_report` audit event.
- **Forensic Boundary**: Read-only with zero `trust_score` mutation. Summarizes investigative signals and correlations only; does not establish original media authenticity, creator identity, or legal chain of custody.
