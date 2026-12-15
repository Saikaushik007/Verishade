# VeriShade AI — Independent Forensic Validation Framework (Phase 11, Stage 11.0)

## 1. Purpose & Scientific Principles

Stage 11.0 establishes a reproducible, read-only forensic validation framework (`backend/benchmarks/validation_framework.py`) that evaluates VeriShade's existing analyzers against documented datasets **without** modifying production trust scores, verdicts, or original evidence files (`trust_score_impact = 0.0`).

- **Strict Corpus Separation:** Every manifest explicitly tags `source_kind` as `independent_external`, `user_supplied`, or `internal_synthetic`. Synthetic fixtures are never mixed with independent external benchmark claims.
- **No Ground-Truth Conflation:** Metadata inconsistencies, ELA responses, pHash matches, and C2PA declarations are evaluated as individual signals—never treated as ground truth or proof of authenticity/manipulation.

## 2. Dataset Selection, Licensing & Governance

- **CASIA v2.0 / Columbia Uncompressed / CoMoFoD / NIST OpenMFC / GenImage:** Supported as `user_supplied` or `independent_external` corpora when locally downloaded by the investigator with documented `source_url`, `citation`, `license_id`, `usage_restrictions`, and `acquisition_date`.
- **CI Policy:** VeriShade CI never downloads copyrighted or restricted external datasets; CI runs deterministic unit and integration tests using small `internal_synthetic` fixtures.

## 3. Leakage-Resistant Split Rules

- `generate_leakage_resistant_splits()` groups samples by `source_group_id` (falling back to `sha256` with an explicit `leakage_disclosures` warning when `source_group_id` is absent) so transformed variants of the same original image never cross `train`/`validation`/`test` boundaries.
- Detects and discloses exact SHA-256 duplicates and 64-bit pHash near-duplicates (`d <= 8`), and excludes `ambiguous` or `missing` labels.

## 4. Metrics & Reproducibility

- Reports `tp`, `fp`, `tn`, `fn`, `precision`, `recall`, `specificity`, `f1`, `balanced_accuracy`, `roc_auc`, `pr_auc`, `confusion_matrix`, and 95% Wilson score confidence intervals (`wilson_ci`), returning `None` when denominators are zero or single-class.
- Every run emits a deterministic `experiment_sha256` binding `dataset_manifest_sha256`, `split_manifest_sha256`, `seed`, `software_version`, and `thresholds`.
