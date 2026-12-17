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

## Stage 11.1 validation CLI

`PYTHONPATH=backend python backend/benchmarks/run_validation.py --help` describes the read-only CLI. Supply either a Stage 11.0 manifest JSON (`--manifest`) or a `DatasetRegistryEntry` JSON (`--registry`) and an optional labels JSON keyed by dataset-relative path. Each label value may contain `label`, `manipulation_category`, and `source_group_id`; allowed labels are those in the Stage 11.0 schema. Missing/ambiguous labels are excluded by its split builder. Manifest integrity is checked before evaluation. Synthetic corpora require `--allow-synthetic` and remain marked `internal_synthetic` in the output.

Example for a locally prepared dataset:

```powershell
$env:PYTHONPATH = "backend"
python backend/benchmarks/run_validation.py `
  --dataset-root .\my-local-corpus `
  --registry .\my-dataset-registry.json `
  --labels .\my-labels.json `
  --analyzers ela metadata `
  --partition test --seed 42 --ela-threshold 0.5 `
  --output-json .\reports\experiment.json `
  --output-markdown .\reports\experiment.md
```

A registry entry must document source URL, citation, license/usage terms, acquisition details, inclusion/exclusion criteria, and limitations. The CLI does not fetch datasets or certify that a user-supplied license statement is valid; users must establish permitted use and ground-truth provenance before evaluating. Keep data in its authorized local location. Generated manifest includes hashes and metadata, not image copies.

Supported score evaluation currently maps Stage 11.0's ELA score to manipulated when it meets the explicit research threshold; this is an evaluation convention, not a production verdict. Metadata analysis is emitted as descriptive-only because its API returns EXIF observations, not a calibrated binary score. `stage11` is an alias for the Stage 11.0 evaluation harness. Outputs include dataset identity/classification, split/exclusion and duplicate disclosures, per-format ELA metrics, threshold source, reproducibility configuration hash, registry schema version, and `trust_score_impact: 0.0`. The production validation registry contains signal cards and drift gates, not a persisted experiment catalog; Stage 11.1 does not mutate it or alter production thresholds.

The Stage 11.0 split builder exposes one held-out test partition plus train/validation partitions; it does not stratify by manipulation class. This CLI preserves that split contract and reports format-stratified measurements from the harness. It does not claim category/resolution-stratified metrics. Invalid image analysis failures remain counted by the Stage 11.0 harness; users should inspect them before interpreting metrics. No external corpora or results are bundled, and a successful run is not independent scientific validation.

### Manifest artifacts and exit codes (Stage 11.1)

When creating a manifest, pass `--manifest-output .\dataset-manifest.json`. The file is a JSON wrapper with `schema_version: "11.0.0"` and the complete Stage 11.0 manifest (`registry`, `items`, `file_count`, `manifest_sha256`, `generated_at`). It can be supplied later with `--manifest` and is rechecked against all dataset file hashes before evaluation. Existing manifest/report outputs are refused; the CLI never overwrites them. Use a fresh path for each run.

Stable CLI exit codes: `0` evaluation/report success; `2` invalid CLI syntax or configuration (argparse uses 2 for invalid choices); `3` missing dataset/input file; `4` manifest integrity verification failure; `5` reserved unsupported analyzer/evaluation mode (currently analyzer choices are rejected by argparse with 2); `6` runtime evaluation or report-writing failure. Errors are written to stderr with the operation identified. No file contents are printed.

Example manifest generation and evaluation:

```powershell
python backend/benchmarks/run_validation.py --dataset-root .\my-local-corpus --registry .\registry.json --labels .\labels.json --manifest-output .\dataset-manifest.json --output-json .\reports\experiment.json --output-markdown .\reports\experiment.md
```

To reload and verify the persisted artifact in a later run, provide `--manifest .\dataset-manifest.json` and new, unused report output paths.

Binary evaluation labels are deliberately restricted to recognized `authentic`/`real`/`unaltered` (negative) and `manipulated`/`tampered`/`forged` (positive) values. Other Stage 11.0 labels, including `ai_generated`, `recompressed`, missing, ambiguous, and unrecognized values, are excluded from this ELA binary path with an explicit exclusion reason; they are not silently treated as manipulated. Persisted manifests retain their original source labels.

Stage 11.1 first groups records by connected components over source-group IDs and exact SHA-256 nodes. Thus exact duplicate bytes are guaranteed to remain within one split, including transitive links where a source group connects multiple duplicate hashes. pHash near-duplicate pairs remain warnings only. The report's `experiment_config_sha256` and Stage 11.0 `experiment_sha256` are deterministic identity fields; `generated_at` and `evaluated_at` are run metadata and intentionally vary.

## Stage 11.2 multi-signal evaluation and registry evidence

`evaluate_multi_signal_split()` evaluates signals independently and records a contract, status, counts, and limitations for each. ELA is the only signal with binary metrics, using the established Stage 11.1 authentic/manipulated convention and threshold. EXIF metadata is descriptive coverage by original ground-truth category; missing EXIF is not treated as manipulation. pHash reports within-source-group pair distances under the configured Hamming threshold and cross-group matches as retrieval observations, never as authorship or manipulation classifications. C2PA uses the offline verifier and reports manifest availability, validation state, signature state, signer trust, and declaration counts separately; declarations are not treated as truth. Unsupported, unavailable and missing observations are disclosed rather than scored as negative.

The Stage 11.1 CLI accepts `--multi-signal` to include these results and an additive validation-card evidence section. The registry adapter (`adapt_experiment_manifests`) accepts only manifests with recognized `source_kind` and SHA-256-shaped dataset and experiment identities. It emits each source class as a separate evidence record (`external_experiment`, `synthetic_baseline`, or `user_supplied_experiment`) and performs no combined averages or production-score writes. Existing analyzer cards and consumers retain their prior fields. Every adapted record has `trust_score_impact: 0.0`.

Current Stage 11.2 evidence is local implementation and synthetic/unit-test execution only. No independent external corpus evaluation is included or claimed. Metadata consistency remains descriptive because there is no validated binary prediction rule. pHash retrieval measurements depend on supplied source grouping, and C2PA availability/signature status does not prove assertion truth or authenticity.
