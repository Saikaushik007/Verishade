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

## Stage 11.3: external dataset intake and reproducible execution

The external dataset research catalog is `backend/benchmarks/external_dataset_catalog.json`. It records the source, publication, terms reviewed, known limitations, acquisition state, and signal eligibility. The selected candidate is **COVERAGE**, for a narrowly scoped pHash similarity retrieval investigation only. The author-maintained [repository](https://github.com/wenbihan/coverage) describes 100 original/forged pairs, masks, and tampering-factor annotations; it states that the data is copyrighted and may only be used for non-commercial research, and it records a correction to original/tempered labels dated 2017-09-27. It grants no general redistribution permission. Stage 11.3 had not acquired or evaluated the dataset; Stage 11.5's actual acquisition and finite-corpus results are recorded below.

The Columbia splicing corpus is retained as an alternative research candidate, not as the selected signal benchmark: its official page describes 1,845 fixed-size 128x128 blocks with 933 authentic and 912 spliced labels, and research-only/no-redistribution terms. Blocks from shared photographs must be grouped by verified source-photo lineage before splitting. The published examples include BMP blocks, while this build's ELA contract only scores JPEG. CASIA is not selected because this review did not establish current authoritative acquisition and license terms. The catalog records that unresolved status rather than relying on mirrors.

No script downloads data or accesses gated links. Obtain data directly under its current terms, keep it in an access-controlled local directory, and do not commit it. For the Stage 11.1 multi-signal report, start with `backend/benchmarks/external_datasets/coverage_registry.example.json` and `coverage_labels.example.json`; replace every placeholder with facts from the exact acquired archive. For the Stage 11.4 pair-level pHash study, also complete `coverage_pair_map.example.json` with all 100 verified pair identities, labels, image/mask paths and SHA-256 values, archive path and SHA-256, actual acquisition details, terms review date, and confirmation that the corrected release was obtained. The runner checks integrity but cannot independently establish that a manually entered pair ID matches the publisher's labels; that mapping must be reviewed against the authorized source copy.

```powershell
$env:PYTHONPATH = "backend"
python backend/benchmarks/run_validation.py `
  --dataset-root D:\authorized-data\coverage `
  --registry backend/benchmarks/external_datasets/coverage.registry.json `
  --labels D:\authorized-data\coverage-labels.json `
  --multi-signal --partition all --seed 42 `
  --manifest-output D:\authorized-data\coverage-manifest.json `
  --output-json D:\authorized-data\reports\coverage.json `
  --output-markdown D:\authorized-data\reports\coverage.md
```

The JSON report records local SHA-256 verification, source provenance, label inventory, missing/invalid labels, unmatched label paths, unsupported image formats, ELA JPEG candidates, source-group coverage, and the exact leakage guarantee. The CLI links source groups and exact SHA-256 values into connected components before splitting. Missing source groups are disclosed as `exact_sha256_components_only; source lineage is incomplete`; this does not guarantee transformed variants stay together. For pHash, same-group pairs are retrieval positives, cross-group matches are reported separately, and recall is shown as both pooled and group-macro values. A percentile interval resamples source groups (2,000 replicates) so dependent within-group pairs are not treated as independent observations; it is omitted with fewer than two contributing groups. This is an exploratory cluster interval, not a population-level reliability guarantee.

In multi-signal mode `ai_generated` and `recompressed` labels are preserved for descriptive stratification. ELA confusion metrics still use only explicit authentic/manipulated labels and JPEG scores; other formats and labels are reported as unsupported/ineligible. EXIF and C2PA remain descriptive. No signal interprets absent metadata or provenance as manipulation, and pHash does not establish authorship or tampering. Reports include deterministic configuration identity; timestamps are execution metadata and vary. Always verify `dataset.manifest_sha256`, file hashes, source-group mapping, and upstream terms before interpreting a result.

At Stage 11.2, evidence was limited to local implementation and synthetic/unit-test execution. Stage 11.5 later conducted one narrow external pHash retrieval experiment; it does not retroactively turn the multi-signal framework into general external validation. Metadata consistency remains descriptive because there is no validated binary prediction rule. pHash retrieval measurements depend on supplied source grouping, and C2PA availability/signature status does not prove assertion truth or authenticity.

## Stage 11.4: COVERAGE pHash pair retrieval

`backend/benchmarks/run_coverage_phash.py` is an offline, evaluation-only runner. It requires an authorized local archive and a complete pair-map JSON. It never downloads files, writes to the corpus, or changes production pHash behavior. Example PowerShell invocation (use a new report path; existing reports are never overwritten):

```powershell
python backend/benchmarks/run_coverage_phash.py `
  --dataset-root D:\authorized-data\coverage `
  --pair-map D:\authorized-data\coverage-pair-map.json `
  --output-json D:\authorized-data\reports\coverage-phash-stage-11.4.json `
  --seed 42
```

The runner requires exactly 100 unique pairs, explicit original=`authentic` and forged=`manipulated` labels, the corrected-release confirmation, the source archive and its SHA-256, and hashes for every mapped original, forged image, and both official masks (duplicated-region and forged-region) per pair. It validates path containment, file hashes, image/mask decoding, and refuses incomplete or changed inputs. Masks are integrity-checked, but not used as retrieval evidence. The original image is the query and only the forged images in the same held-out partition form the gallery. The paired forged image is the one positive retrieval; other pair IDs are candidate negatives. Metrics are top-1/top-5 retrieval precision and recall and Hamming-distance distributions, not manipulation-classification accuracy. `precision_at_k` divides hits by `k × held-out queries`, so queries returning fewer than `k` results have empty slots counted as misses; `precision_among_returned` separately divides hits by the number of candidates the thresholded production helper actually returned.

For a deterministic split, the runner uses seed 42 by default, assigns 20% of exact-hash-connected source-group components to development and 80% to held-out evaluation via the Stage 11.0 splitter. Stage 11.0 transitively links source groups through exact SHA-256 duplicates before splitting. Byte-identical original/forged pairs are excluded from pHash scoring; exact matches to other queries are also excluded. Cross-pair images made part of one exact-hash component are not treated as independent negative candidates and are counted as exclusions. The existing production candidate comparison returns at most five results at Hamming distance `<= 8` over 64 bits. That threshold and top-1/top-5 cutoffs are fixed before evaluation; they are not tuned on held-out results. `precision_at_k` divides hits by `k × queries`, counting unreturned slots as misses; `precision_among_returned` separately divides hits by the number of candidates returned by the thresholded helper. Stage 11.5 adds a separate development result block using the same fixed threshold and cutoffs; it does not tune them. pHash distances at the existing threshold are also reported as cross-pair similarity warnings; near-duplicates are not grouped or excluded by distance. This means the split prevents declared pair and exact-byte leakage, but does not guarantee that transformed or visually near-duplicate source images stay together.

Reports contain archive, pair-map, file-inventory, split, and deterministic configuration hashes. Execution timestamp is separate variable run metadata. Finite-corpus retrieval counts and per-query observations are reported without confidence intervals: the curated pairs and shared gallery are dependent, so naive query-level intervals would overstate independent evidence. No external dataset is committed. Stage 11.4 itself did not include an acquired dataset or measured result; see Stage 11.5 below for the subsequent authorized local acquisition and experiment. `trust_score_impact` remains `0.0`.

## Stage 11.5: first authorized COVERAGE pHash experiment

### Access, release, and local verification

The official [maintainer repository](https://github.com/wenbihan/coverage) links to a public [OneDrive folder](https://1drv.ms/f/s!AggVhXcCj1FLhUUyUrqSpV_yI_GH). The folder opened without sign-in or click-through terms acceptance. Its README says all data is copyrighted and may be used only for non-commercial research, requests citation of the ICIP 2016 paper, and gives no general redistribution permission. Use remains limited to non-commercial research; no legal terms were accepted on the user's behalf. The archive was downloaded locally on 2026-12-18 and kept outside the Git checkout.

The downloaded author README is dated 2017-09-27 and explicitly states that Original/Tempered image label errors were fixed on that date and directs users of earlier downloads to update from this OneDrive source. It describes numbered pairs 1–100, original files `image/<id>.tif`, tempered files `image/<id>t.tif`, and masks `mask/<id>copy.tif`, `mask/<id>paste.tif`, and `mask/<id>forged.tif`. `TFlabel.mat` contains 100 tampering-type codes (1–6), not the binary authentic/manipulated class labels. The binary pair mapping follows the corrected README's original/tempered naming; the code values are descriptive annotations only. The maintainer does not publish a reference archive checksum, so the recorded archive SHA-256 establishes local integrity and reproducibility, not independent cryptographic proof of upstream provenance.

The downloaded ZIP passed its CRC test and SHA-256 verification. It contains 505 members: 200 TIFF images, 300 TIFF masks, four MAT annotation files, and the README. The 200 images and all 300 masks were hashed and decoded successfully. The pair map references the duplicated-region and forged-region masks (200 total) required by the Stage 11.4 runner; the 100 SGO/paste masks were included in the full archive inventory but are not used by the retrieval metric. No copyrighted data, archive, or full per-file inventory is committed. A compact, data-free result summary is stored at `backend/benchmarks/external_datasets/coverage_stage_11_5_summary.json`.

### Protocol and results

The research question is: **How effectively does VeriShade's existing pHash mechanism retrieve the paired forged image for each authentic original in this corrected 100-pair COVERAGE copy-move corpus?** Each numbered original is an authentic query; its same-ID tempered image is the single positive; tempered images from other IDs are negative candidates. Classification accuracy is not evaluated. The existing 64-bit pHash implementation, Hamming threshold `8`, top-1/top-5 cutoffs, and seed `42` were used unchanged. The fixed source-group-aware split contains 20 development pairs and 80 held-out pairs; no threshold was tuned after observing held-out results.

| Partition | Queries | Top-1 hits | Precision@1 | Precision@5 | Recall@1/5 | Precision among returned |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Development | 20 | 19 | 0.950 | 0.190 | 0.950 | 1.000 |
| Held out | 80 | 70 | 0.875 | 0.175 | 0.875 | 1.000 |

Precision@5 is low because `precision_at_k` counts all five slots per query, including slots the production thresholded helper did not return. Precision among returned candidates is reported separately. Positive-pair Hamming-distance histograms were: development `{0:4, 2:4, 4:5, 6:5, 8:1, 10:1}` and held out `{0:6, 2:19, 4:20, 6:17, 8:8, 10:6, 12:3, 14:1}`. Full candidate-distance histograms and per-query observations are in the local report; the summary JSON contains aggregate histograms.

There were 400 development and 6,400 held-out query/gallery distance comparisons. The 100 pair IDs formed 100 exact-hash-connected components; source groups were disjoint, with zero cross-partition exact-hash components, zero byte-identical pair exclusions, zero exact candidate exclusions, and zero near-duplicate warnings at distance `<= 8`. pHash near-duplicates remain warnings only and are not a leakage guarantee. The full file-hash inventory covered every archive member; the runner's report separately records the hashes for its archive, mapped images, and mapped masks.

No confidence intervals are reported: queries share a curated gallery and the pairs arise from one finite dataset. These are finite-corpus retrieval observations, not population estimates. The corpus is narrow and intentionally constructed for copy-move forgery with similar genuine objects. The result does not establish general forensic reliability or manipulation-classification performance, and it must not be combined with synthetic or user-supplied results.

### Reproduction

The complete local pair map, full file inventory, and detailed per-query report remain outside Git under the authorized dataset directory. On a machine holding the same authorized release, verify its archive and file hashes, then run with fresh report output paths:

```powershell
$env:PYTHONPATH = "backend"
$datasetRoot = "D:\authorized-data\coverage-stage-11.5"
python backend/benchmarks/run_coverage_phash.py `
  --dataset-root $datasetRoot `
  --pair-map "$datasetRoot\coverage-pair-map.json" `
  --output-json "$datasetRoot\coverage-phash-report.json" `
  --seed 42
```

Reproducibility identifiers for this run: archive SHA-256 `777bbc13c8fcb9f2131ff0837ca1e6d14b0991c766bae7545fa7a096771ea104`; pair-map SHA-256 `8c2212f59649e489157a3e2c8f6df557a5a7309bef574e990a61722ef3120a23`; full archive-inventory SHA-256 `0592e98902c52062f7e530dd8467be25e29d9470c0c0ae68e2c3b3513f622851`; full report SHA-256 `812bca0cfaedd8ba996819a47ea5eb984038a73c85a8f7be9a44ba744df757b0`; configuration SHA-256 `20a0232125b87e62f88789da98f7c6f747588f1636f67e9fa8c3f17ae2bf810b`; split-manifest SHA-256 `8f989fc9b19a005618dcd090903e9d881420888107ff532088149e801beb8e9f`. The runner source SHA-256 for the Stage 11.5 additive development-report change is `8ed97cd3e9c8528dec97027fa3e4cb73afe393c6fe13a83a590cd184e7d14009`. Python 3.14.2 and Pillow 12.1.1 were used. A second local execution reproduced the configuration, dataset, split, development, and held-out result content exactly; only `generated_at` varied.

The added `development_results` block uses the same fixed partition, threshold, candidate comparator, and cutoffs as the held-out block. Existing `results` continues to mean held-out results for backward compatibility. No production scoring, pHash threshold, trust weights, verdicts, APIs, authorization, or workers changed; `trust_score_impact` remains `0.0`.
