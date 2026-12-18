# Stage 11.6 — CoMoFoD pHash Replication Readiness

**Status:** preregistered protocol; dataset availability and permission gate not passed.
**Evidence status:** no CoMoFoD images have been inspected or evaluated for this stage.
**Production impact:** `trust_score_impact = 0.0`.

This document specifies the confirmatory experiment before any held-out pHash outcomes are inspected. Stage 11.5's COVERAGE results remain a separate dataset-specific report; this protocol does not pool, average, rank, or recalibrate against them.

## Research question and scope

For the official CoMoFoD small-image category, how often does VeriShade's existing pHash retrieval mechanism rank the paired forged image among the top 1 or top 5 candidates when an original image is used as the query and forged images from other source groups form the negative candidates?

This measures pair retrieval on a curated copy-move corpus. It does not measure manipulation classification, localization, authenticity, or general forensic reliability.

## Dataset and permission gate

The official CoMoFoD site describes 260 image sets across small (512×512) and large (3000×2000) categories. Each set contains an original, a forged image, and colored and binary masks. The small-category download page lists 200 sets, 40 per transformation type, and 10,400 files including postprocessed images. Names encode set number and image/mask role; `readme.txt` files describe transformations. These details must be reconciled against the supplied archive before mapping any sample.

Official sources:

- [Dataset structure and naming](https://www.vcl.fer.hr/comofod/comofod.html)
- [Download page and small-category inventory](https://www.vcl.fer.hr/comofod/download.html)
- [Release agreement](https://www.vcl.fer.hr/comofod/release_agreemen.html)
- Citation required by the release page: Tralic, Zupancic, Grgic, and Grgic, “CoMoFoD - New Database for Copy-Move Forgery Detection,” ELMAR 2013, pp. 49–54.

The agreement restricts use to academic or scientific research, prohibits commercial use, and forbids further distribution, publication, copying, or dissemination of the dataset. Use is stated to be free of charge, with citation/acknowledgement required. These terms do not themselves establish that VeriShade's intended use is permitted. No one has accepted the agreement or made a legal declaration for the project. The experiment remains blocked until the user confirms that the intended use is strictly non-commercial research and supplies a copy acquired under the official terms. Do not commit or redistribute the archive, images, masks, or derived data that could reproduce them.

The official pages identify the collection and its 2013 citation, but this checkout has no CoMoFoD archive, file inventory, or locally verified release. The official page's last-updated date is 2013-05-30; no archive checksum or immutable release identifier has been verified. Record the exact official URL, retrieval/acquisition date, archive filename, byte length, locally computed SHA-256, and any version/revision evidence present in the supplied files. A local hash establishes local integrity, not publisher provenance.

## Inputs and sample mapping

Use only the **small 512×512 category** for this preregistration. Before scoring:

1. Verify the archive's integrity and inventory without extracting outside a designated local data directory. Preserve the original archive.
2. Read the included README files and reconcile every set ID, transformation category, postprocessing suffix, and `O`/`F`/mask role with the official naming description.
3. Build an explicit, versioned mapping from each eligible set to one canonical, un-postprocessed original (`O`) and its canonical forged mate (`F`). Confirm this mapping against the local README and filenames; do not infer labels from image content or mask color alone.
4. Require both canonical images to decode and have the expected dimensions. Hash every mapped image and mask. Masks are integrity/annotation checks only; they do not contribute to retrieval scores.
5. Treat any missing, ambiguous, duplicate-ID, unreadable, or inconsistent pair as excluded with a stable reason. Do not silently repair names or substitute postprocessed variants. Publish sample accounting and mapping hashes, never restricted image data.

- **Primary query:** each eligible canonical original image.
- **Positive:** its canonical forged mate with the same verified source-set ID.
- **Negative candidates:** canonical forged images from other verified source groups in the same partition.
- **Classification labels:** not evaluated.

The official set number is an initial candidate for `source_group_id`, not proof of independent source lineage. Validate whether different IDs reuse the same underlying original photograph using supplied readmes and original-image hashes. If lineage shows a shared source, merge those IDs into one source group before splitting. If independent grouping cannot be established, stop rather than report a leakage-resistant held-out estimate.

## Leakage controls and split

- Link equal SHA-256 values across every mapped image into transitive connected components before splitting, using the existing Stage 11.0 exact-hash grouping logic.
- Keep every image, pair, transformation, and postprocessing derivative from a verified source group in a single partition. Exact-hash components that connect source IDs also merge those IDs before splitting.
- Report exact duplicate exclusions separately from pHash near-duplicate warnings. pHash distance is not a source-lineage guarantee; near duplicates are warnings only and are not automatically grouped.
- Use the existing deterministic group splitter with seed `42`, 20% of groups for development and 80% for held-out evaluation (validation/test roles). With all 200 groups eligible and independent, the intended allocation is 40/160; actual counts depend on exclusions and exact-hash component merges and must be reported.
- Verify zero source-group and exact-hash component overlap across partitions. Fail closed if either check fails.

No held-out retrieval scores, distances, or per-query outcomes may be used to choose the split, mapping rules, threshold, or metrics. Any changes after inspecting held-out outcomes require a new protocol version and a new untouched holdout.

## Fixed analysis

Reuse without modification:

- `app.services.image_similarity.perceptual_hash_from_image`
- `SIMILARITY_HAMMING_THRESHOLD` (currently 8 on a 64-bit pHash)
- `compare_with_records` for candidate ranking
- Stage 11.0 `DatasetManifest`, exact-hash connected-component grouping, and deterministic source-group split contracts
- Existing Stage 11.4/11.5 finite-corpus retrieval report conventions where compatible

The threshold and retrieval cutoffs are fixed before evaluation: Hamming distance `<= 8`; top-1 and top-5. Do not tune the threshold on development or held-out outcomes. Development is for pipeline verification and is reported separately. The held-out result is the primary result.

Report for each partition separately:

- Eligible groups, canonical query/mate pairs, evaluated queries, and exclusions by reason.
- Gallery size per query and per-query positive rank/distance.
- Top-1 and top-5 hit count, recall@k (hit queries / evaluated queries), precision@k (hits / `k × queries`, with unreturned slots counted as misses), and precision among returned threshold-qualified candidates.
- Positive-pair and all candidate Hamming-distance distributions, plus cross-group matches at the fixed threshold.
- Exact-hash components, cross-partition component count, exact byte-identical exclusions, and near-duplicate warning counts.
- Dataset archive, mapping, manifest, split, configuration, and runner hashes. Keep timestamp as variable execution metadata outside deterministic experiment identity.

For uncertainty, use a deterministic source-group cluster bootstrap for the held-out top-k hit proportions: resample source groups with replacement, preserve all observations for a sampled group, use 2,000 replicates and a 95% percentile interval with seed `42`. If fewer than two eligible independent groups contribute, report the interval as undefined. State that this interval is descriptive for the observed source-group sample and does not establish population-level forensic reliability. If the final protocol retains exactly one query per independent source group, report that fact; the cluster bootstrap then resamples those groups, not image-level observations. Do not report an ordinary image-level binomial interval.

## Implementation boundary

No dataset-specific runner or result file is created while the dataset and permission gates are blocked. The existing `run_coverage_phash.py` is COVERAGE-specific (100 pairs, COVERAGE labels/schema, and two named masks) and must not be relabeled or weakened to accept CoMoFoD. If an authorized local copy later becomes available, implement a narrow CoMoFoD adapter only after confirming its actual archive structure and source relationships. Reuse Stage 11.0/11.4 contracts and add offline temporary-fixture tests for mapping, exclusions, deterministic split, exact-hash transitive grouping, tamper detection, report accounting, and dataset separation.

Store any eventual result in its own CoMoFoD-specific report. Keep `coverage_stage_11_5_summary.json` unchanged, do not combine registry averages or rankings across datasets, and do not change production pHash, scoring, verdicts, APIs, authorization, or worker behavior.

## What is needed to run

1. An authorized local copy of the official CoMoFoD small-image category, kept outside Git.
2. User confirmation that this project’s specific intended use is allowed under the official academic/scientific-only, non-commercial, no-redistribution conditions.
3. The original archive and included README files intact so provenance, release structure, labels, and source grouping can be checked.

Until these are provided and verified, Stage 11.6 is readiness documentation only: no dataset was downloaded, no CoMoFoD images were inspected, no experiment ran, and no second-dataset result or external validation claim exists.
