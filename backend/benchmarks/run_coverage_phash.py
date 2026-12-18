"""Evaluation-only COVERAGE pHash pair-retrieval study.

This tool never downloads data. It requires an authorized local copy, a manually
verified pair map for the corrected upstream release, and SHA-256 values for every
image and mask. It measures retrieval of a forged mate from the supplied gallery;
it is not a manipulation classifier.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

from PIL import Image

BACKEND = str(Path(__file__).resolve().parents[1])
if BACKEND not in sys.path:
    sys.path.insert(0, BACKEND)

from app.services.image_similarity import (  # noqa: E402
    SIMILARITY_HAMMING_THRESHOLD,
    compare_with_records,
    hamming_distance,
    perceptual_hash_from_image,
)
from benchmarks.validation_framework import (  # noqa: E402
    DatasetItemRecord,
    DatasetManifest,
    DatasetRegistryEntry,
    generate_leakage_resistant_splits,
)
from benchmarks.run_validation import _link_exact_duplicate_groups  # noqa: E402

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PAIR_MAP_SCHEMA = "11.4.0"
EXPECTED_DATASET_ID = "coverage-copy-move"
TOP_K = (1, 5)


class StudyInputError(ValueError):
    """An input is absent, malformed, unverified, or inconsistent."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _canonical_sha256(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _safe_file(root: Path, rel: str, expected: str) -> Path:
    if not isinstance(rel, str) or not rel.strip() or Path(rel).is_absolute() or ".." in Path(rel).parts:
        raise StudyInputError("pair map contains an unsafe relative path")
    if not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
        raise StudyInputError(f"pair map has an invalid SHA-256 for {rel}")
    target = (root / rel).resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError as exc:
        raise StudyInputError("pair map path resolves outside the dataset root") from exc
    if not target.is_file():
        raise StudyInputError(f"referenced file is missing: {rel}")
    if _sha256(target) != expected:
        raise StudyInputError(f"SHA-256 mismatch for referenced file: {rel}")
    return target


def _open_phash(path: Path) -> tuple[str, tuple[int, int]]:
    try:
        with Image.open(path) as image:
            image.load()
            return perceptual_hash_from_image(image), image.size
    except Exception as exc:
        raise StudyInputError(f"referenced image is unreadable: {path.name}") from exc


def _validate_pair_map(payload: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not isinstance(payload, dict) or payload.get("schema_version") != PAIR_MAP_SCHEMA:
        raise StudyInputError(f"pair map must use schema_version {PAIR_MAP_SCHEMA}")
    if payload.get("dataset_id") != EXPECTED_DATASET_ID:
        raise StudyInputError(f"pair map dataset_id must be {EXPECTED_DATASET_ID}")
    if payload.get("corrected_release_confirmed") is not True:
        raise StudyInputError("pair map must confirm the post-2017-09-27 corrected labels")
    if not SHA256_RE.fullmatch(str(payload.get("archive_sha256", ""))):
        raise StudyInputError("pair map must record the acquired archive SHA-256")
    if not isinstance(payload.get("archive_path"), str) or not payload["archive_path"].strip():
        raise StudyInputError("pair map must identify the locally retained source archive")
    archive_rel = Path(payload["archive_path"])
    if archive_rel.is_absolute() or ".." in archive_rel.parts:
        raise StudyInputError("pair map archive path must be a safe relative path")
    for field in ("acquisition_date", "acquisition_method", "terms_reviewed_at", "version"):
        value = payload.get(field)
        if not isinstance(value, str) or not value.strip() or "REPLACE_" in value:
            raise StudyInputError(f"pair map requires a verified {field}")
    pairs = payload.get("pairs")
    if not isinstance(pairs, list) or not pairs:
        raise StudyInputError("pair map must contain a non-empty pairs array")
    seen_ids: set[str] = set()
    seen_paths: set[str] = {payload["archive_path"]}
    for pair in pairs:
        if not isinstance(pair, dict):
            raise StudyInputError("each pair entry must be an object")
        pair_id = pair.get("pair_id")
        if not isinstance(pair_id, str) or not pair_id.strip() or pair_id in seen_ids:
            raise StudyInputError("pair IDs must be non-empty and unique")
        seen_ids.add(pair_id)
        if pair.get("original_label") != "authentic" or pair.get("forged_label") != "manipulated":
            raise StudyInputError(f"pair {pair_id} has unsupported or ambiguous labels")
        for kind in ("original", "forged"):
            rel = pair.get(f"{kind}_path")
            if not isinstance(rel, str) or rel in seen_paths:
                raise StudyInputError("each image path must be unique across mapped pairs")
            seen_paths.add(rel)
            if not SHA256_RE.fullmatch(str(pair.get(f"{kind}_sha256", ""))):
                raise StudyInputError(f"pair {pair_id} has missing/invalid {kind} SHA-256")
        masks = pair.get("mask_files")
        if not isinstance(masks, list) or len(masks) != 2:
            raise StudyInputError(f"pair {pair_id} must map both official duplicated-region and forged-region masks")
        mask_roles: set[str] = set()
        for mask in masks:
            if not isinstance(mask, dict) or not isinstance(mask.get("path"), str):
                raise StudyInputError(f"pair {pair_id} contains an invalid mask entry")
            if mask.get("role") not in {"duplicated_region", "forged_region"} or mask["role"] in mask_roles:
                raise StudyInputError(f"pair {pair_id} must map one duplicated_region and one forged_region mask")
            mask_roles.add(mask["role"])
            if mask["path"] in seen_paths:
                raise StudyInputError("mapped file paths must be unique")
            seen_paths.add(mask["path"])
            if not SHA256_RE.fullmatch(str(mask.get("sha256", ""))):
                raise StudyInputError(f"pair {pair_id} has missing/invalid mask SHA-256")
    return payload, pairs


def _evaluate_partition(
    pairs: list[dict[str, Any]],
    partition_name: str,
    pair_partition: dict[str, str],
    gallery: list[dict[str, Any]],
    image_info: dict[str, tuple[str, tuple[int, int]]],
    component_by_path: dict[str, str | None],
) -> dict[str, Any]:
    """Evaluate one fixed split with the existing pHash threshold and ranking."""
    partition_pairs = [pair for pair in pairs if pair_partition.get(pair["pair_id"]) == partition_name]
    exact_self_pairs = [
        pair["pair_id"] for pair in partition_pairs
        if pair["original_sha256"] == pair["forged_sha256"]
    ]
    eval_pairs = [
        pair for pair in partition_pairs
        if pair["original_sha256"] != pair["forged_sha256"]
    ]
    all_distances: list[int] = []
    positive_distances: list[int] = []
    exact_excluded = 0
    cross_group_near: list[dict[str, Any]] = []
    same_component_excluded = 0
    per_query: list[dict[str, Any]] = []
    for pair in eval_pairs:
        query_path = pair["original_path"]
        query_hash = image_info[query_path][0]
        eligible_gallery = []
        scored: list[tuple[int, str, str]] = []
        for candidate in gallery:
            if pair_partition.get(candidate["pair_id"]) != partition_name:
                continue
            if candidate["sha"] == pair["original_sha256"]:
                exact_excluded += 1
                continue
            if candidate["pair_id"] != pair["pair_id"] and component_by_path[candidate["path"]] == component_by_path[query_path]:
                # An exact-hash connected component makes the cross-pair relevance ambiguous.
                same_component_excluded += 1
                continue
            distance = hamming_distance(query_hash, candidate["phash"])
            eligible_gallery.append(candidate)
            scored.append((distance, candidate["path"], candidate["pair_id"]))
            all_distances.append(distance)
            if candidate["pair_id"] == pair["pair_id"]:
                positive_distances.append(distance)
            elif distance <= SIMILARITY_HAMMING_THRESHOLD:
                cross_group_near.append({
                    "query_pair_id": pair["pair_id"],
                    "candidate_pair_id": candidate["pair_id"],
                    "hamming_distance": distance,
                })
        production_records = [{
            "_id": candidate["path"], "filename": candidate["path"],
            "metadata": {"hashes": {"sha256": candidate["sha"]}, "forensics": {"perceptual_hash": candidate["phash"]}},
        } for candidate in eligible_gallery]
        ranked_matches = compare_with_records(
            query_hash, pair["original_sha256"], production_records,
            max_matches=max(TOP_K), max_hamming_distance=SIMILARITY_HAMMING_THRESHOLD,
        )
        positive_rank = next((i + 1 for i, match in enumerate(ranked_matches) if match["investigation_id"] == pair["forged_path"]), None)
        per_query.append({
            "pair_id": pair["pair_id"], "gallery_size": len(eligible_gallery),
            "positive_hamming_distance": next((d for d, _, group in scored if group == pair["pair_id"]), None),
            "positive_rank": positive_rank, "returned_matches": ranked_matches,
        })

    n = len(per_query)
    top_k: dict[str, dict[str, Any]] = {}
    for k in TOP_K:
        hits = sum(1 for query in per_query if query["positive_rank"] is not None and query["positive_rank"] <= k)
        retrieved = sum(min(k, len(query["returned_matches"])) for query in per_query)
        top_k[str(k)] = {
            "hits": hits, "queries": n, "retrieved_candidates": retrieved,
            "precision_at_k": (hits / (k * n) if n else None),
            "precision_among_returned": (hits / retrieved if retrieved else None),
            "recall": (hits / n if n else None),
        }
    # Finite-corpus counts are reported; no binomial CI because queries share a curated gallery
    # and pair/group dependencies make a naive independence assumption inappropriate.
    results = {
        "evaluated_queries": n,
        "retrieval_precision_recall_at_k": top_k,
        "positive_hamming_distance": {"count": len(positive_distances), "values": sorted(positive_distances)},
        "all_candidate_hamming_distance": {"count": len(all_distances), "values": sorted(all_distances)},
        "cross_group_similarity_warnings": cross_group_near,
        "per_query": per_query,
        "exact_hash_matches_excluded_from_phash_scoring": exact_excluded,
        "same_component_other_pair_candidates_excluded": same_component_excluded,
        "exact_byte_identical_pair_exclusions": exact_self_pairs,
        "confidence_intervals": None,
        "confidence_interval_reason": "not reported: the curated pairs and shared gallery induce dependence; these finite-corpus descriptive results are not population estimates",
    }
    return results


def run_study(dataset_root: Path, pair_map_path: Path, *, seed: int = 42) -> dict[str, Any]:
    """Verify an authorized local pair map and produce finite-corpus retrieval observations."""
    try:
        pair_map = json.loads(pair_map_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise StudyInputError("pair-map file does not exist") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise StudyInputError("pair-map file is unreadable or invalid JSON") from exc
    payload, pairs = _validate_pair_map(pair_map)
    if len(pairs) != 100:
        raise StudyInputError("the verified COVERAGE release must map exactly 100 original/forged pairs")
    root = dataset_root.resolve(strict=True)
    if not root.is_dir():
        raise StudyInputError("dataset root is not a directory")

    image_entries: list[dict[str, Any]] = []
    all_file_hashes: dict[str, str] = {}
    image_info: dict[str, tuple[str, tuple[int, int]]] = {}
    _safe_file(root, payload["archive_path"], payload["archive_sha256"])
    all_file_hashes[payload["archive_path"]] = payload["archive_sha256"]
    for pair in pairs:
        pair_id = pair["pair_id"]
        for role in ("original", "forged"):
            rel = pair[f"{role}_path"]
            target = _safe_file(root, rel, pair[f"{role}_sha256"])
            phash, size = _open_phash(target)
            image_info[rel] = (phash, size)
            all_file_hashes[rel] = pair[f"{role}_sha256"]
            image_entries.append({
                "path": rel, "sha": pair[f"{role}_sha256"], "phash": phash,
                "label": pair[f"{role}_label"], "pair_id": pair_id, "role": role, "size": size,
            })
        for mask in pair["mask_files"]:
            mask_path = _safe_file(root, mask["path"], mask["sha256"])
            # Validate that the annotation is a decodable image and is not silently ignored.
            try:
                with Image.open(mask_path) as mask_image:
                    mask_image.verify()
            except Exception as exc:
                raise StudyInputError(f"referenced mask is unreadable: {Path(mask['path']).name}") from exc
            all_file_hashes[mask["path"]] = mask["sha256"]

    # Build Stage 11.0 manifest records and reuse its connected-component split logic.
    registry = DatasetRegistryEntry(
        dataset_id=EXPECTED_DATASET_ID, version=payload["version"], source_kind="independent_external",
        source_url="https://github.com/wenbihan/coverage", citation=payload.get("citation", "COVERAGE ICIP 2016"),
        license_id="copyrighted_non_commercial_research_terms_reviewed_locally",
        usage_restrictions="Use only under current upstream non-commercial research terms; do not redistribute data.",
        acquisition_date=payload["acquisition_date"], acquisition_method=payload["acquisition_method"],
        documentation_url="https://github.com/wenbihan/coverage", inclusion_criteria="Verified pair-map images",
        exclusion_criteria="No silent exclusions; invalid inputs fail closed.", known_limitations=[
            "Curated copy-move corpus; results do not generalize to arbitrary forensic tasks.",
            "Mask annotations are integrity-checked but not used by the pHash retrieval metric.",
            "Near-duplicate pHash observations are warnings and do not define split groups.",
        ], annotation_availability="original_forged_pairs_and_region_masks",
    )
    records = [DatasetItemRecord(
        item_id=hashlib.sha256(f"{EXPECTED_DATASET_ID}:{item['path']}".encode()).hexdigest()[:16],
        relative_path=item["path"], sha256=item["sha"], size_bytes=(root / item["path"]).stat().st_size,
        image_format=(root / item["path"]).suffix.lstrip(".").lower(), width=item["size"][0],
        height=item["size"][1], phash=item["phash"], label=item["label"],
        manipulation_category="copy_move" if item["role"] == "forged" else None,
        source_group_id=item["pair_id"],
    ) for item in image_entries]
    manifest = DatasetManifest(registry, records, len(records), "", "")
    _link_exact_duplicate_groups(manifest)
    split = generate_leakage_resistant_splits(manifest, seed=seed, train_ratio=0.0, val_ratio=0.2, test_ratio=0.8)
    partitions = {item.relative_path: name for name in ("validation", "test") for item in getattr(split, name)}
    component_by_path = {item.relative_path: item.source_group_id for item in records}
    component_partitions: dict[str, set[str]] = {}
    for item in records:
        component_partitions.setdefault(component_by_path[item.relative_path] or "", set()).add(partitions[item.relative_path])
    leaking_component_count = sum(1 for names in component_partitions.values() if len(names) > 1)
    if leaking_component_count:
        raise StudyInputError("exact-hash connected component leakage detected across study partitions")
    pair_partition: dict[str, str] = {}
    for pair in pairs:
        original_part = partitions[pair["original_path"]]
        forged_part = partitions[pair["forged_path"]]
        if original_part != forged_part:
            raise StudyInputError("source-group leakage detected across study partitions")
        pair_partition[pair["pair_id"]] = original_part

    # Any exact bytes shared across different pair IDs cause transitive group merging.
    # Retrieve against forged images only; exact-byte matches are excluded from scoring.
    gallery = [entry for entry in image_entries if entry["role"] == "forged"]
    development_results = _evaluate_partition(
        pairs, "validation", pair_partition, gallery, image_info, component_by_path,
    )
    results = _evaluate_partition(
        pairs, "test", pair_partition, gallery, image_info, component_by_path,
    )
    return {
        "schema_version": "11.4.0",
        "experiment": {
            "name": "coverage_phash_original_to_forgery_retrieval",
            "question": "How effectively does existing VeriShade pHash retrieve the paired forged image for each original?",
            "configuration_sha256": _canonical_sha256({"pair_map_sha256": _sha256(pair_map_path), "seed": seed, "phash_threshold": SIMILARITY_HAMMING_THRESHOLD, "top_k": TOP_K}),
            "pair_map_sha256": _sha256(pair_map_path), "archive_sha256": payload["archive_sha256"], "seed": seed,
            "phash_threshold_hamming_64bit": SIMILARITY_HAMMING_THRESHOLD, "top_k": list(TOP_K),
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        },
        "dataset": {"dataset_id": EXPECTED_DATASET_ID, "version": payload["version"], "source_kind": "independent_external", "image_count": len(image_entries), "pair_count": len(pairs), "mask_count": sum(len(p["mask_files"]) for p in pairs), "verified_file_count": len(all_file_hashes), "file_hashes_sha256": _canonical_sha256(all_file_hashes), "source_url": "https://github.com/wenbihan/coverage"},
        "labels": {"positive_relevance": "candidate forged image has the same verified pair_id as the authentic original query", "negative_relevance": "forged image has a different verified pair_id", "classification": "not evaluated"},
        "split": {"development_pair_count": sum(1 for p in pairs if pair_partition.get(p["pair_id"]) == "validation"), "held_out_pair_count": sum(1 for p in pairs if pair_partition.get(p["pair_id"]) == "test"), "development_exact_hash_components": len({component_by_path[p["original_path"]] for p in pairs if pair_partition.get(p["pair_id"]) == "validation"}), "held_out_exact_hash_components": len({component_by_path[p["original_path"]] for p in pairs if pair_partition.get(p["pair_id"]) == "test"}), "source_groups_disjoint": leaking_component_count == 0, "cross_partition_exact_hash_components": leaking_component_count, "exact_sha256_grouping": "transitive connected components merged before split", "exact_hash_matches_excluded_from_phash_scoring": results["exact_hash_matches_excluded_from_phash_scoring"], "same_component_other_pair_candidates_excluded": results["same_component_other_pair_candidates_excluded"], "exact_byte_identical_pair_exclusions": results["exact_byte_identical_pair_exclusions"], "near_duplicate_cross_group_warning_count": len(results["cross_group_similarity_warnings"]), "near_duplicate_policy": "warning only; not grouped or excluded", "split_manifest_sha256": split.split_manifest_sha256},
        "development_results": development_results,
        "results": results,
        "limitations": ["Retrieval of the paired copy-move image is not manipulation-classification accuracy.", "The 100-pair corpus is curated and narrow; findings do not establish general forensic reliability.", "Pair identities and corrected labels must be verified against the authorized exact release by the operator.", "Masks are SHA-256 verified and decode-checked but do not affect retrieval metrics.", "Near-duplicate warnings do not guarantee leakage prevention for transformed variants."],
        "trust_score_impact": 0.0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-root", type=Path, required=True, help="Authorized local COVERAGE directory; no network access is performed")
    parser.add_argument("--pair-map", type=Path, required=True, help="Verified 11.4 pair map JSON")
    parser.add_argument("--output-json", type=Path, required=True, help="New report path; existing files are never overwritten")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)
    try:
        report = run_study(args.dataset_root, args.pair_map, seed=args.seed)
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        with args.output_json.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except (StudyInputError, OSError) as exc:
        parser.exit(2, f"COVERAGE pHash study failed: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
