"""Stage 9.3 — Independent Evaluation Corpus Governance & Controlled Ingestion.

Provides an auditable, fail-closed governance model and offline ingestion validator
for independently sourced forensic evaluation corpora.

Design guarantees:
  - Missing, ambiguous, expired, or incompatible license/usage metadata fails closed.
  - Public accessibility or research-only availability NEVER implies evaluation or
    redistribution permission.
  - Operates strictly offline on caller-supplied data/fixtures; never downloads
    external datasets automatically.
  - Reuses Stage 9.2 image safety validation (`image_transforms`) and lineage/leakage
    guards (`robustness_benchmark`) without duplicating validation logic.
  - Synthetic datasets can NEVER achieve `external_evaluation_eligible` status.
  - Clearly distinguishes `eligible`, `rejected`, and `excluded` samples with exact
    machine-readable reasons; never silently drops invalid records.
  - NOTE: Automated metadata checks are a technical fail-closed gate, NOT legal
    verification; human legal/compliance review is still required for external licenses
    and authorization evidence.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from benchmarks.image_transforms import (
    CONTENT_PRESERVING,
    MAX_INPUT_BYTES,
    _sha256_hex,
    _validate_and_open_source,
)
from benchmarks.robustness_benchmark import (
    VALID_PROVENANCES,
    VALID_SPLITS,
    LineageDatasetEntry,
    build_lineage_manifest,
    detect_lineage_leakage,
    validate_lineage_entry,
)

GOVERNANCE_SCHEMA_VERSION = "9.3.0"

ELIGIBILITY_EXPLORATORY_SYNTHETIC = "exploratory_synthetic"
ELIGIBILITY_EXTERNAL_PENDING = "external_corpus_pending_validation"
ELIGIBILITY_EXTERNAL_ELIGIBLE = "external_evaluation_eligible"

VALID_PERMITTED_USES: frozenset[str] = frozenset(
    {"research", "evaluation", "modification", "redistribution"}
)

AMBIGUOUS_OR_DENIED_LICENSES: frozenset[str] = frozenset(
    {
        "",
        "unknown",
        "unlicensed",
        "none",
        "tbd",
        "unspecified",
        "public",
        "publicly-accessible",
        "publicly_accessible",
        "web-scraped",
        "web_scraped",
        "scraped",
        "all-rights-reserved",
        "all_rights_reserved",
        "proprietary-unverified",
        "fair-use-assumed",
    }
)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"(?i)(api[_-]?key|password|secret[_-]?key)\s*[:=]\s*\S+"),
)

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_URI_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


@dataclass(frozen=True)
class CorpusRegistration:
    """Auditable governance registration record for an evaluation corpus."""

    dataset_id: str
    dataset_version: str
    dataset_name: str
    source_organization: str
    source_reference: str
    acquisition_date: str  # YYYY-MM-DD
    license_id: str
    license_reference: str
    permitted_uses: tuple[str, ...]
    redistribution_allowed: bool
    attribution_required: bool
    attribution_text: str | None
    access_restrictions: str | None
    access_expires_at: str | None  # YYYY-MM-DD or None
    consent_required: bool
    consent_evidence_reference: str | None
    maintainer: str
    description: str
    intended_evaluation_scope: str
    registered_at: str  # ISO-8601 date or timestamp
    source_origin_type: str = "independent_external"  # independent_external | curated | synthetic
    schema_version: str = GOVERNANCE_SCHEMA_VERSION


@dataclass(frozen=True)
class CorpusSampleRecord:
    """Caller-supplied sample record for controlled offline ingestion."""

    sample_id: str
    source_record_id: str
    split: str  # calibration | evaluation
    category: str
    is_manipulated: bool
    is_hard_negative: bool
    label_source: str
    image_bytes: bytes | None
    parent_sample_id: str | None = None
    root_original_id: str | None = None
    transform_condition: str = "original"
    transform_chain: tuple[dict[str, Any], ...] = ()
    content_alteration_class: str = CONTENT_PRESERVING
    expected_sha256: str | None = None
    exclude_reason: str | None = None


def _parse_iso_date(value: str | None) -> date | None:
    if not isinstance(value, str) or not _ISO_DATE_RE.match(value.strip()):
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        return None


def _contains_secret_like_value(text: str | None) -> bool:
    if not text:
        return False
    return any(pat.search(text) for pat in _SECRET_PATTERNS)


def _canonical_governance_sha256(reg: CorpusRegistration) -> str:
    payload = asdict(reg)
    payload["permitted_uses"] = sorted(set(reg.permitted_uses))
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def validate_corpus_registration(
    reg: CorpusRegistration,
    *,
    as_of_date: date | None = None,
) -> dict[str, Any]:
    """Deterministically audit a CorpusRegistration; fails closed on any governance gap."""
    reasons: list[str] = []
    warnings: list[str] = []
    check_date = as_of_date or datetime.now(timezone.utc).date()

    if not isinstance(reg, CorpusRegistration):
        return {
            "eligible_for_external_evaluation": False,
            "status": "rejected",
            "reasons": ["Registration must be a CorpusRegistration instance."],
            "warnings": [],
            "governance_sha256": None,
        }

    required_strings = (
        "schema_version",
        "dataset_id",
        "dataset_version",
        "dataset_name",
        "source_organization",
        "source_reference",
        "acquisition_date",
        "license_id",
        "license_reference",
        "maintainer",
        "description",
        "intended_evaluation_scope",
        "registered_at",
    )
    for field_name in required_strings:
        val = getattr(reg, field_name, None)
        if not isinstance(val, str) or not val.strip():
            reasons.append(f"Missing or empty required governance field: {field_name}")

    # Secret/credential hygiene check across all string fields
    for field_name, val in asdict(reg).items():
        if isinstance(val, str) and _contains_secret_like_value(val):
            reasons.append(f"Potential secret or credential pattern detected in governance field: {field_name}")

    # Provenance origin type check
    if reg.source_origin_type not in VALID_PROVENANCES:
        reasons.append(
            f"Invalid source_origin_type {reg.source_origin_type!r}; expected one of {sorted(VALID_PROVENANCES)}."
        )

    # Acquisition date check
    if reg.acquisition_date and _parse_iso_date(reg.acquisition_date) is None:
        reasons.append(f"Invalid acquisition_date {reg.acquisition_date!r}; expected YYYY-MM-DD.")

    # Expiration check
    if reg.access_expires_at is not None and str(reg.access_expires_at).strip():
        exp_date = _parse_iso_date(reg.access_expires_at)
        if exp_date is None:
            reasons.append(f"Invalid access_expires_at {reg.access_expires_at!r}; expected YYYY-MM-DD.")
        elif check_date > exp_date:
            reasons.append(
                f"Corpus access authorization expired on {exp_date.isoformat()} (checked as of {check_date.isoformat()})."
            )

    # License clarity & ambiguity check
    norm_license = (reg.license_id or "").strip().lower()
    if norm_license in AMBIGUOUS_OR_DENIED_LICENSES:
        reasons.append(
            f"Missing, ambiguous, or disallowed license_id {reg.license_id!r}; explicit verified license required."
        )

    # Permitted uses check
    if not isinstance(reg.permitted_uses, (tuple, list)) or len(reg.permitted_uses) == 0:
        reasons.append("permitted_uses must explicitly declare at least one verified usage category.")
        uses_set: set[str] = set()
    else:
        uses_set = {str(u).strip().lower() for u in reg.permitted_uses if str(u).strip()}
        unknown_uses = sorted(uses_set - VALID_PERMITTED_USES)
        if unknown_uses:
            reasons.append(f"Unsupported permitted_uses categories: {unknown_uses}")
        if "evaluation" not in uses_set:
            reasons.append(
                "permitted_uses does not include 'evaluation'; research availability alone does not authorize evaluation."
            )

    # Redistribution consistency check
    if reg.redistribution_allowed and "redistribution" not in uses_set:
        reasons.append(
            "redistribution_allowed is True but 'redistribution' is not declared in permitted_uses."
        )
    if not reg.redistribution_allowed and "redistribution" in uses_set:
        warnings.append(
            "'redistribution' appears in permitted_uses while redistribution_allowed is False; treating as non-redistributable."
        )

    # Attribution & consent evidence checks
    if reg.attribution_required and (not isinstance(reg.attribution_text, str) or not reg.attribution_text.strip()):
        reasons.append("attribution_required is True but attribution_text is missing.")
    if reg.consent_required and (
        not isinstance(reg.consent_evidence_reference, str) or not reg.consent_evidence_reference.strip()
    ):
        reasons.append("consent_required is True but consent_evidence_reference is missing.")

    gov_sha = _canonical_governance_sha256(reg)

    if reasons:
        return {
            "eligible_for_external_evaluation": False,
            "status": "rejected",
            "reasons": reasons,
            "warnings": warnings,
            "governance_sha256": gov_sha,
        }

    if reg.source_origin_type == "synthetic":
        warnings.append(
            "Synthetic corpus passed metadata schema validation but is permanently ineligible for external evaluation status."
        )
        return {
            "eligible_for_external_evaluation": False,
            "status": "ineligible_synthetic",
            "reasons": ["Synthetic datasets cannot be classified as externally validated."],
            "warnings": warnings,
            "governance_sha256": gov_sha,
        }

    return {
        "eligible_for_external_evaluation": True,
        "status": "eligible",
        "reasons": [],
        "warnings": warnings,
        "governance_sha256": gov_sha,
    }


def ingest_governed_corpus(
    registration: CorpusRegistration,
    records: list[CorpusSampleRecord],
    *,
    as_of_date: date | None = None,
) -> dict[str, Any]:
    """Validate governance metadata and ingest caller-supplied samples with full lineage & safety checks.

    Returns a deterministic machine-readable validation report plus `eligible_items`
    (list of `(LineageDatasetEntry, bytes)` tuples) ready for benchmark consumption.
    """
    gov_decision = validate_corpus_registration(registration, as_of_date=as_of_date)

    rejected_samples: list[dict[str, Any]] = []
    excluded_samples: list[dict[str, Any]] = []
    imported_items: list[tuple[LineageDatasetEntry, bytes]] = []

    if not isinstance(records, list):
        return {
            "schema_version": GOVERNANCE_SCHEMA_VERSION,
            "dataset_id": getattr(registration, "dataset_id", None),
            "dataset_version": getattr(registration, "dataset_version", None),
            "governance_decision": gov_decision,
            "benchmark_eligibility_status": ELIGIBILITY_EXTERNAL_PENDING,
            "eligibility_reasons": ["records must be a list of CorpusSampleRecord instances."],
            "counts": {
                "submitted": 0,
                "imported": 0,
                "eligible": 0,
                "rejected": 0,
                "excluded": 0,
                "independent_originals": 0,
                "positives": 0,
                "negatives": 0,
            },
            "split_distribution": {},
            "rejected_samples": [],
            "excluded_samples": [],
            "leakage_check": None,
            "manifest_sha256": None,
            "manifest": None,
            "eligible_items": [],
        }

    permitted_use_str = ",".join(sorted(set(registration.permitted_uses))) if registration.permitted_uses else "unspecified"
    source_origin_label = f"{registration.source_organization}:{registration.dataset_id}@{registration.dataset_version}"

    for idx, rec in enumerate(records):
        if not isinstance(rec, CorpusSampleRecord):
            rejected_samples.append(
                {
                    "sample_id": f"<index:{idx}>",
                    "reasons": ["Record is not a CorpusSampleRecord instance."],
                }
            )
            continue

        sid = rec.sample_id if isinstance(rec.sample_id, str) and rec.sample_id.strip() else f"<index:{idx}>"

        # Explicit exclusion is accounted separately from rejection
        if isinstance(rec.exclude_reason, str) and rec.exclude_reason.strip():
            excluded_samples.append(
                {
                    "sample_id": sid,
                    "source_record_id": rec.source_record_id,
                    "reason": rec.exclude_reason.strip(),
                }
            )
            continue

        sample_errors: list[str] = []
        if not isinstance(rec.sample_id, str) or not rec.sample_id.strip():
            sample_errors.append("Missing or empty sample_id.")
        if not isinstance(rec.source_record_id, str) or not rec.source_record_id.strip():
            sample_errors.append("Missing or empty source_record_id.")
        if rec.split not in VALID_SPLITS:
            sample_errors.append(f"Invalid split {rec.split!r}; expected one of {sorted(VALID_SPLITS)}.")
        if not isinstance(rec.category, str) or not rec.category.strip():
            sample_errors.append("Missing or empty category.")
        if not isinstance(rec.label_source, str) or not rec.label_source.strip():
            sample_errors.append("Missing or empty label_source.")
        if not isinstance(rec.is_manipulated, bool):
            sample_errors.append("is_manipulated must be bool.")
        if not isinstance(rec.is_hard_negative, bool):
            sample_errors.append("is_hard_negative must be bool.")

        root_id = rec.root_original_id if rec.root_original_id is not None else (
            rec.sample_id if rec.parent_sample_id is None else ""
        )
        if not isinstance(root_id, str) or not root_id.strip():
            sample_errors.append("Missing or empty root_original_id for derived sample.")
        if rec.parent_sample_id is None and isinstance(rec.sample_id, str) and root_id != rec.sample_id:
            sample_errors.append("Original sample must have root_original_id == sample_id.")
        if rec.parent_sample_id is not None and rec.parent_sample_id == rec.sample_id:
            sample_errors.append("Sample cannot be its own parent.")

        raw_bytes: bytes | None = None
        img_fmt = ""
        width = height = 0
        actual_sha = ""
        if rec.image_bytes is None:
            sample_errors.append("Missing image_bytes.")
        else:
            try:
                raw_bytes = bytes(rec.image_bytes)
                img, img_fmt, _ = _validate_and_open_source(raw_bytes)
                width, height = img.width, img.height
                img.close()
                actual_sha = _sha256_hex(raw_bytes)
                if rec.expected_sha256 is not None and actual_sha != rec.expected_sha256.strip().lower():
                    sample_errors.append(
                        f"SHA-256 mismatch (expected={rec.expected_sha256!r}, actual={actual_sha!r})."
                    )
            except ValueError as exc:
                sample_errors.append(str(exc))

        if sample_errors:
            rejected_samples.append({"sample_id": sid, "reasons": sample_errors})
            continue

        assert raw_bytes is not None
        entry = LineageDatasetEntry(
            sample_id=rec.sample_id,
            sha256=actual_sha,
            split=rec.split,
            provenance=registration.source_origin_type if registration.source_origin_type in VALID_PROVENANCES else "synthetic",
            source_origin=source_origin_label,
            acquisition_method=f"governed_ingestion:{registration.source_reference}|record:{rec.source_record_id}",
            label_source=rec.label_source,
            license=registration.license_id,
            permitted_use=permitted_use_str,
            category=rec.category,
            is_manipulated=rec.is_manipulated,
            is_hard_negative=rec.is_hard_negative,
            parent_sample_id=rec.parent_sample_id,
            root_original_id=root_id,
            transform_condition=rec.transform_condition,
            transform_chain=list(rec.transform_chain),
            content_alteration_class=rec.content_alteration_class,
            image_format=img_fmt,
            width=width,
            height=height,
            size_bytes=len(raw_bytes),
        )
        try:
            validate_lineage_entry(entry)
        except ValueError as exc:
            rejected_samples.append({"sample_id": sid, "reasons": [str(exc)]})
            continue

        imported_items.append((entry, raw_bytes))

    entries = [e for e, _ in imported_items]
    leakage = detect_lineage_leakage(entries) if entries else {
        "leakage_free": False,
        "duplicate_sample_ids": [],
        "cross_split_sha256_leakage": [],
        "cross_split_lineage_leakage": [],
        "within_split_sha256_duplicates": {},
        "orphaned_parent_references": [],
        "self_referential_parents": [],
        "root_original_mismatches": [],
        "cyclic_lineage_samples": [],
    }

    manifest = (
        build_lineage_manifest(
            entries,
            dataset_id=registration.dataset_id,
            dataset_version=registration.dataset_version,
        )
        if entries and gov_decision["status"] != "rejected"
        else (
            build_lineage_manifest(
                entries,
                dataset_id=registration.dataset_id or "unregistered",
                dataset_version=registration.dataset_version or "0.0.0",
            )
            if entries
            else None
        )
    )

    # Derive benchmark eligibility strictly from verified governance + manifest evidence (never caller-asserted)
    eligibility_reasons: list[str] = []
    if registration.source_origin_type == "synthetic":
        eligibility_status = ELIGIBILITY_EXPLORATORY_SYNTHETIC
        eligibility_reasons.append("Corpus source_origin_type is 'synthetic'; classified as exploratory_synthetic.")
    else:
        if not gov_decision["eligible_for_external_evaluation"]:
            eligibility_reasons.extend(gov_decision["reasons"])
        if not entries:
            eligibility_reasons.append("No valid samples imported.")
        if rejected_samples:
            eligibility_reasons.append(
                f"{len(rejected_samples)} sample(s) rejected during validation; resolve or explicitly exclude before external evaluation."
            )
        if not leakage["leakage_free"]:
            eligibility_reasons.append("Dataset failed lineage/duplicate/leakage validation.")
        eval_entries = [e for e in entries if e.split == "evaluation"]
        if not eval_entries:
            eligibility_reasons.append("No eligible samples assigned to the 'evaluation' split.")

        if eligibility_reasons:
            eligibility_status = ELIGIBILITY_EXTERNAL_PENDING
        else:
            eligibility_status = ELIGIBILITY_EXTERNAL_ELIGIBLE

    eligible_items = (
        imported_items
        if (eligibility_status != ELIGIBILITY_EXTERNAL_PENDING and leakage["leakage_free"])
        else []
    )
    split_dist = dict(sorted(Counter(e.split for e in entries).items()))
    positives = sum(1 for e in entries if e.is_manipulated)
    negatives = sum(1 for e in entries if not e.is_manipulated)
    independent_originals = len({e.root_original_id for e in entries})

    return {
        "schema_version": GOVERNANCE_SCHEMA_VERSION,
        "dataset_id": registration.dataset_id,
        "dataset_version": registration.dataset_version,
        "corpus_provenance_summary": {
            "dataset_name": registration.dataset_name,
            "source_organization": registration.source_organization,
            "source_reference": registration.source_reference,
            "acquisition_date": registration.acquisition_date,
            "source_origin_type": registration.source_origin_type,
            "license_id": registration.license_id,
            "license_reference": registration.license_reference,
            "permitted_uses": sorted(set(registration.permitted_uses)),
            "redistribution_allowed": registration.redistribution_allowed,
            "attribution_required": registration.attribution_required,
            "maintainer": registration.maintainer,
            "intended_evaluation_scope": registration.intended_evaluation_scope,
            "governance_sha256": gov_decision["governance_sha256"],
        },
        "governance_decision": gov_decision,
        "benchmark_eligibility_status": eligibility_status,
        "eligibility_reasons": eligibility_reasons,
        "counts": {
            "submitted": len(records),
            "imported": len(imported_items),
            "eligible": len(eligible_items),
            "rejected": len(rejected_samples),
            "excluded": len(excluded_samples),
            "independent_originals": independent_originals,
            "positives": positives,
            "negatives": negatives,
        },
        "split_distribution": split_dist,
        "rejected_samples": rejected_samples,
        "excluded_samples": excluded_samples,
        "leakage_check": leakage,
        "manifest_sha256": manifest["manifest_sha256"] if manifest else None,
        "manifest": {k: v for k, v in manifest.items() if k != "entries"} if manifest else None,
        "eligible_items": eligible_items,
    }


def _require_bool(mapping: dict[str, Any], key: str, *, default: bool | None = None) -> bool:
    if key not in mapping:
        if default is not None:
            return default
        raise ValueError(f"Missing required boolean field: {key!r}")
    val = mapping[key]
    if not isinstance(val, bool):
        raise ValueError(f"Field {key!r} must be a JSON boolean, got {type(val).__name__}.")
    return val


def load_corpus_from_manifest_file(
    manifest_path: str | Path,
) -> tuple[CorpusRegistration, list[CorpusSampleRecord]]:
    """Load a governed corpus registration and local sample files from an audited JSON manifest.

    Strictly offline: refuses URI schemes, absolute paths, symlinks, path traversal,
    and files exceeding MAX_INPUT_BYTES before reading bytes into memory.
    """
    path = Path(manifest_path).resolve()
    raw_doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw_doc, dict):
        raise ValueError("Corpus manifest must be a JSON object.")

    reg_data = raw_doc.get("registration")
    samples_data = raw_doc.get("samples")
    if not isinstance(reg_data, dict):
        raise ValueError("Corpus manifest missing 'registration' object.")
    if not isinstance(samples_data, list):
        raise ValueError("Corpus manifest missing 'samples' list.")

    raw_uses = reg_data.get("permitted_uses")
    if not isinstance(raw_uses, list) or not all(isinstance(u, str) for u in raw_uses):
        raise ValueError("registration.permitted_uses must be a JSON list of strings.")

    reg = CorpusRegistration(
        dataset_id=str(reg_data.get("dataset_id", "")),
        dataset_version=str(reg_data.get("dataset_version", "")),
        dataset_name=str(reg_data.get("dataset_name", "")),
        source_organization=str(reg_data.get("source_organization", "")),
        source_reference=str(reg_data.get("source_reference", "")),
        acquisition_date=str(reg_data.get("acquisition_date", "")),
        license_id=str(reg_data.get("license_id", "")),
        license_reference=str(reg_data.get("license_reference", "")),
        permitted_uses=tuple(raw_uses),
        redistribution_allowed=_require_bool(reg_data, "redistribution_allowed", default=False),
        attribution_required=_require_bool(reg_data, "attribution_required", default=False),
        attribution_text=reg_data.get("attribution_text"),
        access_restrictions=reg_data.get("access_restrictions"),
        access_expires_at=reg_data.get("access_expires_at"),
        consent_required=_require_bool(reg_data, "consent_required", default=False),
        consent_evidence_reference=reg_data.get("consent_evidence_reference"),
        maintainer=str(reg_data.get("maintainer", "")),
        description=str(reg_data.get("description", "")),
        intended_evaluation_scope=str(reg_data.get("intended_evaluation_scope", "")),
        registered_at=str(reg_data.get("registered_at", "")),
        source_origin_type=str(reg_data.get("source_origin_type", "independent_external")),
        schema_version=str(reg_data.get("schema_version", GOVERNANCE_SCHEMA_VERSION)),
    )

    base_dir = path.parent
    records: list[CorpusSampleRecord] = []
    for item in samples_data:
        if not isinstance(item, dict):
            raise ValueError("Each entry in 'samples' must be a JSON object.")

        raw_chain = item.get("transform_chain", [])
        if not isinstance(raw_chain, list) or not all(isinstance(step, dict) for step in raw_chain):
            raise ValueError("sample.transform_chain must be a JSON list of objects.")

        rel_file = item.get("file_path")
        img_bytes: bytes | None = None
        if rel_file is not None and not isinstance(rel_file, str):
            raise ValueError("sample.file_path must be a string or null.")
        if isinstance(rel_file, str) and rel_file.strip():
            clean_rel = rel_file.strip()
            if _URI_SCHEME_RE.match(clean_rel):
                raise ValueError(f"Remote or URI schemes are forbidden in offline corpus manifests: {rel_file!r}")
            if Path(clean_rel).is_absolute():
                raise ValueError(f"Absolute file_path is forbidden in offline corpus manifests: {rel_file!r}")
            raw_candidate = base_dir / clean_rel
            if raw_candidate.is_symlink():
                raise ValueError(f"Symlink file_path is forbidden in offline corpus manifests: {rel_file!r}")
            sample_path = raw_candidate.resolve()
            try:
                sample_path.relative_to(base_dir)
            except ValueError as exc:
                raise ValueError(f"Sample file_path escapes manifest directory: {rel_file!r}") from exc
            if sample_path.is_file():
                file_size = sample_path.stat().st_size
                if file_size > MAX_INPUT_BYTES:
                    raise ValueError(
                        f"Sample file {rel_file!r} exceeds MAX_INPUT_BYTES ({file_size} > {MAX_INPUT_BYTES})."
                    )
                img_bytes = sample_path.read_bytes()

        records.append(
            CorpusSampleRecord(
                sample_id=str(item.get("sample_id", "")),
                source_record_id=str(item.get("source_record_id", "")),
                split=str(item.get("split", "")),
                category=str(item.get("category", "")),
                is_manipulated=_require_bool(item, "is_manipulated"),
                is_hard_negative=_require_bool(item, "is_hard_negative", default=False),
                label_source=str(item.get("label_source", "")),
                image_bytes=img_bytes,
                parent_sample_id=item.get("parent_sample_id"),
                root_original_id=item.get("root_original_id"),
                transform_condition=str(item.get("transform_condition", "original")),
                transform_chain=tuple(raw_chain),
                content_alteration_class=str(item.get("content_alteration_class", CONTENT_PRESERVING)),
                expected_sha256=item.get("expected_sha256"),
                exclude_reason=item.get("exclude_reason"),
            )
        )
    return reg, records
