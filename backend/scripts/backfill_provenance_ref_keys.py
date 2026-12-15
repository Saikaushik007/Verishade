"""Stage 10.11 Safe, Bounded, Restartable Legacy Provenance Backfill CLI.

Populates `provenance.normalized_ref_keys` on legacy `analyses` documents where
`provenance.manifest_found == True` and `provenance.normalized_ref_keys` is absent,
reusing Stage 10.10's `compute_provenance_ref_keys()` normalization.

Safety & forensic invariants:
- Dry-run by default; requires explicit `--apply` for database writes.
- Narrowly scoped update: modifies ONLY `provenance.normalized_ref_keys` and never
  overwrites existing `normalized_ref_keys`, verdicts, hashes, trust scores, or
  original provenance assertions/signer/ingredient metadata.
- Deterministic ascending `_id` ordering with optional JSON checkpoint file for
  safe restart/resume after interruption.
- Never logs or prints database credentials.

Usage:
    PYTHONPATH=backend python backend/scripts/backfill_provenance_ref_keys.py
    PYTHONPATH=backend python backend/scripts/backfill_provenance_ref_keys.py --apply --batch-size 100 --max-records 1000 --checkpoint-file /tmp/prov_backfill.json
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import asdict, dataclass
import json
import logging
from pathlib import Path
import sys
from typing import Any

from app.core.config import get_settings
from app.services.relationship_lifecycle import compute_provenance_ref_keys

logger = logging.getLogger(__name__)


@dataclass
class BackfillReport:
    dry_run: bool
    scanned: int = 0
    eligible: int = 0
    updated: int = 0
    skipped: int = 0
    malformed: int = 0
    failed: int = 0
    remaining: int = 0
    last_checkpoint_id: str | None = None


def _load_checkpoint(path: Path | None) -> str | None:
    if path is None or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        val = data.get("last_id")
        return str(val) if isinstance(val, str) and val else None
    except Exception:
        return None


def _save_checkpoint(path: Path | None, last_id: str | None) -> None:
    if path is None or not last_id:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps({"last_id": last_id}, indent=2), encoding="utf-8")
    tmp.replace(path)


async def run_provenance_backfill(
    db: Any,
    *,
    apply: bool = False,
    batch_size: int = 100,
    max_records: int = 5000,
    checkpoint_file: Path | None = None,
) -> BackfillReport:
    """Execute bounded, restartable, idempotent backfill of `provenance.normalized_ref_keys`."""
    bounded_batch = max(1, min(int(batch_size), 500))
    bounded_max = max(1, min(int(max_records), 50000))
    report = BackfillReport(dry_run=not apply)
    last_id = _load_checkpoint(checkpoint_file)
    report.last_checkpoint_id = last_id

    base_filter: dict[str, Any] = {
        "provenance.manifest_found": True,
        "provenance.normalized_ref_keys": {"$exists": False},
    }

    while report.scanned < bounded_max:
        remaining_budget = bounded_max - report.scanned
        fetch_n = min(bounded_batch, remaining_budget)
        query = dict(base_filter)
        if last_id is not None:
            query["_id"] = {"$gt": last_id}

        cursor = (
            db.analyses.find(query, {"_id": 1, "provenance": 1})
            .sort([("_id", 1)])
            .limit(fetch_n)
        )
        batch = await cursor.to_list(length=fetch_n)
        if not batch:
            break

        for doc in batch:
            report.scanned += 1
            doc_id = str(doc.get("_id") or "")
            if not doc_id:
                report.malformed += 1
                continue

            prov = doc.get("provenance")
            if not isinstance(prov, dict) or not prov.get("manifest_found"):
                report.malformed += 1
                last_id = doc_id
                continue

            existing_keys = prov.get("normalized_ref_keys")
            if isinstance(existing_keys, list) and len(existing_keys) > 0:
                report.skipped += 1
                last_id = doc_id
                continue

            ref_keys = compute_provenance_ref_keys(prov)
            if not ref_keys:
                report.malformed += 1
                last_id = doc_id
                continue

            report.eligible += 1
            if apply:
                try:
                    res = await db.analyses.update_one(
                        {"_id": doc["_id"], "provenance.normalized_ref_keys": {"$exists": False}},
                        {"$set": {"provenance.normalized_ref_keys": ref_keys}},
                    )
                    if getattr(res, "modified_count", 0) > 0:
                        report.updated += 1
                    else:
                        report.skipped += 1
                except Exception as exc:
                    report.failed += 1
                    logger.warning(
                        "Backfill update failed for record (%s)",
                        type(exc).__name__,
                        extra={"event": "backfill.update_error", "error_type": type(exc).__name__},
                    )
            last_id = doc_id

        report.last_checkpoint_id = last_id
        if apply and last_id is not None:
            _save_checkpoint(checkpoint_file, last_id)

    try:
        report.remaining = int(await db.analyses.count_documents(base_filter))
    except Exception:
        report.remaining = 0

    return report


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Backfill provenance.normalized_ref_keys on legacy analyses")
    parser.add_argument("--apply", action="store_true", help="Apply updates (default is dry-run).")
    parser.add_argument("--batch-size", type=int, default=100, help="Records per batch (1..500).")
    parser.add_argument("--max-records", type=int, default=5000, help="Maximum records to scan in this run (1..50000).")
    parser.add_argument("--checkpoint-file", type=Path, default=None, help="Optional JSON checkpoint file for resume.")
    parser.add_argument("--mongodb-url", default=None, help="Optional MongoDB URI override.")
    parser.add_argument("--db-name", default=None, help="Optional MongoDB database name override.")
    return parser.parse_args(argv)


async def _main_async(args: argparse.Namespace) -> int:
    from motor.motor_asyncio import AsyncIOMotorClient

    cfg = get_settings()
    uri = args.mongodb_url or cfg.MONGODB_URL
    db_name = args.db_name or cfg.MONGODB_DB_NAME
    client = AsyncIOMotorClient(uri)
    try:
        db = client[db_name]
        report = await run_provenance_backfill(
            db,
            apply=bool(args.apply),
            batch_size=args.batch_size,
            max_records=args.max_records,
            checkpoint_file=args.checkpoint_file,
        )
        print(json.dumps(asdict(report), indent=2))
        return 1 if report.failed > 0 else 0
    except Exception as exc:
        print(json.dumps({"error": type(exc).__name__, "message": "Database operation failed."}), file=sys.stderr)
        return 1
    finally:
        client.close()


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    return asyncio.run(_main_async(args))


if __name__ == "__main__":
    sys.exit(main())
