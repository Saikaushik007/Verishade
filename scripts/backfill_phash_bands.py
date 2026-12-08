"""Idempotent, cursor-paginated backfill CLI for Stage 8.0 `metadata.forensics.phash_bands`.

Derives 4x16-bit band tokens strictly from existing valid `metadata.forensics.perceptual_hash`
values without re-reading or re-analyzing image artifacts.

Usage:
    PYTHONPATH=backend python scripts/backfill_phash_bands.py --dry-run
    PYTHONPATH=backend python scripts/backfill_phash_bands.py --batch-size 500
    PYTHONPATH=backend python scripts/backfill_phash_bands.py --resume-after-id <last_id>
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
from typing import Any

from pymongo import UpdateOne

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import get_settings
from app.services.image_similarity import compute_phash_bands, is_valid_phash

_PROJECTION = {
    "_id": 1,
    "metadata.forensics.perceptual_hash": 1,
    "metadata.forensics.phash_bands": 1,
}


async def backfill_phash_bands(
    db: Any,
    *,
    batch_size: int = 500,
    dry_run: bool = False,
    resume_after_id: str | None = None,
    max_batches: int | None = None,
) -> dict[str, Any]:
    """Backfill `metadata.forensics.phash_bands` using keyset pagination on `_id` ASC.

    Guarantees:
    - Bounded memory: processes at most `batch_size` documents per batch.
    - Idempotent: documents whose `phash_bands` already equals `compute_phash_bands(p_hash)` are skipped.
    - Per-batch error isolation: a write failure in one batch increments `failed` and continues safely.
    - No image re-analysis: derives bands strictly from persisted `perceptual_hash`.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")

    analyses = db.analyses
    last_id: Any = resume_after_id
    stats: dict[str, Any] = {
        "dry_run": bool(dry_run),
        "batch_size": int(batch_size),
        "scanned": 0,
        "updated": 0,
        "skipped": 0,
        "invalid": 0,
        "failed": 0,
        "batches": 0,
        "last_id": last_id,
        "errors": [],
    }

    while True:
        if max_batches is not None and stats["batches"] >= max_batches:
            break

        query: dict[str, Any] = {}
        if last_id is not None:
            query["_id"] = {"$gt": last_id}

        cursor = analyses.find(query, _PROJECTION).sort([("_id", 1)]).limit(batch_size)
        batch_docs = await cursor.to_list(length=batch_size)
        if not batch_docs:
            break

        stats["batches"] += 1
        pending_updates: list[tuple[Any, list[str]]] = []

        for doc in batch_docs:
            stats["scanned"] += 1
            doc_id = doc.get("_id")
            last_id = doc_id

            forensics = (doc.get("metadata") or {}).get("forensics")
            if not isinstance(forensics, dict) or "perceptual_hash" not in forensics:
                stats["skipped"] += 1
                continue

            raw_phash = forensics.get("perceptual_hash")
            if raw_phash is None or raw_phash == "":
                stats["skipped"] += 1
                continue

            if not is_valid_phash(raw_phash):
                stats["invalid"] += 1
                continue

            expected_bands = compute_phash_bands(raw_phash)
            existing_bands = forensics.get("phash_bands")
            if existing_bands == expected_bands:
                stats["skipped"] += 1
                continue

            pending_updates.append((doc_id, expected_bands))

        stats["last_id"] = str(last_id) if last_id is not None else None

        if pending_updates:
            if dry_run:
                stats["updated"] += len(pending_updates)
            else:
                try:
                    bulk_write = getattr(analyses, "bulk_write", None)
                    if callable(bulk_write):
                        ops = [
                            UpdateOne(
                                {"_id": doc_id},
                                {"$set": {"metadata.forensics.phash_bands": bands}},
                            )
                            for doc_id, bands in pending_updates
                        ]
                        res = await bulk_write(ops, ordered=False)
                        modified = getattr(res, "modified_count", None)
                        stats["updated"] += len(pending_updates) if modified is None else int(modified)
                    else:
                        # Fallback for in-memory test doubles without bulk_write
                        for doc_id, bands in pending_updates:
                            await analyses.update_one(
                                {"_id": doc_id},
                                {"$set": {"metadata.forensics.phash_bands": bands}},
                            )
                            stats["updated"] += 1
                except Exception as exc:
                    stats["failed"] += len(pending_updates)
                    stats["errors"].append(
                        f"batch {stats['batches']} (last_id={stats['last_id']}): {type(exc).__name__}: {exc}"
                    )

        if len(batch_docs) < batch_size:
            break

    return stats


async def _run_cli(args: argparse.Namespace) -> dict[str, Any]:
    from motor.motor_asyncio import AsyncIOMotorClient

    cfg = get_settings()
    mongo_url = args.mongo_url or os.getenv("MONGODB_URL") or cfg.MONGODB_URL
    db_name = args.db_name or os.getenv("DATABASE_NAME") or cfg.DATABASE_NAME
    client = AsyncIOMotorClient(mongo_url, serverSelectionTimeoutMS=5000, tz_aware=True)
    try:
        db = client[db_name]
        await client.admin.command("ping")
        return await backfill_phash_bands(
            db,
            batch_size=args.batch_size,
            dry_run=args.dry_run,
            resume_after_id=args.resume_after_id,
        )
    finally:
        client.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Backfill Stage 8.0 metadata.forensics.phash_bands.")
    parser.add_argument("--batch-size", type=int, default=500, help="Documents per cursor batch (default: 500)")
    parser.add_argument("--dry-run", action="store_true", help="Compute stats without writing updates")
    parser.add_argument("--resume-after-id", type=str, default=None, help="Resume cursor strictly after this _id")
    parser.add_argument("--mongo-url", type=str, default=None, help="Override MongoDB connection URL")
    parser.add_argument("--db-name", type=str, default=None, help="Override MongoDB database name")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    summary = asyncio.run(_run_cli(args))
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        mode = "DRY-RUN" if summary["dry_run"] else "LIVE"
        print(
            f"[phash-backfill:{mode}] batches={summary['batches']} scanned={summary['scanned']} "
            f"updated={summary['updated']} skipped={summary['skipped']} invalid={summary['invalid']} "
            f"failed={summary['failed']} last_id={summary['last_id']}"
        )
        for err in summary["errors"]:
            print(f"  ERROR: {err}", file=sys.stderr)
    return 1 if summary["failed"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
