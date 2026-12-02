"""Shared in-memory MongoDB double supporting Phase 1–5 queries, projections, updates, and deletes."""

from __future__ import annotations

import copy
import types
from typing import Any


def _matches_query(doc: dict[str, Any], query: dict[str, Any]) -> bool:
    for key, expected in (query or {}).items():
        actual = doc
        for part in key.split("."):
            if isinstance(actual, dict):
                actual = actual.get(part)
            else:
                actual = None
                break
        if isinstance(expected, dict):
            if "$ne" in expected and actual == expected["$ne"]:
                return False
            if "$regex" in expected:
                pattern = str(expected["$regex"])
                text = str(actual or "")
                if pattern.startswith("^"):
                    if not text.startswith(pattern[1:]):
                        return False
                elif pattern not in text:
                    return False
        else:
            if actual != expected:
                return False
    return True


def _apply_projection(doc: dict[str, Any], projection: dict[str, int] | None) -> dict[str, Any]:
    out = copy.deepcopy(doc)
    if not projection:
        return out
    exclusions = [k for k, v in projection.items() if v == 0]
    inclusions = [k for k, v in projection.items() if v == 1 and k != "_id"]
    if exclusions:
        for dotted in exclusions:
            parts = dotted.split(".")
            cur: Any = out
            for part in parts[:-1]:
                cur = cur.get(part) if isinstance(cur, dict) else None
            if isinstance(cur, dict):
                cur.pop(parts[-1], None)
        return out
    if inclusions or projection == {"_id": 1}:
        kept: dict[str, Any] = {}
        if projection.get("_id", 1) == 1 and "_id" in out:
            kept["_id"] = out["_id"]
        for dotted in inclusions:
            parts = dotted.split(".")
            cur = out
            ok = True
            for part in parts:
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    ok = False
                    break
            if ok:
                target = kept
                for part in parts[:-1]:
                    target = target.setdefault(part, {})
                target[parts[-1]] = cur
        return kept
    return out


class MemoryCursor:
    def __init__(self, docs: list[dict[str, Any]], projection: dict[str, int] | None):
        self.docs = docs
        self.projection = projection

    def sort(self, field: str, direction: int = -1) -> MemoryCursor:
        self.docs.sort(key=lambda item: str(item.get(field, "")), reverse=(direction < 0))
        return self

    def limit(self, count: int) -> MemoryCursor:
        self.docs = self.docs[:count]
        return self

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        subset = self.docs[:length] if length is not None else self.docs
        return [_apply_projection(item, self.projection) for item in subset]


class MemoryCollection:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self.fail_insert: Exception | None = None
        self.insert_acknowledged: bool = True

    async def create_index(self, *_args: Any, **kwargs: Any) -> str:
        return str(kwargs.get("name", "idx"))

    def find(self, query: dict[str, Any] | None = None, projection: dict[str, int] | None = None) -> MemoryCursor:
        matched = [item for item in self.records if _matches_query(item, query or {})]
        return MemoryCursor(matched, projection)

    async def find_one(self, query: dict[str, Any], projection: dict[str, int] | None = None) -> dict[str, Any] | None:
        for item in self.records:
            if _matches_query(item, query):
                return _apply_projection(item, projection)
        return None

    async def insert_one(self, document: dict[str, Any]) -> Any:
        if self.fail_insert is not None:
            raise self.fail_insert
        if self.insert_acknowledged:
            self.records.append(copy.deepcopy(document))
        return types.SimpleNamespace(
            acknowledged=self.insert_acknowledged,
            inserted_id=document.get("_id"),
        )

    async def update_one(self, query: dict[str, Any], update: dict[str, Any]) -> Any:
        for item in self.records:
            if _matches_query(item, query):
                for path, value in update.get("$set", {}).items():
                    parts = path.split(".")
                    target = item
                    for part in parts[:-1]:
                        target = target.setdefault(part, {})
                    target[parts[-1]] = copy.deepcopy(value)
                for path in update.get("$unset", {}):
                    parts = path.split(".")
                    target = item
                    for part in parts[:-1]:
                        target = target.get(part, {})
                    if isinstance(target, dict):
                        target.pop(parts[-1], None)
                return types.SimpleNamespace(acknowledged=True, matched_count=1, modified_count=1)
        return types.SimpleNamespace(acknowledged=True, matched_count=0, modified_count=0)

    async def update_many(self, query: dict[str, Any], update: dict[str, Any]) -> Any:
        modified = 0
        for item in self.records:
            if _matches_query(item, query):
                for path, value in update.get("$set", {}).items():
                    parts = path.split(".")
                    target = item
                    for part in parts[:-1]:
                        target = target.setdefault(part, {})
                    target[parts[-1]] = copy.deepcopy(value)
                modified += 1
        return types.SimpleNamespace(acknowledged=True, matched_count=modified, modified_count=modified)

    async def delete_one(self, query: dict[str, Any]) -> Any:
        for idx, item in enumerate(self.records):
            if _matches_query(item, query):
                self.records.pop(idx)
                return types.SimpleNamespace(acknowledged=True, deleted_count=1)
        return types.SimpleNamespace(acknowledged=True, deleted_count=0)


class MemoryDatabase:
    def __init__(self, online: bool = True) -> None:
        self.online = online
        self.users = MemoryCollection()
        self.sessions = MemoryCollection()
        self.password_reset_tokens = MemoryCollection()
        self.analyses = MemoryCollection()
        self.cases = MemoryCollection()
        self.audit_logs = MemoryCollection()

    async def command(self, name: str) -> dict[str, float]:
        from pymongo.errors import ConnectionFailure

        if not self.online:
            raise ConnectionFailure("simulated MongoDB outage")
        return {"ok": 1.0}
