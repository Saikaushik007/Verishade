"""Shared in-memory MongoDB double supporting Phase 1–5 queries, projections, updates, and deletes."""

from __future__ import annotations

import copy
import types
from typing import Any


def _normalize_comparable(value: Any) -> Any:
    from datetime import datetime, timezone

    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return value


def _get_field(doc: dict[str, Any], key: str) -> Any:
    actual: Any = doc
    for part in key.split("."):
        if isinstance(actual, dict):
            actual = actual.get(part)
        else:
            return None
    return actual


def _matches_query(doc: dict[str, Any], query: dict[str, Any]) -> bool:
    for key, expected in (query or {}).items():
        if key == "$and":
            if not all(_matches_query(doc, clause) for clause in expected):
                return False
            continue
        if key == "$or":
            if not any(_matches_query(doc, clause) for clause in expected):
                return False
            continue

        actual = _get_field(doc, key)
        if isinstance(expected, dict):
            if "$ne" in expected and _normalize_comparable(actual) == _normalize_comparable(expected["$ne"]):
                return False
            if "$in" in expected:
                norm_actual = _normalize_comparable(actual)
                if not any(norm_actual == _normalize_comparable(item) for item in expected["$in"]):
                    return False
            if "$lt" in expected:
                if actual is None or not (_normalize_comparable(actual) < _normalize_comparable(expected["$lt"])):
                    return False
            if "$lte" in expected:
                if actual is None or not (_normalize_comparable(actual) <= _normalize_comparable(expected["$lte"])):
                    return False
            if "$gt" in expected:
                if actual is None or not (_normalize_comparable(actual) > _normalize_comparable(expected["$gt"])):
                    return False
            if "$gte" in expected:
                if actual is None or not (_normalize_comparable(actual) >= _normalize_comparable(expected["$gte"])):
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
            if _normalize_comparable(actual) != _normalize_comparable(expected):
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

    def sort(self, key_or_list: str | list[tuple[str, int]], direction: int = -1) -> MemoryCursor:
        if isinstance(key_or_list, list):
            specs = list(key_or_list)
        else:
            specs = [(key_or_list, direction)]
        # Stable multi-key sort applied from least-significant to most-significant key.
        for field, spec_dir in reversed(specs):
            self.docs.sort(
                key=lambda item, f=field: _sort_key_value(_get_field(item, f)),
                reverse=(spec_dir < 0),
            )
        return self

    def limit(self, count: int) -> MemoryCursor:
        self.docs = self.docs[:count]
        return self

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        subset = self.docs[:length] if length is not None else self.docs
        return [_apply_projection(item, self.projection) for item in subset]


def _sort_key_value(value: Any) -> tuple[int, Any]:
    from datetime import datetime, timezone

    if value is None:
        return (0, "")
    if isinstance(value, datetime):
        utc = value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return (1, utc.isoformat())
    return (1, str(value))


class MemoryAggregateCursor:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self.docs = docs

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        return copy.deepcopy(self.docs[:length] if length is not None else self.docs)


class MemoryCollection:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self.fail_insert: Exception | None = None
        self.insert_acknowledged: bool = True
        self._indexes_by_keys: dict[tuple[tuple[str, int], ...], tuple[str, dict[str, Any]]] = {}

    async def create_index(self, keys: Any, **kwargs: Any) -> str:
        from pymongo.errors import OperationFailure

        idx_name = str(kwargs.get("name", "idx"))
        key_tuple = tuple((str(k), int(d)) for k, d in keys) if isinstance(keys, list) else ((str(keys), 1),)
        options = {k: v for k, v in kwargs.items() if k != "name"}
        existing = self._indexes_by_keys.get(key_tuple)
        if existing is not None:
            existing_name, existing_opts = existing
            if existing_name != idx_name or existing_opts != options:
                raise OperationFailure(
                    f"Index already exists with a different name/options: {existing_name}",
                    code=85,
                )
            return existing_name
        self._indexes_by_keys[key_tuple] = (idx_name, options)
        return idx_name

    def find(self, query: dict[str, Any] | None = None, projection: dict[str, int] | None = None) -> MemoryCursor:
        matched = [item for item in self.records if _matches_query(item, query or {})]
        return MemoryCursor(matched, projection)

    def aggregate(self, pipeline: list[dict[str, Any]]) -> MemoryAggregateCursor:
        docs = list(self.records)
        for stage in pipeline:
            if "$match" in stage:
                docs = [item for item in docs if _matches_query(item, stage["$match"])]
            elif "$group" in stage:
                spec = stage["$group"]
                group_expr = spec.get("_id")
                buckets: dict[Any, dict[str, Any]] = {}
                for item in docs:
                    if isinstance(group_expr, str) and group_expr.startswith("$"):
                        g_key = _get_field(item, group_expr[1:])
                    else:
                        g_key = group_expr
                    bucket = buckets.setdefault(g_key, {"_id": g_key})
                    for out_field, acc in spec.items():
                        if out_field == "_id":
                            continue
                        if isinstance(acc, dict) and "$sum" in acc:
                            inc = acc["$sum"]
                            bucket[out_field] = bucket.get(out_field, 0) + (inc if isinstance(inc, (int, float)) else 1)
                docs = list(buckets.values())
        return MemoryAggregateCursor(docs)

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
