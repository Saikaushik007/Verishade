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
        elif isinstance(actual, list) and part.isdigit():
            idx = int(part)
            actual = actual[idx] if 0 <= idx < len(actual) else None
        else:
            return None
    return actual


def _extract_field_values(doc: Any, key: str) -> tuple[bool, list[Any]]:
    """MongoDB-compatible dot-path lookup across dicts, integer array indices, and arrays of embedded docs."""
    parts = key.split(".")

    def _walk(current: Any, idx: int) -> tuple[bool, list[Any]]:
        if idx == len(parts):
            return True, [current]
        part = parts[idx]
        if isinstance(current, dict):
            if part not in current:
                return False, []
            return _walk(current[part], idx + 1)
        if isinstance(current, list):
            if part.isdigit():
                pos = int(part)
                if 0 <= pos < len(current):
                    return _walk(current[pos], idx + 1)
                return False, []
            found_any = False
            collected: list[Any] = []
            for elem in current:
                if isinstance(elem, dict):
                    sub_found, sub_vals = _walk(elem, idx)
                    if sub_found:
                        found_any = True
                        collected.extend(sub_vals)
            return found_any, collected
        return False, []

    return _walk(doc, 0)


def _eval_expr_value(doc: dict[str, Any], expr: Any) -> Any:
    if isinstance(expr, str) and expr.startswith("$"):
        return _get_field(doc, expr[1:])
    if isinstance(expr, dict):
        if "$ifNull" in expr:
            a, b = expr["$ifNull"]
            val = _eval_expr_value(doc, a)
            return val if val is not None else _eval_expr_value(doc, b)
        if "$size" in expr:
            arr = _eval_expr_value(doc, expr["$size"])
            return len(arr) if isinstance(arr, list) else 0
        if "$add" in expr:
            return sum(_eval_expr_value(doc, arg) for arg in expr["$add"])
        if "$lte" in expr:
            a, b = expr["$lte"]
            return _eval_expr_value(doc, a) <= _eval_expr_value(doc, b)
        if "$lt" in expr:
            a, b = expr["$lt"]
            return _eval_expr_value(doc, a) < _eval_expr_value(doc, b)
    return expr


def _eval_expr(doc: dict[str, Any], expr: Any) -> bool:
    return bool(_eval_expr_value(doc, expr))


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
        if key == "$expr":
            if not _eval_expr(doc, expected):
                return False
            continue

        exists, values = _extract_field_values(doc, key)
        eval_values = values if exists else [None]

        if isinstance(expected, dict):
            if "$exists" in expected:
                if exists != bool(expected["$exists"]):
                    return False
            if "$ne" in expected:
                target = _normalize_comparable(expected["$ne"])
                if any(_normalize_comparable(v) == target for v in eval_values):
                    return False
            if "$in" in expected:
                targets = [_normalize_comparable(item) for item in expected["$in"]]
                expanded: list[Any] = []
                for v in eval_values:
                    if isinstance(v, list):
                        expanded.extend(v)
                    else:
                        expanded.append(v)
                if not any(_normalize_comparable(v) in targets for v in expanded):
                    return False
            if "$nin" in expected:
                targets = [_normalize_comparable(item) for item in expected["$nin"]]
                expanded_nin: list[Any] = []
                for v in eval_values:
                    if isinstance(v, list):
                        expanded_nin.extend(v)
                    else:
                        expanded_nin.append(v)
                if any(_normalize_comparable(v) in targets for v in expanded_nin):
                    return False
            if "$lt" in expected:
                bound = _normalize_comparable(expected["$lt"])
                if not any(v is not None and _normalize_comparable(v) < bound for v in values):
                    return False
            if "$lte" in expected:
                bound = _normalize_comparable(expected["$lte"])
                if not any(v is not None and _normalize_comparable(v) <= bound for v in values):
                    return False
            if "$gt" in expected:
                bound = _normalize_comparable(expected["$gt"])
                if not any(v is not None and _normalize_comparable(v) > bound for v in values):
                    return False
            if "$gte" in expected:
                bound = _normalize_comparable(expected["$gte"])
                if not any(v is not None and _normalize_comparable(v) >= bound for v in values):
                    return False
            if "$regex" in expected:
                pattern = str(expected["$regex"])
                if pattern.startswith("^"):
                    if not any(str(v or "").startswith(pattern[1:]) for v in eval_values):
                        return False
                elif not any(pattern in str(v or "") for v in eval_values):
                    return False
            if "$type" in expected:
                t = expected["$type"]
                if t == "string" and not any(isinstance(v, str) for v in values):
                    return False
                if t == "int" and not any(isinstance(v, int) and not isinstance(v, bool) for v in values):
                    return False
                if t == "bool" and not any(isinstance(v, bool) for v in values):
                    return False
            if "$elemMatch" in expected:
                sub_query = expected["$elemMatch"]
                matched_elem = False
                for v in values:
                    if isinstance(v, list):
                        for elem in v:
                            if isinstance(elem, dict) and _matches_query(elem, sub_query):
                                matched_elem = True
                                break
                    if matched_elem:
                        break
                if not matched_elem:
                    return False
        else:
            target = _normalize_comparable(expected)
            if not any(_normalize_comparable(v) == target for v in eval_values):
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


def _find_positional_index(arr: list[Any], arr_field: str, query: dict[str, Any] | None) -> int | None:
    if not query:
        return None
    direct = query.get(arr_field)
    if isinstance(direct, dict) and isinstance(direct.get("$elemMatch"), dict):
        elem_query = direct["$elemMatch"]
        for idx, elem in enumerate(arr):
            if isinstance(elem, dict) and _matches_query(elem, elem_query):
                return idx
        return None
    prefix = f"{arr_field}."
    elem_query = {
        k[len(prefix):]: v
        for k, v in query.items()
        if isinstance(k, str) and k.startswith(prefix)
    }
    if not elem_query:
        return None
    for idx, elem in enumerate(arr):
        if isinstance(elem, dict) and _matches_query(elem, elem_query):
            return idx
    return None


def _apply_update_ops(
    item: dict[str, Any],
    update: dict[str, Any],
    *,
    is_insert: bool = False,
    query: dict[str, Any] | None = None,
) -> None:
    # Compute positional `$` indices once BEFORE applying `$set` mutations (matches MongoDB).
    positional_cache: dict[str, int | None] = {}
    for path in update.get("$set", {}):
        parts = path.split(".")
        if "$" in parts:
            dollar_idx = parts.index("$")
            arr_field = ".".join(parts[:dollar_idx])
            if arr_field not in positional_cache:
                arr = _get_field(item, arr_field)
                positional_cache[arr_field] = (
                    _find_positional_index(arr, arr_field, query)
                    if isinstance(arr, list)
                    else None
                )

    for path, value in update.get("$set", {}).items():
        parts = path.split(".")
        if "$" in parts:
            dollar_idx = parts.index("$")
            arr_field = ".".join(parts[:dollar_idx])
            arr = _get_field(item, arr_field)
            if isinstance(arr, list):
                pos = positional_cache.get(arr_field)
                if pos is not None:
                    target = arr[pos]
                    tail = parts[dollar_idx + 1 :]
                    for part in tail[:-1]:
                        target = target.setdefault(part, {})
                    if tail:
                        target[tail[-1]] = copy.deepcopy(value)
            continue
        target = item
        for part in parts[:-1]:
            target = target.setdefault(part, {})
        target[parts[-1]] = copy.deepcopy(value)
    if is_insert:
        for path, value in update.get("$setOnInsert", {}).items():
            parts = path.split(".")
            target = item
            for part in parts[:-1]:
                target = target.setdefault(part, {})
            if parts[-1] not in target:
                target[parts[-1]] = copy.deepcopy(value)
    for path, delta in update.get("$inc", {}).items():
        parts = path.split(".")
        target = item
        for part in parts[:-1]:
            target = target.setdefault(part, {})
        target[parts[-1]] = (target.get(parts[-1]) or 0) + delta
    for path in update.get("$unset", {}):
        parts = path.split(".")
        target = item
        for part in parts[:-1]:
            target = target.get(part, {})
        if isinstance(target, dict):
            target.pop(parts[-1], None)
    for path, push_spec in update.get("$push", {}).items():
        parts = path.split(".")
        target = item
        for part in parts[:-1]:
            target = target.setdefault(part, {})
        arr = target.setdefault(parts[-1], [])
        if isinstance(push_spec, dict) and "$each" in push_spec:
            arr.extend(copy.deepcopy(push_spec["$each"]))
            if "$slice" in push_spec:
                sl = int(push_spec["$slice"])
                if sl < 0:
                    target[parts[-1]] = arr[sl:]
                elif sl == 0:
                    target[parts[-1]] = []
                else:
                    target[parts[-1]] = arr[:sl]
        else:
            arr.append(copy.deepcopy(push_spec))
    for path, pull_cond in update.get("$pull", {}).items():
        parts = path.split(".")
        target = item
        for part in parts[:-1]:
            target = target.get(part, {})
        if isinstance(target, dict) and isinstance(target.get(parts[-1]), list):
            arr = target[parts[-1]]
            if isinstance(pull_cond, dict):
                target[parts[-1]] = [
                    elem
                    for elem in arr
                    if not (isinstance(elem, dict) and _matches_query(elem, pull_cond))
                ]
            else:
                norm_pull = _normalize_comparable(pull_cond)
                target[parts[-1]] = [
                    elem for elem in arr if _normalize_comparable(elem) != norm_pull
                ]


def _seed_doc_from_query(query: dict[str, Any]) -> dict[str, Any]:
    doc: dict[str, Any] = {}
    for key, val in (query or {}).items():
        if key.startswith("$") or isinstance(val, dict):
            continue
        parts = key.split(".")
        target = doc
        for part in parts[:-1]:
            target = target.setdefault(part, {})
        target[parts[-1]] = copy.deepcopy(val)
    return doc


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

    async def count_documents(self, query: dict[str, Any] | None = None) -> int:
        return sum(1 for item in self.records if _matches_query(item, query or {}))

    async def find_one(self, query: dict[str, Any], projection: dict[str, int] | None = None) -> dict[str, Any] | None:
        for item in self.records:
            if _matches_query(item, query):
                return _apply_projection(item, projection)
        return None

    def _check_unique_constraints(self, document: dict[str, Any]) -> None:
        from pymongo.errors import DuplicateKeyError

        doc_id = document.get("_id")
        if doc_id is not None:
            for existing in self.records:
                if existing.get("_id") == doc_id:
                    raise DuplicateKeyError(f"E11000 duplicate key error on _id={doc_id}")

        for key_tuple, (idx_name, opts) in self._indexes_by_keys.items():
            if not opts.get("unique"):
                continue
            pfe = opts.get("partialFilterExpression")
            if pfe and not _matches_query(document, pfe):
                continue
            candidate_key = tuple(_normalize_comparable(_get_field(document, k)) for k, _ in key_tuple)
            for existing in self.records:
                if pfe and not _matches_query(existing, pfe):
                    continue
                existing_key = tuple(_normalize_comparable(_get_field(existing, k)) for k, _ in key_tuple)
                if candidate_key == existing_key:
                    raise DuplicateKeyError(f"E11000 duplicate key error on index {idx_name}")

    async def insert_one(self, document: dict[str, Any]) -> Any:
        if self.fail_insert is not None:
            raise self.fail_insert
        self._check_unique_constraints(document)
        if self.insert_acknowledged:
            self.records.append(copy.deepcopy(document))
        return types.SimpleNamespace(
            acknowledged=self.insert_acknowledged,
            inserted_id=document.get("_id"),
        )

    async def update_one(self, query: dict[str, Any], update: dict[str, Any], upsert: bool = False) -> Any:
        for item in self.records:
            if _matches_query(item, query):
                _apply_update_ops(item, update, is_insert=False, query=query)
                return types.SimpleNamespace(acknowledged=True, matched_count=1, modified_count=1, upserted_id=None)
        if upsert:
            new_doc = _seed_doc_from_query(query)
            _apply_update_ops(new_doc, update, is_insert=True, query=query)
            self._check_unique_constraints(new_doc)
            self.records.append(new_doc)
            return types.SimpleNamespace(
                acknowledged=True,
                matched_count=0,
                modified_count=0,
                upserted_id=new_doc.get("_id"),
            )
        return types.SimpleNamespace(acknowledged=True, matched_count=0, modified_count=0, upserted_id=None)

    async def find_one_and_update(
        self,
        query: dict[str, Any],
        update: dict[str, Any],
        *,
        return_document: Any = None,
        upsert: bool = False,
        sort: list[tuple[str, int]] | None = None,
    ) -> dict[str, Any] | None:
        from pymongo import ReturnDocument

        candidates = [item for item in self.records if _matches_query(item, query)]
        if sort and candidates:
            for field, spec_dir in reversed(sort):
                candidates.sort(
                    key=lambda item, f=field: _sort_key_value(_get_field(item, f)),
                    reverse=(spec_dir < 0),
                )
        if candidates:
            item = candidates[0]
            before = copy.deepcopy(item)
            _apply_update_ops(item, update, is_insert=False, query=query)
            if return_document == ReturnDocument.AFTER:
                return copy.deepcopy(item)
            return before
        if upsert:
            new_doc = _seed_doc_from_query(query)
            _apply_update_ops(new_doc, update, is_insert=True, query=query)
            self._check_unique_constraints(new_doc)
            self.records.append(new_doc)
            if return_document == ReturnDocument.AFTER:
                return copy.deepcopy(new_doc)
            return None
        return None

    async def update_many(self, query: dict[str, Any], update: dict[str, Any]) -> Any:
        modified = 0
        for item in self.records:
            if _matches_query(item, query):
                _apply_update_ops(item, update, is_insert=False)
                modified += 1
        return types.SimpleNamespace(acknowledged=True, matched_count=modified, modified_count=modified)

    async def delete_one(self, query: dict[str, Any]) -> Any:
        for idx, item in enumerate(self.records):
            if _matches_query(item, query):
                self.records.pop(idx)
                return types.SimpleNamespace(acknowledged=True, deleted_count=1)
        return types.SimpleNamespace(acknowledged=True, deleted_count=0)

    async def delete_many(self, query: dict[str, Any]) -> Any:
        kept: list[dict[str, Any]] = []
        deleted = 0
        for item in self.records:
            if _matches_query(item, query):
                deleted += 1
            else:
                kept.append(item)
        self.records = kept
        return types.SimpleNamespace(acknowledged=True, deleted_count=deleted)


class MemoryDatabase:
    def __init__(self, online: bool = True) -> None:
        self.online = online
        self.users = MemoryCollection()
        self.sessions = MemoryCollection()
        self.password_reset_tokens = MemoryCollection()
        self.analyses = MemoryCollection()
        self.cases = MemoryCollection()
        self.audit_logs = MemoryCollection()
        self.forensic_jobs = MemoryCollection()
        self.case_batches = MemoryCollection()
        self.worker_heartbeats = MemoryCollection()
        self.user_job_quotas = MemoryCollection()
        self.staging_cleanup_pending = MemoryCollection()
        self.case_notes = MemoryCollection()
        self.case_review_tasks = MemoryCollection()
        self.case_collaborators = MemoryCollection()

    async def command(self, name: str) -> dict[str, float]:
        from pymongo.errors import ConnectionFailure

        if not self.online:
            raise ConnectionFailure("simulated MongoDB outage")
        return {"ok": 1.0}
