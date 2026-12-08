"""Stage 6.4 regression tests for Compose E2E smoke helper contracts (S64-H2)."""

from __future__ import annotations

import importlib.util
from datetime import datetime, timezone
from pathlib import Path
import unittest

from app.models.analysis import AnalysisResult

_SMOKE_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "compose_e2e_smoke.py"


def _load_smoke_module():
    spec = importlib.util.spec_from_file_location("compose_e2e_smoke", _SMOKE_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Stage64ComposeSmokeHelperTests(unittest.TestCase):
    """S64-H2: Safe ID extraction across both Pydantic-aliased `_id` and `id` payloads."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.smoke = _load_smoke_module()

    def test_extract_record_id_accepts_aliased_analysis_result_and_plain_id(self) -> None:
        # 1. Exact FastAPI / Pydantic default serialization (`by_alias=True` -> `_id`)
        model = AnalysisResult(
            _id="inv-alias-001",
            filename="sample.png",
            file_type="image/png",
            upload_timestamp=datetime.now(timezone.utc),
            trust_score=50.0,
            verdict="Inconclusive",
            evidence_chain=[],
            transformations=[],
            metadata={},
        )
        aliased_payload = model.model_dump(by_alias=True)
        self.assertIn("_id", aliased_payload)
        self.assertNotIn("id", aliased_payload)
        self.assertEqual(self.smoke.extract_record_id(aliased_payload), "inv-alias-001")

        # 2. Plain `id` payload
        self.assertEqual(self.smoke.extract_record_id({"id": "inv-plain-002"}), "inv-plain-002")

        # 3. Prefer non-empty `id` over `_id`, or fall back to `_id` when `id` is blank
        self.assertEqual(
            self.smoke.extract_record_id({"id": "  ", "_id": "inv-fallback-003"}),
            "inv-fallback-003",
        )

    def test_extract_record_id_rejects_missing_or_empty_identifiers_cleanly(self) -> None:
        for bad in ({}, {"id": ""}, {"_id": "   "}, {"id": None, "_id": None}, "not-a-dict"):
            with self.assertRaises(ValueError):
                self.smoke.extract_record_id(bad)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
