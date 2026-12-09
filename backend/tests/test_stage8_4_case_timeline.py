"""Comprehensive unit and API integration tests for Stage 8.4 Case-Level Forensic Timeline."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import sys
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.core.config import get_settings
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.services.case_timeline import (
    build_case_timeline_from_documents,
    make_deterministic_event_id,
    parse_timestamp_preserving_precision,
)
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase

_ORIGIN = {"Origin": "http://localhost:5173"}


def _make_analysis(
    inv_id: str,
    *,
    owner_id: str = "user-1",
    case_id: str | None = "case-tl",
    filename: str | None = None,
    uploaded_at: datetime | None = None,
    exif: dict | None = None,
    provenance: dict | None = None,
    discovery: dict | None = None,
    trust_score: float = 52.0,
) -> dict:
    ts = uploaded_at or datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    return {
        "_id": inv_id,
        "owner_id": owner_id,
        "case_id": case_id,
        "filename": filename or f"{inv_id}.jpg",
        "file_type": "image/jpeg",
        "upload_timestamp": ts,
        "trust_score": trust_score,
        "verdict": "Inconclusive",
        "metadata": {"forensics": {"exif": exif or {}}},
        "provenance": provenance or {"manifest_found": False},
        "discovery": discovery or {},
    }


class TestStage84CaseTimelineUnit(unittest.TestCase):
    def setUp(self):
        self.base_ts = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
        self.case_doc = {
            "_id": "case-tl",
            "owner_id": "user-1",
            "title": "Timeline Case",
            "status": "open",
            "created_at": self.base_ts,
            "history": [
                {"timestamp": self.base_ts, "action": "case_created", "detail": "Created case."},
                {"timestamp": self.base_ts, "action": "case_updated", "detail": "Updated same-second."},
            ],
        }

    def test_timestamp_precision_and_raw_value_preserved(self):
        raw, utc_dt, sort_iso, prec, tz_known = parse_timestamp_preserving_precision("2026:12:01 10:30:00")
        self.assertEqual(raw, "2026:12:01 10:30:00")
        self.assertIsNone(utc_dt)
        self.assertEqual(sort_iso, "2026-12-01T10:30:00+00:00")
        self.assertEqual(prec, "local_naive")
        self.assertFalse(tz_known)

        raw_d, utc_d, sort_d, prec_d, tz_d = parse_timestamp_preserving_precision("2026-11-15")
        self.assertEqual(raw_d, "2026-11-15")
        self.assertIsNone(utc_d)
        self.assertEqual(sort_d, "2026-11-15T00:00:00+00:00")
        self.assertEqual(prec_d, "date_only")
        self.assertFalse(tz_d)

        raw_z, utc_z, sort_z, prec_z, tz_z = parse_timestamp_preserving_precision("2026-12-01T08:00:00Z")
        self.assertEqual(raw_z, "2026-12-01T08:00:00Z")
        self.assertIsNotNone(utc_z)
        self.assertEqual(prec_z, "exact_utc")
        self.assertTrue(tz_z)

        raw_bad, utc_bad, sort_bad, prec_bad, tz_bad = parse_timestamp_preserving_precision("circa summer 2025")
        self.assertEqual(raw_bad, "circa summer 2025")
        self.assertIsNone(utc_bad)
        self.assertIsNone(sort_bad)
        self.assertEqual(prec_bad, "unparseable")
        self.assertFalse(tz_bad)

    def test_collision_free_deterministic_ids_for_identical_timestamps_and_types(self):
        same_ts = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        docs = [
            _make_analysis("inv-1", uploaded_at=same_ts),
            _make_analysis("inv-2", uploaded_at=same_ts),
        ]
        t1 = build_case_timeline_from_documents(case_doc=self.case_doc, analysis_docs=docs)
        t2 = build_case_timeline_from_documents(case_doc=self.case_doc, analysis_docs=list(reversed(docs)))

        self.assertEqual([e.id for e in t1.events], [e.id for e in t2.events])
        # All IDs are unique even though case history entries share base_ts and uploads share same_ts
        self.assertEqual(len({e.id for e in t1.events}), len(t1.events))
        # Direct ID determinism check
        self.assertNotEqual(
            make_deterministic_event_id(event_type="case_action", source_collection="cases", source_id="c1", source_event_key="history:0:case_created"),
            make_deterministic_event_id(event_type="case_action", source_collection="cases", source_id="c1", source_event_key="history:1:case_created"),
        )

    def test_all_four_authorities_c2pa_validation_undated_and_chronology_note(self):
        upload_dt = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        docs = [
            _make_analysis(
                "inv-rich",
                uploaded_at=upload_dt,
                exif={
                    "DateTimeOriginal": "2026:12:05 18:00:00",  # >24h after upload -> review cue
                    "DateTime": "not-a-timestamp",  # unparseable -> undated_events
                },
                provenance={
                    "manifest_found": True,
                    "signature_status": "validated",
                    "timestamp_status": "validated",
                    "signature": {"common_name": "Studio A", "issuer": "CA", "time": "2026-11-30T09:00:00Z"},
                    "creation_actions": [
                        {"action": "c2pa.created", "when": "2026-11-29T07:00:00Z", "softwareAgent": "CamApp"},
                        {"action": "c2pa.edited", "when": None, "softwareAgent": "Editor"},  # missing -> undated
                    ],
                },
                discovery={
                    "executed_at": "2026-12-01T13:00:00Z",
                    "provider": "google_vision",
                    "sources": [
                        {
                            "domain": "news.example.org",
                            "page_url": "https://news.example.org/story",
                            "title": "Example Story",
                            "published_at": "2026-11-25",
                            "modified_at": "2026-11-26T10:00:00Z",
                        }
                    ],
                },
            )
        ]
        batches = [
            {
                "_id": "batch-1",
                "owner_id": "user-1",
                "case_id": "case-tl",
                "status": "committed",
                "created_at": datetime(2026, 12, 1, 11, 30, 0, tzinfo=timezone.utc),
                "expected_job_ids": ["j1", "j2"],
                "rejected_files": [],
            }
        ]
        tl = build_case_timeline_from_documents(case_doc=self.case_doc, analysis_docs=docs, batch_docs=batches)

        authorities = set(tl.summary.by_authority.keys())
        self.assertEqual(
            authorities,
            {"system_recorded", "declared_provenance", "unauthenticated_metadata", "external_index"},
        )
        self.assertEqual(tl.trust_score_impact, 0.0)
        self.assertTrue(all(e.score_impact == 0.0 for e in tl.events + tl.undated_events))

        # C2PA events carry accurate cryptographically_validated flags
        c2pa_sig = next(e for e in tl.events if e.event_type == "c2pa_signature")
        self.assertTrue(c2pa_sig.cryptographically_validated)
        c2pa_act = next(e for e in tl.events if e.event_type == "c2pa_action")
        self.assertTrue(c2pa_act.cryptographically_validated)

        # Undated events separated cleanly (unparseable EXIF + missing C2PA action 'when')
        self.assertEqual(len(tl.undated_events), 2)
        self.assertEqual({e.precision for e in tl.undated_events}, {"unparseable", "missing"})

        # Chronology review cue generated for future EXIF timestamp
        self.assertEqual(len(tl.chronology_notes), 1)
        self.assertEqual(tl.chronology_notes[0].code, "exif_after_upload")
        self.assertEqual(tl.chronology_notes[0].score_impact, 0.0)

        # Authority filter isolates strictly to declared_provenance
        prov_only = build_case_timeline_from_documents(
            case_doc=self.case_doc,
            analysis_docs=docs,
            batch_docs=batches,
            authority_filter="declared_provenance",
        )
        self.assertTrue(prov_only.events)
        self.assertTrue(all(e.timestamp_authority == "declared_provenance" for e in prov_only.events + prov_only.undated_events))

    def test_event_and_analysis_caps_and_truncation_disclosure(self):
        docs = [
            _make_analysis(
                f"inv-{idx:03d}",
                uploaded_at=self.base_ts + timedelta(seconds=idx),
            )
            for idx in range(15)
        ]
        tl = build_case_timeline_from_documents(
            case_doc=self.case_doc,
            analysis_docs=docs,
            max_analyses=10,
            max_events=5,
        )
        self.assertTrue(tl.truncation.analyses_truncated)
        self.assertTrue(tl.truncation.events_truncated)
        self.assertEqual(len(tl.events), 5)
        self.assertIsNotNone(tl.truncation.disclosure)


class TestStage84CaseTimelineAPI(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        async def _noop():
            return None

        self._p1 = patch.object(mongodb, "connect", side_effect=_noop)
        self._p2 = patch.object(mongodb, "close", side_effect=_noop)
        self._p3 = patch.object(redis_client, "connect", side_effect=_noop)
        self._p4 = patch.object(redis_client, "close", side_effect=_noop)
        self._p1.start()
        self._p2.start()
        self._p3.start()
        self._p4.start()
        self.app = create_app()

    def tearDown(self):
        self._p4.stop()
        self._p3.stop()
        self._p2.stop()
        self._p1.stop()
        dev_memory_quota_store.clear()
        mongodb.db = self.prev_db
        redis_client.client = self.prev_redis

    def _register(self, client: TestClient, email: str, name: str) -> tuple[str, str]:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "StrongTimelinePassword!2026", "full_name": name},
            headers=_ORIGIN,
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        data = reg.json()
        csrf = data.get("csrf_token") or client.cookies.get(get_settings().CSRF_COOKIE_NAME) or ""
        return data["user"]["id"], csrf

    def test_auth_isolation_authority_filter_detach_and_archived(self):
        with TestClient(self.app) as client_a, TestClient(self.app) as client_b:
            self.assertEqual(client_a.get("/api/v1/cases/case-x/timeline").status_code, 401)

            user_a, csrf_a = self._register(client_a, "tl_a@verishade.test", "Timeline A")
            user_b, _csrf_b = self._register(client_b, "tl_b@verishade.test", "Timeline B")

            c1 = client_a.post("/api/v1/cases", json={"title": "TL Case 1"}, headers={**_ORIGIN, "X-CSRF-Token": csrf_a})
            case_1 = c1.json().get("_id") or c1.json().get("id")
            c2 = client_a.post("/api/v1/cases", json={"title": "TL Case 2"}, headers={**_ORIGIN, "X-CSRF-Token": csrf_a})
            case_2 = c2.json().get("_id") or c2.json().get("id")

            self.db.analyses.records.extend([
                _make_analysis("inv-c1", owner_id=user_a, case_id=case_1, exif={"DateTimeOriginal": "2026:11:01 09:00:00"}),
                _make_analysis("inv-c2", owner_id=user_a, case_id=case_2),
                _make_analysis("inv-b", owner_id=user_b, case_id=case_1),
            ])

            # Malformed case_id -> 422; invalid authority -> 422
            self.assertEqual(client_a.get("/api/v1/cases/bad.case$id/timeline").status_code, 422)
            self.assertEqual(client_a.get(f"/api/v1/cases/{case_1}/timeline?authority=invalid_auth").status_code, 422)

            # Owner isolation -> 404 + audit log
            self.assertEqual(client_b.get(f"/api/v1/cases/{case_1}/timeline").status_code, 404)
            self.assertTrue(any(a.get("action") == "case.access_denied" for a in self.db.audit_logs.records))

            # Owned timeline includes ONLY inv-c1 (zero cross-case, zero cross-owner)
            resp = client_a.get(f"/api/v1/cases/{case_1}/timeline")
            self.assertEqual(resp.status_code, 200, resp.text)
            body = resp.json()
            inv_ids = {e["investigation_id"] for e in body["events"] if e.get("investigation_id")}
            self.assertEqual(inv_ids, {"inv-c1"})
            self.assertEqual(body["trust_score_impact"], 0.0)

            # Authority query filter
            sys_only = client_a.get(f"/api/v1/cases/{case_1}/timeline?authority=system_recorded").json()
            self.assertTrue(all(e["timestamp_authority"] == "system_recorded" for e in sys_only["events"]))

            # Detach inv-c1 immediately removes its events
            client_a.delete(f"/api/v1/cases/{case_1}/investigations/inv-c1", headers={**_ORIGIN, "X-CSRF-Token": csrf_a})
            after_detach = client_a.get(f"/api/v1/cases/{case_1}/timeline").json()
            inv_ids_after = {e["investigation_id"] for e in after_detach["events"] if e.get("investigation_id")}
            self.assertEqual(inv_ids_after, set())

            # Archived case -> 400
            client_a.patch(f"/api/v1/cases/{case_1}", json={"status": "archived"}, headers={**_ORIGIN, "X-CSRF-Token": csrf_a})
            self.assertEqual(client_a.get(f"/api/v1/cases/{case_1}/timeline").status_code, 400)


if __name__ == "__main__":
    unittest.main()
