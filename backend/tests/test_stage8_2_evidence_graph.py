"""Comprehensive unit and API integration tests for Stage 8.2 Evidence Graph Intelligence."""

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
from app.services.evidence_graph import (
    MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES,
    RELATIONSHIP_PRIORITY,
    build_evidence_graph_from_documents,
    validate_case_id,
)
from app.services.rate_limiter import dev_memory_quota_store
from main import create_app
from tests._memory_db import MemoryDatabase

_ORIGIN = {"Origin": "http://localhost:5173"}


def _make_analysis(
    inv_id: str,
    *,
    owner_id: str = "user-1",
    case_id: str | None = "case-alpha",
    filename: str | None = None,
    uploaded_at: datetime | None = None,
    sha256: str | None = None,
    phash: str | None = None,
    c2pa_status: str | None = None,
    c2pa_cn: str | None = None,
    c2pa_issuer: str | None = None,
    c2pa_trust: str | None = None,
    make: str | None = None,
    model: str | None = None,
    exif_location: str = "forensics",
    dqt_tables: dict | None = None,
    dqt_status: str = "ok",
    dqt_profile: str = "high_quality",
    discovery_sources: list[dict] | None = None,
    trust_score: float = 50.0,
    verdict: str = "Inconclusive",
) -> dict:
    ts = uploaded_at or datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    metadata: dict = {
        "mime_type": "image/jpeg",
        "filename": filename or f"{inv_id}.jpg",
        "size": 1024,
        "hashes": {"sha256": sha256} if sha256 is not None else {},
    }
    forensics: dict = {}
    if phash is not None:
        forensics["perceptual_hash"] = phash

    exif_block: dict = {}
    if make is not None:
        exif_block["Make" if exif_location == "forensics" else "Image Make"] = make
    if model is not None:
        exif_block["Model" if exif_location == "forensics" else "Image Model"] = model
    if exif_block:
        if exif_location == "forensics":
            forensics["exif"] = exif_block
        else:
            metadata["exif"] = exif_block

    if dqt_tables is not None:
        forensics["analyzers"] = {
            "jpeg_dqt_ghost": {
                "analyzer_name": "jpeg_dqt_ghost",
                "status": dqt_status,
                "experimental": True,
                "metrics": {
                    "dqt_table_count": len(dqt_tables) if isinstance(dqt_tables, dict) else 0,
                    "dqt_tables": dqt_tables,
                    "luma_mean_q_step": (
                        dqt_tables.get("0", {}).get("mean", 8.5)
                        if isinstance(dqt_tables, dict) and isinstance(dqt_tables.get("0"), dict)
                        else 8.5
                    ),
                    "estimated_quality_profile": dqt_profile,
                },
            }
        }
    if forensics:
        metadata["forensics"] = forensics

    provenance: dict = {"manifest_found": False}
    if c2pa_status is not None or c2pa_cn is not None or c2pa_issuer is not None:
        provenance = {
            "manifest_found": True,
            "signature_status": c2pa_status,
            "signature": {
                k: v
                for k, v in (("common_name", c2pa_cn), ("issuer", c2pa_issuer))
                if v is not None
            },
            "signer_trust": c2pa_trust,
        }

    discovery: dict = {}
    if discovery_sources is not None:
        discovery = {"state": "completed", "sources": discovery_sources}

    return {
        "_id": inv_id,
        "owner_id": owner_id,
        "case_id": case_id,
        "filename": filename or f"{inv_id}.jpg",
        "file_type": "image/jpeg",
        "upload_timestamp": ts,
        "trust_score": trust_score,
        "verdict": verdict,
        "evidence_chain": [],
        "transformations": [],
        "metadata": metadata,
        "provenance": provenance,
        "discovery": discovery,
    }


class TestStage82EvidenceGraphUnit(unittest.TestCase):
    def setUp(self):
        self.case_doc = {
            "_id": "case-alpha",
            "owner_id": "user-1",
            "title": "Case Alpha",
            "status": "open",
        }

    def test_exact_sha256_equality_vs_non_equality(self):
        sha_same = "a" * 64
        sha_diff = "b" * 64
        docs = [
            _make_analysis("inv-1", sha256=sha_same, phash="0000000000000000"),
            _make_analysis("inv-2", sha256=sha_same, phash="0000000000000000"),
            _make_analysis("inv-3", sha256=sha_diff, phash="ffffffffffffffff"),
        ]
        graph = build_evidence_graph_from_documents(case_doc=self.case_doc, analysis_docs=docs)
        self.assertEqual(len(graph.edges), 1)
        edge = graph.edges[0]
        self.assertEqual(edge.relationship_type, "exact_sha256")
        self.assertEqual(edge.classification, "observed_fact")
        self.assertEqual((edge.source, edge.target), ("inv-1", "inv-2"))
        self.assertEqual(edge.score_impact, 0.0)
        self.assertEqual(edge.strength.kind, "exact_digest")
        self.assertEqual(edge.strength.distance, 0)
        self.assertIn("identical", edge.explanation.lower())
        self.assertIn("do not establish", edge.limitations.lower())
        self.assertEqual(graph.summary.isolated_node_count, 1)

    def test_perceptual_similarity_boundary_d8_and_d9(self):
        # 0x0000000000000000 vs 0x00000000000000ff -> 8 bits different (d == 8 -> included)
        # 0x0000000000000000 vs 0x00000000000001ff -> 9 bits different (d == 9 -> excluded)
        docs = [
            _make_analysis("inv-base", sha256="1" * 64, phash="0000000000000000"),
            _make_analysis("inv-d8", sha256="2" * 64, phash="00000000000000ff"),
            _make_analysis("inv-d9", sha256="3" * 64, phash="00000000000001ff"),
            _make_analysis("inv-bad", sha256="4" * 64, phash="not-a-valid-phash"),
        ]
        graph = build_evidence_graph_from_documents(case_doc=self.case_doc, analysis_docs=docs)
        sim_edges = [e for e in graph.edges if e.relationship_type == "perceptual_similarity"]
        pairs = {(e.source, e.target): e for e in sim_edges}
        # inv-base <-> inv-d8 has d=8 (included); inv-d8 <-> inv-d9 has d=1 (included); inv-base <-> inv-d9 has d=9 (excluded)
        self.assertIn(("inv-base", "inv-d8"), pairs)
        self.assertEqual(pairs[("inv-base", "inv-d8")].strength.distance, 8)
        self.assertEqual(pairs[("inv-base", "inv-d8")].classification, "algorithmic_indicator")
        self.assertIn("false positives", pairs[("inv-base", "inv-d8")].limitations.lower())
        self.assertNotIn(("inv-base", "inv-d9"), pairs)
        # d=1 edge sorts strictly before d=8 edge within perceptual_similarity
        self.assertEqual(sim_edges[0].strength.distance, 1)
        self.assertEqual(sim_edges[1].strength.distance, 8)

    def test_c2pa_signer_requires_validated_and_nonempty_cn_and_issuer(self):
        docs = [
            _make_analysis(
                "inv-v1",
                c2pa_status="validated",
                c2pa_cn="Example Newsroom",
                c2pa_issuer="Example CA",
                c2pa_trust="trusted",
            ),
            _make_analysis(
                "inv-v2",
                c2pa_status="validated",
                c2pa_cn="Example Newsroom",
                c2pa_issuer="Example CA",
                c2pa_trust="untrusted",
            ),
            # Must be rejected: status == "valid" (not "validated")
            _make_analysis(
                "inv-valid-rejected",
                c2pa_status="valid",
                c2pa_cn="Example Newsroom",
                c2pa_issuer="Example CA",
            ),
            # Must be rejected: status == "failed"
            _make_analysis(
                "inv-failed-rejected",
                c2pa_status="failed",
                c2pa_cn="Example Newsroom",
                c2pa_issuer="Example CA",
            ),
            # Must be rejected: empty common_name
            _make_analysis(
                "inv-empty-cn",
                c2pa_status="validated",
                c2pa_cn="   ",
                c2pa_issuer="Example CA",
            ),
            # Must be rejected: missing issuer
            _make_analysis(
                "inv-no-issuer",
                c2pa_status="validated",
                c2pa_cn="Example Newsroom",
                c2pa_issuer=None,
            ),
        ]
        graph = build_evidence_graph_from_documents(case_doc=self.case_doc, analysis_docs=docs)
        c2pa_edges = [e for e in graph.edges if e.relationship_type == "shared_c2pa_signer"]
        self.assertEqual(len(c2pa_edges), 1)
        edge = c2pa_edges[0]
        self.assertEqual((edge.source, edge.target), ("inv-v1", "inv-v2"))
        self.assertEqual(edge.classification, "declared_provenance")
        self.assertEqual(edge.details["common_name"], "Example Newsroom")
        self.assertEqual(edge.details["issuer"], "Example CA")
        self.assertEqual(edge.details["signer_trust"], {"source": "trusted", "target": "untrusted"})
        self.assertIn("does not prove", edge.limitations.lower())

    def test_camera_metadata_requires_both_make_and_model(self):
        docs = [
            _make_analysis("inv-cam1", make="Canon", model="EOS R5", exif_location="forensics"),
            _make_analysis("inv-cam2", make="  canon  ", model="eos  r5", exif_location="exifread"),
            _make_analysis("inv-only-make", make="Canon", model=None),
            _make_analysis("inv-only-model", make="", model="EOS R5"),
            _make_analysis("inv-other", make="Nikon", model="Z8"),
        ]
        graph = build_evidence_graph_from_documents(case_doc=self.case_doc, analysis_docs=docs)
        cam_edges = [e for e in graph.edges if e.relationship_type == "shared_camera_metadata"]
        self.assertEqual(len(cam_edges), 1)
        edge = cam_edges[0]
        self.assertEqual((edge.source, edge.target), ("inv-cam1", "inv-cam2"))
        self.assertEqual(edge.classification, "observed_fact")
        self.assertIn("editable" if "editable" in edge.limitations.lower() else "edited", edge.limitations.lower())
        self.assertIn("device identity", edge.limitations.lower())

    def test_dqt_profile_and_malformed_handling(self):
        good_tables = {
            "0": {"min": 1.0, "max": 24.0, "mean": 8.25},
            "1": {"min": 2.0, "max": 48.0, "mean": 16.5},
        }
        docs = [
            _make_analysis("inv-dqt1", dqt_tables=good_tables),
            _make_analysis("inv-dqt2", dqt_tables=good_tables),
            _make_analysis("inv-dqt-err", dqt_tables=good_tables, dqt_status="error"),
            _make_analysis("inv-dqt-empty", dqt_tables={}),
            _make_analysis("inv-dqt-bad", dqt_tables={"0": {"min": "nan-text", "max": 10, "mean": 5}}),
        ]
        graph = build_evidence_graph_from_documents(case_doc=self.case_doc, analysis_docs=docs)
        dqt_edges = [e for e in graph.edges if e.relationship_type == "shared_dqt_profile"]
        self.assertEqual(len(dqt_edges), 1)
        edge = dqt_edges[0]
        self.assertEqual((edge.source, edge.target), ("inv-dqt1", "inv-dqt2"))
        self.assertEqual(edge.classification, "experimental_indicator")
        self.assertEqual(edge.score_impact, 0.0)
        self.assertIn("not unique", edge.limitations.lower())

    def test_discovery_domain_normalization_dedup_and_malformed(self):
        docs = [
            _make_analysis(
                "inv-dom1",
                discovery_sources=[
                    {"domain": "WWW.NewsExample.COM."},
                    {"page_url": "https://cdn.media-host.org/img/1.jpg"},
                    {"domain": "localhost"},
                    {"domain": "127.0.0.1"},
                ],
            ),
            _make_analysis(
                "inv-dom2",
                discovery_sources=[
                    {"domain": "newsexample.com"},
                    {"domain": "cdn.media-host.org"},
                    {"domain": "   "},
                ],
            ),
            _make_analysis(
                "inv-dom3",
                discovery_sources=[
                    {"domain": "newsexample.com"},
                    {"domain": "not a valid domain / bad"},
                ],
            ),
            _make_analysis("inv-dom-bad", discovery_sources=[{"domain": "localhost"}, "malformed-entry"]),
        ]
        graph = build_evidence_graph_from_documents(case_doc=self.case_doc, analysis_docs=docs)
        dom_edges = [e for e in graph.edges if e.relationship_type == "shared_discovery_domain"]
        # (inv-dom1, inv-dom2) shares 2 domains -> sorts before (inv-dom1, inv-dom3) and (inv-dom2, inv-dom3) which share 1
        self.assertEqual(len(dom_edges), 3)
        self.assertEqual((dom_edges[0].source, dom_edges[0].target), ("inv-dom1", "inv-dom2"))
        self.assertEqual(dom_edges[0].classification, "external_index")
        self.assertEqual(dom_edges[0].strength.shared_domain_count, 2)
        self.assertEqual(dom_edges[0].details["shared_domains"], ["cdn.media-host.org", "newsexample.com"])
        self.assertIn("generic", dom_edges[0].limitations.lower())

    def test_deterministic_priority_ordering_and_caps(self):
        # Construct 2 nodes sharing multiple relationship types plus distinct pairs to verify priority order
        dqt = {"0": {"min": 1.0, "max": 12.0, "mean": 5.5}}
        docs = [
            _make_analysis(
                "n-01",
                sha256="c" * 64,
                phash="0000000000000000",
                c2pa_status="validated",
                c2pa_cn="Signer A",
                c2pa_issuer="Issuer A",
                make="Sony",
                model="A7 IV",
                dqt_tables=dqt,
                discovery_sources=[{"domain": "example.org"}],
            ),
            _make_analysis(
                "n-02",
                sha256="c" * 64,
                phash="0000000000000000",
                c2pa_status="validated",
                c2pa_cn="Signer A",
                c2pa_issuer="Issuer A",
                make="Sony",
                model="A7 IV",
                dqt_tables=dqt,
                discovery_sources=[{"domain": "example.org"}],
            ),
            _make_analysis(
                "n-03",
                sha256="d" * 64,
                phash="0000000000000003",  # d=2 from n-01/n-02
            ),
        ]
        g1 = build_evidence_graph_from_documents(case_doc=self.case_doc, analysis_docs=docs)
        g2 = build_evidence_graph_from_documents(case_doc=self.case_doc, analysis_docs=list(reversed(docs)))

        self.assertEqual([e.id for e in g1.edges], [e.id for e in g2.edges])
        priorities = [RELATIONSHIP_PRIORITY[e.relationship_type] for e in g1.edges]
        self.assertEqual(priorities, sorted(priorities))
        # No duplicate edge IDs
        self.assertEqual(len({e.id for e in g1.edges}), len(g1.edges))

    def test_node_and_edge_caps_and_no_dangling_endpoints(self):
        # 105 byte-identical nodes -> capped at 100 nodes, C(100,2)=4950 candidate edges -> capped at 500 edges
        base_ts = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        docs = [
            _make_analysis(
                f"node-{idx:03d}",
                uploaded_at=base_ts + timedelta(seconds=idx),
                sha256="e" * 64,
            )
            for idx in range(MAX_GRAPH_NODES + 5)
        ]
        graph = build_evidence_graph_from_documents(case_doc=self.case_doc, analysis_docs=docs)
        self.assertEqual(len(graph.nodes), MAX_GRAPH_NODES)
        self.assertEqual(len(graph.edges), MAX_GRAPH_EDGES)
        self.assertTrue(graph.truncation.nodes_truncated)
        self.assertTrue(graph.truncation.edges_truncated)
        self.assertEqual(graph.truncation.total_edges_evaluated, (MAX_GRAPH_NODES * (MAX_GRAPH_NODES - 1)) // 2)
        self.assertIsNotNone(graph.truncation.disclosure)

        node_ids = {n.id for n in graph.nodes}
        for edge in graph.edges:
            self.assertIn(edge.source, node_ids)
            self.assertIn(edge.target, node_ids)
            self.assertLess(edge.source, edge.target)

    def test_empty_case_and_isolated_nodes(self):
        empty = build_evidence_graph_from_documents(case_doc=self.case_doc, analysis_docs=[])
        self.assertEqual(empty.summary.node_count, 0)
        self.assertEqual(empty.summary.edge_count, 0)
        self.assertEqual(empty.summary.isolated_node_count, 0)
        self.assertFalse(empty.truncation.nodes_truncated)
        self.assertFalse(empty.truncation.edges_truncated)

        isolated = build_evidence_graph_from_documents(
            case_doc=self.case_doc,
            analysis_docs=[
                _make_analysis("iso-1", sha256="1" * 64),
                _make_analysis("iso-2", sha256="2" * 64),
            ],
        )
        self.assertEqual(isolated.summary.node_count, 2)
        self.assertEqual(isolated.summary.edge_count, 0)
        self.assertEqual(isolated.summary.isolated_node_count, 2)

    def test_validate_case_id_rejects_malformed_identifiers(self):
        self.assertEqual(validate_case_id("case-123_abc"), "case-123_abc")
        for bad in ("", " ", "$ne", "case.bad", "../etc", "case with space", "x" * 130):
            with self.assertRaises(Exception) as ctx:
                validate_case_id(bad)
            self.assertEqual(getattr(ctx.exception, "status_code", None), 422)


class TestStage82EvidenceGraphAPI(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDatabase()
        self.prev_db = mongodb.db
        self.prev_redis = redis_client.client
        mongodb.db = self.db
        redis_client.client = None
        dev_memory_quota_store.clear()

        async def _noop_connect():
            return None

        async def _noop_close():
            return None

        self._p1 = patch.object(mongodb, "connect", side_effect=_noop_connect)
        self._p2 = patch.object(mongodb, "close", side_effect=_noop_close)
        self._p3 = patch.object(redis_client, "connect", side_effect=_noop_connect)
        self._p4 = patch.object(redis_client, "close", side_effect=_noop_close)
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

    def _register_and_login(self, client: TestClient, email: str, name: str) -> tuple[str, str]:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "StrongGraphPassword!2026", "full_name": name},
            headers=_ORIGIN,
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        data = reg.json()
        csrf = data.get("csrf_token") or client.cookies.get(get_settings().CSRF_COOKIE_NAME) or ""
        return data["user"]["id"], csrf

    def test_auth_owner_isolation_case_isolation_inactive_and_detach_delete(self):
        with TestClient(self.app) as client_a, TestClient(self.app) as client_b:
            # Unauthenticated -> 401
            unauth = client_a.get("/api/v1/cases/case-unauth/graph")
            self.assertEqual(unauth.status_code, 401)

            user_a, csrf_a = self._register_and_login(client_a, "graph_a@verishade.test", "Graph Owner A")
            user_b, _csrf_b = self._register_and_login(client_b, "graph_b@verishade.test", "Graph Owner B")

            # Create Case A1 and Case A2
            c1 = client_a.post(
                "/api/v1/cases",
                json={"title": "Case A1"},
                headers={**_ORIGIN, "X-CSRF-Token": csrf_a},
            )
            self.assertEqual(c1.status_code, 201, c1.text)
            case_a1 = c1.json().get("_id") or c1.json().get("id")

            c2 = client_a.post(
                "/api/v1/cases",
                json={"title": "Case A2"},
                headers={**_ORIGIN, "X-CSRF-Token": csrf_a},
            )
            self.assertEqual(c2.status_code, 201, c2.text)
            case_a2 = c2.json().get("_id") or c2.json().get("id")

            # Seed analyses in Case A1, Case A2 (cross-case), and User B (cross-owner)
            shared_sha = "f" * 64
            self.db.analyses.records.extend([
                _make_analysis("inv-a1-1", owner_id=user_a, case_id=case_a1, sha256=shared_sha, trust_score=62.5),
                _make_analysis("inv-a1-2", owner_id=user_a, case_id=case_a1, sha256=shared_sha, trust_score=62.5),
                _make_analysis("inv-a2-1", owner_id=user_a, case_id=case_a2, sha256=shared_sha, trust_score=62.5),
                _make_analysis("inv-b-sneaky", owner_id=user_b, case_id=case_a1, sha256=shared_sha, trust_score=62.5),
            ])

            # Malformed case ID -> 422
            bad_id = client_a.get("/api/v1/cases/bad.case$id/graph")
            self.assertEqual(bad_id.status_code, 422)

            # Missing case -> 404
            missing = client_a.get("/api/v1/cases/00000000-0000-0000-0000-000000000000/graph")
            self.assertEqual(missing.status_code, 404)

            # Owner isolation: User B cannot read User A's case graph -> 404 + audit log
            forbidden_b = client_b.get(f"/api/v1/cases/{case_a1}/graph")
            self.assertEqual(forbidden_b.status_code, 404)
            denied_audits = [d for d in self.db.audit_logs.records if d.get("action") == "case.access_denied"]
            self.assertTrue(denied_audits)

            # Case A1 graph contains ONLY inv-a1-1 and inv-a1-2 (no cross-case inv-a2-1, no cross-owner inv-b-sneaky)
            resp = client_a.get(f"/api/v1/cases/{case_a1}/graph")
            self.assertEqual(resp.status_code, 200, resp.text)
            body = resp.json()
            self.assertEqual({n["id"] for n in body["nodes"]}, {"inv-a1-1", "inv-a1-2"})
            self.assertEqual(len(body["edges"]), 1)
            self.assertEqual(body["edges"][0]["relationship_type"], "exact_sha256")
            self.assertEqual(body["trust_score_impact"], 0.0)
            self.assertTrue(body["derived_on_demand"])

            # Trust scores in DB remain untouched
            for doc in self.db.analyses.records:
                self.assertEqual(doc["trust_score"], 62.5)

            # Detaching inv-a1-2 immediately removes it and its edge from the graph
            detach = client_a.delete(
                f"/api/v1/cases/{case_a1}/investigations/inv-a1-2",
                headers={**_ORIGIN, "X-CSRF-Token": csrf_a},
            )
            self.assertEqual(detach.status_code, 200, detach.text)
            after_detach = client_a.get(f"/api/v1/cases/{case_a1}/graph").json()
            self.assertEqual([n["id"] for n in after_detach["nodes"]], ["inv-a1-1"])
            self.assertEqual(after_detach["edges"], [])
            self.assertEqual(after_detach["summary"]["isolated_node_count"], 1)

            # Deleting inv-a1-1 immediately leaves empty graph
            self.db.analyses.records = [d for d in self.db.analyses.records if d["_id"] != "inv-a1-1"]
            after_delete = client_a.get(f"/api/v1/cases/{case_a1}/graph").json()
            self.assertEqual(after_delete["nodes"], [])
            self.assertEqual(after_delete["edges"], [])

            # Archiving Case A1 -> inactive case rejected with 400
            archive = client_a.patch(
                f"/api/v1/cases/{case_a1}",
                json={"status": "archived"},
                headers={**_ORIGIN, "X-CSRF-Token": csrf_a},
            )
            self.assertEqual(archive.status_code, 200, archive.text)
            archived_resp = client_a.get(f"/api/v1/cases/{case_a1}/graph")
            self.assertEqual(archived_resp.status_code, 400)


if __name__ == "__main__":
    unittest.main()
