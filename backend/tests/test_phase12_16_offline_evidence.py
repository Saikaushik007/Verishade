import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from app.services.trust_bundle import verify_evidence_directory
from tests.test_phase12_15_offline_cli import _CLI_PATH, _make_signed_bundle_and_cert


class Phase1216OfflineEvidenceTests(unittest.TestCase):
    def test_cli_evidence_dir_verified_and_tampered(self):
        ev_bytes = b"forensic-image-payload-v1"
        ev_sha = hashlib.sha256(ev_bytes).hexdigest()
        cert, bundle, fp = _make_signed_bundle_and_cert()
        cert["payload"]["evidence_references"] = [
            {"evidence_id": "ev-1", "sha256": ev_sha, "integrity_state": "recorded"}
        ]
        # Re-sign? Note: verify_evidence_directory checks evidence_references directly,
        # while CLI checks signature first; for unsigned cert CLI returns 0 when evidence is verified.
        cert["signature"] = None

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            ev_dir = tdir / "evidence_handoff"
            ev_dir.mkdir()
            ev_file = ev_dir / "sample.bin"
            ev_file.write_bytes(ev_bytes)
            (ev_dir / "evidence_manifest.json").write_text(
                json.dumps({"mappings": [{"evidence_id": "ev-1", "path": "sample.bin"}]}),
                encoding="utf-8",
            )
            cert_path = tdir / "cert.json"
            bundle_path = tdir / "bundle.json"
            cert_path.write_text(json.dumps(cert), encoding="utf-8")
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

            # 1. Valid evidence -> exit 0, evidence_byte_verification == "verified"
            res_ok = subprocess.run(
                [
                    sys.executable,
                    str(_CLI_PATH),
                    "--certificate", str(cert_path),
                    "--trust-bundle", str(bundle_path),
                    "--expected-root-fingerprint", fp,
                    "--evidence-dir", str(ev_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_ok.returncode, 0)
            data_ok = json.loads(res_ok.stdout)
            self.assertEqual(data_ok["evidence_byte_verification"], "verified")
            self.assertEqual(data_ok["evidence_items"][0]["status"], "verified")

            # 2. One-byte tampering -> exit 2, evidence_byte_verification == "mismatch"
            ev_file.write_bytes(b"X" + ev_bytes[1:])
            res_tamper = subprocess.run(
                [
                    sys.executable,
                    str(_CLI_PATH),
                    "--certificate", str(cert_path),
                    "--trust-bundle", str(bundle_path),
                    "--expected-root-fingerprint", fp,
                    "--evidence-dir", str(ev_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_tamper.returncode, 2)
            self.assertEqual(json.loads(res_tamper.stdout)["evidence_byte_verification"], "mismatch")

    def test_adversarial_mappings_traversal_missing_and_oversized(self):
        cert_bytes = json.dumps({
            "payload": {
                "evidence_references": [
                    {"evidence_id": "ev-trav", "sha256": "a" * 64},
                    {"evidence_id": "ev-dup", "sha256": "b" * 64},
                    {"evidence_id": "ev-miss", "sha256": "c" * 64},
                    {"evidence_id": "ev-nodigest", "sha256": None},
                    {"evidence_id": "ev-big", "sha256": "d" * 64},
                ]
            }
        }).encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            ev_dir = Path(tmp) / "ev"
            ev_dir.mkdir()
            (ev_dir / "dup.bin").write_bytes(b"123")
            (ev_dir / "nodigest.bin").write_bytes(b"456")
            (ev_dir / "big.bin").write_bytes(b"0" * 100)
            (ev_dir / "evidence_manifest.json").write_text(
                json.dumps({
                    "mappings": [
                        {"evidence_id": "ev-trav", "path": "../escape.bin"},
                        {"evidence_id": "ev-dup", "path": "dup.bin"},
                        {"evidence_id": "ev-dup", "path": "dup.bin"},
                        {"evidence_id": "ev-nodigest", "path": "nodigest.bin"},
                        {"evidence_id": "ev-big", "path": "big.bin"},
                    ]
                }),
                encoding="utf-8",
            )
            res = verify_evidence_directory(cert_bytes, ev_dir, max_file_bytes=50)
            self.assertEqual(res["evidence_byte_verification"], "incomplete")
            by_id = {item["evidence_id"]: item["status"] for item in res["evidence_items"]}
            self.assertEqual(by_id["ev-trav"], "invalid_mapping")
            self.assertEqual(by_id["ev-dup"], "invalid_mapping")
            self.assertEqual(by_id["ev-miss"], "missing")
            self.assertEqual(by_id["ev-nodigest"], "digest_unavailable")
            self.assertEqual(by_id["ev-big"], "unreadable")


if __name__ == "__main__":
    unittest.main()
