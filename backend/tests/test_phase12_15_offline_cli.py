import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

_BACKEND_DIR = Path(__file__).resolve().parents[1]
_CLI_PATH = _BACKEND_DIR / "scripts" / "verify_closure_offline.py"


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _make_signed_bundle_and_cert(*, key_status="active", tamper_snapshot=False, tamper_bundle=False, cert_version=1):
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_fp = hashlib.sha256(pub_raw).hexdigest()
    pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
    key_id = "ed25519-cli-test"

    manifest = {
        "bundle_version": 1,
        "issuer_id": "verishade-cli-test",
        "generated_at": "2026-12-30T10:00:00+00:00",
        "anchors": [{
            "key_id": key_id,
            "algorithm": "Ed25519",
            "public_key_pem": pub_pem,
            "public_key_sha256": pub_fp,
            "issuer_name": "VeriShade CLI Test",
            "status": key_status,
            "activated_at": "2026-12-30T00:00:00+00:00",
            "retired_at": "2026-12-30T05:00:00+00:00" if key_status == "retired" else None,
            "revoked_at": "2026-12-30T06:00:00+00:00" if key_status == "revoked" else None,
            "revocation_reason": "Revoked for test" if key_status == "revoked" else None,
        }],
    }
    manifest_sha = hashlib.sha256(_canon(manifest)).hexdigest()
    bundle_sig = base64.b64encode(priv.sign(_canon(manifest))).decode("ascii")
    if tamper_bundle:
        manifest["issuer_id"] = "tampered-issuer"
    bundle = {
        "manifest": manifest,
        "manifest_sha256": manifest_sha,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": key_id,
            "public_key_sha256": pub_fp,
            "signature_b64": bundle_sig,
        },
    }

    snapshot = {
        "snapshot_version": 1,
        "case_id": "case-cli-1",
        "owner_id": "user-1",
        "closed_by": "user-1",
        "closed_at": "2026-12-30T09:00:00+00:00",
        "signoff_note_id": "note-1",
        "note_ids": ["note-1"],
        "note_digests": {"note-1": "a" * 64},
        "evidence_ids": ["ev-1"],
        "rationale": "Finalized.",
    }
    snap_sha = hashlib.sha256(_canon(snapshot)).hexdigest()
    payload = {
        "certificate_version": cert_version,
        "certificate_id": f"cert-case-cli-1-0-{snap_sha[:16]}",
        "case_id": "case-cli-1",
        "case_title": "CLI Test Case",
        "closure_index": 0,
        "closed_at": snapshot["closed_at"],
        "closed_by_id": "user-1",
        "snapshot_version": 1,
        "snapshot": snapshot,
        "snapshot_sha256": snap_sha,
        "signoff_note_id": "note-1",
        "evidence_references": [{"evidence_id": "ev-1", "sha256": "b" * 64, "integrity_state": "recorded"}],
        "unresolved_limitations": ["Hashes establish byte identity, not image authenticity."],
        "generated_at": "2026-12-30T09:01:00+00:00",
    }
    cert_sig = base64.b64encode(priv.sign(_canon(payload))).decode("ascii")
    if tamper_snapshot:
        payload["snapshot"]["rationale"] = "Tampered!"
    cert = {
        "payload": payload,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": key_id,
            "public_key_sha256": pub_fp,
            "signature_b64": cert_sig,
        },
    }
    return cert, bundle, pub_fp


class Phase1215OfflineCliTests(unittest.TestCase):
    def _run_cli(self, cert_obj, bundle_obj, root_fp=None, *, raw_cert=None):
        with tempfile.TemporaryDirectory() as tmp:
            cert_path = Path(tmp) / "cert.json"
            bundle_path = Path(tmp) / "bundle.json"
            cert_path.write_bytes(raw_cert if raw_cert is not None else json.dumps(cert_obj).encode("utf-8"))
            bundle_path.write_bytes(json.dumps(bundle_obj).encode("utf-8"))
            cmd = [sys.executable, str(_CLI_PATH), "--certificate", str(cert_path), "--trust-bundle", str(bundle_path), "--json"]
            if root_fp:
                cmd.extend(["--expected-root-fingerprint", root_fp])
            return subprocess.run(cmd, capture_output=True, text=True, check=False)

    def test_valid_active_and_retired_keys_exit_0(self):
        cert, bundle, fp = _make_signed_bundle_and_cert(key_status="active")
        res = self._run_cli(cert, bundle, fp)
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "verified")
        self.assertEqual(data["evidence_byte_verification"], "not_supplied")

        cert_ret, bundle_ret, fp_ret = _make_signed_bundle_and_cert(key_status="retired")
        res_ret = self._run_cli(cert_ret, bundle_ret, fp_ret)
        self.assertEqual(res_ret.returncode, 0)
        self.assertEqual(json.loads(res_ret.stdout)["status"], "signature_valid_retired_key")

    def test_adversarial_tampering_revocation_and_malformed_inputs(self):
        # Revoked key -> exit 3
        cert_rev, bundle_rev, fp_rev = _make_signed_bundle_and_cert(key_status="revoked")
        self.assertEqual(self._run_cli(cert_rev, bundle_rev, fp_rev).returncode, 3)

        # Tampered snapshot -> exit 2
        cert_ts, bundle_ts, fp_ts = _make_signed_bundle_and_cert(tamper_snapshot=True)
        self.assertEqual(self._run_cli(cert_ts, bundle_ts, fp_ts).returncode, 2)

        # Tampered bundle -> exit 2
        cert_tb, bundle_tb, fp_tb = _make_signed_bundle_and_cert(tamper_bundle=True)
        self.assertEqual(self._run_cli(cert_tb, bundle_tb, fp_tb).returncode, 2)

        # Wrong root fingerprint -> exit 4 (unknown issuer)
        cert_ok, bundle_ok, fp_ok = _make_signed_bundle_and_cert()
        self.assertEqual(self._run_cli(cert_ok, bundle_ok, "0" * 64).returncode, 4)

        # Unsupported version -> exit 5
        cert_v99, bundle_v99, fp_v99 = _make_signed_bundle_and_cert(cert_version=99)
        self.assertEqual(self._run_cli(cert_v99, bundle_v99, fp_v99).returncode, 5)

        # Malformed JSON -> exit 5
        self.assertEqual(self._run_cli(None, bundle_ok, fp_ok, raw_cert=b"{bad-json").returncode, 5)


if __name__ == "__main__":
    unittest.main()
