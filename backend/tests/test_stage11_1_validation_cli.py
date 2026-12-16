import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from PIL import Image
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from benchmarks.run_validation import _link_exact_duplicate_groups, _normalize_labels
from benchmarks.validation_framework import DatasetItemRecord, DatasetManifest, DatasetRegistryEntry, generate_leakage_resistant_splits

BACKEND = Path(__file__).resolve().parents[1]
CLI = BACKEND / "benchmarks" / "run_validation.py"


class Stage111CliTests(unittest.TestCase):
    def test_only_explicit_binary_label_variants_are_supported(self):
        got=_normalize_labels({"a":{"label":" REAL "},"b":{"label":"tampered"},"c":{"label":"ai_generated"},"d":{"label":"surprise"}})
        self.assertEqual(got["a"]["label"],"authentic")
        self.assertEqual(got["b"]["label"],"manipulated")
        self.assertEqual(got["c"]["label"],"ambiguous")
        self.assertEqual(got["d"]["label"],"ambiguous")

    def test_exact_hash_duplicates_with_different_groups_cannot_cross_splits(self):
        reg=DatasetRegistryEntry(dataset_id="dup",version="1",source_kind="user_supplied",source_url="local",citation="test",license_id="test",usage_restrictions="local",acquisition_date="2026",acquisition_method="test",documentation_url="local",inclusion_criteria="test",exclusion_criteria="none")
        items=[DatasetItemRecord(item_id=f"{i}",relative_path=f"{i}.jpg",sha256=("same" if i<2 else f"hash{i}"),size_bytes=1,image_format="jpeg",width=10,height=10,phash=None,label="authentic" if i%2==0 else "manipulated",source_group_id=f"independent-{i}") for i in range(10)]
        manifest=DatasetManifest(registry=reg,items=items,file_count=10,manifest_sha256="fixture",generated_at="fixed")
        _link_exact_duplicate_groups(manifest)
        split=generate_leakage_resistant_splits(manifest,seed=12)
        partition={item.item_id:name for name in ("train","validation","test") for item in getattr(split,name)}
        self.assertEqual(partition["0"],partition["1"])
        self.assertEqual(len(split.exact_duplicates),1)

    def test_help_is_available(self):
        result = subprocess.run([sys.executable, str(CLI), "--help"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("--dataset-root", result.stdout)

    def test_synthetic_dataset_requires_explicit_confirmation_and_writes_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = base / "images"; root.mkdir()
            for n, color in enumerate(("red", "blue", "green", "yellow", "black")):
                Image.new("RGB", (16, 16), color).save(root / f"{n}.png")
            registry = {"dataset_id":"test-synthetic", "version":"1", "source_kind":"internal_synthetic", "source_url":"local", "citation":"test fixture", "license_id":"test-only", "usage_restrictions":"test", "acquisition_date":"2026-01-01", "acquisition_method":"test", "documentation_url":"local", "inclusion_criteria":"fixture", "exclusion_criteria":"none"}
            (base / "registry.json").write_text(json.dumps(registry))
            labels = {f"{n}.png":{"label":"authentic" if n % 2 == 0 else "manipulated", "source_group_id":f"g{n}"} for n in range(5)}
            (base / "labels.json").write_text(json.dumps(labels))
            cmd = [sys.executable, str(CLI), "--dataset-root", str(root), "--registry", str(base / "registry.json"), "--labels", str(base / "labels.json"), "--output-json", str(base / "out.json"), "--output-markdown", str(base / "out.md")]
            refused = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(refused.returncode, 2)
            done = subprocess.run(cmd + ["--allow-synthetic", "--partition", "all", "--analyzers", "ela", "metadata"], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            report = json.loads((base / "out.json").read_text())
            self.assertEqual(report["trust_score_impact"], 0.0)
            self.assertIn("ela:test", report["analyzers"])
            self.assertIsNone(report["analyzers"]["metadata:test"]["binary_metrics"])
            self.assertIn("manifest_sha256", report["dataset"])
            self.assertTrue((base / "out.md").exists())

    def test_manifest_artifact_round_trip_verification_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = base / "images"; root.mkdir()
            Image.new("RGB", (12, 12), "purple").save(root / "sample.png")
            registry = {"dataset_id":"roundtrip", "version":"1", "source_kind":"user_supplied", "source_url":"local", "citation":"user supplied", "license_id":"reviewed", "usage_restrictions":"local", "acquisition_date":"2026-01-01", "acquisition_method":"provided", "documentation_url":"local", "inclusion_criteria":"image", "exclusion_criteria":"none"}
            (base / "registry.json").write_text(json.dumps(registry))
            (base / "labels.json").write_text(json.dumps({"sample.png":{"label":"authentic","source_group_id":"one"}}))
            manifest_path = base / "manifest.json"
            cmd = [sys.executable, str(CLI), "--dataset-root", str(root), "--registry", str(base / "registry.json"), "--labels", str(base / "labels.json"), "--manifest-output", str(manifest_path), "--output-json", str(base / "report.json"), "--output-markdown", str(base / "report.md")]
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads(manifest_path.read_text())
            self.assertEqual(saved["schema_version"], "11.0.0")
            self.assertEqual(saved["manifest"]["registry"]["source_kind"], "user_supplied")
            verify_cmd = [sys.executable, str(CLI), "--dataset-root", str(root), "--manifest", str(manifest_path), "--output-json", str(base / "reload.json"), "--output-markdown", str(base / "reload.md")]
            verified = subprocess.run(verify_cmd, capture_output=True, text=True)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertEqual(json.loads((base / "report.json").read_text())["dataset"]["manifest_sha256"], json.loads((base / "reload.json").read_text())["dataset"]["manifest_sha256"])
            with self.assertRaises(FileExistsError):
                with manifest_path.open("x"):
                    pass
            changed = root / "sample.png"; changed.write_bytes(b"changed")
            failed = subprocess.run([sys.executable, str(CLI), "--dataset-root", str(root), "--manifest", str(manifest_path), "--output-json", str(base / "bad.json"), "--output-markdown", str(base / "bad.md")], capture_output=True, text=True)
            self.assertEqual(failed.returncode, 4)
            self.assertIn("integrity", failed.stderr.lower())

    def test_missing_manifest_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); root=base/"images"; root.mkdir()
            result=subprocess.run([sys.executable,str(CLI),"--dataset-root",str(root),"--manifest",str(base/"missing.json"),"--output-json",str(base/"o.json"),"--output-markdown",str(base/"o.md")],capture_output=True,text=True)
            self.assertEqual(result.returncode,3)

    def test_unsupported_analyzer_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); root=base/"images"; root.mkdir()
            result=subprocess.run([sys.executable,str(CLI),"--dataset-root",str(root),"--analyzers","imaginary","--output-json",str(base/"o.json"),"--output-markdown",str(base/"o.md")],capture_output=True,text=True)
            self.assertEqual(result.returncode,5)


if __name__ == "__main__":
    unittest.main()
