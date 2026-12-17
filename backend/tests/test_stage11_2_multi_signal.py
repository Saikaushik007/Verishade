import unittest

from benchmarks.validation_framework import SIGNAL_EVALUATION_CONTRACTS, _c2pa_category_observation
from benchmarks.validation_registry import adapt_experiment_manifests, build_validation_cards


class Stage112RegistryAdapterTests(unittest.TestCase):
    def test_source_classes_are_preserved_and_never_aggregated(self):
        sources = ("independent_external", "internal_synthetic", "user_supplied")
        entries = [{"source_kind": source, "dataset_id": source, "dataset_manifest_sha256": str(i) * 64,
                    "experiment_sha256": str(i + 3) * 64, "signals": {"ela": {"binary_metrics": {"accuracy": .5}}}}
                   for i, source in enumerate(sources, start=1)]
        adapted = adapt_experiment_manifests(entries)
        self.assertEqual([x["source_kind"] for x in adapted], list(sources))
        self.assertEqual(len(adapted), 3)
        self.assertEqual([x["trust_score_impact"] for x in adapted], [0.0] * 3)
        self.assertEqual(adapted[0]["evidence_class"], "external_experiment")
        self.assertEqual(adapted[1]["evidence_class"], "synthetic_baseline")
        self.assertEqual(adapted[2]["evidence_class"], "user_supplied_experiment")

    def test_invalid_legacy_manifests_are_skipped_without_breaking_cards(self):
        cards = build_validation_cards(experiment_manifests=[None, {"source_kind":"other"}, {"source_kind":"user_supplied"},
            {"source_kind":"independent_external", "dataset_manifest_sha256":"z" * 64, "experiment_sha256":"f" * 64},
            {"source_kind":"user_supplied", "dataset_manifest_sha256":"a" * 64, "experiment_sha256":"b" * 64, "signals":[]}])
        self.assertEqual(cards["experiment_evidence"], [])
        self.assertEqual(len(cards["analyzers"]), 4)

    def test_contracts_do_not_force_descriptive_signals_into_classification(self):
        for signal in ("exif_metadata", "phash_similarity", "c2pa_provenance"):
            self.assertFalse(SIGNAL_EVALUATION_CONTRACTS[signal]["classification_metrics_valid"])
        self.assertTrue(SIGNAL_EVALUATION_CONTRACTS["ela"]["classification_metrics_valid"])

    def test_c2pa_semantics_keep_unverified_states_and_assertions_separate(self):
        unavailable = _c2pa_category_observation({"state":"verification_unavailable", "manifest_found":None})
        self.assertEqual(unavailable["state"], "verification_unavailable")
        self.assertIsNone(unavailable["manifest_found"])
        self.assertEqual(unavailable["signature_status"], "not_reported")
        self.assertEqual(unavailable["signer_trust"], "unestablished")
        verified = _c2pa_category_observation({"state":"valid_signer_untrusted", "manifest_found":True,
            "signature_status":"validated", "signer_trust":"untrusted",
            "assertions":[{"label":"c2pa.actions"},{"label":"c2pa.actions"},{"label":"c2pa.ai_generative"}]})
        self.assertEqual(verified["signature_status"], "validated")
        self.assertEqual(verified["signer_trust"], "untrusted")
        self.assertEqual(verified["assertion_labels"], {"c2pa.actions":2,"c2pa.ai_generative":1})


if __name__ == "__main__":
    unittest.main()
