import io
import unittest

from PIL import Image, ImageDraw

from app.services.ai_image_detector import detect_ai_image
from app.services.evidence_correlation import correlate_evidence
from app.services.image_forensics import analyze_image
from app.services.file_type_detector import detect_mime
from app.services.image_similarity import compare_with_records, hamming_distance, perceptual_hash
from app.services.metadata_analyzer import inspect_image_metadata
from app.services.trust_engine import trust_engine


def make_image(fmt="JPEG", software=None, variant=0):
    image = Image.new("RGB", (192, 144), "#d8c6a4")
    draw = ImageDraw.Draw(image)
    draw.rectangle((12, 15, 90 + variant, 115), fill="#507b68")
    draw.ellipse((104, 28, 165, 89), fill="#bf785c")
    output = io.BytesIO()
    options = {"quality": 92} if fmt == "JPEG" else {}
    if software:
        exif = Image.Exif()
        exif[305] = software
        options["exif"] = exif
    image.save(output, format=fmt, **options)
    return output.getvalue()


class ImageForensicsTests(unittest.TestCase):
    def test_valid_jpeg_returns_real_dimensions_hash_and_ela(self):
        content = make_image()
        result = analyze_image(content, "sha-1", [])
        self.assertEqual((result["width"], result["height"]), (192, 144))
        self.assertEqual(len(result["perceptual_hash"]), 16)
        self.assertTrue(result["ela"]["available"])
        self.assertTrue(result["visualizations"]["ela_heatmap"].startswith("data:image/png;base64,"))

    def test_non_jpeg_image_is_analyzed_without_ela_claim(self):
        result = analyze_image(make_image("PNG"), "sha-png", [])
        self.assertFalse(result["ela"]["available"])
        self.assertIsNone(result["visualizations"]["ela_heatmap"])

    def test_corrupt_and_unsupported_images_fail_closed(self):
        with self.assertRaises(ValueError):
            analyze_image(b"not an image", "bad", [])
        bmp = make_image("BMP")
        with self.assertRaises(ValueError):
            analyze_image(bmp, "bmp", [])

    def test_missing_exif_is_unknown_not_a_manipulation_finding(self):
        findings = inspect_image_metadata(make_image())
        self.assertEqual(findings["exif"], {})
        self.assertEqual(findings["observations"][0]["evidence_type"], "unknown")
        self.assertEqual(findings["observations"][0]["score_impact"], 0)

    def test_editor_metadata_is_observed_without_penalty(self):
        findings = inspect_image_metadata(make_image(software="Image Editor"))
        self.assertEqual(findings["exif"].get("Software"), "Image Editor")
        self.assertTrue(all(item["score_impact"] == 0 for item in findings["observations"]))

    def test_exact_duplicate_matches_previous_investigation(self):
        content = make_image()
        digest = "same-sha"
        p_hash = perceptual_hash(content)
        records = [{"_id": "prior-1", "filename": "prior.jpg", "metadata": {"hashes": {"sha256": digest}, "forensics": {"perceptual_hash": p_hash}}}]
        matches = compare_with_records(p_hash, digest, records)
        self.assertEqual(matches[0]["match_type"], "exact")
        self.assertEqual(matches[0]["investigation_id"], "prior-1")

    def test_perceptual_hash_finds_near_copy_but_separates_different_image(self):
        base = make_image("PNG")
        near = make_image("PNG", variant=1)
        other_image = Image.new("RGB", (192, 144), "#1729d4")
        output = io.BytesIO()
        other_image.save(output, format="PNG")
        near_hash = perceptual_hash(near)
        base_hash = perceptual_hash(base)
        other_hash = perceptual_hash(output.getvalue())
        self.assertLessEqual(hamming_distance(base_hash, near_hash), 8)
        self.assertGreater(hamming_distance(base_hash, other_hash), 8)

    def test_correlation_exposes_conflicts_and_next_steps(self):
        summary = correlate_evidence([
            {"category": "Credential", "evidence_type": "supporting"},
            {"category": "ELA", "evidence_type": "algorithmic_indicator"},
            {"category": "AI detector", "evidence_type": "unavailable"},
        ])
        self.assertEqual(len(summary["conflicts"]), 1)
        self.assertTrue(summary["unknowns"])
        self.assertTrue(summary["next_steps"])

    def test_ai_detection_is_explicitly_unavailable_without_model(self):
        result = detect_ai_image(b"image bytes")
        self.assertFalse(result["available"])
        self.assertIsNone(result["model"])
        self.assertIn("No AI-generation score", result["reason"])

    def test_score_is_derived_from_weighted_evidence_and_hash_has_no_authenticity_weight(self):
        neutral, neutral_verdict, _ = trust_engine.evaluate(
            {"mime_type": "image/jpeg", "hashes": {"sha256": "abc"}}, []
        )
        concern, concern_verdict, _ = trust_engine.evaluate(
            {"mime_type": "image/jpeg", "hashes": {"sha256": "abc"}},
            [{"category": "ELA", "status": "suspicious", "evidence_type": "algorithmic_indicator", "description": "Relative ELA indicator", "score_impact": -0.2}],
        )
        self.assertEqual((neutral, neutral_verdict), (50, "Inconclusive"))
        self.assertLess(concern, neutral)
        self.assertEqual(concern_verdict, "Suspicious Indicators")

    def test_file_type_detector_uses_signatures_not_filename_only(self):
        valid_png = make_image("PNG")
        self.assertEqual(detect_mime(valid_png, "photo.png"), "image/png")
        self.assertEqual(detect_mime(valid_png, "photo.pdf"), "image/png")
        self.assertEqual(detect_mime(b"%PDF-1.7\nbody", "photo.png"), "application/pdf")

    def test_pixel_limit_rejects_large_decompression_work(self):
        image = Image.new("RGB", (5000, 5000), "white")
        output = io.BytesIO()
        image.save(output, format="PNG", optimize=True)
        with self.assertRaisesRegex(ValueError, "20 megapixel"):
            analyze_image(output.getvalue(), "large", [])


if __name__ == "__main__":
    unittest.main()
