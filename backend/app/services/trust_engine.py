"""Evidence-weighted indicator, not a calibrated probability of authenticity."""

from math import tanh

from app.models.analysis import EvidenceItem


class TrustEngine:
    @staticmethod
    def evaluate(metadata: dict, observations: list[dict] | None = None) -> tuple[float, str, list[EvidenceItem]]:
        findings = list(observations or [])
        hashes = metadata.get("hashes", {})
        if hashes.get("sha256"):
            findings.insert(0, {
                "category": "File integrity",
                "status": "verified",
                "evidence_type": "verified_fact",
                "description": "A SHA-256 fingerprint was calculated for these submitted bytes. It identifies this file but does not establish its origin or truthfulness.",
                "method": "SHA-256",
                "limitations": "The fingerprint has not been compared against an independently trusted registry.",
                "score_impact": 0.0,
            })

        if not observations:
            findings.extend([
                {
                    "category": "File structure",
                    "status": "inconclusive",
                    "evidence_type": "unknown",
                    "description": f"The file was identified as {metadata.get('mime_type', 'unknown')}; no specialized authenticity analysis is enabled for this format.",
                    "method": "File signature and metadata extraction",
                    "limitations": "Format identification does not establish provenance or detect manipulation.",
                    "score_impact": 0.0,
                },
                {
                    "category": "Metadata",
                    "status": "inconclusive",
                    "evidence_type": "unknown",
                    "description": "Available metadata has not been independently authenticated. Missing metadata alone is not evidence of manipulation.",
                    "method": "Format-specific metadata extraction where supported",
                    "limitations": "Metadata may be edited or removed during ordinary workflows.",
                    "score_impact": 0.0,
                },
            ])

        # Aggregate only explicit weighted indicators. Neutral facts and unknown
        # checks do not move the score. The midpoint represents no net evidence.
        net_impact = sum(
            max(-1.0, min(1.0, float(item.get("score_impact", 0))))
            for item in findings
            if item.get("evidence_type") in {"supporting", "algorithmic_indicator"}
        )
        score = round(50 + 50 * tanh(net_impact), 1)
        if net_impact <= -0.5:
            verdict = "Strong Manipulation Indicators"
        elif net_impact < -0.02:
            verdict = "Suspicious Indicators"
        elif net_impact >= 0.35:
            verdict = "Strong Supporting Evidence"
        elif net_impact > 0.02:
            verdict = "Likely Authentic — With Limitations"
        else:
            verdict = "Inconclusive"

        return score, verdict, [EvidenceItem(**item) for item in findings]


trust_engine = TrustEngine()
