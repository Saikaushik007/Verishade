"""Conservative source-title/description comparison; never asserts truth."""

import re

_CAPITALIZED = re.compile(r"\b[A-Z][a-zA-Z]{2,}\b")
_GENERIC_CAPITALIZED = {"this", "that", "the", "a", "an", "image", "photo", "photograph", "shows", "showing"}


def analyze_source_context(investigator_claim: str | None, sources: list[dict]) -> dict:
    findings = []
    claim = (investigator_claim or "").strip()[:1000]
    if not claim:
        return {"state": "claim_not_provided", "findings": [],
                "limitations": ["Add the claim being investigated to compare it with source context."]}

    claim_entities = {item.casefold() for item in _CAPITALIZED.findall(claim) if item.casefold() not in _GENERIC_CAPITALIZED}
    for source in sources:
        text = " ".join(part for part in (source.get("title"), source.get("description")) if part)
        if not text:
            continue
        source_entities = {item.casefold() for item in _CAPITALIZED.findall(text) if item.casefold() not in _GENERIC_CAPITALIZED}
        distinct_entities = claim_entities and source_entities and not (claim_entities & source_entities)
        if distinct_entities:
            findings.append({
                "type": "context_mismatch_indicator",
                "source_url": source.get("page_url"),
                "source_title": source.get("title"),
                "claim_entities": sorted(claim_entities),
                "source_entities": sorted(source_entities),
                "explanation": "The submitted claim and this source title/description contain different capitalized terms. This is a review cue only; it does not establish a factual contradiction.",
                "evidence_type": "uncertain",
            })

    return {
        "state": "review_indicators_found" if findings else "no_conflict_established",
        "findings": findings,
        "limitations": [
            "Provider titles and snippets may be incomplete or misleading; no source page was fetched by VeriShade.",
            "Different wording or named terms do not by themselves prove that a reused image is presented deceptively.",
            "Source publication dates are not proof of the image's capture date or first publication.",
        ],
    }
