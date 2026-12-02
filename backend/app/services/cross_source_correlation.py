"""Group local, provenance, and external findings without changing trust score."""


def correlate_cross_source(*, discovery: dict, local_matches: list[dict], provenance: dict,
                           phase_evidence: list[dict] | None = None) -> dict:
    supporting, contradictions, context_indicators, uncertain, missing = [], [], [], [], []
    provider = discovery.get("provider")
    retrieved_at = discovery.get("executed_at")
    for match in local_matches:
        group = supporting if match.get("match_type") == "exact" else uncertain
        group.append({"source": "local_saved_cases", "evidence_type": match.get("match_type"),
                      "explanation": "An exact byte duplicate exists in stored VeriShade cases." if match.get("match_type") == "exact" else "A local perceptual-hash match indicates visual similarity only.",
                      "match": match})
    for match in discovery.get("matches", {}).get("full", []):
        supporting.append({"source": "external_web_detection", "provider": provider,
                           "retrieved_at": retrieved_at, "evidence_type": "full_match",
                           "explanation": "The provider returned this as a full image match; this establishes a web result, not original authorship or factual authenticity.", "match": match})
    for match in discovery.get("matches", {}).get("partial", []):
        uncertain.append({"source": "external_web_detection", "provider": provider,
                          "retrieved_at": retrieved_at, "evidence_type": "partial_match",
                          "explanation": "The provider returned a partial match; crops and shared visual features can produce this result.", "match": match})
    for match in discovery.get("matches", {}).get("visually_similar", []):
        uncertain.append({"source": "external_web_detection", "provider": provider,
                          "retrieved_at": retrieved_at, "evidence_type": "visually_similar",
                          "explanation": "The provider returned a visually similar image. This is not an exact or partial match.", "match": match})
    for finding in discovery.get("context_analysis", {}).get("findings", []):
        context_indicators.append({"source": "provider_source_title", "provider": provider,
                                   "retrieved_at": retrieved_at, **finding})
    for item in phase_evidence or []:
        if not isinstance(item, dict):
            continue
        category = str(item.get("category", ""))
        if item.get("evidence_type") == "algorithmic_indicator" or "ela" in category.lower() or "metadata" in category.lower():
            uncertain.append({"source": "phase2_forensics", "evidence_type": item.get("evidence_type"),
                               "explanation": item.get("description", "A local forensic observation is available."),
                               "limitations": item.get("limitations")})
    if not discovery.get("matches", {}).get("full") and not discovery.get("matches", {}).get("partial") and not discovery.get("matches", {}).get("visually_similar"):
        missing.append({"source": "external_web_detection", "provider": provider,
                        "explanation": "This provider returned no image matches in this search. Its index is not the whole public web."})
    if not discovery.get("timeline", {}).get("publication_date_count"):
        missing.append({"source": "source_metadata", "provider": provider,
                        "explanation": "No publication dates were returned; an earliest dated appearance cannot be established."})
    if provenance.get("state") in {"trusted_signer", "valid_signer_untrusted", "valid_trust_unestablished"}:
        supporting.append({"source": "c2pa_provenance", "evidence_type": "validated_provenance_record",
                           "explanation": "C2PA provides validated provenance claims for this file; those claims do not prove the depicted event or contextual caption is true."})
    else:
        missing.append({"source": "c2pa_provenance", "evidence_type": provenance.get("state", "unknown"),
                        "explanation": "No validated C2PA provenance record is available to help assess its declared history."})
    return {
        "supporting_evidence": supporting,
        "contradictory_evidence": contradictions,
        "context_mismatch_indicators": context_indicators,
        "uncertain_findings": uncertain,
        "missing_information": missing,
        "limitations": ["External ranking and match type are not authenticity scores.",
                        "A matching page or repeated appearance does not establish the first appearance, authorship, or truth.",
                        "Local ELA and metadata observations address different properties from web reuse and may coexist without contradiction.",
                        "No external pages or image URLs were fetched by VeriShade."],
    }
