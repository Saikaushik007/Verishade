"""Group observations without treating any single indicator as a verdict."""


def correlate_evidence(items: list[dict], provenance: dict | None = None, discovery: dict | None = None) -> dict:
    supporting = [item for item in items if item.get("evidence_type") == "supporting"]
    concerns = [item for item in items if item.get("evidence_type") == "algorithmic_indicator"]
    experimental = [item for item in items if item.get("evidence_type") == "experimental_indicator"]
    contradictory = [item for item in items if item.get("evidence_type") == "contradictory"]
    facts = [item for item in items if item.get("evidence_type") == "verified_fact"]
    unknowns = [item for item in items if item.get("evidence_type") in {"unknown", "unavailable"}]
    conflicts = []
    if supporting and concerns:
        conflicts.append("Some available observations support integrity while others raise concerns; resolve these with additional independent evidence.")

    provenance_context = []
    provenance = provenance or {}
    if provenance.get("state") in {"trusted_signer", "valid_signer_untrusted", "valid_trust_unestablished"} and concerns:
        provenance_context.append("C2PA cryptographic validation and image-forensics indicators address different questions. A valid manifest can coexist with an ELA or metadata indicator; review the original and claim history together.")
    if provenance.get("state") == "asset_binding_failure":
        conflicts.append("The C2PA validator reported a content-binding failure. Treat the signed asset relationship as failed and review its validation codes alongside the image indicators.")
    if provenance.get("state") in {"no_manifest", "unsupported_format", "verification_unavailable", "verification_timeout", "remote_manifest_unavailable"}:
        provenance_context.append("Provenance could not provide a validated history for this file. This is an unknown check and is not evidence of manipulation.")

    next_steps = []
    if concerns:
        next_steps.append("Have a reviewer inspect the original image and the highlighted ELA map; seek an independently sourced copy.")
    if not supporting:
        next_steps.append("Compare against an independently obtained original or a verifiable provenance record, if available.")
    if unknowns:
        next_steps.append("Treat unavailable checks as unknown rather than as evidence for or against authenticity.")
    if not next_steps:
        next_steps.append("Keep the submitted file and its recorded SHA-256 fingerprint together for later comparison.")

    result = {
        "supporting": supporting,
        "concerns": concerns,
        "experimental": experimental,
        "contradictory": contradictory,
        "observed_facts": facts,
        "unknowns": unknowns,
        "conflicts": conflicts,
        "provenance_context": provenance_context,
        "next_steps": next_steps,
    }
    if discovery:
        from app.services.cross_source_correlation import correlate_cross_source
        result["cross_source"] = correlate_cross_source(
            discovery=discovery,
            local_matches=(discovery.get("local_matches") or []),
            provenance=provenance or {},
            phase_evidence=items,
        )
    return result
