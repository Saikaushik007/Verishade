from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image
from io import BytesIO
from app.models.analysis import AnalysisResult
from app.services.validation_summary import get_forensic_validation_summary
from datetime import datetime
from xml.sax.saxutils import escape
from urllib.parse import urlsplit

def create_pdf_report(result: AnalysisResult) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=50, leftMargin=50, topMargin=50, bottomMargin=50)
    styles = getSampleStyleSheet()
    
    # Custom Styles
    title_style = ParagraphStyle(
        'ReportTitle',
        parent=styles['Heading1'],
        fontSize=26,
        spaceAfter=20,
        textColor=colors.HexColor("#6366f1") # Primary color
    )
    
    header_style = ParagraphStyle(
        'SectionHeader',
        parent=styles['Heading2'],
        fontSize=14,
        spaceBefore=15,
        spaceAfter=10,
        textColor=colors.HexColor("#1e1b4b"),
        borderPadding=(0, 0, 2, 0),
        borderWidth=1,
        borderStyle='solid',
        borderColor=colors.HexColor("#e2e8f0")
    )

    content = []

    # 1. Header & Title
    content.append(Paragraph("VeriShade Intelligence Report", title_style))
    content.append(Paragraph(f"Digital Asset Authenticity Verification • {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Italic']))
    content.append(Spacer(1, 20))

    # 2. Executive Summary Table
    seal_color = colors.HexColor("#475569")
    seal_text = "INVESTIGATION SUMMARY"
    
    summary_data = [
        [Paragraph(f"<b><font color='{seal_color}'>{seal_text}</font></b>", styles['Normal']), ""],
        ["Filename:", result.filename],
        ["Asset ID:", result.id],
        ["MIME Type:", result.file_type],
        ["Analysis Timestamp:", result.upload_timestamp.strftime("%Y-%m-%d %H:%M:%S")],
        ["Processing Speed:", f"{result.processed_time:.4f}s" if result.processed_time else "N/A"],
        [Paragraph(f"<b>TRUST INDICATOR: {int(result.trust_score)}/100</b>", styles['Normal']), 
         Paragraph(f"<b>VERDICT: {result.verdict.upper()}</b>", styles['Normal'])]
    ]
    
    summary_table = Table(summary_data, colWidths=[150, 350])
    summary_table.setStyle(TableStyle([
        ('SPAN', (0, 0), (1, 0)),
        ('BACKGROUND', (0, 0), (1, 0), colors.HexColor("#f8fafc")),
        ('TEXTCOLOR', (0, 0), (1, 0), colors.HexColor("#64748b")),
        ('BOTTOMPADDING', (0, 0), (1, 0), 8),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('PADDING', (0, 0), (-1, -1), 6),
        ('ALIGN', (0, -1), (1, -1), 'CENTER'),
        ('BACKGROUND', (0, -1), (1, -1), colors.HexColor("#f1f5f9")),
    ]))
    content.append(summary_table)
    content.append(Spacer(1, 20))
    content.append(Paragraph("The trust indicator is an uncalibrated, rule-based investigative summary, not a probability of authenticity. A fingerprint identifies the submitted bytes; it does not establish origin or factual accuracy.", styles['Italic']))
    content.append(Spacer(1, 12))

    # 3. Technical Signatures & Evidence Ingestion Record
    content.append(Paragraph("Cryptographic Fingerprints &amp; Evidence Ingestion", header_style))
    hashes = result.metadata.get("hashes", {})
    ingestion = result.ingestion or {}
    hash_data = [
        ["Field", "Recorded Value"],
        ["Authoritative SHA-256 (Original)", ingestion.get("original_sha256") or hashes.get("sha256", "N/A")],
        ["Legacy MD5 (Informational only — not a security control)", hashes.get("md5", "N/A")],
        ["Original Retained by Service", "No — derived preview only" if not ingestion.get("original_retained") else "Yes"],
        ["Derived 1200px Preview SHA-256", ingestion.get("preview_sha256") or "Not applicable"],
        ["Derived ELA Artifact SHA-256", ingestion.get("ela_sha256") or "Not applicable"],
        ["Processing Engine", f"{ingestion.get('processing_software', 'VeriShade AI')} {ingestion.get('engine_version', '')}".strip()],
    ]
    hash_table = Table([[Paragraph(escape(str(a)), styles['Normal']), Paragraph(escape(str(b)), styles['Normal'])] for a, b in hash_data], colWidths=[165, 335])
    hash_table.setStyle(TableStyle([
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ('FONTSIZE', (0, 1), (-1, -1), 8),
        ('PADDING', (0, 0), (-1, -1), 5),
    ]))
    content.append(hash_table)
    content.append(Spacer(1, 6))
    content.append(Paragraph(
        escape(
            ingestion.get("analysis_basis_note")
            or "Initial SHA-256 fingerprinting, metadata extraction, C2PA verification, and ELA ran on the original uploaded file. Original uploads are not retained; any external web image discovery uses the derived 1200px JPEG preview."
        ),
        styles['Italic'],
    ))
    content.append(Spacer(1, 16))

    # 4. Forensic Evidence Chain
    content.append(Paragraph("Forensic Evidence Chain", header_style))
    evidence_data = [["Status", "Category", "Observation", "Impact"]]
    for item in result.evidence_chain:
        status_color = colors.green if item.status == "verified" else colors.orange
        evidence_data.append([
            Paragraph(f"<font color='{status_color}'>{item.status.upper()}</font>", styles['Normal']),
            item.category,
            Paragraph(escape(item.description), styles['Normal']),
            f"{item.score_impact:+.1f}"
        ])

    analyzers = (result.metadata.get("forensics") or {}).get("analyzers") or {}
    if isinstance(analyzers, dict) and analyzers:
        content.append(Spacer(1, 10))
        content.append(Paragraph("Experimental Multi-Signal Analyzers (0.0 Score Impact)", header_style))
        analyzer_rows = [["Analyzer", "Version", "Status", "Runtime", "Summary & Limitations"]]
        for name, info in analyzers.items():
            if not isinstance(info, dict):
                continue
            summary_txt = f"{info.get('summary', '')} [{info.get('limitations', '')}]".strip()
            analyzer_rows.append([
                Paragraph(escape(str(name)), styles['Normal']),
                Paragraph(escape(str(info.get("version", "1.0.0"))), styles['Normal']),
                Paragraph(escape(str(info.get("status", "unknown")).upper()), styles['Normal']),
                Paragraph(f"{float(info.get('runtime_ms', 0.0)):.1f} ms", styles['Normal']),
                Paragraph(escape(summary_txt[:360]), styles['Normal']),
            ])
        an_table = Table(analyzer_rows, colWidths=[90, 48, 62, 55, 245])
        an_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('FONTSIZE', (0, 1), (-1, -1), 7.5),
            ('PADDING', (0, 0), (-1, -1), 4),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        content.append(an_table)
        content.append(Spacer(1, 10))
    
    evidence_table = Table(evidence_data, colWidths=[70, 80, 280, 70])
    evidence_table.setStyle(TableStyle([
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    content.append(evidence_table)

    # Digital provenance is reported separately from the evidence-weighted score.
    provenance = result.provenance or {}
    content.append(Paragraph("Digital Provenance &amp; Content Credentials", header_style))
    prov_rows = [
        ["C2PA state", provenance.get("state", "Not available")],
        ["Manifest found", str(provenance.get("manifest_found", "Unknown"))],
        ["Manifest count", str(provenance.get("manifest_count", "—"))],
        ["C2PA specification", str(provenance.get("spec_version", "—"))],
        ["Validation state", str(provenance.get("validation_state", "—"))],
        ["Claim signature", str(provenance.get("signature_status", "—"))],
        ["Signer trust", str(provenance.get("signer_trust", "—"))],
        ["Certificate status", str(provenance.get("certificate_status", "—"))],
        ["Timestamp check", str(provenance.get("timestamp_status", "—"))],
        ["Asset binding", str(provenance.get("binding_status", "—"))],
    ]
    signature = provenance.get("signature", {})
    if isinstance(signature, dict):
        for key in ("common_name", "issuer", "alg", "time"):
            if signature.get(key):
                prov_rows.append([f"Signature {key.replace('_', ' ')}", str(signature[key])[:300]])
    actions = provenance.get("creation_actions", [])
    for action in actions[:30] if isinstance(actions, list) else []:
        if isinstance(action, dict):
            description = " · ".join(str(action[key]) for key in ("action", "when", "softwareAgent", "digitalSourceType") if action.get(key))
            prov_rows.append(["Declared action", description[:500] or "Action recorded"])
    provenance_table = Table([[Paragraph(escape(str(a)), styles['Normal']), Paragraph(escape(str(b)), styles['Normal'])]
                              for a, b in prov_rows], colWidths=[150, 350])
    provenance_table.setStyle(TableStyle([
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#f8fafc")),
        ('FONTSIZE', (0, 0), (-1, -1), 9), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    content.append(provenance_table)
    timeline = provenance.get("timeline", [])
    if timeline:
        content.append(Spacer(1, 8))
        content.append(Paragraph("Declared provenance timeline", styles['Heading3']))
        for event in timeline[:40]:
            when = f"{event.get('when')}: " if event.get('when') else "Date unavailable: "
            detail = f"{event.get('event', 'Record')} ({event.get('certainty', 'unknown')})"
            if event.get("software"):
                detail += f" · {event['software']}"
            content.append(Paragraph(escape((when + detail)[:600]), styles['Normal']))
    validation = provenance.get("validation_entries", [])
    for item in validation[:40] if isinstance(validation, list) else []:
        if isinstance(item, dict):
            content.append(Paragraph(escape(f"{item.get('level', '')}: {item.get('code', '')} — {item.get('explanation', '')}"[:700]), styles['Normal']))
    correlation = result.correlation or {}
    for note in (correlation.get("conflicts", []) + correlation.get("provenance_context", []))[:20]:
        content.append(Paragraph(escape(f"Evidence correlation: {str(note)[:700]}"), styles['Normal']))
    for limitation in provenance.get("limitations", [])[:8]:
        content.append(Paragraph(escape(str(limitation)[:500]), styles['Italic']))
    content.append(Paragraph("C2PA provenance is a separate assessment and did not change the factual authenticity score. Signed claims describe declared records; they do not prove that depicted events are true or that every edit was disclosed.", styles['Italic']))
    content.append(Spacer(1, 12))

    # Cross-source results are descriptive search evidence; they never alter the authenticity score.
    discovery = result.discovery or {}
    content.append(Paragraph("Cross-Source Intelligence", header_style))
    matches = discovery.get("matches", {}) if isinstance(discovery.get("matches"), dict) else {}
    source_rows = [["Source page", "Domain", "Match type", "Publication date", "Retrieved"]]
    for source in discovery.get("sources", [])[:40]:
        if not isinstance(source, dict):
            continue
        title = str(source.get("title") or source.get("page_url") or "Untitled source")
        url = source.get("page_url")
        linked_title = escape(title[:300])
        if isinstance(url, str) and urlsplit(url).scheme == "https" and urlsplit(url).hostname:
            href = escape(url, {'"': "&quot;"})
            linked_title = f'<link href="{href}" color="#347a61">{linked_title}</link>'
        source_rows.append([
            Paragraph(linked_title, styles['Normal']),
            Paragraph(escape(str(source.get("domain") or "Unknown")[:200]), styles['Normal']),
            Paragraph(escape(", ".join(source.get("match_types", [])) or "Page match"), styles['Normal']),
            Paragraph(escape(str(source.get("published_at") or "Unknown")), styles['Normal']),
            Paragraph(escape(str(source.get("retrieved_at") or discovery.get("executed_at") or "Unknown")), styles['Normal']),
        ])
    content.append(Paragraph(f"Provider: {escape(str(discovery.get('provider_name') or discovery.get('provider') or 'Not run'))} · Search status: {escape(str(discovery.get('state') or 'not run'))} · Executed: {escape(str(discovery.get('executed_at') or 'Not run'))}", styles['Normal']))
    content.append(Paragraph(f"Full matches: {len(matches.get('full', []))} · Partial matches: {len(matches.get('partial', []))} · Visually similar: {len(matches.get('visually_similar', []))} · Matching source pages: {len(discovery.get('sources', []))}", styles['Normal']))
    if len(source_rows) > 1:
        sources_table = Table(source_rows, colWidths=[180, 90, 82, 72, 88], repeatRows=1)
        sources_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0")),
            ('FONTSIZE', (0, 0), (-1, -1), 7), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('PADDING', (0, 0), (-1, -1), 5),
        ]))
        content.append(Spacer(1, 8))
        content.append(sources_table)
    else:
        content.append(Paragraph("No source pages are stored for this investigation.", styles['Italic']))
    temporal = discovery.get("timeline", {})
    earliest = temporal.get("earliest_discovered_appearance") if isinstance(temporal, dict) else None
    if earliest:
        content.append(Paragraph(escape(f"Earliest discovered appearance among available dated search results: {earliest.get('date')} · {earliest.get('label')}"), styles['Normal']))
    else:
        content.append(Paragraph("Earliest discovered appearance: unavailable; no source publication dates were returned.", styles['Normal']))
    for finding in discovery.get("context_analysis", {}).get("findings", [])[:20]:
        if isinstance(finding, dict):
            content.append(Paragraph(escape(f"Context review indicator: {finding.get('explanation', '')}"[:800]), styles['Normal']))
    cross_source = discovery.get("cross_source_correlation", {})
    for group_name in ("contradictory_evidence", "context_mismatch_indicators", "uncertain_findings", "missing_information"):
        for item in cross_source.get(group_name, [])[:10]:
            if isinstance(item, dict):
                content.append(Paragraph(escape(f"{group_name.replace('_', ' ').title()}: {item.get('explanation', '')}"[:800]), styles['Normal']))
    for limitation in discovery.get("limitations", [])[:8]:
        content.append(Paragraph(escape(str(limitation)[:600]), styles['Italic']))
    content.append(Paragraph("Search results are limited to the provider's changing index and do not prove authenticity, first publication, or image creation date. Different descriptions may reflect legitimate reuse; a context indicator requires human review.", styles['Italic']))
    content.append(Spacer(1, 12))

    # 5. Metadata Insights
    content.append(Paragraph("Full Metadata Extraction", header_style))
    meta_rows = []
    # Simplified metadata display
    for key, value in result.metadata.items():
        if key == "hashes": continue
        if isinstance(value, dict):
            for sub_key, sub_val in value.items():
                if len(str(sub_val)) < 100:
                    meta_rows.append([f"{key}.{sub_key}", str(sub_val)])
        else:
            if len(str(value)) < 100:
                meta_rows.append([key, str(value)])
    
    if meta_rows:
        meta_table = Table(meta_rows[:20], colWidths=[150, 350]) # Limit to 20 for brevity
        meta_table.setStyle(TableStyle([
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#f1f5f9")),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('TEXTCOLOR', (0, 0), (0, -1), colors.HexColor("#64748b")),
        ]))
        content.append(meta_table)

    # 6. Scientific Validation & Signal Limitations (Stage 9.5)
    content.append(Spacer(1, 14))
    content.append(Paragraph("Scientific Validation &amp; Signal Limitations", header_style))
    try:
        val_summary = get_forensic_validation_summary()
    except Exception:
        val_summary = None

    if val_summary is None:
        content.append(
            Paragraph(
                "Scientific validation disclosure is currently unavailable. Do not assume analyzers are externally validated.",
                styles['Italic'],
            )
        )
    else:
        content.append(
            Paragraph(
                escape(
                    f"Evaluation Status: {val_summary.overall_evaluation_status} | "
                    f"External Evaluation Eligibility: {val_summary.external_evaluation_eligibility} | "
                    f"Independent External Samples: {val_summary.independent_external_samples}"
                ),
                styles['Normal'],
            )
        )
        content.append(Spacer(1, 6))

        analyzer_rows = [
            [
                Paragraph("<b>Analyzer</b>", styles['Normal']),
                Paragraph("<b>Tier</b>", styles['Normal']),
                Paragraph("<b>Runtime</b>", styles['Normal']),
                Paragraph("<b>Score Impact</b>", styles['Normal']),
            ]
        ]
        for card in val_summary.analyzers:
            rt = card.runtime_configuration
            analyzer_rows.append([
                Paragraph(escape(card.display_name), styles['Normal']),
                Paragraph(escape(rt.tier), styles['Normal']),
                Paragraph(escape("enabled" if rt.enabled else "disabled"), styles['Normal']),
                Paragraph(escape(f"{rt.trust_score_impact:+.2f}"), styles['Normal']),
            ])
        val_table = Table(analyzer_rows, colWidths=[220, 90, 90, 100])
        val_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('PADDING', (0, 0), (-1, -1), 5),
        ]))
        content.append(val_table)
        content.append(Spacer(1, 6))

        for disclosure in val_summary.scientific_disclosures:
            content.append(Paragraph(escape(f"• {disclosure}"), styles['Italic']))
        for card in val_summary.analyzers:
            if card.documented_limitations:
                content.append(
                    Paragraph(
                        escape(f"• {card.display_name}: {card.documented_limitations[0]}"),
                        styles['Italic'],
                    )
                )

    # Footer
    content.append(Spacer(1, 40))
    content.append(Paragraph("<b>End of Investigative Report</b>", styles['Centered'] if 'Centered' in styles else styles['Normal']))
    content.append(Paragraph("This document is a machine-generated forensic summary provided by VeriShade Engine Alpha. It is intended for informational and investigative purposes.", styles['Italic']))

    doc.build(content)
    buffer.seek(0)
    return buffer.getvalue()
