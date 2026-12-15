"""Bounded Case-Level Forensic Dossier PDF Service (Stage 9.8).

Consolidates owner-scoped case metadata, retention-hold state, evidence inventory,
Stage 8.2 Evidence Graph summary, Stage 8.4 Forensic Timeline summary & chronology
review cues, Stage 9.4-9.5 Scientific Validation disclosures, and Stage 9.6-9.7 public
package-signing status into a bounded, read-only ReportLab PDF deliverable.

Security & scientific invariants:
  - Read-only with respect to persisted evidence: never mutates `trust_score` or DB state.
  - Strict ASCII control-char scrubbing + XML escaping on all dynamic strings before
    ReportLab `Paragraph(...)` rendering (never double-escaping static markup).
  - Bounded DB reads (`count_documents` + `limit(max + 1)`) and bounded table row counts
    with explicit truncation disclosures (`Showing top M of N...`).
  - Never accesses, serializes, or references private signing key material or file paths.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from io import BytesIO
import re
from typing import Any
from xml.sax.saxutils import escape

from fastapi import HTTPException, Request
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.security import utc_now
from app.db.mongodb import DB_EXCEPTIONS, raise_db_unavailable
from app.models.graph import CaseEvidenceGraphResponse
from app.models.security import UserPublic
from app.models.timeline import CaseTimelineResponse
from app.services.audit_logger import record_audit_event
from app.services.case_timeline import (
    MAX_TIMELINE_BATCHES,
    MAX_TIMELINE_EVENTS,
    TIMELINE_ANALYSIS_PROJECTION,
    TIMELINE_BATCH_PROJECTION,
    build_case_timeline_from_documents,
)
from app.services.evidence_graph import (
    ACTIVE_GRAPH_CASE_STATUSES,
    GRAPH_ANALYSIS_PROJECTION,
    MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES,
    build_evidence_graph_from_documents,
    validate_case_id,
)
from app.services.package_signing import (
    PackageSigningStatusResponse,
    get_package_signing_status,
)
from app.services.retention_hold import case_has_active_hold
from app.services.validation_summary import (
    ForensicValidationSummaryResponse,
    get_forensic_validation_summary,
)

MAX_DOSSIER_INVESTIGATIONS = MAX_GRAPH_NODES
MAX_DOSSIER_RENDERED_EVIDENCE_ROWS = 40
MAX_DOSSIER_RENDERED_GRAPH_EDGES = 25
MAX_DOSSIER_RENDERED_TIMELINE_EVENTS = 30
MAX_DOSSIER_RENDERED_CHRONOLOGY_NOTES = 15

DOSSIER_ANALYSIS_PROJECTION: dict[str, int] = {
    **GRAPH_ANALYSIS_PROJECTION,
    **TIMELINE_ANALYSIS_PROJECTION,
    "ingestion.original_sha256": 1,
}

_SAFE_CASE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

DOSSIER_FORENSIC_DISCLOSURES: tuple[str, ...] = (
    "Trust indicators are uncalibrated, rule-based investigative summaries and NOT probabilities of media authenticity or manipulation.",
    "Evidence graph similarity relationships are investigative indicators only; they do not prove common origin, common authorship, or intent.",
    "Timeline chronology cues highlight timing discrepancies for human review and do not establish capture time, factual truth, or malicious editing.",
    "SHA-256 digests establish byte-level consistency relative to the recorded file bytes, not original media authenticity or source integrity.",
    "Neither this dossier nor any included metadata independently establishes creator identity, legal admissibility, or formal chain of custody.",
)


@dataclass(frozen=True)
class CaseDossierEvidenceItem:
    investigation_id: str
    filename: str
    file_type: str
    upload_timestamp: Any
    sha256: str | None
    verdict: str
    trust_score: float | None


@dataclass(frozen=True)
class CaseDossierData:
    case_id: str
    case_title: str
    case_status: str
    case_description: str | None
    created_at: Any
    updated_at: Any
    generated_at: datetime
    retention_hold_active: bool
    retention_hold: dict[str, Any]
    total_investigations: int
    included_investigations: int
    evidence_items: list[CaseDossierEvidenceItem]
    graph: CaseEvidenceGraphResponse
    timeline: CaseTimelineResponse
    validation_summary: ForensicValidationSummaryResponse | None
    signing_status: PackageSigningStatusResponse | None
    relationship_lifecycle: Any = None
    relationship_truncation_disclosure: str | None = None
    max_rendered_evidence: int = MAX_DOSSIER_RENDERED_EVIDENCE_ROWS
    max_rendered_edges: int = MAX_DOSSIER_RENDERED_GRAPH_EDGES
    max_rendered_timeline_events: int = MAX_DOSSIER_RENDERED_TIMELINE_EVENTS
    max_rendered_chronology_notes: int = MAX_DOSSIER_RENDERED_CHRONOLOGY_NOTES


@dataclass(frozen=True)
class CaseDossierResult:
    pdf_bytes: bytes
    filename: str
    report_sha256: str
    investigation_count: int
    included_investigations: int
    graph_edge_count: int
    timeline_event_count: int
    retention_hold_active: bool


def sanitize_case_id_for_filename(case_id: str) -> str:
    """Sanitize a case identifier independently for safe HTTP attachment filenames."""
    raw = str(case_id or "")
    cleaned = _SAFE_CASE_FILENAME_RE.sub("-", raw)
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip(".-")[:48].rstrip(".-")
    return cleaned or "case"


def _scrub_control_chars(value: Any, *, max_len: int = 400) -> str:
    """Replace newlines/tabs with spaces, strip remaining ASCII control chars, and bound length."""
    if value is None:
        return ""
    raw = str(value)
    chars: list[str] = []
    for ch in raw:
        code = ord(ch)
        if ch in "\r\n\t":
            chars.append(" ")
        elif code < 32 or code == 127:
            continue
        else:
            chars.append(ch)
    cleaned = " ".join("".join(chars).split())
    if len(cleaned) > max_len:
        return cleaned[: max(0, max_len - 3)] + "..."
    return cleaned


def _pdf_escape(value: Any, *, max_len: int = 400, fallback: str = "N/A") -> str:
    cleaned = _scrub_control_chars(value, max_len=max_len)
    if not cleaned:
        return fallback
    return escape(cleaned, {'"': "&quot;", "'": "&#x27;"})


def _format_ts(value: Any) -> str:
    if value is None:
        return "N/A"
    if isinstance(value, datetime):
        dt = value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    return _pdf_escape(str(value), max_len=64)


def _format_wrapped_sha256(digest: str | None) -> str:
    if isinstance(digest, str):
        clean = _scrub_control_chars(digest, max_len=80).lower()
        if _SHA256_RE.match(clean):
            return f"{clean[:12]}...<br/>{escape(clean[:32])}<br/>{escape(clean[32:])}"
    return "Not recorded"


def _extract_inventory_sha256(doc: dict[str, Any]) -> str | None:
    ingestion = doc.get("ingestion")
    if isinstance(ingestion, dict):
        orig = ingestion.get("original_sha256")
        if isinstance(orig, str) and _SHA256_RE.match(orig.strip()):
            return orig.strip().lower()
    metadata = doc.get("metadata")
    if isinstance(metadata, dict):
        hashes = metadata.get("hashes")
        if isinstance(hashes, dict):
            val = hashes.get("sha256")
            if isinstance(val, str) and _SHA256_RE.match(val.strip()):
                return val.strip().lower()
    return None


def _draw_page_chrome(canvas: Any, doc: Any) -> None:
    """Draw consistent running header and page-numbered footer on every PDF page."""
    canvas.saveState()
    page_num = canvas.getPageNumber()
    width, height = letter
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(45, height - 28, "VeriShade AI — Case-Level Forensic Dossier (Investigative Summary)")
    canvas.drawRightString(width - 45, 24, f"Page {page_num}")
    canvas.drawString(45, 24, "Integrity & correlation summary only; not proof of media authenticity or custody.")
    canvas.restoreState()


def create_case_pdf_report(data: CaseDossierData) -> bytes:
    """Pure ReportLab PDF builder rendering a bounded Case-Level Forensic Dossier."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=45,
        leftMargin=45,
        topMargin=48,
        bottomMargin=44,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "DossierTitle",
        parent=styles["Heading1"],
        fontSize=20,
        leading=24,
        spaceAfter=6,
        textColor=colors.HexColor("#1e1b4b"),
    )
    subtitle_style = ParagraphStyle(
        "DossierSubtitle",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#475569"),
        spaceAfter=12,
    )
    section_style = ParagraphStyle(
        "DossierSection",
        parent=styles["Heading2"],
        fontSize=12,
        leading=15,
        spaceBefore=12,
        spaceAfter=6,
        textColor=colors.HexColor("#1e1b4b"),
    )
    cell_style = ParagraphStyle(
        "DossierCell",
        parent=styles["Normal"],
        fontSize=7.5,
        leading=10,
        wordWrap="CJK",
    )
    cell_bold_style = ParagraphStyle(
        "DossierCellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
    )
    body_style = ParagraphStyle(
        "DossierBody",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=12,
        wordWrap="CJK",
        spaceAfter=4,
    )
    note_style = ParagraphStyle(
        "DossierNote",
        parent=styles["Italic"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#475569"),
        wordWrap="CJK",
        spaceAfter=4,
    )

    def _p(text: str, *, bold: bool = False) -> Paragraph:
        return Paragraph(text, cell_bold_style if bold else cell_style)

    content: list[Any] = []

    # Title Block
    content.append(Paragraph("VeriShade Case-Level Forensic Dossier", title_style))
    content.append(
        Paragraph(
            f"Case: <b>{_pdf_escape(data.case_title, max_len=160)}</b> · "
            f"ID: <code>{_pdf_escape(data.case_id, max_len=128)}</code> · "
            f"Generated: {_format_ts(data.generated_at)}",
            subtitle_style,
        )
    )

    # Section 1: Case Metadata & Retention Hold State
    content.append(Paragraph("1. Case Metadata &amp; Retention Hold Status", section_style))
    hold = data.retention_hold or {}
    hold_label = "ACTIVE RETENTION HOLD" if data.retention_hold_active else "No active hold"
    hold_actor = _pdf_escape(hold.get("placed_by_email") or hold.get("placed_by_id"), max_len=160)
    hold_reason = _pdf_escape(hold.get("reason"), max_len=300)
    hold_applied_at = _format_ts(hold.get("placed_at"))

    overview_rows = [
        [_p("Field", bold=True), _p("Recorded Value", bold=True)],
        [_p("Case Title"), _p(_pdf_escape(data.case_title, max_len=200))],
        [_p("Case Identifier"), _p(_pdf_escape(data.case_id, max_len=128))],
        [_p("Lifecycle Status"), _p(_pdf_escape(data.case_status.upper(), max_len=32))],
        [_p("Description"), _p(_pdf_escape(data.case_description, max_len=500, fallback="None provided"))],
        [_p("Created / Updated UTC"), _p(f"{_format_ts(data.created_at)} / {_format_ts(data.updated_at)}")],
        [
            _p("Attached Evidence Count"),
            _p(
                f"{data.included_investigations} included of {data.total_investigations} total"
                if data.total_investigations > data.included_investigations
                else f"{data.total_investigations} investigation(s)"
            ),
        ],
        [_p("Retention Hold State"), _p(f"<b>{hold_label}</b>")],
    ]
    if data.retention_hold_active:
        overview_rows.extend(
            [
                [_p("Hold Placed By"), _p(hold_actor)],
                [_p("Hold Applied UTC"), _p(hold_applied_at)],
                [_p("Hold Reason"), _p(hold_reason)],
            ]
        )
    elif hold.get("released_at"):
        overview_rows.append(
            [
                _p("Last Hold Released"),
                _p(
                    f"{_format_ts(hold.get('released_at'))} by "
                    f"{_pdf_escape(hold.get('released_by_email') or hold.get('released_by_id'), max_len=160)}"
                ),
            ]
        )

    overview_table = Table(overview_rows, colWidths=[150, 372], repeatRows=1)
    overview_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    content.append(overview_table)
    content.append(Spacer(1, 8))

    # Section 2: Evidence Inventory
    content.append(Paragraph("2. Attached Evidence Inventory", section_style))
    content.append(
        Paragraph(
            "Trust scores shown below are uncalibrated rule-based investigative summaries (0-100) and are NOT probabilities of authenticity.",
            note_style,
        )
    )
    if not data.evidence_items:
        content.append(Paragraph("No investigations are currently attached to this case.", note_style))
    else:
        rendered_items = data.evidence_items[: data.max_rendered_evidence]
        if data.total_investigations > len(rendered_items):
            content.append(
                Paragraph(
                    f"<b>Inventory Truncation Notice:</b> Showing top {len(rendered_items)} of "
                    f"{data.total_investigations} total case investigation(s) "
                    f"({data.included_investigations} analyzed in bounded snapshot).",
                    body_style,
                )
            )
        inv_rows = [
            [
                _p("Filename &amp; ID", bold=True),
                _p("Uploaded UTC &amp; MIME", bold=True),
                _p("Authoritative SHA-256", bold=True),
                _p("Verdict &amp; Trust Ind.", bold=True),
            ]
        ]
        for item in rendered_items:
            score_txt = (
                f"{item.trust_score:.1f}/100 (uncalibrated)"
                if isinstance(item.trust_score, (int, float))
                else "N/A"
            )
            inv_rows.append(
                [
                    _p(
                        f"<b>{_pdf_escape(item.filename, max_len=140)}</b><br/>"
                        f"ID: {_pdf_escape(item.investigation_id, max_len=64)}"
                    ),
                    _p(
                        f"{_format_ts(item.upload_timestamp)}<br/>"
                        f"{_pdf_escape(item.file_type, max_len=64)}"
                    ),
                    _p(_format_wrapped_sha256(item.sha256)),
                    _p(f"<b>{_pdf_escape(item.verdict, max_len=64)}</b><br/>{score_txt}"),
                ]
            )
        inv_table = Table(inv_rows, colWidths=[145, 117, 165, 95], repeatRows=1)
        inv_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                    ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        content.append(inv_table)
    content.append(Spacer(1, 8))

    # Section 3: Stage 8.2 Evidence Graph Summary
    content.append(Paragraph("3. Case Evidence Graph Intelligence Summary (Stage 8.2)", section_style))
    gs = data.graph.summary
    rel_counts_str = (
        ", ".join(f"{k}: {v}" for k, v in sorted(gs.by_relationship_type.items()))
        if gs.by_relationship_type
        else "None"
    )
    class_counts_str = (
        ", ".join(f"{k}: {v}" for k, v in sorted(gs.by_classification.items()))
        if gs.by_classification
        else "None"
    )
    content.append(
        Paragraph(
            f"Nodes: <b>{gs.node_count}</b> · Edges: <b>{gs.edge_count}</b> · "
            f"Isolated nodes: <b>{gs.isolated_node_count}</b> · "
            f"By type: {_pdf_escape(rel_counts_str, max_len=300)} · "
            f"By class: {_pdf_escape(class_counts_str, max_len=240)}",
            body_style,
        )
    )
    if data.graph.truncation.disclosure:
        content.append(Paragraph(_pdf_escape(data.graph.truncation.disclosure, max_len=400), note_style))

    # Persisted Relationship Lifecycle Summary (Stage 10.11)
    lc = data.relationship_lifecycle
    if lc is None:
        content.append(
            Paragraph(
                "<b>Persisted Relationship Lifecycle:</b> Unavailable (legacy case without persisted relationship lifecycle metadata).",
                note_style,
            )
        )
    else:
        lc_status = _pdf_escape(str(getattr(lc, "status", "unknown")), max_len=40)
        lc_job = _pdf_escape(str(getattr(lc, "job_status", "idle")), max_len=40)
        lc_last = _format_ts(getattr(lc, "last_computed_at", None))
        lc_stale = int(getattr(lc, "stale_relationship_count", 0))
        lc_pending = int(getattr(lc, "pending_evidence_count", 0))
        lc_exhausted = bool(getattr(lc, "retries_exhausted", False))
        lc_prev = bool(getattr(lc, "previous_results_available", False))
        content.append(
            Paragraph(
                f"<b>Persisted Relationship Lifecycle:</b> Status: <b>{lc_status}</b> · "
                f"Worker job: {lc_job} · Last computed: {_pdf_escape(lc_last, max_len=64)} · "
                f"Stale relationships: <b>{lc_stale}</b> · Pending items: <b>{lc_pending}</b> · "
                f"Previous results available: {'Yes' if lc_prev else 'No'}"
                + (" · <b>Retries exhausted</b>" if lc_exhausted else ""),
                body_style,
            )
        )
        if lc_status in ("stale", "failed") and lc_prev:
            content.append(
                Paragraph(
                    "Notice: Previously computed relationships remain available for reference but are NOT marked current.",
                    note_style,
                )
            )
        if getattr(lc, "last_error_message", None):
            content.append(
                Paragraph(
                    f"<b>Last Lifecycle Error:</b> {_pdf_escape(str(lc.last_error_message), max_len=240)}",
                    note_style,
                )
            )
        if data.relationship_truncation_disclosure:
            content.append(
                Paragraph(_pdf_escape(data.relationship_truncation_disclosure, max_len=360), note_style)
            )
    content.append(
        Paragraph(
            "Epistemic Note: Verified facts (exact SHA-256), analytical observations (pHash), declared provenance (C2PA), "
            "and unverified hypotheses (temporal proximity) are strictly separated with 0.0 trust-score impact. "
            "Temporal correlation is not proof of causation, and shared provenance declarations do not establish authorship.",
            note_style,
        )
    )

    if not data.graph.edges:
        content.append(Paragraph("No case-scoped graph relationships derived among attached investigations.", note_style))
    else:
        rendered_edges = data.graph.edges[: data.max_rendered_edges]
        if data.graph.truncation.total_edges_evaluated > len(rendered_edges):
            content.append(
                Paragraph(
                    f"<b>Graph Truncation Notice:</b> Showing top {len(rendered_edges)} of "
                    f"{data.graph.truncation.total_edges_evaluated} evaluated relationship(s).",
                    body_style,
                )
            )
        edge_rows = [
            [
                _p("Relationship &amp; Class", bold=True),
                _p("Pair", bold=True),
                _p("Explanation &amp; Limitations", bold=True),
            ]
        ]
        for edge in rendered_edges:
            edge_rows.append(
                [
                    _p(
                        f"<b>{_pdf_escape(edge.relationship_type, max_len=48)}</b><br/>"
                        f"class: {_pdf_escape(edge.classification, max_len=48)}"
                    ),
                    _p(f"{_pdf_escape(edge.source, max_len=48)}<br/>-&gt; {_pdf_escape(edge.target, max_len=48)}"),
                    _p(
                        f"{_pdf_escape(edge.explanation, max_len=240)}<br/>"
                        f"<i>Limitation: {_pdf_escape(edge.limitations, max_len=200)}</i>"
                    ),
                ]
            )
        edge_table = Table(edge_rows, colWidths=[118, 120, 284], repeatRows=1)
        edge_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                    ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        content.append(edge_table)
    for lim in data.graph.limitations[:4]:
        content.append(Paragraph(f"• {_pdf_escape(lim, max_len=260)}", note_style))
    content.append(Spacer(1, 8))

    # Section 4: Stage 8.4 Forensic Timeline & Chronology Cues
    content.append(Paragraph("4. Forensic Timeline &amp; Chronology Review Cues (Stage 8.4)", section_style))
    ts = data.timeline.summary
    auth_str = (
        ", ".join(f"{k}: {v}" for k, v in sorted(ts.by_authority.items()))
        if ts.by_authority
        else "None"
    )
    content.append(
        Paragraph(
            f"Dated events: <b>{ts.dated_events}</b> · Undated events: <b>{ts.undated_events}</b> · "
            f"Total returned: <b>{ts.total_events}</b> · "
            f"Authority breakdown: {_pdf_escape(auth_str, max_len=280)} · "
            f"System window: {_format_ts(ts.earliest_system_utc)} to {_format_ts(ts.latest_system_utc)}",
            body_style,
        )
    )
    if data.timeline.truncation.disclosure:
        content.append(Paragraph(_pdf_escape(data.timeline.truncation.disclosure, max_len=400), note_style))

    if data.timeline.chronology_notes:
        notes_slice = data.timeline.chronology_notes[: data.max_rendered_chronology_notes]
        if len(data.timeline.chronology_notes) > len(notes_slice):
            content.append(
                Paragraph(
                    f"<b>Chronology Notes Truncated:</b> Showing top {len(notes_slice)} of "
                    f"{len(data.timeline.chronology_notes)} review cue(s).",
                    body_style,
                )
            )
        for note in notes_slice:
            content.append(
                Paragraph(
                    f"• <b>[{_pdf_escape(note.severity.upper(), max_len=16)} / "
                    f"{_pdf_escape(note.code, max_len=48)}]</b> "
                    f"{_pdf_escape(note.description, max_len=260)} "
                    f"<i>({_pdf_escape(note.limitations, max_len=180)})</i>",
                    body_style,
                )
            )
    else:
        content.append(Paragraph("No cross-timestamp chronology review cues flagged.", note_style))

    all_timeline_events = list(data.timeline.events) + list(data.timeline.undated_events)
    if not all_timeline_events:
        content.append(Paragraph("No forensic timeline events derived for this case.", note_style))
    else:
        rendered_events = all_timeline_events[: data.max_rendered_timeline_events]
        total_tl = max(data.timeline.truncation.total_events_evaluated, len(all_timeline_events))
        if total_tl > len(rendered_events):
            content.append(
                Paragraph(
                    f"<b>Timeline Truncation Notice:</b> Showing top {len(rendered_events)} of "
                    f"{total_tl} timeline event(s).",
                    body_style,
                )
            )
        tl_rows = [
            [
                _p("Timestamp &amp; Authority", bold=True),
                _p("Event", bold=True),
                _p("Limitation", bold=True),
            ]
        ]
        for evt in rendered_events:
            ts_disp = _format_ts(evt.timestamp_utc) if evt.timestamp_utc else _pdf_escape(evt.timestamp_raw, max_len=64, fallback="Undated")
            tl_rows.append(
                [
                    _p(
                        f"{ts_disp}<br/>"
                        f"auth: <b>{_pdf_escape(evt.timestamp_authority, max_len=40)}</b><br/>"
                        f"precision: {_pdf_escape(evt.precision, max_len=24)}"
                    ),
                    _p(
                        f"<b>{_pdf_escape(evt.label, max_len=120)}</b><br/>"
                        f"{_pdf_escape(evt.description, max_len=220)}"
                    ),
                    _p(_pdf_escape(evt.limitations, max_len=200)),
                ]
            )
        tl_table = Table(tl_rows, colWidths=[145, 222, 155], repeatRows=1)
        tl_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                    ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        content.append(tl_table)
    for lim in data.timeline.limitations[:4]:
        content.append(Paragraph(f"• {_pdf_escape(lim, max_len=260)}", note_style))
    content.append(Spacer(1, 8))

    # Section 5: Scientific Validation & Signal Calibration (Stages 9.4-9.5)
    content.append(Paragraph("5. Scientific Validation &amp; Signal Calibration Disclosure (Stages 9.4-9.5)", section_style))
    vs = data.validation_summary
    if vs is None:
        content.append(
            Paragraph(
                "Scientific validation disclosure is currently unavailable. Do not assume analyzers are externally validated.",
                note_style,
            )
        )
    else:
        content.append(
            Paragraph(
                f"Evaluation status: <b>{_pdf_escape(vs.overall_evaluation_status, max_len=64)}</b> · "
                f"External evaluation eligibility: <b>{_pdf_escape(vs.external_evaluation_eligibility, max_len=64)}</b> · "
                f"Independent external samples: <b>{int(vs.independent_external_samples)}</b>",
                body_style,
            )
        )
        val_rows = [
            [
                _p("Analyzer", bold=True),
                _p("Tier &amp; Runtime", bold=True),
                _p("Eval Status &amp; Impact", bold=True),
                _p("Measured Synthetic CI95", bold=True),
            ]
        ]
        for card in vs.analyzers:
            rt = card.runtime_configuration
            snap = card.measured_snapshots[0] if card.measured_snapshots else None
            if snap is not None and snap.fpr_ci95 and snap.tpr_ci95:
                ci_txt = (
                    f"{_pdf_escape(snap.benchmark_stage, max_len=24)}: "
                    f"TPR {snap.recall_tpr if snap.recall_tpr is not None else 'N/A'} "
                    f"[{snap.tpr_ci95[0]:.2f}, {snap.tpr_ci95[1]:.2f}], "
                    f"FPR {snap.fpr if snap.fpr is not None else 'N/A'} "
                    f"[{snap.fpr_ci95[0]:.2f}, {snap.fpr_ci95[1]:.2f}]"
                )
            elif snap is not None:
                ci_txt = _pdf_escape(snap.note, max_len=140)
            else:
                ci_txt = "Unavailable"
            val_rows.append(
                [
                    _p(f"<b>{_pdf_escape(card.display_name, max_len=100)}</b>"),
                    _p(f"{_pdf_escape(rt.tier, max_len=24)} / {'enabled' if rt.enabled else 'disabled'}"),
                    _p(f"{_pdf_escape(card.evaluation_status, max_len=48)}<br/>impact: {rt.trust_score_impact:+.2f}"),
                    _p(ci_txt),
                ]
            )
        val_table = Table(val_rows, colWidths=[145, 92, 118, 167], repeatRows=1)
        val_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                    ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        content.append(val_table)
        for disclosure in vs.scientific_disclosures[:6]:
            content.append(Paragraph(f"• {_pdf_escape(disclosure, max_len=280)}", note_style))
    content.append(Spacer(1, 8))

    # Section 6: Portable Evidence Package Signing Status (Stages 9.6-9.7)
    content.append(Paragraph("6. Portable Evidence Package Integrity &amp; Signing Status (Stages 9.6-9.7)", section_style))
    ss = data.signing_status
    if ss is None:
        content.append(
            Paragraph(
                "Portable package signing status is currently unavailable; verify any exported ZIP package's actual integrity headers separately.",
                note_style,
            )
        )
    else:
        sign_rows = [
            [_p("Attribute", bold=True), _p("Public Server State", bold=True)],
            [_p("Signing Status"), _p(_pdf_escape(ss.status, max_len=32))],
            [_p("Default Export Integrity Level"), _p(_pdf_escape(ss.integrity_level, max_len=32))],
            [_p("Algorithm"), _p(_pdf_escape(ss.algorithm, max_len=32, fallback="None (Level 1 unsigned)"))],
            [_p("Public Key ID"), _p(_pdf_escape(ss.key_id, max_len=64, fallback="N/A"))],
            [_p("Public Key SHA-256"), _p(_format_wrapped_sha256(ss.public_key_sha256))],
        ]
        if ss.diagnostic:
            sign_rows.append([_p("Diagnostic"), _p(_pdf_escape(ss.diagnostic, max_len=240))])
        sign_table = Table(sign_rows, colWidths=[165, 357], repeatRows=1)
        sign_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                    ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        content.append(sign_table)
        for lim in ss.limitations[:3]:
            content.append(Paragraph(f"• {_pdf_escape(lim, max_len=260)}", note_style))
    content.append(Spacer(1, 8))

    # Section 7: Mandatory Forensic Boundaries
    content.append(Paragraph("7. Mandatory Forensic Interpretation Boundaries", section_style))
    for bullet in DOSSIER_FORENSIC_DISCLOSURES:
        content.append(Paragraph(f"• {_pdf_escape(bullet, max_len=300)}", body_style))

    doc.build(content, onFirstPage=_draw_page_chrome, onLaterPages=_draw_page_chrome)
    buffer.seek(0)
    return buffer.getvalue()


async def build_case_dossier_pdf(
    db: Any,
    case_id: str,
    *,
    user: UserPublic,
    request: Request,
    max_investigations: int = MAX_DOSSIER_INVESTIGATIONS,
    max_rendered_evidence: int = MAX_DOSSIER_RENDERED_EVIDENCE_ROWS,
    max_rendered_edges: int = MAX_DOSSIER_RENDERED_GRAPH_EDGES,
    max_rendered_timeline_events: int = MAX_DOSSIER_RENDERED_TIMELINE_EVENTS,
    max_rendered_chronology_notes: int = MAX_DOSSIER_RENDERED_CHRONOLOGY_NOTES,
) -> CaseDossierResult:
    """Authorize case owner or active collaborator, gather bounded case intelligence, render PDF, and record audit event."""
    from app.services.case_collaboration import authorize_case_access

    access = await authorize_case_access(
        db,
        case_id,
        user=user,
        request=request,
        required_role="case_viewer",
        action="download_case_dossier",
    )
    clean_case_id = access.case_id
    case_doc = access.case_doc

    if case_doc.get("status") not in ACTIVE_GRAPH_CASE_STATUSES:
        raise HTTPException(
            status_code=400,
            detail="Case forensic dossier PDF is only available for active (non-archived) cases.",
        )

    owner_case_query = {"owner_id": access.owner_id, "case_id": clean_case_id}
    try:
        total_investigations = await db.analyses.count_documents(owner_case_query)
        analyses_cursor = (
            db.analyses.find(owner_case_query, DOSSIER_ANALYSIS_PROJECTION)
            .sort([("upload_timestamp", -1), ("_id", -1)])
            .limit(max_investigations + 1)
        )
        raw_analyses = await analyses_cursor.to_list(length=max_investigations + 1)

        batch_docs: list[dict[str, Any]] = []
        if getattr(db, "case_batches", None) is not None:
            batch_cursor = (
                db.case_batches.find(owner_case_query, TIMELINE_BATCH_PROJECTION)
                .sort([("created_at", -1), ("_id", -1)])
                .limit(MAX_TIMELINE_BATCHES + 1)
            )
            batch_docs = await batch_cursor.to_list(length=MAX_TIMELINE_BATCHES + 1)
    except DB_EXCEPTIONS as exc:
        raise_db_unavailable(exc)

    analyses_truncated = len(raw_analyses) > max_investigations
    selected_analyses = raw_analyses[:max_investigations]
    total_investigations = max(total_investigations, len(raw_analyses))

    graph = build_evidence_graph_from_documents(
        case_doc=case_doc,
        analysis_docs=selected_analyses,
        nodes_truncated=analyses_truncated,
        max_nodes=max_investigations,
        max_edges=MAX_GRAPH_EDGES,
    )
    timeline = build_case_timeline_from_documents(
        case_doc=case_doc,
        analysis_docs=selected_analyses,
        batch_docs=batch_docs[:MAX_TIMELINE_BATCHES],
        analyses_truncated=analyses_truncated,
        batches_truncated=len(batch_docs) > MAX_TIMELINE_BATCHES,
        max_analyses=max_investigations,
        max_batches=MAX_TIMELINE_BATCHES,
        max_events=MAX_TIMELINE_EVENTS,
    )

    def _inv_sort_key(doc: dict[str, Any]) -> tuple[str, str]:
        ts_val = doc.get("upload_timestamp")
        if isinstance(ts_val, datetime):
            dt = ts_val.astimezone(timezone.utc) if ts_val.tzinfo else ts_val.replace(tzinfo=timezone.utc)
            ts_str = dt.isoformat()
        else:
            ts_str = str(ts_val or "")
        return (ts_str, str(doc.get("_id") or ""))

    ordered_inventory = sorted(selected_analyses, key=_inv_sort_key)
    evidence_items = [
        CaseDossierEvidenceItem(
            investigation_id=str(item.get("_id") or ""),
            filename=str(item.get("filename") or "unknown"),
            file_type=str(item.get("file_type") or "unknown"),
            upload_timestamp=item.get("upload_timestamp"),
            sha256=_extract_inventory_sha256(item),
            verdict=str(item.get("verdict") or "Inconclusive"),
            trust_score=float(item["trust_score"]) if isinstance(item.get("trust_score"), (int, float)) else None,
        )
        for item in ordered_inventory
    ]

    try:
        validation_summary: ForensicValidationSummaryResponse | None = get_forensic_validation_summary()
    except Exception:
        validation_summary = None

    try:
        signing_status: PackageSigningStatusResponse | None = get_package_signing_status()
    except Exception:
        signing_status = None

    relationship_lifecycle = None
    relationship_truncation_disclosure = None
    try:
        from app.services.relationship_lifecycle import (
            has_persistent_intelligence_collections,
            state_doc_to_lifecycle_metadata,
        )

        if has_persistent_intelligence_collections(db):
            state_doc = await db.case_intelligence_states.find_one(
                {"_id": clean_case_id, "owner_id": access.owner_id}
            )
            if state_doc is not None:
                stale_cnt = await db.case_evidence_relationships.count_documents(
                    {"owner_id": access.owner_id, "case_id": clean_case_id, "freshness_state": "stale"}
                )
                relationship_lifecycle = state_doc_to_lifecycle_metadata(
                    state_doc,
                    stale_relationship_count=int(stale_cnt),
                    is_persistent=True,
                )
                relationship_truncation_disclosure = state_doc.get("truncation_disclosure")
    except Exception:
        relationship_lifecycle = None

    hold_active = case_has_active_hold(case_doc)
    raw_hold = case_doc.get("retention_hold") if isinstance(case_doc.get("retention_hold"), dict) else {}

    dossier_data = CaseDossierData(
        case_id=clean_case_id,
        case_title=str(case_doc.get("title") or ""),
        case_status=str(case_doc.get("status") or "open"),
        case_description=case_doc.get("description"),
        created_at=case_doc.get("created_at"),
        updated_at=case_doc.get("updated_at"),
        generated_at=utc_now(),
        retention_hold_active=hold_active,
        retention_hold=raw_hold,
        total_investigations=total_investigations,
        included_investigations=len(selected_analyses),
        evidence_items=evidence_items,
        graph=graph,
        timeline=timeline,
        validation_summary=validation_summary,
        signing_status=signing_status,
        relationship_lifecycle=relationship_lifecycle,
        relationship_truncation_disclosure=relationship_truncation_disclosure,
        max_rendered_evidence=max_rendered_evidence,
        max_rendered_edges=max_rendered_edges,
        max_rendered_timeline_events=max_rendered_timeline_events,
        max_rendered_chronology_notes=max_rendered_chronology_notes,
    )

    pdf_bytes = create_case_pdf_report(dossier_data)
    report_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
    safe_case_name = sanitize_case_id_for_filename(clean_case_id)
    filename = f"verishade-case-{safe_case_name}-dossier.pdf"

    await record_audit_event(
        action="case.download_report",
        resource_type="case",
        resource_id=clean_case_id,
        actor=user,
        target_user_id=access.owner_id,
        request=request,
        details={
            "investigation_count": total_investigations,
            "included_investigations": len(selected_analyses),
            "graph_edge_count": graph.summary.edge_count,
            "timeline_event_count": timeline.summary.total_events,
            "retention_hold_active": hold_active,
            "report_sha256": report_sha256,
            "actor_case_role": access.role,
        },
        require_acknowledged=True,
    )

    return CaseDossierResult(
        pdf_bytes=pdf_bytes,
        filename=filename,
        report_sha256=report_sha256,
        investigation_count=total_investigations,
        included_investigations=len(selected_analyses),
        graph_edge_count=graph.summary.edge_count,
        timeline_event_count=timeline.summary.total_events,
        retention_hold_active=hold_active,
    )
