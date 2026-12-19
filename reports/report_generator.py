"""PDF (ReportLab) and CSV (Pandas) forensic report generation."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _esc(text: Any) -> str:
    return str(text if text is not None else "-").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _safe_p(text: Any, style: ParagraphStyle) -> Paragraph:
    return Paragraph(_esc(text), style)


def _markup_p(trusted_markup: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(trusted_markup, style)


def generate_pdf_report(
    output_path: Path,
    *,
    title: str,
    app_name: str,
    investigator_name: str,
    investigator_notes: str | None,
    summary_stats: dict[str, Any],
    evidences: list[dict[str, Any]],
    timeline_events: list[dict[str, Any]],
    anomalies: list[dict[str, Any]],
    correlations: list[dict[str, Any]],
    include_demo: bool,
) -> Path:
    """Build a structured forensic investigation PDF report using ReportLab."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ForensicTitle",
        parent=styles["Title"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "ForensicH2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#1e3a8a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "ForensicBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#1e293b"),
    )
    cell_style = ParagraphStyle(
        "TableCell",
        parent=styles["BodyText"],
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#0f172a"),
    )
    note_box_style = ParagraphStyle(
        "NoteBox",
        parent=body_style,
        backColor=colors.HexColor("#f1f5f9"),
        borderPadding=6,
    )

    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    story: list[Any] = []

    story.append(_safe_p(app_name, title_style))
    story.append(_markup_p(f"<b>Report Title:</b> {_esc(title)}", body_style))
    story.append(
        _markup_p(
            f"<b>Generated At:</b> {_esc(generated_utc)} &nbsp;|&nbsp; "
            f"<b>Investigator:</b> {_esc(investigator_name)} &nbsp;|&nbsp; "
            f"<b>Includes Demo Data:</b> {'Yes' if include_demo else 'No (Uploaded Evidence Only)'}",
            body_style,
        )
    )
    story.append(Spacer(1, 10))

    # 1. Investigation Summary & Extraction Summary
    story.append(_safe_p("1. Investigation & Event Extraction Summary", h2_style))
    counts = summary_stats.get("counts", {})
    summary_rows = [
        [_safe_p("Metric", cell_style), _safe_p("Observed Value", cell_style)],
        [_safe_p("Total Evidence Files", cell_style), _safe_p(counts.get("total_evidence_files", 0), cell_style)],
        [_safe_p("Total Extracted Events", cell_style), _safe_p(counts.get("total_extracted_events", 0), cell_style)],
        [_safe_p("Successfully Processed Records", cell_style), _safe_p(counts.get("total_processed_records", 0), cell_style)],
        [_safe_p("Rejected / Invalid Records", cell_style), _safe_p(counts.get("total_rejected_records", 0), cell_style)],
        [_safe_p("Detected Timestamp Anomaly Indicators", cell_style), _safe_p(counts.get("total_anomalies", 0), cell_style)],
        [_safe_p("Cross-Source Correlation Groups", cell_style), _safe_p(counts.get("total_correlation_groups", 0), cell_style)],
    ]
    tbl = Table(summary_rows, colWidths=[3.5 * inch, 3.7 * inch])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ]
        )
    )
    story.append(tbl)

    # 2. Timestamp Normalization Summary
    story.append(_safe_p("2. Timestamp Normalization & Timezone Provenance", h2_style))
    ts_statuses = summary_stats.get("timestamp_statuses", {})
    ts_summary_text = (
        f"Normalized with known TZ/UTC: {ts_statuses.get('NORMALIZED', 0)} | "
        f"Timezone Unknown (Provisional UTC Assumption): {ts_statuses.get('ASSUMED_UTC_FROM_NAIVE', 0)} | "
        f"Invalid / Unparseable: {ts_statuses.get('INVALID', 0)} | "
        f"Missing: {ts_statuses.get('MISSING', 0)}."
    )
    story.append(_safe_p(ts_summary_text, body_style))
    story.append(
        _safe_p(
            "Forensic Policy: Original timestamps are preserved verbatim and never overwritten. "
            "Timezone-naive timestamps are never silently treated as UTC; they are explicitly marked "
            "ASSUMED_UTC_FROM_NAIVE and flagged for investigator timezone verification.",
            note_box_style,
        )
    )

    # 3. Evidence Inventory & SHA-256 Hashes
    story.append(_safe_p("3. Evidence Inventory & Cryptographic Integrity (SHA-256)", h2_style))
    if evidences:
        ev_rows = [
            [
                _markup_p("<b>Evidence ID</b>", cell_style),
                _markup_p("<b>Filename &amp; Type</b>", cell_style),
                _markup_p("<b>SHA-256 Digest</b>", cell_style),
                _markup_p("<b>Integrity / Processed</b>", cell_style),
            ]
        ]
        for ev in evidences:
            ev_rows.append(
                [
                    _safe_p(f"{ev['evidence_uid']}{' [DEMO]' if ev.get('is_demo') else ''}", cell_style),
                    _safe_p(f"{ev['original_filename']} ({ev['source_type']}, {ev['file_size']} B)", cell_style),
                    _safe_p(ev["sha256_hash"], cell_style),
                    _safe_p(
                        f"{ev['integrity_status']} | OK: {ev['processed_records']} / Rej: {ev['rejected_records']}",
                        cell_style,
                    ),
                ]
            )
        ev_tbl = Table(ev_rows, colWidths=[1.3 * inch, 1.8 * inch, 2.7 * inch, 1.4 * inch])
        ev_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(ev_tbl)
    else:
        story.append(_safe_p("No evidence files in selected scope.", body_style))

    # 4. Timestamp Anomaly Findings
    story.append(_safe_p("4. Automatically Detected Timestamp Anomaly Indicators", h2_style))
    story.append(
        _safe_p(
            "Important Notice: Automated findings below are investigative indicators, NOT definitive proof of clock manipulation or tampering. "
            "Each finding requires investigator verification.",
            note_box_style,
        )
    )
    if anomalies:
        anm_rows = [
            [
                _markup_p("<b>ID / Severity</b>", cell_style),
                _markup_p("<b>Category &amp; Source</b>", cell_style),
                _markup_p("<b>Observed vs Comparison</b>", cell_style),
                _markup_p("<b>Explanation &amp; Verification Status</b>", cell_style),
            ]
        ]
        for a in anomalies[:40]:
            anm_rows.append(
                [
                    _safe_p(f"{a['anomaly_uid']}\n[{a['severity']}]", cell_style),
                    _safe_p(f"{a['anomaly_category']}\n{a.get('source_filename') or '-'}", cell_style),
                    _safe_p(
                        f"Obs: {a.get('observed_timestamp') or '-'}\nCmp: {a.get('comparison_timestamp') or '-'}",
                        cell_style,
                    ),
                    _safe_p(f"{a['explanation'][:240]} [{a['verification_status']}]", cell_style),
                ]
            )
        anm_tbl = Table(anm_rows, colWidths=[1.1 * inch, 1.4 * inch, 1.7 * inch, 3.0 * inch])
        anm_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(anm_tbl)
    else:
        story.append(_safe_p("No timestamp anomalies detected in selected scope.", body_style))

    # 5. Cross-Source Correlation Findings
    story.append(_safe_p("5. Cross-Source Event Correlation Findings", h2_style))
    story.append(
        _safe_p(
            "Important Notice: Correlation groups identify shared identifiers across evidence sources within configured time windows. "
            "Correlation does not establish causation or common authorship without independent corroboration.",
            note_box_style,
        )
    )
    if correlations:
        cor_rows = [
            [
                _markup_p("<b>Correlation ID</b>", cell_style),
                _markup_p("<b>Rule &amp; Identifier</b>", cell_style),
                _markup_p("<b>Sources &amp; Span</b>", cell_style),
                _markup_p("<b>Explanation &amp; Reliability</b>", cell_style),
            ]
        ]
        for c in correlations[:30]:
            span_txt = f"{c['time_span_seconds']}s" if c.get("time_span_seconds") is not None else "N/A"
            cor_rows.append(
                [
                    _safe_p(c["correlation_uid"], cell_style),
                    _safe_p(f"{c['applied_rule']}\n{c['primary_identifier_type']}={c['primary_identifier_value']}", cell_style),
                    _safe_p(
                        f"Events: {c['event_count']} | Span: {span_txt}\nFiles: {', '.join(c['source_filenames'])}",
                        cell_style,
                    ),
                    _safe_p(f"[{c['timestamp_reliability']}] {c['explanation']}", cell_style),
                ]
            )
        cor_tbl = Table(cor_rows, colWidths=[1.1 * inch, 1.8 * inch, 1.8 * inch, 2.5 * inch])
        cor_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(cor_tbl)
    else:
        story.append(_safe_p("No cross-source correlation groups found.", body_style))

    # 6. Timeline Findings & Relevant Events (preview up to 50)
    story.append(_safe_p("6. Unified Chronological Timeline Excerpt (Up to 50 Events)", h2_style))
    if timeline_events:
        tl_rows = [
            [
                _markup_p("<b>Normalized UTC</b>", cell_style),
                _markup_p("<b>Original TS / TZ</b>", cell_style),
                _markup_p("<b>Source / Type</b>", cell_style),
                _markup_p("<b>Indicators &amp; Description</b>", cell_style),
            ]
        ]
        for ev in timeline_events[:50]:
            tl_rows.append(
                [
                    _safe_p(ev.get("normalized_timestamp_iso") or "UNPARSEABLE", cell_style),
                    _safe_p(f"{ev.get('original_timestamp') or '-'}\nTZ: {ev.get('original_timezone') or 'Unknown'}", cell_style),
                    _safe_p(f"{ev['source_filename']}\n{ev['event_type']} [{ev['severity']}]", cell_style),
                    _safe_p(
                        f"User={ev.get('username') or '-'} IP={ev.get('ip_address') or '-'} Host={ev.get('hostname') or '-'}\n"
                        f"{ev['event_description'][:180]}",
                        cell_style,
                    ),
                ]
            )
        tl_tbl = Table(tl_rows, colWidths=[1.4 * inch, 1.5 * inch, 1.5 * inch, 2.8 * inch])
        tl_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(tl_tbl)
    else:
        story.append(_safe_p("No timeline events available.", body_style))

    # 7. Processing Limitations & Investigator Notes
    story.append(_safe_p("7. Processing Limitations & Investigator Verification Notes", h2_style))
    story.append(
        _safe_p(
            "Limitations: (1) Yearless BSD syslog timestamps infer the reference year unless year metadata is explicitly present; "
            "(2) Filesystem creation timestamps (birthtime) depend on host OS and filesystem support; "
            "(3) Timezone-naive timestamps ordered provisionally as UTC require external host timezone verification; "
            "(4) Automated anomaly and correlation outputs are rule-based indicators requiring human review.",
            body_style,
        )
    )
    story.append(Spacer(1, 6))
    notes_safe = _esc(investigator_notes.strip()) if investigator_notes and investigator_notes.strip() else "No investigator verification notes supplied at report generation time."
    story.append(
        _markup_p(
            f"<b>Investigator Verification Notes (Human-Verified Section):</b><br/>{notes_safe}",
            note_box_style,
        )
    )

    doc.build(story)
    return output_path


def generate_csv_export(output_path: Path, rows: list[dict[str, Any]], columns: list[str] | None = None) -> Path:
    """Export records to CSV using Pandas."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if rows:
        df = pd.DataFrame(rows)
        if columns:
            existing_cols = [c for c in columns if c in df.columns]
            extra_cols = [c for c in df.columns if c not in existing_cols]
            df = df[existing_cols + extra_cols]
    else:
        df = pd.DataFrame(columns=columns or [])
    df.to_csv(output_path, index=False, encoding="utf-8")
    return output_path
