"""CSV and ReportLab PDF report generator for NEXLOG."""

import csv
from datetime import datetime, timezone
import io
from typing import Any, Dict, Tuple

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


def _safe_csv_cell(value: Any) -> str:
    """Convert value to string and neutralize spreadsheet formula injection."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def generate_csv_report(report_type: str, session_state: Dict[str, Any]) -> Tuple[str, str]:
    """
    Generate a properly escaped CSV string and suggested filename for report_type.
    Supported types: file_search, log_entries, error_summary, warning_summary,
    repeated_errors, anomalies.
    """
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL)
    timestamp_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if report_type == "file_search":
        search_data = session_state.get("last_search_results") or {}
        results = search_data.get("results", [])
        writer.writerow(["Filename", "Extension", "Size (Bytes)", "Line Number", "Match Count", "Matching Content"])
        for file_res in results:
            for m in file_res.get("matches", []):
                writer.writerow([
                    _safe_csv_cell(file_res.get("filename")),
                    _safe_csv_cell(file_res.get("extension")),
                    file_res.get("size_bytes", 0),
                    m.get("line_number", 0),
                    file_res.get("match_count", 0),
                    _safe_csv_cell(m.get("line_content")),
                ])
        return buf.getvalue(), f"nexlog_file_search_{timestamp_tag}.csv"

    log_data = session_state.get("log_analysis") or {}
    entries = log_data.get("entries", [])

    if report_type == "log_entries":
        writer.writerow(["Line", "Timestamp", "Severity", "Source", "Message"])
        for e in entries:
            writer.writerow([
                e.get("line_number"),
                _safe_csv_cell(e.get("timestamp_display")),
                _safe_csv_cell(e.get("severity")),
                _safe_csv_cell(e.get("source")),
                _safe_csv_cell(e.get("message")),
            ])
        return buf.getvalue(), f"nexlog_log_entries_{timestamp_tag}.csv"

    if report_type == "error_summary":
        writer.writerow(["Line", "Timestamp", "Severity", "Source", "Message"])
        for e in entries:
            if e.get("severity") in ("ERROR", "CRITICAL"):
                writer.writerow([
                    e.get("line_number"),
                    _safe_csv_cell(e.get("timestamp_display")),
                    _safe_csv_cell(e.get("severity")),
                    _safe_csv_cell(e.get("source")),
                    _safe_csv_cell(e.get("message")),
                ])
        return buf.getvalue(), f"nexlog_error_summary_{timestamp_tag}.csv"

    if report_type == "warning_summary":
        writer.writerow(["Line", "Timestamp", "Severity", "Source", "Message"])
        for e in entries:
            if e.get("severity") == "WARNING":
                writer.writerow([
                    e.get("line_number"),
                    _safe_csv_cell(e.get("timestamp_display")),
                    _safe_csv_cell(e.get("severity")),
                    _safe_csv_cell(e.get("source")),
                    _safe_csv_cell(e.get("message")),
                ])
        return buf.getvalue(), f"nexlog_warning_summary_{timestamp_tag}.csv"

    if report_type == "repeated_errors":
        repeated = log_data.get("error_patterns", {}).get("repeated_errors", [])
        writer.writerow(["Severity", "Occurrences", "Normalized Pattern", "First Seen", "Last Seen", "Sample Message"])
        for r in repeated:
            writer.writerow([
                _safe_csv_cell(r.get("severity")),
                r.get("count", 0),
                _safe_csv_cell(r.get("pattern")),
                _safe_csv_cell(r.get("first_seen")),
                _safe_csv_cell(r.get("last_seen")),
                _safe_csv_cell(r.get("sample_message")),
            ])
        return buf.getvalue(), f"nexlog_repeated_errors_{timestamp_tag}.csv"

    if report_type == "anomalies":
        anomalies = log_data.get("anomalies", {}).get("anomalies", [])
        writer.writerow([
            "Classification", "Description", "Interval",
            "Observed Frequency", "Baseline Frequency", "Detection Method", "Reason"
        ])
        for a in anomalies:
            writer.writerow([
                _safe_csv_cell(a.get("classification")),
                _safe_csv_cell(a.get("description")),
                _safe_csv_cell(a.get("time_interval")),
                a.get("observed_frequency", 0),
                a.get("baseline_frequency", 0),
                _safe_csv_cell(a.get("detection_method")),
                _safe_csv_cell(a.get("reason")),
            ])
        return buf.getvalue(), f"nexlog_anomalies_{timestamp_tag}.csv"

    raise ValueError(f"Unsupported CSV report type: {report_type}")


def generate_pdf_report(session_state: Dict[str, Any]) -> Tuple[bytes, str]:
    """
    Generate a professional PDF analysis report using ReportLab from current session data.
    Returns (pdf_bytes, filename).
    """
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "NexlogTitle",
        parent=styles["Heading1"],
        fontSize=20,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "NexlogSubtitle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#3b82f6"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "NexlogH2",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "NexlogBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#334155"),
    )

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    log_data = session_state.get("log_analysis") or {}
    sev = log_data.get("severity_counts", {})
    total_entries = log_data.get("total_entries", 0)
    filename = log_data.get("filename", "No log file uploaded in current session")
    repeated_errors = log_data.get("error_patterns", {}).get("repeated_errors", [])
    anomalies = log_data.get("anomalies", {}).get("anomalies", [])

    elements = []

    # Branding header
    header_table = Table(
        [[Paragraph("<b>NEXLOG</b> — Intelligent File Discovery, Log Analysis & Anomaly Detection", ParagraphStyle(
            "Banner", parent=styles["Normal"], fontSize=11, textColor=colors.white
        ))]],
        colWidths=[7.2 * inch],
    )
    header_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
    ]))
    elements.append(header_table)
    elements.append(Spacer(1, 12))

    elements.append(Paragraph("Log & Security Analysis Report", title_style))
    elements.append(Paragraph("Discover Files. Decode Logs. Detect Patterns.", subtitle_style))

    # Metadata summary
    meta_rows = [
        ["Generated Date", generated_at],
        ["Analyzed File", str(filename)],
        ["Detected Format", str(log_data.get("dominant_format", "N/A"))],
        ["Total Log Entries", str(total_entries)],
        ["Files Processed (Session)", str(session_state.get("files_processed", 0))],
        ["Duplicate Files (Session)", str(session_state.get("duplicate_files_found", 0))],
    ]
    meta_table = Table(meta_rows, colWidths=[2.2 * inch, 5.0 * inch])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#1e293b")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 14))

    # Severity Breakdown
    elements.append(Paragraph("1. Severity Distribution Summary", h2_style))
    sev_rows = [["Severity Level", "Count", "Share (%)"]]
    for level in ("CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "OTHER"):
        cnt = sev.get(level, 0)
        pct = f"{(cnt / total_entries * 100):.1f}%" if total_entries > 0 else "0.0%"
        sev_rows.append([level, str(cnt), pct])

    sev_table = Table(sev_rows, colWidths=[2.4 * inch, 2.4 * inch, 2.4 * inch])
    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.append(sev_table)
    elements.append(Spacer(1, 12))

    # Visual Bar Chart if entries exist
    if total_entries > 0:
        drawing = Drawing(450, 150)
        bc = VerticalBarChart()
        bc.x = 40
        bc.y = 25
        bc.height = 105
        bc.width = 380
        bc.data = [[
            sev.get("CRITICAL", 0),
            sev.get("ERROR", 0),
            sev.get("WARNING", 0),
            sev.get("INFO", 0),
            sev.get("DEBUG", 0),
        ]]
        bc.categoryAxis.categoryNames = ["CRIT", "ERR", "WARN", "INFO", "DEBUG"]
        bc.valueAxis.valueMin = 0
        bc.bars[0].fillColor = colors.HexColor("#3b82f6")
        drawing.add(bc)
        elements.append(drawing)
        elements.append(Spacer(1, 10))

    # Top Repeated Errors
    elements.append(Paragraph("2. Top Repeated Error Patterns", h2_style))
    if repeated_errors:
        rep_rows = [["Severity", "Count", "Normalized Pattern"]]
        for r in repeated_errors[:10]:
            pat = r["pattern"][:85] + ("..." if len(r["pattern"]) > 85 else "")
            rep_rows.append([r["severity"], str(r["count"]), pat])
        rep_table = Table(rep_rows, colWidths=[1.0 * inch, 0.8 * inch, 5.4 * inch])
        rep_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(rep_table)
    else:
        elements.append(Paragraph("No repeated error patterns were detected in the current session.", body_style))

    elements.append(PageBreak())

    # Anomaly Observations
    elements.append(Paragraph("3. Statistical & Heuristic Anomaly Observations", h2_style))
    if anomalies:
        anom_rows = [["Classification", "Interval", "Obs / Base", "Observation"]]
        for a in anomalies[:12]:
            desc = a["description"][:75] + ("..." if len(a["description"]) > 75 else "")
            anom_rows.append([
                a["classification"],
                str(a["time_interval"])[:22],
                f"{a['observed_frequency']} / {a['baseline_frequency']}",
                desc,
            ])
        anom_table = Table(anom_rows, colWidths=[1.4 * inch, 1.4 * inch, 1.0 * inch, 3.4 * inch])
        anom_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(anom_table)
    else:
        elements.append(Paragraph("No statistical anomalies or heuristic warnings were flagged.", body_style))

    elements.append(Spacer(1, 14))
    elements.append(Paragraph("4. Conclusion & Architecture Note", h2_style))
    if total_entries > 0:
        err_total = sev.get("ERROR", 0) + sev.get("CRITICAL", 0)
        conclusion = (
            f"NEXLOG analyzed {total_entries} log entries from '{filename}'. "
            f"A total of {err_total} error/critical events and {sev.get('WARNING', 0)} warnings were identified, "
            f"along with {len(anomalies)} potential anomaly observation(s). "
            "All processing was performed in-memory with zero persistent database storage."
        )
    else:
        conclusion = (
            "No log file was analyzed in this session prior to report generation. "
            "Upload a log file in the Log Analyzer module to populate full analytical metrics."
        )
    elements.append(Paragraph(conclusion, body_style))

    doc.build(elements)
    timestamp_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return buf.getvalue(), f"nexlog_report_{timestamp_tag}.pdf"
