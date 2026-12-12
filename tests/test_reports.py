"""Tests for CSV and ReportLab PDF Report Generation."""

from modules.error_detection import analyze_error_patterns
from modules.log_parser import parse_log_content
from modules.report_generator import generate_csv_report, generate_pdf_report
from modules.session_store import _default_session_state


def test_csv_and_pdf_generation():
    state = _default_session_state()
    sample = (
        "2026-12-09 10:00:00 - api - ERROR - =HYPERLINK(\"http://bad\")\n"
        "2026-12-09 10:00:05 - api - WARNING - High memory usage\n"
    )
    parsed = parse_log_content(sample)
    patterns = analyze_error_patterns(parsed["entries"])
    state["log_analysis"] = {
        "filename": "test.log",
        "total_entries": parsed["total_entries"],
        "severity_counts": parsed["severity_counts"],
        "dominant_format": parsed["dominant_format"],
        "error_patterns": patterns,
        "anomalies": {"anomalies": [], "timeline_buckets": []},
        "entries": parsed["entries"],
    }

    csv_text, csv_name = generate_csv_report("error_summary", state)
    assert csv_name.endswith(".csv")
    assert "'=HYPERLINK" in csv_text  # Formula injection neutralized

    # Tab/CR formula injection check
    state["log_analysis"]["entries"].append({
        "line_number": 3,
        "timestamp_display": "2026-12-09 10:00:06",
        "severity": "ERROR",
        "source": "api",
        "message": "\t=cmd|' /C calc'!A0",
    })
    csv_tab, _ = generate_csv_report("error_summary", state)
    assert "'\t=cmd" in csv_tab

    pdf_bytes, pdf_name = generate_pdf_report(state)
    assert pdf_name.endswith(".pdf")
    assert pdf_bytes.startswith(b"%PDF")
