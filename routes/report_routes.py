"""Report Generation & Export routes (CSV & ReportLab PDF) for NEXLOG."""

from flask import Blueprint, Response, jsonify, render_template, request

from modules.report_generator import generate_csv_report, generate_pdf_report
from routes.helpers import get_session_state

report_bp = Blueprint("reports", __name__)


@report_bp.route("/reports")
def reports_page():
    """Render the Report Generation & Export page."""
    _, state = get_session_state()
    return render_template(
        "reports.html",
        active_page="reports",
        has_log_data=bool(state.get("log_analysis")),
        has_search_data=bool(state.get("last_search_results")),
        log_filename=(state.get("log_analysis") or {}).get("filename"),
    )


@report_bp.route("/api/reports/csv", methods=["POST"])
def api_export_csv():
    """Generate and download a CSV report for the requested report_type."""
    _, state = get_session_state()
    payload = request.get_json(silent=True) or request.form or {}
    report_type = payload.get("report_type", "log_entries")

    if report_type == "file_search" and not state.get("last_search_results"):
        return jsonify({"error": "No file search results in current session to export."}), 400
    if report_type != "file_search" and not state.get("log_analysis"):
        return jsonify({"error": "No log analysis data in current session to export."}), 400

    try:
        csv_text, filename = generate_csv_report(report_type, state)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return Response(
        csv_text,
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@report_bp.route("/api/reports/pdf", methods=["POST"])
def api_export_pdf():
    """Generate and download a professional ReportLab PDF report."""
    _, state = get_session_state()
    pdf_bytes, filename = generate_pdf_report(state)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
