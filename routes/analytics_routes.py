"""Analytics page and API routes for NEXLOG."""

from flask import Blueprint, jsonify, render_template, request

from modules.analytics import build_analytics_summary
from modules.anomaly_detection import detect_anomalies
from modules.error_detection import analyze_error_patterns
from modules.log_parser import filter_log_entries
from routes.helpers import get_session_state

analytics_bp = Blueprint("analytics", __name__)


@analytics_bp.route("/analytics")
def analytics_page():
    """Render the Intelligent Analytics & Anomaly Detection page."""
    _, state = get_session_state()
    summary = build_analytics_summary(state)
    return render_template("analytics.html", active_page="analytics", summary=summary)


@analytics_bp.route("/api/analytics/summary", methods=["POST", "GET"])
def api_analytics_summary():
    """Return analytics summary, optionally filtered by severity or timestamp range."""
    _, state = get_session_state()

    if request.method == "GET":
        return jsonify(build_analytics_summary(state)), 200

    payload = request.get_json(silent=True) or {}
    severity = payload.get("severity", "ALL")
    start_time = (payload.get("start_time") or "").strip()
    end_time = (payload.get("end_time") or "").strip()

    log_data = state.get("log_analysis")
    if not log_data or (severity in ("ALL", "", None) and not start_time and not end_time):
        return jsonify(build_analytics_summary(state)), 200

    # Apply temporary view filter without mutating stored session analysis
    filtered_entries = filter_log_entries(
        log_data["entries"],
        severity=severity,
        start_time=start_time,
        end_time=end_time,
    )
    sev_counts = {lvl: 0 for lvl in ("CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "OTHER")}
    for e in filtered_entries:
        sev_counts[e["severity"]] += 1

    patterns = analyze_error_patterns(filtered_entries)
    anomalies = detect_anomalies(filtered_entries, patterns)

    temp_state = dict(state)
    temp_state["log_analysis"] = {
        **log_data,
        "entries": filtered_entries,
        "total_entries": len(filtered_entries),
        "severity_counts": sev_counts,
        "error_patterns": patterns,
        "anomalies": anomalies,
    }
    return jsonify(build_analytics_summary(temp_state)), 200
