"""Log Analyzer, Repeated Error Detection, and Log Filtering routes."""

from flask import Blueprint, current_app, jsonify, render_template, request

from modules.anomaly_detection import detect_anomalies
from modules.error_detection import analyze_error_patterns
from modules.log_parser import filter_log_entries, parse_log_content
from modules.security import decode_text_safely, validate_extension
from routes.helpers import check_rate_limit, get_session_state

log_bp = Blueprint("logs", __name__)


@log_bp.route("/log-analyzer")
def log_analyzer_page():
    """Render the Log Analyzer page."""
    _, state = get_session_state()
    return render_template(
        "log_analyzer.html",
        active_page="log_analyzer",
        preferences=state.get("preferences", {}),
        has_log_data=bool(state.get("log_analysis")),
    )


@log_bp.route("/api/logs/analyze", methods=["POST"])
def api_analyze_log():
    """Upload and analyze a log file in memory (no permanent storage)."""
    limited = check_rate_limit()
    if limited:
        return limited

    uploaded = request.files.get("file") or (request.files.getlist("files")[0] if request.files.getlist("files") else None)
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Please upload a log file to analyze."}), 400

    ok, cleaned_name = validate_extension(
        uploaded.filename, current_app.config["ALLOWED_LOG_EXTENSIONS"]
    )
    if not ok:
        return jsonify({"error": cleaned_name}), 400

    raw_bytes = uploaded.read()
    if not raw_bytes:
        return jsonify({"error": "Uploaded log file is empty."}), 400

    text, err = decode_text_safely(raw_bytes)
    if err:
        return jsonify({"error": err}), 400

    max_lines = current_app.config["MAX_LOG_LINES"]
    parsed = parse_log_content(text, max_lines=max_lines)
    error_patterns = analyze_error_patterns(parsed["entries"])
    anomalies = detect_anomalies(parsed["entries"], error_patterns)

    analysis_payload = {
        "filename": cleaned_name,
        "size_bytes": len(raw_bytes),
        "total_entries": parsed["total_entries"],
        "truncated": parsed["truncated"],
        "severity_counts": parsed["severity_counts"],
        "dominant_format": parsed["dominant_format"],
        "format_counts": parsed["format_counts"],
        "top_sources": parsed["top_sources"],
        "has_timestamps": parsed["has_timestamps"],
        "entries": parsed["entries"],
        "error_patterns": error_patterns,
        "anomalies": anomalies,
    }

    sid, state = get_session_state()
    state["log_analysis"] = analysis_payload
    state["files_processed"] += 1
    ext = cleaned_name.rsplit(".", 1)[1].lower() if "." in cleaned_name else "log"
    state["file_extensions"][ext] += 1

    store = current_app.extensions["session_store"]
    sev = parsed["severity_counts"]
    store.record_activity(
        sid,
        "Log Analysis",
        f"Analyzed '{cleaned_name}': {parsed['total_entries']} entries ({sev.get('ERROR', 0)} errors, {sev.get('CRITICAL', 0)} critical).",
    )

    page_size = state["preferences"].get("page_size", 50)
    return jsonify({
        "filename": cleaned_name,
        "size_bytes": len(raw_bytes),
        "total_entries": parsed["total_entries"],
        "truncated": parsed["truncated"],
        "severity_counts": parsed["severity_counts"],
        "dominant_format": parsed["dominant_format"],
        "top_sources": parsed["top_sources"],
        "has_timestamps": parsed["has_timestamps"],
        "error_patterns": error_patterns,
        "anomalies": anomalies,
        "entries_page": parsed["entries"][:page_size],
        "page": 1,
        "page_size": page_size,
        "total_filtered": parsed["total_entries"],
    }), 200


@log_bp.route("/api/logs/filter", methods=["POST"])
def api_filter_logs():
    """Filter, sort, and paginate currently analyzed log entries in memory."""
    _, state = get_session_state()
    log_data = state.get("log_analysis")
    if not log_data:
        return jsonify({"error": "No log has been analyzed in the current session."}), 400

    payload = request.get_json(silent=True) or {}
    query = payload.get("query", "")
    exact_phrase = bool(payload.get("exact_phrase", False))
    case_sensitive = bool(payload.get("case_sensitive", False))
    severity = payload.get("severity", "ALL")
    source = payload.get("source", "")
    start_time = payload.get("start_time")
    end_time = payload.get("end_time")
    sort_by = payload.get("sort_by", "line_number")
    sort_dir = payload.get("sort_dir", "asc")

    try:
        page = max(1, int(payload.get("page", 1)))
        page_size = max(10, min(200, int(payload.get("page_size", state["preferences"].get("page_size", 50)))))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid pagination parameters."}), 400

    filtered = filter_log_entries(
        log_data["entries"],
        query=query,
        exact_phrase=exact_phrase,
        case_sensitive=case_sensitive,
        severity=severity,
        source=source,
        start_time=start_time,
        end_time=end_time,
    )

    if sort_by in ("line_number", "severity", "timestamp_display", "source"):
        reverse = sort_dir == "desc"
        filtered.sort(key=lambda e: (e.get(sort_by) is None, e.get(sort_by, "")), reverse=reverse)

    total_filtered = len(filtered)
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size

    return jsonify({
        "entries_page": filtered[start_idx:end_idx],
        "page": page,
        "page_size": page_size,
        "total_filtered": total_filtered,
        "total_pages": max(1, (total_filtered + page_size - 1) // page_size),
    }), 200
