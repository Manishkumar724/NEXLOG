"""File Discovery, Search Engine, and SHA-256 Duplicate Detection routes."""

from flask import Blueprint, Response, current_app, jsonify, render_template, request

from modules.duplicate_finder import find_duplicates
from modules.file_search import search_files
from modules.report_generator import generate_csv_report
from routes.helpers import check_rate_limit, get_session_state, read_uploaded_files

file_bp = Blueprint("files", __name__)


@file_bp.route("/file-search")
def file_search_page():
    """Render the File Discovery & Search Engine page."""
    _, state = get_session_state()
    return render_template(
        "file_search.html",
        active_page="file_search",
        preferences=state.get("preferences", {}),
        allowed_extensions=sorted(current_app.config["ALLOWED_SEARCH_EXTENSIONS"]),
    )


@file_bp.route("/api/files/search", methods=["POST"])
def api_search_files():
    """Search across uploaded files with filtering and context lines."""
    limited = check_rate_limit()
    if limited:
        return limited

    files, err_resp = read_uploaded_files("files")
    if err_resp:
        return err_resp

    query = request.form.get("query", "")
    mode = request.form.get("mode", "partial")
    case_sensitive = request.form.get("case_sensitive", "false").lower() == "true"
    extension_filter = request.form.get("extension_filter", "")
    filename_filter = request.form.get("filename_filter", "")

    def _parse_int(val):
        if val is None or str(val).strip() == "":
            return None
        try:
            return int(val)
        except ValueError:
            return None

    min_size = _parse_int(request.form.get("min_size"))
    max_size = _parse_int(request.form.get("max_size"))
    context_lines = _parse_int(request.form.get("context_lines"))

    sid, state = get_session_state()
    if context_lines is None:
        context_lines = state["preferences"].get("context_lines", 2)

    result = search_files(
        files=files,
        query=query,
        mode=mode,
        case_sensitive=case_sensitive,
        extension_filter=extension_filter,
        filename_filter=filename_filter,
        min_size=min_size,
        max_size=max_size,
        context_lines=context_lines,
        allowed_extensions=current_app.config["ALLOWED_SEARCH_EXTENSIONS"],
        max_file_size=current_app.config["MAX_FILE_SEARCH_SIZE"],
        max_matches_per_file=current_app.config["MAX_MATCHES_PER_FILE"],
        max_regex_length=current_app.config["MAX_REGEX_LENGTH"],
    )

    if "error" in result:
        return jsonify({"error": result["error"]}), 400

    # Update ephemeral session stats
    summary = result["summary"]
    state["files_processed"] += summary.get("files_processed", 0)
    state["search_queries_run"] += 1
    for ext, cnt in summary.get("extensions_seen", {}).items():
        state["file_extensions"][ext] += cnt
    state["last_search_results"] = result

    store = current_app.extensions["session_store"]
    store.record_activity(
        sid,
        "File Search",
        f"Searched {summary.get('files_processed', 0)} file(s) ({mode}): {summary.get('total_matches', 0)} match(es).",
    )

    return jsonify(result), 200


@file_bp.route("/api/files/duplicates", methods=["POST"])
def api_find_duplicates():
    """Detect duplicate uploaded files using SHA-256 content hashing."""
    limited = check_rate_limit()
    if limited:
        return limited

    files, err_resp = read_uploaded_files("files")
    if err_resp:
        return err_resp

    result = find_duplicates(files)

    sid, state = get_session_state()
    state["duplicate_files_found"] = result["duplicate_file_count"]
    state["last_duplicates"] = result

    store = current_app.extensions["session_store"]
    store.record_activity(
        sid,
        "Duplicate Scan",
        f"Scanned {result['total_files_scanned']} file(s): {result['duplicate_group_count']} duplicate group(s).",
    )

    return jsonify(result), 200


@file_bp.route("/api/files/export-csv", methods=["GET"])
def api_export_search_csv():
    """Export the latest session file search results as CSV."""
    _, state = get_session_state()
    if not state.get("last_search_results"):
        return jsonify({"error": "No file search results available in the current session."}), 400

    csv_text, filename = generate_csv_report("file_search", state)
    return Response(
        csv_text,
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
