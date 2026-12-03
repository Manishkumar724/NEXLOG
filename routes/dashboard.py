"""Dashboard, About, Settings, Health, and Session routes for NEXLOG."""

from datetime import datetime, timezone

from flask import Blueprint, current_app, jsonify, render_template, request

from modules.analytics import build_analytics_summary
from routes.helpers import get_session_id, get_session_state

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
def index():
    """Render the NEXLOG Overview Dashboard."""
    _, state = get_session_state()
    summary = build_analytics_summary(state)
    return render_template("index.html", active_page="overview", summary=summary)


@dashboard_bp.route("/about")
def about():
    """Render the About Project & Architecture page."""
    return render_template("about.html", active_page="about")


@dashboard_bp.route("/settings")
def settings():
    """Render the Settings & Preferences page."""
    _, state = get_session_state()
    return render_template(
        "settings.html",
        active_page="settings",
        preferences=state.get("preferences", {}),
        config=current_app.config,
    )


@dashboard_bp.route("/api/health", methods=["GET"])
def health_check():
    """Public health check endpoint for Render and monitoring."""
    store = current_app.extensions["session_store"]
    return jsonify({
        "status": "healthy",
        "service": current_app.config["APP_NAME"],
        "version": current_app.config["VERSION"],
        "database": "none (database-free architecture)",
        "active_sessions": store.active_session_count(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }), 200


@dashboard_bp.route("/api/session/summary", methods=["GET"])
def session_summary():
    """Return live dashboard summary for the current session."""
    _, state = get_session_state()
    return jsonify(build_analytics_summary(state)), 200


@dashboard_bp.route("/api/session/clear", methods=["POST"])
def clear_session_data():
    """Clear all temporary in-memory data for the current session."""
    sid = get_session_id()
    store = current_app.extensions["session_store"]
    store.clear_session(sid)
    return jsonify({"status": "cleared", "message": "Current session data has been cleared from memory."}), 200


@dashboard_bp.route("/api/session/preferences", methods=["POST"])
def update_preferences():
    """Update ephemeral session preferences."""
    _, state = get_session_state()
    payload = request.get_json(silent=True) or {}
    prefs = state["preferences"]

    if "page_size" in payload:
        try:
            ps = int(payload["page_size"])
            prefs["page_size"] = max(10, min(ps, 200))
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid page_size value."}), 400

    if "context_lines" in payload:
        try:
            cl = int(payload["context_lines"])
            prefs["context_lines"] = max(0, min(cl, 10))
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid context_lines value."}), 400

    if "case_sensitive" in payload:
        prefs["case_sensitive"] = bool(payload["case_sensitive"])

    return jsonify({"status": "updated", "preferences": prefs}), 200
