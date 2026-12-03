"""NEXLOG Flask Application Factory."""

from flask import Flask, jsonify, render_template, request

from config import Config
from modules.security import InMemoryRateLimiter
from modules.session_store import EphemeralSessionStore
from routes.analytics_routes import analytics_bp
from routes.dashboard import dashboard_bp
from routes.file_routes import file_bp
from routes.log_routes import log_bp
from routes.report_routes import report_bp


def create_app(config_class=Config) -> Flask:
    """Create and configure the NEXLOG Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Register database-free in-memory extensions
    app.extensions["session_store"] = EphemeralSessionStore(
        ttl_seconds=app.config["SESSION_TTL_SECONDS"],
        max_sessions=app.config["MAX_SESSIONS_IN_MEMORY"],
    )
    app.extensions["rate_limiter"] = InMemoryRateLimiter(
        max_requests=app.config["RATE_LIMIT_REQUESTS"],
        window_seconds=app.config["RATE_LIMIT_WINDOW_SECONDS"],
    )

    # Register Blueprints
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(file_bp)
    app.register_blueprint(log_bp)
    app.register_blueprint(analytics_bp)
    app.register_blueprint(report_bp)

    @app.context_processor
    def inject_app_meta():
        return {
            "app_name": app.config["APP_NAME"],
            "app_title": app.config["APP_TITLE"],
            "app_tagline": app.config["TAGLINE"],
            "app_version": app.config["VERSION"],
        }

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(413)
    def payload_too_large(e):
        max_mb = app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
        msg = f"Upload exceeds the maximum allowed request size of {max_mb} MB."
        if request.path.startswith("/api/"):
            return jsonify({"error": msg}), 413
        return render_template("about.html", active_page="overview", error_message=msg), 413

    @app.errorhandler(404)
    def not_found(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "API endpoint not found."}), 404
        return render_template("index.html", active_page="overview", summary=None), 404

    @app.errorhandler(500)
    def internal_error(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "An internal processing error occurred."}), 500
        return "Internal Server Error", 500

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
