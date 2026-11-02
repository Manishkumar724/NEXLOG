"""Configuration settings for NEXLOG."""

import os
import secrets


class Config:
    """Base configuration for NEXLOG database-free application."""

    APP_NAME = "NEXLOG"
    APP_TITLE = "Intelligent File Discovery, Log Analysis & Anomaly Detection System"
    TAGLINE = "Discover Files. Decode Logs. Detect Patterns."
    VERSION = "1.0.0"

    # Production secret key (ephemeral fallback for local/dev if env var not set)
    SECRET_KEY = os.environ.get("NEXLOG_SECRET_KEY") or secrets.token_hex(32)

    # Upload & processing limits
    MAX_CONTENT_LENGTH = int(os.environ.get("NEXLOG_MAX_CONTENT_MB", 16)) * 1024 * 1024
    MAX_FILES_PER_UPLOAD = int(os.environ.get("NEXLOG_MAX_FILES", 25))
    MAX_LOG_LINES = int(os.environ.get("NEXLOG_MAX_LOG_LINES", 50000))
    MAX_FILE_SEARCH_SIZE = int(os.environ.get("NEXLOG_MAX_FILE_SEARCH_MB", 10)) * 1024 * 1024
    MAX_REGEX_LENGTH = 200
    MAX_MATCHES_PER_FILE = 500

    # Allowed extensions for File Discovery & Search
    ALLOWED_SEARCH_EXTENSIONS = {
        "txt", "log", "csv", "json", "xml",
        "py", "js", "html", "css", "md",
        "pdf", "docx",
    }

    # Allowed extensions for Log Analyzer
    ALLOWED_LOG_EXTENSIONS = {"log", "txt", "out", "err", "csv", "json"}

    # Ephemeral in-memory session state settings (no database)
    SESSION_TTL_SECONDS = int(os.environ.get("NEXLOG_SESSION_TTL", 3600))
    MAX_SESSIONS_IN_MEMORY = 100

    # In-memory rate limiting for public upload/analysis endpoints
    RATE_LIMIT_REQUESTS = int(os.environ.get("NEXLOG_RATE_LIMIT_REQ", 60))
    RATE_LIMIT_WINDOW_SECONDS = int(os.environ.get("NEXLOG_RATE_LIMIT_WIN", 60))

    # Session cookie security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("FLASK_ENV") == "production"


class TestingConfig(Config):
    """Testing configuration."""

    TESTING = True
    RATE_LIMIT_REQUESTS = 1000
    MAX_CONTENT_LENGTH = 4 * 1024 * 1024
