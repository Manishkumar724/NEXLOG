"""Shared route helpers for session IDs, rate limiting, and safe upload extraction."""

import uuid
from typing import Any, Dict, List, Optional, Tuple

from flask import current_app, jsonify, request, session


def get_session_id() -> str:
    """Retrieve or assign an ephemeral session identifier in the signed cookie."""
    sid = session.get("nexlog_sid")
    if not sid:
        sid = uuid.uuid4().hex
        session["nexlog_sid"] = sid
    return sid


def get_session_state() -> Tuple[str, Dict[str, Any]]:
    """Return (session_id, ephemeral_state) from the in-memory store."""
    sid = get_session_id()
    store = current_app.extensions["session_store"]
    return sid, store.get_session(sid)


def check_rate_limit():
    """Enforce in-memory per-IP rate limiting on upload/processing endpoints."""
    limiter = current_app.extensions["rate_limiter"]
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()
    allowed, retry_after = limiter.is_allowed(client_ip)
    if not allowed:
        resp = jsonify({
            "error": "Rate limit exceeded. Please wait before submitting more requests.",
            "retry_after": retry_after,
        })
        resp.status_code = 429
        resp.headers["Retry-After"] = str(retry_after)
        return resp
    return None


def read_uploaded_files(field_name: str = "files") -> Tuple[List[Tuple[str, bytes]], Optional[Tuple[Any, int]]]:
    """
    Safely read uploaded files from multipart/form-data into memory
    without writing permanently to disk.
    """
    uploaded = request.files.getlist(field_name)
    if not uploaded or all(not f.filename for f in uploaded):
        return [], (jsonify({"error": "No files were uploaded."}), 400)

    max_files = current_app.config["MAX_FILES_PER_UPLOAD"]
    if len(uploaded) > max_files:
        return [], (jsonify({"error": f"Too many files. Maximum allowed per upload is {max_files}."}), 400)

    file_tuples: List[Tuple[str, bytes]] = []
    for f in uploaded:
        if not f.filename:
            continue
        raw = f.read()
        file_tuples.append((f.filename, raw))

    if not file_tuples:
        return [], (jsonify({"error": "No valid files found in upload."}), 400)

    return file_tuples, None
