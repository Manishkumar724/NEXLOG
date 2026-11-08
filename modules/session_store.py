"""Ephemeral in-memory session store for NEXLOG (strictly database-free)."""

from collections import Counter, OrderedDict
from datetime import datetime, timezone
import threading
import time
from typing import Any, Dict


def _default_session_state() -> Dict[str, Any]:
    """Create a fresh, empty session state dictionary."""
    return {
        "created_at": time.monotonic(),
        "last_accessed": time.monotonic(),
        "files_processed": 0,
        "file_extensions": Counter(),
        "duplicate_files_found": 0,
        "search_queries_run": 0,
        "last_search_results": None,
        "last_duplicates": None,
        "log_analysis": None,
        "recent_activity": [],
        "preferences": {
            "page_size": 50,
            "context_lines": 2,
            "case_sensitive": False,
        },
    }


class EphemeralSessionStore:
    """Thread-safe, TTL-evicted in-memory store for active browser sessions."""

    def __init__(self, ttl_seconds: int = 3600, max_sessions: int = 100):
        self.ttl_seconds = ttl_seconds
        self.max_sessions = max_sessions
        self._sessions: OrderedDict[str, Dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def _evict_expired(self, now: float) -> None:
        expired = [
            sid for sid, data in self._sessions.items()
            if now - data["last_accessed"] > self.ttl_seconds
        ]
        for sid in expired:
            del self._sessions[sid]
        while len(self._sessions) > self.max_sessions:
            self._sessions.popitem(last=False)

    def get_session(self, session_id: str) -> Dict[str, Any]:
        """Return or initialize ephemeral state for session_id."""
        now = time.monotonic()
        with self._lock:
            self._evict_expired(now)
            if session_id not in self._sessions:
                self._sessions[session_id] = _default_session_state()
            state = self._sessions[session_id]
            state["last_accessed"] = now
            self._sessions.move_to_end(session_id)
            return state

    def record_activity(self, session_id: str, action: str, detail: str) -> None:
        """Append a recent activity entry for the current session only."""
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                state = _default_session_state()
                self._sessions[session_id] = state
            state["last_accessed"] = time.monotonic()
            entry = {
                "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                "action": action,
                "detail": detail,
            }
            state["recent_activity"].insert(0, entry)
            state["recent_activity"] = state["recent_activity"][:20]

    def clear_session(self, session_id: str) -> None:
        """Delete all temporary data for a session."""
        with self._lock:
            self._sessions.pop(session_id, None)

    def active_session_count(self) -> int:
        """Return count of active in-memory sessions."""
        now = time.monotonic()
        with self._lock:
            self._evict_expired(now)
            return len(self._sessions)
