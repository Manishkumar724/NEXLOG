"""Security, input validation, rate limiting, and safe temp handling for NEXLOG."""

from collections import defaultdict, deque
from contextlib import contextmanager
import os
import re
import tempfile
import threading
import time
from typing import Iterable, Optional, Tuple

from werkzeug.utils import secure_filename


# Heuristic check for catastrophic backtracking patterns (ReDoS protection)
_REDOS_PATTERNS = [
    re.compile(r"\([^)]*[+*][^)]*\)(?:[+*]|\{\d+,?\d*\})"),
    re.compile(r"\(\s*\([^)]*[+*][^)]*\)\s*\)(?:[+*]|\{\d+,?\d*\})"),
    re.compile(r"\([^)]*\|[^)]*\)(?:[+*]|\{\d+,?\d*\})"),
]


def sanitize_filename(filename: str) -> str:
    """Return a safe filename stripped of path traversal components."""
    if not filename or not isinstance(filename, str):
        return ""
    cleaned = secure_filename(os.path.basename(filename.strip()))
    return cleaned


def get_extension(filename: str) -> str:
    """Return lowercase file extension without leading dot."""
    if "." not in filename:
        return ""
    return filename.rsplit(".", 1)[1].lower()


def validate_extension(filename: str, allowed_extensions: Iterable[str]) -> Tuple[bool, str]:
    """Validate filename and check against an allowlist of extensions."""
    cleaned = sanitize_filename(filename)
    if not cleaned:
        return False, "Invalid or empty filename."
    ext = get_extension(cleaned)
    if not ext or ext not in {e.lower() for e in allowed_extensions}:
        return False, f"Unsupported file extension '.{ext}'." if ext else "File has no extension."
    return True, cleaned


def is_likely_binary(raw_bytes: bytes, sample_size: int = 8192) -> bool:
    """Detect whether raw bytes represent a binary file rather than text."""
    if not raw_bytes:
        return False
    sample = raw_bytes[:sample_size]
    if b"\x00" in sample:
        return True
    control_count = sum(
        1 for b in sample if b < 32 and b not in (9, 10, 13, 12, 8)
    )
    return (control_count / len(sample)) > 0.15


def decode_text_safely(raw_bytes: bytes) -> Tuple[Optional[str], Optional[str]]:
    """Decode bytes into UTF-8 or common fallback encodings; reject binary payloads."""
    if is_likely_binary(raw_bytes):
        return None, "Binary content detected; only text-based or supported document files are searchable."
    for encoding in ("utf-8-sig", "utf-8", "latin-1", "cp1252"):
        try:
            return raw_bytes.decode(encoding), None
        except UnicodeDecodeError:
            continue
    return None, "Unable to decode file content as text."


def validate_regex(pattern: str, max_length: int = 200, flags: int = 0) -> Tuple[Optional[re.Pattern], Optional[str]]:
    """Compile a user-supplied regex safely with length and ReDoS checks."""
    if not pattern:
        return None, "Regular expression pattern cannot be empty."
    if len(pattern) > max_length:
        return None, f"Regular expression exceeds maximum length of {max_length} characters."
    for bad in _REDOS_PATTERNS:
        if bad.search(pattern):
            return None, "Regular expression rejected due to potential catastrophic backtracking."
    try:
        compiled = re.compile(pattern, flags)
        return compiled, None
    except re.error as exc:
        return None, f"Invalid regular expression: {exc}"


@contextmanager
def safe_temp_dir(prefix: str = "nexlog_"):
    """Create a temporary directory that is automatically deleted on exit."""
    with tempfile.TemporaryDirectory(prefix=prefix) as tmpdir:
        yield tmpdir


class InMemoryRateLimiter:
    """Thread-safe sliding-window rate limiter stored strictly in memory."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def is_allowed(self, client_key: str) -> Tuple[bool, int]:
        """Check if client_key is within rate limit; returns (allowed, retry_after_sec)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if len(self._hits) > 1000:
                stale_keys = [k for k, q in self._hits.items() if not q or q[-1] < cutoff]
                for k in stale_keys:
                    del self._hits[k]
            dq = self._hits[client_key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - dq[0])))
                return False, retry_after
            dq.append(now)
            return True, 0
