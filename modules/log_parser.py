"""Flexible multi-format log parser and severity classifier for NEXLOG."""

from collections import Counter
from datetime import datetime, timezone
import json
import re
from typing import Any, Dict, List, Optional, Tuple


SEVERITY_LEVELS = ("CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "OTHER")

_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "FATAL": "CRITICAL",
    "EMERGENCY": "CRITICAL",
    "EMERG": "CRITICAL",
    "ALERT": "CRITICAL",
    "ERROR": "ERROR",
    "ERR": "ERROR",
    "SEVERE": "ERROR",
    "WARNING": "WARNING",
    "WARN": "WARNING",
    "INFO": "INFO",
    "NOTICE": "INFO",
    "DEBUG": "DEBUG",
    "TRACE": "DEBUG",
}

_NUMERIC_LEVEL_MAP = {
    "60": "CRITICAL",
    "50": "ERROR",
    "40": "WARNING",
    "30": "INFO",
    "20": "DEBUG",
    "10": "DEBUG",
}

# Benign phrases that contain 'error' but do not indicate an error event
_BENIGN_ERROR_PHRASES = re.compile(
    r"\b(?:0\s+errors?|no\s+errors?|without\s+errors?|error[_\s]?count\s*[:=]\s*0|errors?\s*[:=]\s*0)\b",
    re.IGNORECASE,
)

# 1. Python standard logging: 2026-12-09 10:15:30,123 - app.auth - ERROR - Failed login
_PYTHON_LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?:-\s+(?P<src>[A-Za-z0-9_.\-/]+)\s+-\s+|\[(?P<src2>[A-Za-z0-9_.\-/]+)\]\s+)"
    r"(?P<lvl>CRITICAL|CRIT|FATAL|ERROR|ERR|WARNING|WARN|INFO|DEBUG|TRACE)\s*(?:-|\]|:)\s*(?P<msg>.*)$",
    re.IGNORECASE,
)

# 2. Standard timestamp + [LEVEL] or LEVEL + optional source + message
_STANDARD_LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"[\[\(]?(?P<lvl>CRITICAL|CRIT|FATAL|EMERGENCY|ALERT|ERROR|ERR|SEVERE|WARNING|WARN|INFO|NOTICE|DEBUG|TRACE)[\]\)]?"
    r"(?:\s+[\[\(]?(?P<src>[A-Za-z0-9_.\-/:]+)[\]\)]?)?\s*[:\-]?\s*(?P<msg>.*)$",
    re.IGNORECASE,
)

# 3. Apache / Nginx combined access log
_ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<req>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)(?P<rest>.*)$'
)

# 4. Nginx / Apache error log
_WEB_ERROR_LOG_RE = re.compile(
    r"^[\[]?(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}|\w{3}\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d{4})[\]]?\s+"
    r"\[(?P<lvl>[a-zA-Z:]+)\]\s+(?P<msg>.*)$"
)

# 5. Syslog (RFC 3164, with optional <PRI> prefix): Dec  9 10:15:30 host proc[1234]: message
_SYSLOG_RE = re.compile(
    r"^(?:<\d{1,3}>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[A-Za-z0-9_.\-/]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

# 5b. Syslog (RFC 5424): <34>1 2026-12-09T10:15:30.123Z host proc 1234 - - message
_SYSLOG_5424_RE = re.compile(
    r"^<\d{1,3}>\d+\s+(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>\S+)\s+\S+\s+\S+\s+(?:\[.*?\]|-)\s*(?P<msg>.*)$"
)

# Leading timestamp extractor for unstructured lines
_LEADING_TS_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.*)$"
)

# Explicit severity token in unstructured text
_TOKEN_SEVERITY_RE = re.compile(
    r"(?:^|[\s\[\(\|:])(?P<lvl>CRITICAL|FATAL|EMERGENCY|ERROR|SEVERE|WARNING|WARN|INFO|DEBUG|TRACE)(?:[\s\]\)\|:.,]|$)",
    re.IGNORECASE,
)

_TS_FORMATS = (
    "%Y-%m-%d %H:%M:%S,%f",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S,%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y/%m/%d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",
    "%d/%b/%Y:%H:%M:%S",
    "%a %b %d %H:%M:%S %Y",
)


def parse_timestamp(ts_str: Optional[str]) -> Optional[datetime]:
    """Attempt to parse a timestamp string (or epoch seconds/ms) into a naive datetime."""
    if ts_str is None or ts_str == "":
        return None
    if isinstance(ts_str, (int, float)):
        epoch = float(ts_str)
        if epoch > 1e12:
            epoch /= 1000.0
        try:
            return datetime.fromtimestamp(epoch, tz=timezone.utc).replace(tzinfo=None)
        except (OSError, OverflowError, ValueError):
            return None

    cleaned = str(ts_str).strip()
    if cleaned.isdigit() and len(cleaned) in (10, 13):
        return parse_timestamp(int(cleaned))
    if re.fullmatch(r"\d{10}\.\d+", cleaned):
        return parse_timestamp(float(cleaned))
    if cleaned.endswith("Z") and len(cleaned) > 10:
        cleaned = cleaned[:-1]
    # Normalize ISO timezone like +00:00 or +0000 if present
    if len(cleaned) > 19:
        tz_match = re.search(r"([+-]\d{2}):?(\d{2})$", cleaned)
        if tz_match:
            cleaned = cleaned[: tz_match.start()]
    # Truncate >6 fractional digits (nanoseconds) to microseconds for strptime %f
    cleaned = re.sub(r"([.,]\d{6})\d+", r"\1", cleaned)
    for fmt in _TS_FORMATS:
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt.replace(tzinfo=None)
        except ValueError:
            continue
    return None


def _classify_unstructured(text: str) -> str:
    """Classify severity for unstructured lines while avoiding common false positives."""
    if _BENIGN_ERROR_PHRASES.search(text):
        return "INFO"
    match = _TOKEN_SEVERITY_RE.search(text)
    if match:
        token = match.group("lvl").upper()
        return _SEVERITY_MAP.get(token, "OTHER")
    lower = text.lower()
    if any(k in lower for k in ("traceback (most recent call last)", "unhandled exception", "segmentation fault")):
        return "ERROR"
    if any(k in lower for k in ("authentication failed", "connection refused", "timed out", "permission denied")):
        return "ERROR"
    return "OTHER"


def parse_log_line(raw_line: str, line_number: int) -> Dict[str, Any]:
    """Parse a single log line across multiple formats with graceful fallback."""
    line = raw_line.rstrip("\r\n")
    stripped = line.strip()

    # 0. JSON-lines format
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                raw_lvl = str(
                    obj.get("level")
                    or obj.get("levelname")
                    or obj.get("severity")
                    or obj.get("lvl")
                    or ""
                ).upper()
                severity = _SEVERITY_MAP.get(raw_lvl) or _NUMERIC_LEVEL_MAP.get(raw_lvl, "OTHER")
                ts_raw = obj.get("timestamp") or obj.get("time") or obj.get("ts") or obj.get("@timestamp")
                dt = parse_timestamp(ts_raw) if ts_raw is not None else None
                msg = str(obj.get("message") or obj.get("msg") or obj.get("event") or obj.get("error") or stripped)
                src = str(obj.get("logger") or obj.get("source") or obj.get("service") or "-")
                if severity == "OTHER":
                    severity = _classify_unstructured(msg)
                return {
                    "line_number": line_number,
                    "timestamp": dt.isoformat() if dt else None,
                    "timestamp_display": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else (str(ts_raw) if ts_raw is not None else "-"),
                    "severity": severity,
                    "source": src or "-",
                    "message": msg,
                    "raw_line": line,
                    "format_type": "json",
                }
        except Exception:
            pass

    # 1. Python logging format
    m = _PYTHON_LOG_RE.match(stripped)
    if m:
        ts_raw = m.group("ts")
        dt = parse_timestamp(ts_raw)
        lvl = _SEVERITY_MAP.get(m.group("lvl").upper(), "OTHER")
        src = m.group("src") or m.group("src2") or "-"
        return {
            "line_number": line_number,
            "timestamp": dt.isoformat() if dt else None,
            "timestamp_display": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ts_raw,
            "severity": lvl,
            "source": src,
            "message": m.group("msg").strip(),
            "raw_line": line,
            "format_type": "python",
        }

    # 2. Standard timestamp + severity + message
    m = _STANDARD_LOG_RE.match(stripped)
    if m:
        ts_raw = m.group("ts")
        dt = parse_timestamp(ts_raw)
        lvl = _SEVERITY_MAP.get(m.group("lvl").upper(), "OTHER")
        src = m.group("src") or "-"
        return {
            "line_number": line_number,
            "timestamp": dt.isoformat() if dt else None,
            "timestamp_display": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ts_raw,
            "severity": lvl,
            "source": src,
            "message": m.group("msg").strip(),
            "raw_line": line,
            "format_type": "standard",
        }

    # 3. Apache / Nginx access log
    m = _ACCESS_LOG_RE.match(stripped)
    if m:
        ts_raw = m.group("ts")
        dt = parse_timestamp(ts_raw)
        status = int(m.group("status"))
        if status >= 500:
            lvl = "ERROR"
        elif status >= 400:
            lvl = "WARNING"
        else:
            lvl = "INFO"
        return {
            "line_number": line_number,
            "timestamp": dt.isoformat() if dt else None,
            "timestamp_display": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ts_raw,
            "severity": lvl,
            "source": m.group("ip"),
            "message": f'{m.group("req")} -> HTTP {status} ({m.group("bytes")} bytes)',
            "raw_line": line,
            "format_type": "access_log",
        }

    # 4. Apache / Nginx error log
    m = _WEB_ERROR_LOG_RE.match(stripped)
    if m:
        ts_raw = m.group("ts")
        dt = parse_timestamp(ts_raw)
        raw_lvl = m.group("lvl").split(":")[-1].upper()
        lvl = _SEVERITY_MAP.get(raw_lvl, "ERROR" if "err" in raw_lvl.lower() else "WARNING")
        return {
            "line_number": line_number,
            "timestamp": dt.isoformat() if dt else None,
            "timestamp_display": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ts_raw,
            "severity": lvl,
            "source": "web_server",
            "message": m.group("msg").strip(),
            "raw_line": line,
            "format_type": "web_error",
        }

    # 5. Syslog (RFC 3164)
    m = _SYSLOG_RE.match(stripped)
    if m:
        ts_raw = m.group("ts")
        dt = None
        try:
            normalized_syslog_ts = " ".join(ts_raw.split())
            dt = datetime.strptime(f"{datetime.now().year} {normalized_syslog_ts}", "%Y %b %d %H:%M:%S")
        except ValueError:
            dt = None
        msg = m.group("msg").strip()
        return {
            "line_number": line_number,
            "timestamp": dt.isoformat() if dt else None,
            "timestamp_display": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ts_raw,
            "severity": _classify_unstructured(msg),
            "source": m.group("proc"),
            "message": msg,
            "raw_line": line,
            "format_type": "syslog",
        }

    # 5b. Syslog (RFC 5424)
    m = _SYSLOG_5424_RE.match(stripped)
    if m:
        ts_raw = m.group("ts")
        dt = parse_timestamp(ts_raw)
        msg = m.group("msg").strip()
        proc = m.group("proc")
        return {
            "line_number": line_number,
            "timestamp": dt.isoformat() if dt else None,
            "timestamp_display": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ts_raw,
            "severity": _classify_unstructured(msg),
            "source": proc if proc != "-" else m.group("host"),
            "message": msg,
            "raw_line": line,
            "format_type": "syslog",
        }

    # 6. Unstructured fallback (possibly with leading timestamp)
    ts_raw = None
    dt = None
    msg = stripped
    m_ts = _LEADING_TS_RE.match(stripped)
    if m_ts:
        ts_raw = m_ts.group("ts")
        dt = parse_timestamp(ts_raw)
        msg = m_ts.group("rest").strip()

    severity = _classify_unstructured(msg)
    return {
        "line_number": line_number,
        "timestamp": dt.isoformat() if dt else None,
        "timestamp_display": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else (ts_raw or "-"),
        "severity": severity,
        "source": "-",
        "message": msg,
        "raw_line": line,
        "format_type": "unstructured",
    }


def parse_log_content(text: str, max_lines: int = 50000) -> Dict[str, Any]:
    """Parse multi-line log text and return entries, severity counts, and format summary."""
    lines = text.splitlines()
    truncated = False
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        truncated = True

    entries: List[Dict[str, Any]] = []
    severity_counts: Counter = Counter({lvl: 0 for lvl in SEVERITY_LEVELS})
    format_counts: Counter = Counter()
    source_counts: Counter = Counter()
    timestamps_present = 0

    for idx, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            continue
        parsed = parse_log_line(raw_line, idx)
        entries.append(parsed)
        severity_counts[parsed["severity"]] += 1
        format_counts[parsed["format_type"]] += 1
        if parsed["source"] and parsed["source"] != "-":
            source_counts[parsed["source"]] += 1
        if parsed["timestamp"] is not None:
            timestamps_present += 1

    dominant_format = format_counts.most_common(1)[0][0] if format_counts else "empty"

    return {
        "entries": entries,
        "total_entries": len(entries),
        "truncated": truncated,
        "severity_counts": dict(severity_counts),
        "dominant_format": dominant_format,
        "format_counts": dict(format_counts),
        "top_sources": dict(source_counts.most_common(15)),
        "has_timestamps": timestamps_present > 0,
        "timestamps_count": timestamps_present,
    }


def filter_log_entries(
    entries: List[Dict[str, Any]],
    query: str = "",
    exact_phrase: bool = False,
    case_sensitive: bool = False,
    severity: Optional[str] = None,
    source: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Filter parsed log entries by keyword/phrase, severity, source, and timestamp range."""
    sev_filter = severity.upper().strip() if severity and severity.upper() != "ALL" else None
    src_filter = source.strip() if source else None
    q = (query or "").strip()

    start_dt = parse_timestamp(start_time) if start_time else None
    end_dt = parse_timestamp(end_time) if end_time else None

    filtered: List[Dict[str, Any]] = []
    for entry in entries:
        if sev_filter and entry["severity"] != sev_filter:
            continue

        if src_filter:
            entry_src = entry.get("source") or ""
            if case_sensitive:
                if src_filter not in entry_src:
                    continue
            else:
                if src_filter.lower() not in entry_src.lower():
                    continue

        if start_dt or end_dt:
            ts_iso = entry.get("timestamp")
            if not ts_iso:
                continue
            entry_dt = datetime.fromisoformat(ts_iso)
            if start_dt and entry_dt < start_dt:
                continue
            if end_dt and entry_dt > end_dt:
                continue

        if q:
            haystack = f"{entry.get('message', '')} {entry.get('source', '')}"
            if not case_sensitive:
                haystack = haystack.lower()
                needle = q.lower()
            else:
                needle = q

            if exact_phrase:
                if needle not in haystack:
                    continue
            else:
                tokens = [t for t in needle.split() if t]
                if not all(tok in haystack for tok in tokens):
                    continue

        filtered.append(entry)

    return filtered
