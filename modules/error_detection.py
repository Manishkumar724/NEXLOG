"""Repeated error grouping and error pattern analysis for NEXLOG."""

from collections import Counter, defaultdict
import re
from typing import Any, Dict, List


_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_HEX_RE = re.compile(r"\b(?:0x[0-9a-fA-F]+|(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{8,})\b")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
_DUR_RE = re.compile(r"\b\d+(?:\.\d+)?(?:ms|us|ns|sec|min|[smh])\b", re.IGNORECASE)
_NUM_RE = re.compile(r"\b\d{2,}\b")


def normalize_message(message: str) -> str:
    """
    Normalize variable tokens (UUIDs, IPs, hex/trace IDs, timestamps, durations, large numbers)
    so repeated instances of the same underlying error group together cleanly.
    """
    if not message:
        return ""
    norm = _UUID_RE.sub("<UUID>", message)
    norm = _ISO_TS_RE.sub("<TS>", norm)
    norm = _IPV4_RE.sub("<IP>", norm)
    norm = _HEX_RE.sub("<HEX>", norm)
    norm = _DUR_RE.sub("<DUR>", norm)
    norm = _NUM_RE.sub("<NUM>", norm)
    return " ".join(norm.split())


def analyze_error_patterns(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Identify repeated errors, repeated warnings, common error sources,
    error clusters, and potentially related preceding events.
    """
    error_groups: Dict[str, Dict[str, Any]] = {}
    warning_groups: Dict[str, Dict[str, Any]] = {}
    error_sources: Counter = Counter()

    for entry in entries:
        sev = entry["severity"]
        if sev not in ("CRITICAL", "ERROR", "WARNING"):
            continue

        norm = normalize_message(entry["message"])
        target = error_groups if sev in ("CRITICAL", "ERROR") else warning_groups
        if sev in ("CRITICAL", "ERROR") and entry.get("source") not in (None, "-"):
            error_sources[entry["source"]] += 1

        if norm not in target:
            target[norm] = {
                "pattern": norm,
                "sample_message": entry["message"],
                "severity": sev,
                "count": 0,
                "sources": Counter(),
                "first_seen": entry["timestamp_display"],
                "last_seen": entry["timestamp_display"],
                "line_numbers": [],
            }
        grp = target[norm]
        grp["count"] += 1
        if sev == "CRITICAL":
            grp["severity"] = "CRITICAL"
        if entry.get("source") and entry["source"] != "-":
            grp["sources"][entry["source"]] += 1
        grp["last_seen"] = entry["timestamp_display"]
        if len(grp["line_numbers"]) < 25:
            grp["line_numbers"].append(entry["line_number"])

    def _finalize(groups: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
        result = []
        for grp in groups.values():
            result.append({
                "pattern": grp["pattern"],
                "sample_message": grp["sample_message"],
                "severity": grp["severity"],
                "count": grp["count"],
                "sources": dict(grp["sources"].most_common(5)),
                "first_seen": grp["first_seen"],
                "last_seen": grp["last_seen"],
                "line_numbers": grp["line_numbers"],
            })
        result.sort(key=lambda x: x["count"], reverse=True)
        return result

    repeated_errors = _finalize(error_groups)
    repeated_warnings = _finalize(warning_groups)

    # Detect error clusters: >= 3 ERROR/CRITICAL lines within a 10-line span
    error_clusters: List[Dict[str, Any]] = []
    error_indices = [i for i, e in enumerate(entries) if e["severity"] in ("CRITICAL", "ERROR")]

    if error_indices:
        cluster_start = error_indices[0]
        cluster_items = [entries[cluster_start]]
        for idx in error_indices[1:]:
            if entries[idx]["line_number"] - cluster_items[-1]["line_number"] <= 10:
                cluster_items.append(entries[idx])
            else:
                if len(cluster_items) >= 3:
                    error_clusters.append({
                        "start_line": cluster_items[0]["line_number"],
                        "end_line": cluster_items[-1]["line_number"],
                        "error_count": len(cluster_items),
                        "start_time": cluster_items[0]["timestamp_display"],
                        "end_time": cluster_items[-1]["timestamp_display"],
                        "sample": cluster_items[0]["message"],
                    })
                cluster_items = [entries[idx]]
        if len(cluster_items) >= 3:
            error_clusters.append({
                "start_line": cluster_items[0]["line_number"],
                "end_line": cluster_items[-1]["line_number"],
                "error_count": len(cluster_items),
                "start_time": cluster_items[0]["timestamp_display"],
                "end_time": cluster_items[-1]["timestamp_display"],
                "sample": cluster_items[0]["message"],
            })

    # Identify potentially related events (warnings from same source right before errors)
    related_events: List[Dict[str, Any]] = []
    seen_pairs = set()
    for i in range(1, len(entries)):
        curr = entries[i]
        prev = entries[i - 1]
        if curr["severity"] in ("CRITICAL", "ERROR") and prev["severity"] == "WARNING":
            pair_key = (normalize_message(prev["message"]), normalize_message(curr["message"]))
            if pair_key not in seen_pairs and len(related_events) < 10:
                seen_pairs.add(pair_key)
                related_events.append({
                    "preceding_warning": prev["message"],
                    "preceding_line": prev["line_number"],
                    "resulting_error": curr["message"],
                    "error_line": curr["line_number"],
                    "source": curr["source"] if curr["source"] != "-" else prev["source"],
                })

    return {
        "repeated_errors": repeated_errors,
        "repeated_warnings": repeated_warnings,
        "common_error_sources": [
            {"source": src, "count": cnt} for src, cnt in error_sources.most_common(10)
        ],
        "error_clusters": error_clusters,
        "potentially_related_events": related_events,
    }
