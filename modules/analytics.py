"""Analytics aggregation and data-backed insight generation for NEXLOG."""

from typing import Any, Dict, List


def build_analytics_summary(session_state: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build dashboard and analytics payloads strictly from current session data.
    Never fabricates or hardcodes statistics.
    """
    log_data = session_state.get("log_analysis")
    files_processed = session_state.get("files_processed", 0)
    duplicate_files_found = session_state.get("duplicate_files_found", 0)
    search_queries_run = session_state.get("search_queries_run", 0)
    file_extensions = dict(session_state.get("file_extensions", {}))
    recent_activity = session_state.get("recent_activity", [])

    if log_data:
        sev = log_data.get("severity_counts", {})
        total_entries = log_data.get("total_entries", 0)
        errors_count = sev.get("ERROR", 0)
        critical_count = sev.get("CRITICAL", 0)
        warnings_count = sev.get("WARNING", 0)
        info_count = sev.get("INFO", 0)
        debug_count = sev.get("DEBUG", 0)
        other_count = sev.get("OTHER", 0)
        repeated_errors = log_data.get("error_patterns", {}).get("repeated_errors", [])
        anomalies_data = log_data.get("anomalies", {})
        anomaly_list = anomalies_data.get("anomalies", [])
        timeline_buckets = anomalies_data.get("timeline_buckets", [])
        has_timestamps = log_data.get("has_timestamps", False)
        log_filename = log_data.get("filename", "Uploaded Log")
    else:
        sev = {"CRITICAL": 0, "ERROR": 0, "WARNING": 0, "INFO": 0, "DEBUG": 0, "OTHER": 0}
        total_entries = 0
        errors_count = 0
        critical_count = 0
        warnings_count = 0
        info_count = 0
        debug_count = 0
        other_count = 0
        repeated_errors = []
        anomaly_list = []
        timeline_buckets = []
        has_timestamps = False
        log_filename = None

    insights = _generate_insights(
        files_processed=files_processed,
        duplicate_files_found=duplicate_files_found,
        total_entries=total_entries,
        errors_count=errors_count,
        critical_count=critical_count,
        warnings_count=warnings_count,
        repeated_errors=repeated_errors,
        anomalies=anomaly_list,
        has_timestamps=has_timestamps,
    )

    return {
        "cards": {
            "files_processed": files_processed,
            "total_log_entries": total_entries,
            "errors_detected": errors_count,
            "warnings_detected": warnings_count,
            "critical_events": critical_count,
            "duplicate_files_found": duplicate_files_found,
            "search_queries_run": search_queries_run,
            "anomalies_detected": len(anomaly_list),
        },
        "charts": {
            "severity_distribution": {
                "labels": ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "OTHER"],
                "values": [
                    critical_count,
                    errors_count,
                    warnings_count,
                    info_count,
                    debug_count,
                    other_count,
                ],
            },
            "errors_vs_warnings": {
                "labels": ["Critical", "Errors", "Warnings"],
                "values": [critical_count, errors_count, warnings_count],
            },
            "timeline": {
                "has_timestamps": has_timestamps,
                "labels": [b["interval"] for b in timeline_buckets],
                "errors": [b["errors"] for b in timeline_buckets],
                "warnings": [b["warnings"] for b in timeline_buckets],
                "total": [b["total"] for b in timeline_buckets],
            },
            "repeated_errors": {
                "labels": [r["pattern"][:48] + ("..." if len(r["pattern"]) > 48 else "") for r in repeated_errors[:8]],
                "values": [r["count"] for r in repeated_errors[:8]],
            },
            "file_extensions": {
                "labels": list(file_extensions.keys()),
                "values": list(file_extensions.values()),
            },
        },
        "log_filename": log_filename,
        "has_log_data": bool(log_data),
        "has_file_data": files_processed > 0,
        "anomalies": anomaly_list,
        "insights": insights,
        "recent_activity": recent_activity,
    }


def _generate_insights(
    files_processed: int,
    duplicate_files_found: int,
    total_entries: int,
    errors_count: int,
    critical_count: int,
    warnings_count: int,
    repeated_errors: List[Dict[str, Any]],
    anomalies: List[Dict[str, Any]],
    has_timestamps: bool,
) -> List[Dict[str, str]]:
    """Generate factual, data-backed insights; clearly state when data is insufficient."""
    insights: List[Dict[str, str]] = []

    if total_entries == 0 and files_processed == 0:
        insights.append({
            "type": "info",
            "title": "Insufficient Data",
            "message": "No files or logs have been analyzed in this session yet. Upload files in File Search or Log Analyzer to generate live insights.",
        })
        return insights

    if total_entries > 0:
        if critical_count > 0:
            insights.append({
                "type": "critical",
                "title": "Critical Events Observed",
                "message": f"{critical_count} CRITICAL event(s) were identified in the analyzed log.",
            })
        if errors_count > 0:
            insights.append({
                "type": "error",
                "title": "Error Summary",
                "message": f"{errors_count} ERROR entries were identified out of {total_entries} total log lines.",
            })
        if warnings_count > 0:
            insights.append({
                "type": "warning",
                "title": "Warning Activity",
                "message": f"{warnings_count} WARNING entries were recorded in the current log analysis.",
            })
        if repeated_errors:
            top = repeated_errors[0]
            if top["count"] > 1:
                insights.append({
                    "type": "warning",
                    "title": "Top Repeated Error Pattern",
                    "message": f"Pattern \"{top['pattern'][:75]}\" occurred {top['count']} times.",
                })
        if not has_timestamps:
            insights.append({
                "type": "info",
                "title": "Timestamp Availability",
                "message": "No structured timestamps were detected in this log; timeline analysis uses line-window intervals.",
            })
        for anom in anomalies[:2]:
            insights.append({
                "type": "anomaly",
                "title": anom["classification"],
                "message": anom["description"],
            })

    if files_processed > 0:
        insights.append({
            "type": "info",
            "title": "File Discovery Activity",
            "message": f"{files_processed} file(s) have been processed in this session.",
        })
    if duplicate_files_found > 0:
        insights.append({
            "type": "warning",
            "title": "Duplicate Files Detected",
            "message": f"{duplicate_files_found} duplicate file(s) were identified via SHA-256 content hashing.",
        })

    return insights
