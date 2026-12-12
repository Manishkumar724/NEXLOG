"""Lightweight, explainable statistical anomaly detection engine for NEXLOG."""

from collections import defaultdict
from datetime import datetime
import math
from typing import Any, Dict, List


def _mean_and_std(values: List[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    mean = sum(values) / len(values)
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    return mean, math.sqrt(variance)


def detect_anomalies(
    entries: List[Dict[str, Any]],
    error_patterns: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Run explainable statistical anomaly detection on parsed log entries.

    Distinguishes clearly between:
    - Confirmed log severity (from log level counts)
    - Statistical anomaly (Z-score / moving-average spike)
    - Heuristic warning (repeated failure concentration or severity skew)
    """
    anomalies: List[Dict[str, Any]] = []
    total = len(entries)

    if total == 0:
        return {
            "anomalies": [],
            "summary": {
                "total_anomalies": 0,
                "statistical_anomalies": 0,
                "heuristic_warnings": 0,
                "status": "insufficient_data",
            },
            "timeline_buckets": [],
        }

    # Build time buckets (by minute if timestamps exist, else 50-line windows)
    timestamped = [e for e in entries if e.get("timestamp")]
    use_time_buckets = len(timestamped) >= 5

    buckets: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "errors": 0, "warnings": 0})
    if use_time_buckets:
        # Decide granularity: minute if span <= 4 hours, else hour
        dts = [datetime.fromisoformat(e["timestamp"]) for e in timestamped]
        span_seconds = (max(dts) - min(dts)).total_seconds()
        fmt = "%Y-%m-%d %H:%M" if span_seconds <= 14400 else "%Y-%m-%d %H:00"
        for e in timestamped:
            key = datetime.fromisoformat(e["timestamp"]).strftime(fmt)
            buckets[key]["total"] += 1
            if e["severity"] in ("ERROR", "CRITICAL"):
                buckets[key]["errors"] += 1
            elif e["severity"] == "WARNING":
                buckets[key]["warnings"] += 1
        ordered_keys = sorted(buckets.keys())
    else:
        window_size = 50
        for e in entries:
            win_idx = (e["line_number"] - 1) // window_size
            key = f"Lines {win_idx * window_size + 1}-{(win_idx + 1) * window_size}"
            buckets[key]["total"] += 1
            if e["severity"] in ("ERROR", "CRITICAL"):
                buckets[key]["errors"] += 1
            elif e["severity"] == "WARNING":
                buckets[key]["warnings"] += 1
        ordered_keys = list(buckets.keys())

    timeline_buckets = [
        {
            "interval": k,
            "total": buckets[k]["total"],
            "errors": buckets[k]["errors"],
            "warnings": buckets[k]["warnings"],
        }
        for k in ordered_keys
    ]

    error_series = [float(buckets[k]["errors"]) for k in ordered_keys]

    # 1. Z-Score & Moving-Average Spike Detection (when >= 4 intervals exist)
    if len(error_series) >= 4:
        mean_err, std_err = _mean_and_std(error_series)
        for idx, key in enumerate(ordered_keys):
            obs = error_series[idx]
            if obs < 3:
                continue
            # Moving average of neighboring intervals (excluding current)
            neighbors = [
                error_series[j]
                for j in range(max(0, idx - 3), min(len(error_series), idx + 4))
                if j != idx
            ]
            local_ma = sum(neighbors) / len(neighbors) if neighbors else mean_err

            if std_err > 0:
                z_score = (obs - mean_err) / std_err
                if z_score >= 2.0:
                    anomalies.append({
                        "description": f"Potential anomaly: Error spike detected in interval '{key}'.",
                        "classification": "Statistical anomaly",
                        "time_interval": key,
                        "observed_frequency": int(obs),
                        "baseline_frequency": round(mean_err, 2),
                        "detection_method": f"Z-score analysis (z = {z_score:.2f} >= 2.0)",
                        "reason": (
                            f"Observed {int(obs)} error/critical events compared to a baseline "
                            f"mean of {mean_err:.2f} (std dev {std_err:.2f})."
                        ),
                        "severity_hint": "high" if z_score >= 3.0 else "medium",
                    })
                    continue

            if local_ma > 0 and obs >= max(4.0, local_ma * 2.5):
                anomalies.append({
                    "description": f"Unusual activity pattern: Sudden burst of errors in '{key}'.",
                    "classification": "Statistical anomaly",
                    "time_interval": key,
                    "observed_frequency": int(obs),
                    "baseline_frequency": round(local_ma, 2),
                    "detection_method": "Moving-average burst detection (>= 2.5x local baseline)",
                    "reason": (
                        f"Observed {int(obs)} errors versus local moving-average baseline "
                        f"of {local_ma:.2f} errors per interval."
                    ),
                    "severity_hint": "medium",
                })
            elif local_ma == 0 and obs >= 5:
                anomalies.append({
                    "description": f"Unusual activity pattern: Sudden burst of errors in '{key}'.",
                    "classification": "Statistical anomaly",
                    "time_interval": key,
                    "observed_frequency": int(obs),
                    "baseline_frequency": 0.0,
                    "detection_method": "Moving-average burst detection (sudden burst from zero baseline)",
                    "reason": (
                        f"Observed {int(obs)} errors in '{key}' while all neighboring intervals "
                        f"had 0 errors."
                    ),
                    "severity_hint": "high" if obs >= 10 else "medium",
                })

    # 2. Repeated failure concentration (Heuristic warning)
    repeated_errors = error_patterns.get("repeated_errors", [])
    for grp in repeated_errors[:5]:
        if grp["count"] >= 5:
            anomalies.append({
                "description": f"Unusual activity pattern: Repeated failure '{grp['pattern'][:80]}'",
                "classification": "Heuristic warning",
                "time_interval": f"{grp['first_seen']} to {grp['last_seen']}",
                "observed_frequency": grp["count"],
                "baseline_frequency": 1.0,
                "detection_method": "Repeated failure threshold (>= 5 identical normalized errors)",
                "reason": (
                    f"Normalized error pattern occurred {grp['count']} times. "
                    f"This indicates a persistent or recurring fault."
                ),
                "severity_hint": "high" if grp["count"] >= 15 else "medium",
            })

    # 3. Unusual severity distribution (Heuristic warning)
    err_crit_total = sum(1 for e in entries if e["severity"] in ("ERROR", "CRITICAL"))
    err_ratio = err_crit_total / total if total else 0.0
    if total >= 10 and err_ratio >= 0.30:
        anomalies.append({
            "description": "Unusual activity pattern: Elevated error-to-log ratio.",
            "classification": "Heuristic warning",
            "time_interval": "Entire analyzed log",
            "observed_frequency": err_crit_total,
            "baseline_frequency": round(total * 0.10, 1),
            "detection_method": "Severity distribution skew (> 30% ERROR/CRITICAL)",
            "reason": (
                f"{err_crit_total} of {total} entries ({err_ratio * 100:.1f}%) are ERROR or CRITICAL, "
                f"exceeding the typical < 10% healthy baseline."
            ),
            "severity_hint": "high" if err_ratio >= 0.50 else "medium",
        })

    # 4. Burst cluster detection
    for cluster in error_patterns.get("error_clusters", [])[:3]:
        if cluster["error_count"] >= 5:
            anomalies.append({
                "description": f"Potential anomaly: Dense error cluster (lines {cluster['start_line']}-{cluster['end_line']}).",
                "classification": "Heuristic warning",
                "time_interval": f"{cluster['start_time']} to {cluster['end_time']}",
                "observed_frequency": cluster["error_count"],
                "baseline_frequency": 1.0,
                "detection_method": "Line-proximity burst detection (>= 5 errors within 10-line gaps)",
                "reason": f"{cluster['error_count']} consecutive or tightly grouped errors detected.",
                "severity_hint": "medium",
            })

    stat_count = sum(1 for a in anomalies if a["classification"] == "Statistical anomaly")
    heur_count = sum(1 for a in anomalies if a["classification"] == "Heuristic warning")

    return {
        "anomalies": anomalies,
        "summary": {
            "total_anomalies": len(anomalies),
            "statistical_anomalies": stat_count,
            "heuristic_warnings": heur_count,
            "status": "analyzed" if total >= 5 else "limited_data",
            "granularity": "time_interval" if use_time_buckets else "line_window",
        },
        "timeline_buckets": timeline_buckets,
    }
