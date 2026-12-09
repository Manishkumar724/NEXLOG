"""Tests for Statistical Anomaly Detection Engine."""

from modules.anomaly_detection import detect_anomalies
from modules.error_detection import analyze_error_patterns
from modules.log_parser import parse_log_content


def test_zscore_and_repeated_failure_anomaly_detection():
    lines = []
    # 5 quiet minutes with 0 errors
    for minute in range(5):
        lines.append(f"2026-12-09 10:0{minute}:10 - app - INFO - Normal operation")
        lines.append(f"2026-12-09 10:0{minute}:20 - app - INFO - Heartbeat ok")
    # 1 spike minute with 10 errors
    for sec in range(10):
        lines.append(f"2026-12-09 10:05:{sec:02d} - auth - ERROR - Connection timeout to 10.0.0.{sec + 1}")

    parsed = parse_log_content("\n".join(lines))
    patterns = analyze_error_patterns(parsed["entries"])
    result = detect_anomalies(parsed["entries"], patterns)

    assert result["summary"]["total_anomalies"] >= 1
    classifications = {a["classification"] for a in result["anomalies"]}
    assert "Statistical anomaly" in classifications or "Heuristic warning" in classifications


def test_missing_timestamps_fallback():
    lines = ["ERROR failed connection" for _ in range(6)]
    parsed = parse_log_content("\n".join(lines))
    assert parsed["has_timestamps"] is False
    patterns = analyze_error_patterns(parsed["entries"])
    result = detect_anomalies(parsed["entries"], patterns)
    assert result["summary"]["granularity"] == "line_window"
