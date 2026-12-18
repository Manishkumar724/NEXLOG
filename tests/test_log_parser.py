"""Tests for Multi-Format Log Parser and Repeated Error Detection."""

from modules.error_detection import analyze_error_patterns
from modules.log_parser import filter_log_entries, parse_log_content


def test_multi_format_parsing_and_severity():
    sample = "\n".join([
        "2026-12-09 10:00:01,100 - auth.service - ERROR - Failed login for user 101 from 10.0.0.5",
        "2026-12-09 10:00:02,200 [CRITICAL] db.pool: Database unreachable",
        '192.168.1.10 - - [09/Dec/2026:10:00:05 +0000] "GET /api/fail HTTP/1.1" 500 256',
        '{"timestamp": "2026-12-09T10:00:10", "level": "WARNING", "logger": "cache", "message": "Cache miss"}',
        "2026-12-09 10:00:12 Health check completed with 0 errors",
    ])

    parsed = parse_log_content(sample)
    assert parsed["total_entries"] == 5
    assert parsed["has_timestamps"] is True
    sev = parsed["severity_counts"]
    assert sev["ERROR"] == 2
    assert sev["CRITICAL"] == 1
    assert sev["WARNING"] == 1
    assert sev["INFO"] == 1  # '0 errors' should not be misclassified as ERROR


def test_repeated_error_grouping_normalizes_variables():
    sample = "\n".join([
        "2026-12-09 10:01:00 - auth - ERROR - Authentication failed for user 101 from 192.168.1.10",
        "2026-12-09 10:01:02 - auth - ERROR - Authentication failed for user 202 from 192.168.1.22",
        "2026-12-09 10:01:05 - auth - ERROR - Authentication failed for user 303 from 10.0.0.99",
    ])
    parsed = parse_log_content(sample)
    patterns = analyze_error_patterns(parsed["entries"])
    assert len(patterns["repeated_errors"]) == 1
    assert patterns["repeated_errors"][0]["count"] == 3


def test_log_filtering():
    sample = "\n".join([
        "2026-12-09 10:00:00 - api - INFO - Request started",
        "2026-12-09 10:01:00 - db - ERROR - Timeout occurred",
        "2026-12-09 10:02:00 - db - WARNING - Slow query",
    ])
    parsed = parse_log_content(sample)
    only_err = filter_log_entries(parsed["entries"], severity="ERROR")
    assert len(only_err) == 1
    assert only_err[0]["source"] == "db"


def test_syslog_nanosecond_and_numeric_json_parsing():
    sample = "\n".join([
        "2026-12-09T10:15:30.123456789Z [ERROR] worker: Nanosecond timestamp handled",
        '{"ts": 1733741730, "level": 50, "service": "gateway", "msg": "Upstream timeout"}',
        "Dec  9 10:15:35 prod-web sshd[4321]: Failed password for invalid user admin",
    ])
    parsed = parse_log_content(sample)
    assert parsed["total_entries"] == 3
    assert parsed["entries"][0]["timestamp"] is not None
    assert parsed["entries"][0]["severity"] == "ERROR"
    assert parsed["entries"][1]["severity"] == "ERROR"
    assert parsed["entries"][1]["timestamp"] is not None
    assert parsed["entries"][2]["format_type"] == "syslog"
    assert parsed["entries"][2]["source"] == "sshd"


def test_repeated_error_normalizes_durations_and_trace_ids():
    sample = "\n".join([
        "2026-12-09 10:01:00 - api - ERROR - Query timed out after 3500ms trace=a1b2c3d4e5f67890",
        "2026-12-09 10:01:01 - api - ERROR - Query timed out after 4200ms trace=1234567890abcdef",
    ])
    parsed = parse_log_content(sample)
    patterns = analyze_error_patterns(parsed["entries"])
    assert len(patterns["repeated_errors"]) == 1
    assert patterns["repeated_errors"][0]["count"] == 2
    assert "<DUR>" in patterns["repeated_errors"][0]["pattern"]
    assert "<HEX>" in patterns["repeated_errors"][0]["pattern"]


def test_iso_comma_float_epoch_syslog_pri_and_short_hex_normalization():
    sample = "\n".join([
        "2026-12-09T10:15:30,123 [ERROR] worker: Comma ISO timestamp trace=9f8e7d6c5b4a",
        '{"ts": "1733741730.123", "level": "ERROR", "service": "api", "msg": "String float epoch trace=1a2b3c4d5e6f"}',
        "<34>Dec  9 10:15:35 prod-web sshd[4321]: Authentication failed for deceased user",
    ])
    parsed = parse_log_content(sample)
    assert parsed["total_entries"] == 3
    assert parsed["entries"][0]["timestamp"] is not None
    assert parsed["entries"][1]["timestamp"] is not None
    assert parsed["entries"][2]["format_type"] == "syslog"
    assert parsed["entries"][2]["severity"] == "ERROR"

    from modules.error_detection import normalize_message

    norm = normalize_message("Request trace=9f8e7d6c5b4a failed for deceased user")
    assert "trace=<HEX>" in norm
    assert "deceased" in norm


def test_rfc5424_syslog_json_error_key_and_tz_iso_normalization():
    sample = "\n".join([
        "<34>1 2026-12-09T10:15:30.123Z prod-web sshd 4321 - - Authentication failed for user",
        '{"timestamp": "2026-12-09T10:15:31+05:30", "level": "ERROR", "service": "proxy", "error": "Upstream connection refused"}',
    ])
    parsed = parse_log_content(sample)
    assert parsed["total_entries"] == 2
    assert parsed["entries"][0]["format_type"] == "syslog"
    assert parsed["entries"][0]["source"] == "sshd"
    assert parsed["entries"][0]["severity"] == "ERROR"
    assert parsed["entries"][0]["timestamp"] is not None
    assert parsed["entries"][1]["message"] == "Upstream connection refused"
    assert parsed["entries"][1]["severity"] == "ERROR"

    from modules.error_detection import normalize_message

    norm = normalize_message("Retry scheduled at 2026-12-09T10:15:30+05:30 for host 10.0.0.1")
    assert norm == "Retry scheduled at <TS> for host <IP>"
