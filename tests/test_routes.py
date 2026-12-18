"""Integration tests for NEXLOG Flask routes and API endpoints."""

import io


def test_pages_render_200(client):
    for path in ("/", "/file-search", "/log-analyzer", "/analytics", "/reports", "/about", "/settings"):
        resp = client.get(path)
        assert resp.status_code == 200


def test_health_endpoint(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "healthy"
    assert "database-free" in data["database"]


def test_file_search_and_duplicate_endpoints(client):
    data = {
        "query": "timeout",
        "mode": "partial",
        "files": [
            (io.BytesIO(b"line 1 ok\nline 2 timeout error\n"), "server.log"),
            (io.BytesIO(b"line 1 ok\nline 2 timeout error\n"), "copy.log"),
        ],
    }
    resp = client.post("/api/files/search", data=data, content_type="multipart/form-data")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["summary"]["files_matched"] == 2
    assert body["summary"]["total_matches"] == 2

    dup_data = {
        "files": [
            (io.BytesIO(b"same bytes"), "one.txt"),
            (io.BytesIO(b"same bytes"), "two.txt"),
        ]
    }
    dup_resp = client.post("/api/files/duplicates", data=dup_data, content_type="multipart/form-data")
    assert dup_resp.status_code == 200
    assert dup_resp.get_json()["duplicate_group_count"] == 1


def test_log_analyze_filter_and_reports_flow(client):
    log_bytes = (
        b"2026-12-09 10:00:00 - auth - ERROR - Login failed\n"
        b"2026-12-09 10:00:01 - auth - INFO - User logged in\n"
    )
    resp = client.post(
        "/api/logs/analyze",
        data={"file": (io.BytesIO(log_bytes), "app.log")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    assert resp.get_json()["total_entries"] == 2

    flt = client.post("/api/logs/filter", json={"severity": "ERROR"})
    assert flt.status_code == 200
    assert flt.get_json()["total_filtered"] == 1

    csv_resp = client.post("/api/reports/csv", json={"report_type": "log_entries"})
    assert csv_resp.status_code == 200
    assert b"Login failed" in csv_resp.data

    pdf_resp = client.post("/api/reports/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.data.startswith(b"%PDF")


def test_invalid_file_and_oversized_upload(client):
    bad = client.post(
        "/api/logs/analyze",
        data={"file": (io.BytesIO(b"MZbinary"), "virus.exe")},
        content_type="multipart/form-data",
    )
    assert bad.status_code == 400

    # TestingConfig MAX_CONTENT_LENGTH is 4 MB
    oversized = client.post(
        "/api/logs/analyze",
        data={"file": (io.BytesIO(b"A" * (5 * 1024 * 1024)), "huge.log")},
        content_type="multipart/form-data",
    )
    assert oversized.status_code == 413


def test_security_headers_and_analytics_filter(client):
    resp = client.get("/api/health")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Cache-Control") == "no-store"

    log_bytes = (
        b"2026-12-09 10:00:00 - auth - ERROR - Login failed\n"
        b"2026-12-09 10:00:01 - auth - WARNING - Slow response\n"
    )
    client.post(
        "/api/logs/analyze",
        data={"file": (io.BytesIO(log_bytes), "app.log")},
        content_type="multipart/form-data",
    )
    filtered = client.post("/api/analytics/summary", json={"severity": "ERROR"})
    assert filtered.status_code == 200
    cards = filtered.get_json()["cards"]
    assert cards["errors_detected"] == 1
    assert cards["warnings_detected"] == 0


def test_file_search_csv_export_empty_and_populated(client):
    empty_resp = client.get("/api/files/export-csv")
    assert empty_resp.status_code == 400

    search_resp = client.post(
        "/api/files/search",
        data={
            "query": "timeout",
            "mode": "partial",
            "files": [(io.BytesIO(b"ok\ntimeout error\n"), "app.log")],
        },
        content_type="multipart/form-data",
    )
    assert search_resp.status_code == 200

    csv_resp = client.get("/api/files/export-csv")
    assert csv_resp.status_code == 200
    assert b"app.log" in csv_resp.data
    assert b"timeout error" in csv_resp.data


def test_analytics_whitespace_time_filter(client):
    log_bytes = (
        b"2026-12-09 10:00:00 - auth - ERROR - Login failed\n"
        b"2026-12-09 10:00:01 - auth - WARNING - Slow response\n"
    )
    client.post(
        "/api/logs/analyze",
        data={"file": (io.BytesIO(log_bytes), "app.log")},
        content_type="multipart/form-data",
    )
    resp = client.post("/api/analytics/summary", json={"severity": "ALL", "start_time": "   ", "end_time": "   "})
    assert resp.status_code == 200
    cards = resp.get_json()["cards"]
    assert cards["errors_detected"] == 1
    assert cards["warnings_detected"] == 1
