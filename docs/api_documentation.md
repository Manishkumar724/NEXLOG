# NEXLOG REST API Documentation

## Health & Session
- `GET /api/health` — Returns service health, version, and active in-memory session count.
- `GET /api/session/summary` — Returns current session dashboard cards, charts, and insights.
- `POST /api/session/clear` — Purges all temporary data for the current session.
- `POST /api/session/preferences` — Updates `page_size`, `context_lines`, `case_sensitive`.

## File Discovery & Search
- `POST /api/files/search` — Multipart upload (`files`) + form parameters (`query`, `mode`, `case_sensitive`, `extension_filter`, `filename_filter`, `min_size`, `max_size`, `context_lines`).
- `POST /api/files/duplicates` — Multipart upload (`files`) -> SHA-256 duplicate groups.
- `GET /api/files/export-csv` — Downloads CSV of latest search results.

## Log Analysis
- `POST /api/logs/analyze` — Multipart upload (`file`) -> parsed summary, severity counts, repeated errors, anomalies, and page 1 entries.
- `POST /api/logs/filter` — JSON body (`query`, `severity`, `source`, `start_time`, `end_time`, `exact_phrase`, `case_sensitive`, `page`, `page_size`).

## Analytics & Reports
- `GET / POST /api/analytics/summary` — Returns Chart.js datasets and insights (optional severity/time filters).
- `POST /api/reports/csv` — JSON `{ "report_type": "log_entries | error_summary | warning_summary | repeated_errors | anomalies | file_search" }`.
- `POST /api/reports/pdf` — Generates and streams a ReportLab PDF report.
