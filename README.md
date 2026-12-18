# NEXLOG — Intelligent File Discovery, Log Analysis & Anomaly Detection System

> **Discover Files. Decode Logs. Detect Patterns.**

NEXLOG is a database-free, enterprise-grade web platform built with Python and Flask for intelligent file discovery, multi-format log analysis, statistical anomaly detection, and automated CSV/PDF reporting.

---
##LINK FOR APPLICATION-  https://nexlog-jmoy.onrender.com
## Architectural Decision: Strictly Database-Free

NEXLOG is intentionally engineered **without any database** (no SQL, NoSQL, SQLite, Redis, or external storage).

- **Privacy & Zero Retention:** Uploaded files and logs are processed strictly in-memory (`bytes` / `io.BytesIO` / ephemeral Python structures) and are never permanently stored on disk.
- **Ephemeral Session State:** Active browser session summaries are held in a thread-safe, TTL-evicted in-memory store (`EphemeralSessionStore`) and automatically purged on expiration or session reset.
- **Low Infrastructure Overhead:** Deploys cleanly as a stateless web service on Render using Gunicorn.

---

## Core Modules

1. **Intelligent File Discovery & Search Engine**
   - Multi-file upload supporting `TXT`, `LOG`, `CSV`, `JSON`, `XML`, `PY`, `JS`, `HTML`, `CSS`, `MD`, `PDF` (`pypdf`), and `DOCX` (`python-docx`).
   - Binary content detection (prevents searching binary payloads disguised as text).
   - Search modes: Partial, Whole Word, Exact Phrase, Multiple Keywords, Regular Expression (with ReDoS protection), and Filename Only.
   - Filters: Extension, filename, min/max byte size, case sensitivity, and expandable context lines.
   - **SHA-256 Duplicate File Detection:** Groups identical files by cryptographic hash regardless of filename.

2. **Advanced Log Analyzer**
   - Multi-format parser supporting Python logging, Standard timestamped logs, Apache/Nginx access & error logs, Syslog (RFC 3164 & RFC 5424), JSON-lines (including numeric levels and epoch/nanosecond timestamps), and unstructured text fallback.
   - Severity classification (`CRITICAL`, `ERROR`, `WARNING`, `INFO`, `DEBUG`, `OTHER`) with benign-phrase filtering.
   - Repeated error pattern grouping via token normalization (UUIDs, IPs, hex/trace IDs, timestamps, durations, numbers).
   - Paginated, filterable, and sortable log inspection table.

3. **Statistical Anomaly Detection**
   - Explainable, non-AI statistical methods: Z-score spike detection, moving-average burst detection, repeated failure thresholds, and severity distribution skew.
   - Clearly distinguishes **Confirmed log severity**, **Statistical anomaly**, and **Heuristic warning**.

4. **Analytics & Report Generation**
   - Interactive Chart.js dashboards connected strictly to real session data.
   - RFC-4180 CSV exports and ReportLab PDF executive reports.

---

## Quick Start (Local Development)

```bash
python -m venv .venv
.\.venv\Scripts\activate      # Windows
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

## Running Tests

```bash
pytest -v
```

## Deployment (Render)

- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `gunicorn "app:create_app()" --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 60`
- **Environment Variable:** Set `NEXLOG_SECRET_KEY` to a strong random value in production.

## Author

- **GitHub:** [https://github.com/Manishkumar724](https://github.com/Manishkumar724)
